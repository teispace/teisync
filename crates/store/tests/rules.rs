//! Sync-rule records on the device (design §6.3): a record stays while a subscription holds it, a window lists it or
//! a local change to it waits; pages are taken in order, an overlapping page again, a page that skips ahead never.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Seq, SpaceGrant,
    SpaceId, SpaceMode, SpaceStatus, Stamp, Value,
};
use teisync_merge::{DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{Store, WINDOW_TTL_MS};

const SCHEMA: &str = r#"
version = 1
[spaces.team]
sync = "rules"
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" }, owner = { tag = 2, type = "uuid" } }
[streams.mine]
collection = "task"
by = { owner = "account" }
"#;
const TASK: CollectionId = CollectionId(1);

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn task(id: RecordId, title: &str) -> Record {
    let mut r = Record::new(TASK, id);
    let op = Op::Create { coll: TASK, rec: id, fields: vec![(FieldTag(1), Value::from(title))] };
    let stamp = Stamp::new(Hlc::new(1, 0), DeviceId::new_random());
    r.apply(&op, stamp, ChangeId::new_random(), &|_| None, DeletePolicy::DeleteWins).unwrap();
    r
}

fn open(kind: &str) -> (Store, Arc<Wall>, SpaceId) {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    let g = SpaceGrant {
        space,
        kind: kind.into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    s.set_grants(AccountId::new_random(), &[g]).unwrap();
    (s, wall, space)
}

fn ids(s: &Store, space: SpaceId) -> Vec<RecordId> {
    s.list(space, "task", false).unwrap().into_iter().map(|r| r.id).collect()
}

#[test]
fn records_stay_while_something_keeps_them() {
    let (mut s, wall, space) = open("team");
    assert!(s.syncs_by_rules(space).unwrap());
    let a = s.subscribe("mine", &BTreeMap::new()).unwrap();
    let b = s.subscribe("mine", &BTreeMap::from([("x".to_owned(), Value::I64(1))])).unwrap();
    let bucket = BucketId([1; 16]);
    let (r1, r2, r3) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    let p = |n| BucketPos::at(Seq(n));

    // In order: taken. Overlapping (read again from before): taken. Skipping ahead: not.
    let rows = [task(r1, "one"), task(r2, "two")];
    assert!(s.apply_rows(a, space, bucket, p(0), p(5), &rows, &[], false).unwrap().is_some());
    assert!(s.apply_rows(a, space, bucket, p(3), p(6), &[task(r3, "three")], &[], false).unwrap().is_some());
    assert_eq!(s.rule_positions(a).unwrap(), vec![(space, bucket, p(6))]);
    assert!(s.apply_rows(a, space, bucket, p(9), p(10), &[], &[(TASK, r1)], false).unwrap().is_none());
    assert_eq!(ids(&s, space), vec![r1, r2, r3]);
    // An older page never moves the position back.
    s.apply_rows(a, space, bucket, p(2), p(4), &[], &[], false).unwrap();
    assert_eq!(s.rule_positions(a).unwrap()[0].2, p(6));

    // r2 is held by a second subscription too: one letting go keeps it.
    s.apply_rows(b, space, bucket, p(0), p(6), &[task(r2, "two")], &[], false).unwrap();
    s.apply_rows(a, space, bucket, p(6), p(7), &[], &[(TASK, r1), (TASK, r2)], false).unwrap();
    assert_eq!(ids(&s, space), vec![r2, r3], "r1 left; r2 still held");

    // A local edit waiting to go up keeps a record that left.
    s.write(space, |w| w.set("task", r3, "title", "edited")).unwrap();
    assert_eq!(s.pending_spaces().unwrap(), vec![space]);
    s.apply_rows(a, space, bucket, p(7), p(8), &[], &[(TASK, r3)], false).unwrap();
    assert_eq!(ids(&s, space), vec![r2, r3], "the pending edit keeps r3");

    // Ending a subscription keeps what only it held for the TTL, then lets it go.
    s.unsubscribe(b).unwrap();
    assert_eq!(ids(&s, space), vec![r2, r3]);
    wall.0.store(1_000 + WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert_eq!(ids(&s, space), vec![r3], "r2 went after the TTL; r3 still has its edit waiting");

    // A reset page: drop everything the subscription held there, take what it sends.
    let r4 = RecordId::new_v7(4);
    s.apply_rows(a, space, bucket, p(8), p(9), &[task(r1, "one again")], &[], false).unwrap();
    assert_eq!(ids(&s, space), vec![r1, r3]);
    s.apply_rows(a, space, bucket, BucketPos::START, p(20), &[task(r4, "four")], &[], true).unwrap();
    assert_eq!(ids(&s, space), vec![r3, r4]);
    assert_eq!(s.rule_positions(a).unwrap()[0].2, p(20));
}

#[test]
fn a_space_synced_in_full_keeps_its_records() {
    // Kind `notes` syncs in full: a stream may still read it, but nothing it lets go of leaves the device.
    let (mut s, _, space) = open("notes");
    assert!(!s.syncs_by_rules(space).unwrap());
    let id = s.subscribe("mine", &BTreeMap::new()).unwrap();
    let bucket = BucketId([2; 16]);
    let r = RecordId::new_v7(1);
    s.apply_rows(id, space, bucket, BucketPos::START, BucketPos::at(Seq(1)), &[task(r, "kept")], &[], false).unwrap();
    assert!(s.syncs_in_full(space).unwrap(), "granted, and its kind doesn't sync by rules");
    s.apply_rows(id, space, bucket, BucketPos::at(Seq(1)), BucketPos::at(Seq(2)), &[], &[(TASK, r)], false).unwrap();
    assert_eq!(ids(&s, space), vec![r]);

    // Once the account left the space, the device drops all of it (#304), what a subscription held included, and
    // the subscription reads the space from the start if the account is back.
    let r2 = RecordId::new_v7(2);
    s.apply_rows(id, space, bucket, BucketPos::at(Seq(2)), BucketPos::at(Seq(3)), &[task(r2, "two")], &[], false)
        .unwrap();
    assert_eq!(s.set_grants(AccountId::new_random(), &[]).unwrap(), vec![space]);
    assert!(!s.syncs_in_full(space).unwrap());
    assert_eq!(ids(&s, space), vec![]);
    assert_eq!(s.rule_positions(id).unwrap(), vec![]);
}

/// The device's clock going back after an ack (the user sets the time, NTP) doesn't keep an own write past the next
/// stream status: that status comes after the ack, whatever the clock says. One a subscription holds stays.
#[test]
fn a_stream_status_lets_go_of_own_writes_acknowledged_before_it_after_the_clock_goes_back() {
    const HOUR: u64 = 60 * 60 * 1000;
    let (mut s, wall, space) = open("team");
    let a = s.subscribe("mine", &BTreeMap::new()).unwrap();
    let bucket = BucketId([3; 16]);
    wall.0.store(10 * HOUR, Ordering::Relaxed);
    let (kept, c1) = s.write(space, |w| w.create("task", [("title", Value::from("kept"))])).unwrap();
    let (gone, c2) = s.write(space, |w| w.create("task", [("title", Value::from("gone"))])).unwrap();
    s.ack(c1.unwrap(), Seq(1)).unwrap();
    s.ack(c2.unwrap(), Seq(2)).unwrap();
    s.apply_rows(a, space, bucket, BucketPos::START, BucketPos::at(Seq(2)), &[task(kept, "kept")], &[], false).unwrap();
    assert!(s.holds_own(space).unwrap());
    assert_eq!(ids(&s, space).len(), 2);
    assert!(ids(&s, space).contains(&gone));

    wall.0.store(9 * HOUR, Ordering::Relaxed);
    s.set_stream_buckets(a, &[(space, bucket)], None).unwrap();
    assert_eq!(ids(&s, space), vec![kept], "the write no subscription holds went; the held one stayed");
    assert!(!s.holds_own(space).unwrap());
}

/// With no stream status, an own write goes after the window TTL; when the clock went back after its ack, the TTL
/// counts from the first eviction after that, not from the ack's time ahead.
#[test]
fn the_ttl_of_an_own_write_counts_from_now_when_the_clock_went_back_after_its_ack() {
    const HOUR: u64 = 60 * 60 * 1000;
    let (mut s, wall, space) = open("team");
    wall.0.store(100 * HOUR, Ordering::Relaxed);
    let (_, change) = s.write(space, |w| w.create("task", [("title", Value::from("mine"))])).unwrap();
    s.ack(change.unwrap(), Seq(1)).unwrap();

    wall.0.store(10 * HOUR, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert_eq!(ids(&s, space).len(), 1, "kept for the TTL");
    wall.0.store(10 * HOUR + WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert!(ids(&s, space).is_empty(), "the TTL ran from the eviction after the clock went back");
    assert!(!s.holds_own(space).unwrap());
}

/// What an ended subscription held stays for the window TTL; when the clock went back after it ended, the TTL counts
/// from the first eviction after that, not from the end's time ahead.
#[test]
fn the_ttl_of_what_an_ended_subscription_held_counts_from_now_when_the_clock_went_back() {
    const HOUR: u64 = 60 * 60 * 1000;
    let (mut s, wall, space) = open("team");
    let a = s.subscribe("mine", &BTreeMap::new()).unwrap();
    let r = RecordId::new_v7(1);
    wall.0.store(100 * HOUR, Ordering::Relaxed);
    s.apply_rows(a, space, BucketId([1; 16]), BucketPos::START, BucketPos::at(Seq(1)), &[task(r, "one")], &[], false)
        .unwrap();
    s.unsubscribe(a).unwrap();

    wall.0.store(10 * HOUR, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert_eq!(ids(&s, space), vec![r], "kept for the TTL");
    wall.0.store(10 * HOUR + WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert!(ids(&s, space).is_empty(), "the TTL ran from the eviction after the clock went back");
}
