//! Pinned records (#175): time never evicts a pinned record (a window's TTL, a stream's `since` window), but losing
//! access still takes it away.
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
use teisync_store::{Store, StoreError, WINDOW_TTL_MS};

const SCHEMA: &str = r#"
version = 1
[spaces.team]
sync = "rules"
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" }, at = { tag = 2, type = "i64" } }
[collections.prefs]
id = 2
kind = "kv"
[streams.recent]
collection = "task"
"#;
const TASK: CollectionId = CollectionId(1);
const DAY: u64 = 86_400_000;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn task(id: RecordId, at: i64) -> Record {
    let mut r = Record::new(TASK, id);
    let fields = vec![(FieldTag(1), Value::from("t")), (FieldTag(2), Value::I64(at))];
    let op = Op::Create { coll: TASK, rec: id, fields };
    let stamp = Stamp::new(Hlc::new(1, 0), DeviceId::new_random());
    r.apply(&op, stamp, ChangeId::new_random(), &|_| None, DeletePolicy::DeleteWins).unwrap();
    r
}

fn open(kind: &str, space: SpaceId) -> (Store, Arc<Wall>) {
    let wall = Arc::new(Wall(AtomicU64::new(100 * DAY)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let g = SpaceGrant {
        space,
        kind: kind.into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    // A feed's space is one the account isn't a member of: its records stay only while listed.
    if kind != "feed" {
        s.set_grants(AccountId::new_random(), &[g]).unwrap();
    }
    (s, wall)
}

fn has(s: &Store, space: SpaceId, id: RecordId) -> bool {
    s.get(space, "task", id).unwrap().is_some()
}

#[test]
fn a_pin_outlasts_the_window_ttl() {
    let feed = SpaceId::new_v7(1);
    let (mut s, wall) = open("feed", feed);
    let [a, b] = [1u8, 2].map(|n| RecordId::from_bytes([n; 16]));
    let sub = s.subscribe("feed", &BTreeMap::new()).unwrap();
    let list = [(TASK, a), (TASK, b)];
    s.apply_window(sub, feed, 1, &list, &[task(a, 0), task(b, 0)]).unwrap();
    s.pin(feed, "task", a).unwrap();
    s.pin(feed, "task", a).unwrap();
    assert!(s.is_pinned(feed, "task", a).unwrap() && !s.is_pinned(feed, "task", b).unwrap());
    assert_eq!(s.pinned(feed).unwrap(), vec![("task".to_owned(), a)]);

    s.apply_window(sub, feed, 2, &[], &[]).unwrap();
    wall.0.fetch_add(WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert!(has(&s, feed, a), "pinned: kept");
    assert!(!has(&s, feed, b), "not pinned: gone");

    // Unpinned long after its time: it goes at once.
    let gone = s.unpin(feed, "task", a).unwrap();
    assert!(gone.records.values().flatten().eq([&a]), "{gone:?}");
    assert!(!has(&s, feed, a));
    assert_eq!(s.pinned(feed).unwrap(), vec![]);
    assert!(s.unpin(feed, "task", a).unwrap().is_empty(), "unpinning twice is a no-op");
}

#[test]
fn a_pin_outlasts_a_since_window_but_not_lost_access() {
    let space = SpaceId::new_v7(1);
    let (mut s, wall) = open("team", space);
    let sub = s.subscribe("recent", &BTreeMap::new()).unwrap();
    let bucket = BucketId([1; 16]);
    let [old, pinned, new] = [1u8, 2, 3].map(|n| RecordId::from_bytes([n; 16]));
    let now = i64::try_from(wall.now_ms()).unwrap();
    let day = i64::try_from(DAY).unwrap();
    let rows = [task(old, now - 20 * day), task(pinned, now - 20 * day), task(new, now - day)];
    s.apply_rows(sub, space, bucket, BucketPos::START, BucketPos::at(Seq(3)), &rows, &[], false).unwrap();
    s.pin(space, "task", pinned).unwrap();

    // The stream keeps 30 days; 15 days later the two older records are past it.
    s.set_stream_buckets(sub, &[(space, bucket)], Some((FieldTag(2), 30 * DAY))).unwrap();
    wall.0.fetch_add(15 * DAY, Ordering::Relaxed);
    s.evict_aged().unwrap();
    assert!(!has(&s, space, old), "aged out");
    assert!(has(&s, space, pinned) && has(&s, space, new));

    // Losing the bucket (left the space, access revoked) takes even a pinned record.
    s.set_stream_buckets(sub, &[], None).unwrap();
    assert!(!has(&s, space, pinned) && !has(&s, space, new));
}

#[test]
fn only_records_are_pinned() {
    let space = SpaceId::new_v7(1);
    let (mut s, _) = open("team", space);
    let id = RecordId::new_v7(1);
    assert!(matches!(s.pin(space, "prefs", id), Err(StoreError::Invalid(_))));
    assert!(matches!(s.pin(space, "nope", id), Err(StoreError::Unknown { .. })));
}
