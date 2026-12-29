//! Visibility on the device (design §6.3.2): every store reads the visibility streams on its own; in a space that
//! syncs in full a restricted collection's records stay only while a subscription holds them (a removal, a snapshot
//! bootstrap, an own write acknowledged); a private space refuses writes to them.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Seq, SpaceGrant,
    SpaceId, SpaceMode, SpaceStatus, Stamp, Value,
};
use teisync_merge::{DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.order]
id = 1
visibility = "subject:buyer"
fields = { buyer = { tag = 1, type = "uuid" }, total = { tag = 2, type = "i64" } }
[collections.note]
id = 2
fields = { title = { tag = 1, type = "text" } }
"#;
const ORDER: CollectionId = CollectionId(1);
const NOTE: CollectionId = CollectionId(2);

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn record(coll: CollectionId, id: RecordId, tag: u32, v: Value) -> Record {
    let mut r = Record::new(coll, id);
    let op = Op::Create { coll, rec: id, fields: vec![(FieldTag(tag), v)] };
    let stamp = Stamp::new(Hlc::new(1, 0), DeviceId::new_random());
    r.apply(&op, stamp, ChangeId::new_random(), &|_| None, DeletePolicy::DeleteWins).unwrap();
    r
}

fn open(mode: SpaceMode) -> (Store, SpaceId) {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall).unwrap();
    let space = SpaceId::new_v7(1);
    let g = SpaceGrant { space, kind: "home".into(), mode, status: SpaceStatus::Active, role: 2, parent: None };
    s.set_grants(AccountId::new_random(), &[g]).unwrap();
    (s, space)
}

fn ids(s: &Store, space: SpaceId, coll: &str) -> Vec<RecordId> {
    s.list(space, coll, false).unwrap().into_iter().map(|r| r.id).collect()
}

#[test]
fn every_store_reads_the_visibility_streams() {
    let (s, _) = open(SpaceMode::Readable);
    let subs = s.subscriptions().unwrap();
    assert_eq!(subs.iter().filter(|x| x.stream == "@visible/order").count(), 1);
    assert!(subs.iter().all(|x| x.stream == "@visible/order"), "only restricted collections have one");
}

#[test]
fn restricted_records_stay_only_while_held_even_in_a_space_synced_in_full() {
    let (mut s, space) = open(SpaceMode::Readable);
    let id = s.subscriptions().unwrap()[0].id;
    let (o, n) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let bucket = BucketId([7; 16]);
    let order = record(ORDER, o, 2, Value::I64(5));
    s.apply_rows(id, space, bucket, BucketPos::START, BucketPos::at(Seq(1)), &[order], &[], false).unwrap();
    assert_eq!(ids(&s, space, "order"), vec![o]);

    // A snapshot bootstrap never carries the order: it stays, held by the subscription; a note no page named goes.
    let note = record(NOTE, n, 1, Value::from("milk"));
    s.apply_snapshot(space, Seq(2), true, b"", b"p1", &[note], false).unwrap();
    s.apply_snapshot(space, Seq(3), true, b"", b"p1", &[], false).unwrap();
    assert_eq!((ids(&s, space, "order"), ids(&s, space, "note")), (vec![o], vec![]));

    // It leaves the reader's bucket: the full sync doesn't keep it.
    s.apply_rows(id, space, bucket, BucketPos::at(Seq(1)), BucketPos::at(Seq(4)), &[], &[(ORDER, o)], false).unwrap();
    assert_eq!(ids(&s, space, "order"), vec![]);

    // An own write the server took that no subscription holds goes at the next stream status.
    let (mine, change) = s.write(space, |w| w.create("order", [("total", Value::I64(1))])).unwrap();
    s.ack(change.unwrap(), Seq(5)).unwrap();
    assert!(s.holds_own(space).unwrap());
    assert_eq!(ids(&s, space, "order"), vec![mine]);
    s.set_stream_buckets(id, &[(space, bucket)], None).unwrap();
    assert_eq!(ids(&s, space, "order"), vec![]);
    assert!(!s.holds_own(space).unwrap());
}

/// The answer to a push was lost: the server's row, cut to what this reader sees, comes before the change is
/// confirmed (`duplicate`, or the log bringing it back without its restricted ops). The hidden field stays out (#443).
#[test]
fn a_field_the_reader_cant_see_stays_out_when_its_own_change_is_confirmed_after_the_row() {
    let schema = SCHEMA.replace(
        "total = { tag = 2, type = \"i64\" }",
        "total = { tag = 2, type = \"i64\" }, margin = { tag = 3, type = \"i64\", visibility = \"roles:[1]\" }",
    );
    let bucket = BucketId([7; 16]);
    for by_log in [false, true] {
        let wall = Arc::new(Wall(AtomicU64::new(1_000)));
        let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(&schema).unwrap()), wall).unwrap();
        let space = SpaceId::new_v7(1);
        let (mode, status) = (SpaceMode::Readable, SpaceStatus::Active);
        let g = SpaceGrant { space, kind: "home".into(), mode, status, role: 2, parent: None };
        s.set_grants(AccountId::new_random(), &[g]).unwrap();
        let sub = s.subscriptions().unwrap()[0].id;
        let margin = |s: &Store| s.list(space, "order", false).unwrap()[0].get("margin");

        let (o, change) =
            s.write(space, |w| w.create("order", [("total", Value::I64(5)), ("margin", Value::I64(2))])).unwrap();
        let pushed = s.pending(space, 1).unwrap().remove(0);
        // The server's row, as this reader sees it: with the change's stamp, without the margin.
        let mut row = Record::new(ORDER, o);
        let create = Op::Create { coll: ORDER, rec: o, fields: vec![(FieldTag(2), Value::I64(5))] };
        let stamp = Stamp::new(pushed.hlc, pushed.device_id);
        row.apply(&create, stamp, pushed.change_id, &|_| None, DeletePolicy::DeleteWins).unwrap();
        s.apply_rows(sub, space, bucket, BucketPos::START, BucketPos::at(Seq(4)), &[row], &[], false).unwrap();
        assert_eq!(margin(&s), Value::I64(2), "still waiting here: the write shows");

        if by_log {
            s.apply_remote(space, &[(Seq(3), teisync_merge::ChangeSet { ops: Vec::new(), ..pushed })]).unwrap();
        } else {
            s.ack_duplicate(change.unwrap(), Seq(3)).unwrap();
        }
        assert_eq!(ids(&s, space, "order"), vec![o]);
        assert_eq!(margin(&s), Value::Null, "by_log {by_log}");

        // A change taken after what the subscription read shows whole until its row comes.
        let ((), change) = s.write(space, |w| w.set("order", o, "margin", Value::I64(9))).unwrap();
        s.ack(change.unwrap(), Seq(5)).unwrap();
        assert_eq!(margin(&s), Value::I64(9));
    }
}

/// A window lists records only for the window TTL. In a space that syncs in full the log keeps them after that,
/// but not a restricted collection's: the log never carries it, so with no subscription holding it, it goes.
#[test]
fn a_restricted_record_a_window_listed_goes_after_the_ttl_even_in_a_space_synced_in_full() {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), wall.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    let g = SpaceGrant {
        space,
        kind: "home".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    s.set_grants(AccountId::new_random(), &[g]).unwrap();
    assert!(s.syncs_in_full(space).unwrap());
    let feed = s.subscribe("feed", &std::collections::BTreeMap::new()).unwrap();
    let (o, n) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let listed = [(ORDER, o), (NOTE, n)];
    let records = [record(ORDER, o, 2, Value::I64(5)), record(NOTE, n, 1, Value::from("milk"))];
    s.apply_window(feed, space, 1, &listed, &records).unwrap();
    wall.0.fetch_add(teisync_store::WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.apply_window(feed, space, 2, &[], &[]).unwrap();
    assert_eq!((ids(&s, space, "order"), ids(&s, space, "note")), (vec![], vec![n]));
}

#[test]
fn a_private_space_refuses_restricted_writes() {
    let (mut s, space) = open(SpaceMode::Private);
    let err = s.write(space, |w| w.create("order", [("total", Value::I64(1))])).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    assert!(s.write(space, |w| w.create("note", [("title", Value::from("ok"))])).is_ok());
}

/// A store on disk for `schema`, so it can be opened again with another.
fn open_at(path: &std::path::Path, schema: &str) -> Store {
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    Store::open(path, Arc::new(Schema::from_toml(schema).unwrap()), wall).unwrap()
}

#[test]
fn records_synced_before_a_collection_was_restricted_go_unless_held() {
    let dir = std::env::temp_dir().join(format!("teisync-visibility-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("db");
    let open_schema = SCHEMA.replace("visibility = \"subject:buyer\"\n", "");
    let (space, sealed) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let (mine, theirs, note, kept) =
        (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3), RecordId::new_v7(4));
    {
        let mut s = open_at(&path, &open_schema);
        assert_eq!(s.subscriptions().unwrap().len(), 0);
        let grant = |space, mode| SpaceGrant {
            space,
            kind: "home".into(),
            mode,
            status: SpaceStatus::Active,
            role: 2,
            parent: None,
        };
        s.set_grants(AccountId::new_random(), &[grant(space, SpaceMode::Readable), grant(sealed, SpaceMode::Private)])
            .unwrap();
        let order = |id| record(ORDER, id, 2, Value::I64(5));
        let n = record(NOTE, note, 1, Value::from("milk"));
        s.apply_snapshot(space, Seq(2), true, b"", b"p1", &[order(mine), order(theirs), n], false).unwrap();
        s.apply_snapshot(sealed, Seq(2), true, b"", b"p1", &[order(kept)], false).unwrap();
    }

    // The app's next version restricts orders. Offline nothing changes; the stream's answer then holds only ours.
    let mut s = open_at(&path, SCHEMA);
    assert_eq!(ids(&s, space, "order").len(), 2);
    let id = s.subscriptions().unwrap()[0].id;
    let bucket = BucketId([7; 16]);
    let order = record(ORDER, mine, 2, Value::I64(5));
    s.apply_rows(id, space, bucket, BucketPos::START, BucketPos::at(Seq(2)), &[order], &[], false).unwrap();
    s.set_stream_buckets(id, &[(space, bucket)], None).unwrap();
    assert_eq!(ids(&s, space, "order"), vec![mine], "another buyer's order goes");
    assert_eq!(ids(&s, space, "note"), vec![note]);
    assert_eq!(ids(&s, sealed, "order"), vec![kept], "a private space's log still carries them");
    drop(s);

    // Opened again, what the subscription holds stays; without the rule, the stream goes and the record stays.
    let s = open_at(&path, SCHEMA);
    assert!(!s.holds_own(space).unwrap());
    drop(s);
    let s = open_at(&path, &open_schema);
    assert_eq!(s.subscriptions().unwrap().len(), 0);
    assert_eq!(ids(&s, space, "order"), vec![mine]);
    drop(s);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_lifted_restriction_brings_the_records_the_log_left_out_with_a_snapshot() {
    let dir = std::env::temp_dir().join(format!("teisync-visibility-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("db");
    let wall = Arc::new(Wall(AtomicU64::new(1_000)));
    let at = |schema: &str| Store::open(&path, Arc::new(Schema::from_toml(schema).unwrap()), wall.clone()).unwrap();
    let open_schema = SCHEMA.replace("visibility = \"subject:buyer\"\n", "").replace("version = 1", "version = 2");
    let (space, sealed, unread) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3));
    let (mine, theirs, note) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    let order = |id| record(ORDER, id, 2, Value::I64(5));
    let n = record(NOTE, note, 1, Value::from("milk"));
    {
        let mut s = at(SCHEMA);
        let grant = |space, mode| SpaceGrant {
            space,
            kind: "home".into(),
            mode,
            status: SpaceStatus::Active,
            role: 2,
            parent: None,
        };
        let grants =
            [grant(space, SpaceMode::Readable), grant(sealed, SpaceMode::Private), grant(unread, SpaceMode::Readable)];
        s.set_grants(AccountId::new_random(), &grants).unwrap();
        // The log (here its snapshot) never carries orders: this buyer's comes through the visibility stream.
        s.apply_snapshot(space, Seq(2), true, b"", b"p1", std::slice::from_ref(&n), false).unwrap();
        s.apply_snapshot(sealed, Seq(2), true, b"", b"p1", &[], false).unwrap();
        let id = s.subscriptions().unwrap()[0].id;
        s.apply_rows(id, space, BucketId([7; 16]), BucketPos::START, BucketPos::at(Seq(2)), &[order(mine)], &[], false)
            .unwrap();
        assert_eq!(ids(&s, space, "order"), vec![mine]);
        assert_eq!(s.due_snapshots().unwrap(), Vec::<SpaceId>::new());
    }

    // The app's next version lifts the restriction: the stream goes, and the space whose log this device read
    // without orders is due a snapshot (not the private one, whose log carried them, nor one it never read).
    let mut s = at(&open_schema);
    assert_eq!(s.subscriptions().unwrap().len(), 0);
    assert_eq!(s.due_snapshots().unwrap(), vec![space]);
    assert_eq!(ids(&s, space, "order"), vec![mine]);
    // What the stream held stays past the window TTL: the full sync keeps it now.
    wall.0.store(1_000 + teisync_store::WINDOW_TTL_MS + 1, Ordering::Relaxed);
    s.evict_windows().unwrap();
    assert_eq!(ids(&s, space, "order"), vec![mine]);

    // The snapshot brings the other buyer's order, and settles it. The log is there, so it only adds: what it
    // leaves out stays (a server still on the old schema leaves the orders out).
    s.apply_snapshot(space, Seq(2), true, b"", b"p1", &[order(theirs)], false).unwrap();
    let mut got = ids(&s, space, "order");
    got.sort();
    assert_eq!(got, vec![mine, theirs]);
    assert_eq!(ids(&s, space, "note"), vec![note]);
    assert_eq!(s.due_snapshots().unwrap(), Vec::<SpaceId>::new());
    drop(s);
    assert!(at(&open_schema).due_snapshots().unwrap().is_empty(), "opened again, nothing is due");
    std::fs::remove_dir_all(&dir).unwrap();
}
