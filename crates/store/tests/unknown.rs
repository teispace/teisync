//! Ops and field states an earlier build stored as unknown apply once a build knows them (design §4.3): a device
//! that heard of a reset before it was upgraded ends where a device that knew resets from the start is.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use prost::Message;
use teisync_foundation::{
    ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Seq, SpaceId, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, FieldState, MergeKind, Op, Record};
use teisync_proto::pb::{FieldStateMsg, OpMsg};
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
history_days = 30
[collections.task.fields]
name     = { tag = 1, type = "text" }
best     = { tag = 7, type = "i64", merge = "max", resettable = true }
handle   = { tag = 8, type = "text", merge = "first_wins" }
views    = { tag = 9, type = "i64", merge = "counter" }
"#;

const BEST: FieldTag = FieldTag(7);

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn device() -> Store {
    Store::open_in_memory(schema(), Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap()
}

fn open(path: &Path) -> Store {
    Store::open(path, schema(), Arc::new(TestClock(AtomicU64::new(1_000)))).unwrap()
}

fn temp_path() -> PathBuf {
    std::env::temp_dir().join(format!("teisync-unknown-{}.db", ChangeId::new_random()))
}

fn remove_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.to_path_buf().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// The store at `path` as a build that knew less left it: an upgrade opens it next.
fn as_an_older_build_left_it(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute("UPDATE _ts_meta SET v = x'00' WHERE k = 'known_members'", []).unwrap();
}

/// Ops the store keeps to apply later.
fn noted(path: &Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT count(*) FROM _ts_unknown", [], |r| r.get(0)).unwrap()
}

/// What a build that doesn't know `Reset` decodes of a change: each reset as an unknown op holding its encoding.
fn as_an_older_build_reads(cs: &ChangeSet) -> ChangeSet {
    let ops = cs
        .ops
        .iter()
        .map(|op| match op {
            Op::Reset { .. } => Op::Unknown { bytes: OpMsg::try_from(op.clone()).unwrap().encode_to_vec() },
            _ => op.clone(),
        })
        .collect();
    ChangeSet { ops, ..cs.clone() }
}

type Rows = Vec<(Vec<u8>, bool, Vec<(String, Value)>)>;

fn rows(s: &Store, space: SpaceId) -> Rows {
    let mut rows: Vec<_> = s
        .list(space, "task", false)
        .unwrap()
        .into_iter()
        .chain(s.list(space, "task", true).unwrap())
        .map(|r| (r.id.as_bytes().to_vec(), r.deleted, r.fields.into_iter().collect()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// A device that heard of resets before it knew them skips them (the larger old value stays), keeps them, and once
/// upgraded applies them: it ends where a device that knew them from the start is, and opening again changes
/// nothing.
#[test]
fn a_reset_heard_before_an_upgrade_applies_after_it() {
    let space = SpaceId::new_v7(1);
    let (mut a, mut b) = (device(), device());
    let mut log: Vec<(Seq, ChangeSet)> = Vec::new();
    let take = |s: &mut Store, log: &mut Vec<(Seq, ChangeSet)>| {
        for cs in s.pending(space, 10).unwrap() {
            let seq = Seq(log.len() as u64 + 1);
            s.ack(cs.change_id, seq).unwrap();
            log.push((seq, cs));
        }
    };
    let (task, _) = a.write(space, |w| w.create("task", [("name", "t".into()), ("best", 40.into())])).unwrap();
    take(&mut a, &mut log);
    b.apply_remote(space, &log).unwrap();
    // Offline: `b` records 90, `a` starts a new season at 5 and then records 7 in it.
    b.write(space, |w| w.set("task", task, "best", 90)).unwrap();
    a.write(space, |w| w.reset("task", task, "best", 5)).unwrap();
    a.write(space, |w| w.set("task", task, "best", 7)).unwrap();
    take(&mut b, &mut log);
    take(&mut a, &mut log);
    assert!(log[1..].iter().all(|(_, cs)| matches!(&cs.ops[..], [Op::Reset { .. }])), "every write here is a reset");

    let mut knew = device();
    knew.apply_remote(space, &log).unwrap();
    assert_eq!(knew.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(7));

    let path = temp_path();
    let mut older = open(&path);
    let heard: Vec<_> = log.iter().map(|(seq, cs)| (*seq, as_an_older_build_reads(cs))).collect();
    older.apply_remote(space, &heard).unwrap();
    assert_eq!(older.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(40), "the resets are skipped");
    drop(older);
    assert_eq!(noted(&path), 3);

    // Opened by the same build: nothing is read again.
    drop(open(&path));
    assert_eq!(noted(&path), 3);

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(7));
    assert_eq!(rows(&upgraded, space), rows(&knew, space));
    drop(upgraded);
    assert_eq!(noted(&path), 0, "nothing is left to apply");

    as_an_older_build_left_it(&path);
    let again = open(&path);
    assert_eq!(rows(&again, space), rows(&knew, space), "reading again changes nothing");
    drop(again);
    remove_db(&path);
}

/// A field state of a newer kind came in a snapshot page: a write to it is skipped and kept, and once upgraded the
/// state reads as what it is and the write applies to it, as on a device that knew the state from the start. An op
/// the upgraded build still doesn't know stays kept.
#[test]
fn a_write_an_unknown_state_held_off_applies_after_an_upgrade() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let writer = DeviceId::new_random();
    let stamp = |ms| Stamp::new(Hlc::new(ms, 0), writer);
    let kind_of = |t: FieldTag| (t == BEST).then_some(MergeKind::Max);
    let mut rec = Record::new(coll, task);
    let create = Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] };
    rec.apply(&create, stamp(10), ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
    let reset = Op::Reset { coll, rec: task, tag: BEST, generation: 0, value: Value::I64(5) };
    rec.apply(&reset, stamp(20), ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
    assert!(matches!(rec.fields.get(&BEST), Some(FieldState::Ranked { generation: 0, .. })));
    let mut unknown_to_it = rec.clone();
    let encoded = FieldStateMsg::from(rec.fields[&BEST].clone()).encode_to_vec();
    unknown_to_it.fields.insert(BEST, FieldState::Unknown(encoded));

    // A plain set ranks at generation 0, the state's: the larger value wins.
    let change = |ms, ops| ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: writer,
        device_seq: teisync_foundation::DeviceSeq(ms),
        base_seq: Seq(1),
        hlc: Hlc::new(ms, 0),
        schema: 1,
        mutation: None,
        ops,
    };
    let later = vec![
        (Seq(2), change(30, vec![Op::Set { coll, rec: task, tag: BEST, value: Value::I64(90) }])),
        (Seq(3), change(40, vec![Op::Set { coll, rec: task, tag: FieldTag(1), value: "u".into() }])),
        (Seq(4), change(50, vec![Op::Unknown { bytes: vec![0x9a, 0x06, 0x00] }])),
    ];

    let mut knew = device();
    knew.apply_snapshot_page(space, Seq(1), true, &[], &[], &[rec], &[], &[], false).unwrap();
    knew.apply_remote(space, &later).unwrap();
    assert_eq!(knew.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(90));

    let path = temp_path();
    let mut older = open(&path);
    older.apply_snapshot_page(space, Seq(1), true, &[], &[], &[unknown_to_it], &[], &[], false).unwrap();
    older.apply_remote(space, &later).unwrap();
    let row = older.get(space, "task", task).unwrap().unwrap();
    assert_eq!((row.get("name"), row.get("best")), (Value::from("u"), Value::Null), "the state reads as null");
    drop(older);
    assert_eq!(noted(&path), 2, "the held-off set and the op nobody here knows");

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(90));
    assert_eq!(rows(&upgraded, space), rows(&knew, space));
    drop(upgraded);
    assert_eq!(noted(&path), 1, "the op this build doesn't know either stays");
    remove_db(&path);
}

/// A claim this device made on a `first_wins` field whose state its build didn't know is held off; once upgraded it
/// applies, loses to the claim the server ordered first, and the device notes the loss as it would have when the
/// change came.
#[test]
fn a_claim_held_off_by_an_unknown_state_is_noted_lost_after_an_upgrade() {
    let space = SpaceId::new_v7(1);
    let (coll, task, handle) = (CollectionId(1), RecordId::new_v7(5), FieldTag(8));
    let other = DeviceId::new_random();
    let kind_of = |t: FieldTag| (t == handle).then_some(MergeKind::FirstWins);
    let mut rec = Record::new(coll, task);
    let create = Op::Create { coll, rec: task, fields: vec![(handle, "taken".into())] };
    rec.apply_sequenced(
        &ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: space,
            device_id: other,
            device_seq: teisync_foundation::DeviceSeq(1),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(10, 0),
            schema: 1,
            mutation: None,
            ops: vec![create],
        },
        Seq(1),
        &kind_of,
        DeletePolicy::default(),
    );
    assert!(matches!(rec.fields.get(&handle), Some(FieldState::Claim { .. })));
    let mut unknown_to_it = rec.clone();
    let encoded = FieldStateMsg::from(rec.fields[&handle].clone()).encode_to_vec();
    unknown_to_it.fields.insert(handle, FieldState::Unknown(encoded));

    let path = temp_path();
    let mut older = open(&path);
    let mine = ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: older.device_id(),
        device_seq: teisync_foundation::DeviceSeq(1),
        base_seq: Seq(1),
        hlc: Hlc::new(20, 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Set { coll, rec: task, tag: handle, value: "mine".into() }],
    };
    older.apply_snapshot_page(space, Seq(1), true, &[], &[], &[unknown_to_it], &[], &[], false).unwrap();
    older.apply_remote(space, &[(Seq(2), mine.clone())]).unwrap();
    assert_eq!(older.lost_claims().unwrap(), vec![], "nothing to compare yet");
    drop(older);

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("handle"), Value::from("taken"));
    let lost = upgraded.lost_claims().unwrap();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert_eq!((lost[0].change, lost[0].value.clone()), (mine.change_id, Value::from("mine")));
    assert_eq!(lost[0].winner, Value::from("taken"));
    drop(upgraded);
    remove_db(&path);
}

fn change(space: SpaceId, device: DeviceId, ms: u64, ops: Vec<Op>) -> ChangeSet {
    ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: teisync_foundation::DeviceSeq(ms),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(ms, 0),
        schema: 1,
        mutation: None,
        ops,
    }
}

fn unknown(op: Op) -> Op {
    Op::Unknown { bytes: OpMsg::try_from(op).unwrap().encode_to_vec() }
}

/// Two equal ops of one change are two ops: both apply after the upgrade (a counter counts both). The change's
/// history entry keeps what it did when it came and gains what applies now.
#[test]
fn equal_ops_of_one_change_both_apply_and_join_its_history() {
    let space = SpaceId::new_v7(1);
    let (coll, task, views) = (CollectionId(1), RecordId::new_v7(5), FieldTag(9));
    let writer = DeviceId::new_random();
    let create =
        change(space, writer, 10, vec![Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] }]);
    let add = Op::Add { coll, rec: task, tag: views, delta: 1 };
    let set = Op::Set { coll, rec: task, tag: FieldTag(1), value: "u".into() };
    let both = change(space, writer, 20, vec![add.clone(), add.clone(), set.clone()]);
    let log = vec![(Seq(1), create.clone()), (Seq(2), both.clone())];

    let mut knew = device();
    knew.apply_remote(space, &log).unwrap();
    assert_eq!(knew.get(space, "task", task).unwrap().unwrap().get("views"), Value::I64(2));

    let path = temp_path();
    let mut older = open(&path);
    let heard = ChangeSet { ops: vec![unknown(add.clone()), unknown(add), set], ..both.clone() };
    older.apply_remote(space, &[(Seq(1), create), (Seq(2), heard)]).unwrap();
    drop(older);
    assert_eq!(noted(&path), 2, "one row per op");

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(rows(&upgraded, space), rows(&knew, space));
    let entry = |s: &Store| {
        let h = s.history(space, "task", task).unwrap();
        let e = h.into_iter().find(|e| e.change_id == both.change_id).unwrap();
        e.fields.into_iter().map(|f| (f.field, f.before, f.after)).collect::<Vec<_>>()
    };
    assert_eq!(entry(&upgraded), entry(&knew));
    assert_eq!(entry(&knew).len(), 2, "name and views");
    drop(upgraded);
    remove_db(&path);
}

/// A snapshot page settles the ops noted for the records it replaced, and only those: another record's held-off
/// write still applies after the upgrade, and an op of a newer kind about a replaced record isn't applied over the
/// server's state again. A row this build can't read (a newer build's, after a downgrade) stays, and the store
/// still opens.
#[test]
fn a_snapshot_settles_only_the_records_it_replaced_and_unreadable_rows_stay() {
    let space = SpaceId::new_v7(1);
    let (coll, a, b) = (CollectionId(1), RecordId::new_v7(5), RecordId::new_v7(6));
    let writer = DeviceId::new_random();
    let kind_of = |t: FieldTag| (t == BEST).then_some(MergeKind::Max);
    let ranked = |id, value: i64, ms| {
        let mut rec = Record::new(coll, id);
        let create = Op::Create { coll, rec: id, fields: vec![(FieldTag(1), "t".into())] };
        let at = Stamp::new(Hlc::new(ms, 0), writer);
        rec.apply(&create, at, ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
        let reset = Op::Reset { coll, rec: id, tag: BEST, generation: 0, value: Value::I64(value) };
        rec.apply(&reset, at, ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
        let encoded = FieldStateMsg::from(rec.fields[&BEST].clone()).encode_to_vec();
        rec.fields.insert(BEST, FieldState::Unknown(encoded));
        rec
    };

    let path = temp_path();
    let mut older = open(&path);
    let account = teisync_foundation::AccountId::new_random();
    let grant = teisync_foundation::SpaceGrant {
        space,
        kind: "k".into(),
        mode: teisync_foundation::SpaceMode::Readable,
        status: teisync_foundation::SpaceStatus::Active,
        role: 1,
        parent: None,
    };
    older.set_grants(account, &[grant]).unwrap();
    older
        .apply_snapshot_page(space, Seq(1), true, &[], &[], &[ranked(a, 5, 10), ranked(b, 5, 10)], &[], &[], false)
        .unwrap();
    let set = |id| Op::Set { coll, rec: id, tag: BEST, value: Value::I64(60) };
    let far = Op::Reset { coll, rec: a, tag: BEST, generation: 9, value: Value::I64(500) };
    older
        .apply_remote(
            space,
            &[
                (Seq(2), change(space, writer, 20, vec![set(a), set(b)])),
                (Seq(3), change(space, writer, 30, vec![unknown(far)])),
            ],
        )
        .unwrap();
    // A later snapshot page brings `a` as the server folded it (its state, stored unknown again); `b` isn't on it.
    older.apply_snapshot_page(space, Seq(3), true, &[], &[7], &[ranked(a, 77, 40)], &[], &[], true).unwrap();
    drop(older);
    assert_eq!(noted(&path), 2, "b's held-off set, and the op nobody here could place");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO _ts_unknown (space, change_id, k, seq, hlc, device, op) VALUES (?1, ?2, 0, 4, 50, ?3, x'ffff')",
            rusqlite::params![space.as_bytes(), ChangeId::new_random().as_bytes(), writer.as_bytes()],
        )
        .unwrap();
    }

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    let best = |id| upgraded.get(space, "task", id).unwrap().unwrap().get("best");
    assert_eq!(best(a), Value::I64(77), "the server's state stands");
    assert_eq!(best(b), Value::I64(60), "the held-off set applies");
    drop(upgraded);
    assert_eq!(noted(&path), 1, "the row this build can't read stays");
    remove_db(&path);
}

/// An op of a newer kind may be the one that makes its record: once known it applies although the record isn't
/// here yet, as on a device that knew it.
#[test]
fn an_op_stored_unknown_that_makes_its_record_applies() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let create = Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] };
    let made = change(space, DeviceId::new_random(), 10, vec![create.clone()]);
    let mut knew = device();
    knew.apply_remote(space, &[(Seq(1), made.clone())]).unwrap();

    let path = temp_path();
    let mut older = open(&path);
    older.apply_remote(space, &[(Seq(1), ChangeSet { ops: vec![unknown(create)], ..made })]).unwrap();
    assert!(older.get(space, "task", task).unwrap().is_none());
    drop(older);

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(rows(&upgraded, space), rows(&knew, space));
    assert_eq!(rows(&knew, space).len(), 1);
    drop(upgraded);
    remove_db(&path);
}

/// A space whose visible state can't be rebuilt (here, an outbox entry that doesn't read) is left as it was, and
/// the next open reads it again: the noted ops aren't lost.
#[test]
fn a_space_that_cant_be_rebuilt_is_read_again_at_the_next_open() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let writer = DeviceId::new_random();
    let create =
        change(space, writer, 10, vec![Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] }]);
    let reset = Op::Reset { coll, rec: task, tag: BEST, generation: 1, value: Value::I64(5) };
    let later = change(space, writer, 20, vec![unknown(reset)]);

    let path = temp_path();
    let mut older = open(&path);
    older.apply_remote(space, &[(Seq(1), create), (Seq(2), later)]).unwrap();
    drop(older);
    let outbox = |sql: &str| {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(sql, rusqlite::params![ChangeId::new_random().as_bytes(), space.as_bytes()]).unwrap();
    };
    outbox("INSERT INTO _ts_outbox (change_id, space, body) VALUES (?1, ?2, x'ffff')");

    as_an_older_build_left_it(&path);
    drop(open(&path));
    assert_eq!(noted(&path), 1, "left as it was");

    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("DELETE FROM _ts_outbox", []).unwrap();
    drop(conn);
    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(5));
    drop(upgraded);
    assert_eq!(noted(&path), 0);
    remove_db(&path);
}

/// A build before these notes kept a state it didn't know without noting the record: the first open by this build
/// finds it, and the upgrade reads it.
#[test]
fn a_state_an_older_build_kept_unnoted_is_found_and_read() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let writer = DeviceId::new_random();
    let kind_of = |t: FieldTag| (t == BEST).then_some(MergeKind::Max);
    let mut rec = Record::new(coll, task);
    let at = Stamp::new(Hlc::new(10, 0), writer);
    let create = Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] };
    rec.apply(&create, at, ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
    let reset = Op::Reset { coll, rec: task, tag: BEST, generation: 1, value: Value::I64(5) };
    rec.apply(&reset, at, ChangeId::new_random(), &kind_of, DeletePolicy::default()).unwrap();
    let mut older_rec = rec.clone();
    older_rec.fields.insert(BEST, FieldState::Unknown(FieldStateMsg::from(rec.fields[&BEST].clone()).encode_to_vec()));

    let path = temp_path();
    let mut older = open(&path);
    older.apply_snapshot_page(space, Seq(1), true, &[], &[], &[older_rec], &[], &[], false).unwrap();
    drop(older);
    // As a build before #424 left it: no notes, no marker.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("DELETE FROM _ts_unknown_state", []).unwrap();
    conn.execute("DELETE FROM _ts_meta WHERE k = 'known_members'", []).unwrap();
    drop(conn);

    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(5));
    drop(upgraded);
    remove_db(&path);
}

/// An op that arrived of a newer kind and reads as a plain write applies only to a record still here: one let go of
/// since isn't made again as a fragment.
#[test]
fn a_write_read_again_for_a_record_no_longer_here_makes_no_fragment() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let writer = DeviceId::new_random();
    let create =
        change(space, writer, 10, vec![Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into())] }]);
    let reset = Op::Reset { coll, rec: task, tag: BEST, generation: 1, value: Value::I64(5) };
    let path = temp_path();
    let mut older = open(&path);
    older.apply_remote(space, &[(Seq(1), create), (Seq(2), change(space, writer, 20, vec![unknown(reset)]))]).unwrap();
    drop(older);
    // Let go of since (rules, a bucket): its confirmed and visible rows go.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("DELETE FROM _ts_base", []).unwrap();
    conn.execute("DELETE FROM c_task", []).unwrap();
    drop(conn);

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert!(upgraded.get(space, "task", task).unwrap().is_none());
    drop(upgraded);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let base: i64 = conn.query_row("SELECT count(*) FROM _ts_base", [], |r| r.get(0)).unwrap();
    assert_eq!(base, 0);
    drop(conn);
    remove_db(&path);
}

/// A field a later change also wrote stays out of a replayed op's history: the record as it is now would show the
/// later change's value as the one before.
#[test]
fn a_replayed_ops_history_leaves_out_fields_written_since() {
    let space = SpaceId::new_v7(1);
    let (coll, task) = (CollectionId(1), RecordId::new_v7(5));
    let writer = DeviceId::new_random();
    let create = change(
        space,
        writer,
        10,
        vec![Op::Create { coll, rec: task, fields: vec![(FieldTag(1), "t".into()), (BEST, Value::I64(40))] }],
    );
    let reset = change(
        space,
        writer,
        20,
        vec![unknown(Op::Reset { coll, rec: task, tag: BEST, generation: 1, value: Value::I64(5) })],
    );
    let later = change(space, writer, 30, vec![Op::Set { coll, rec: task, tag: BEST, value: Value::I64(90) }]);
    let path = temp_path();
    let mut older = open(&path);
    older.apply_remote(space, &[(Seq(1), create), (Seq(2), reset.clone()), (Seq(3), later)]).unwrap();
    assert_eq!(older.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(90));
    drop(older);

    as_an_older_build_left_it(&path);
    let upgraded = open(&path);
    assert_eq!(upgraded.get(space, "task", task).unwrap().unwrap().get("best"), Value::I64(5), "the reset wins");
    let history = upgraded.history(space, "task", task).unwrap();
    let entry = history.iter().find(|e| e.change_id == reset.change_id);
    assert!(entry.is_none_or(|e| e.fields.iter().all(|f| f.field != "best")), "{entry:?}");
    drop(upgraded);
    remove_db(&path);
}
