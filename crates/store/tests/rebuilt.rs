//! A private space's record made again from the changes of its month (load by recency, design §6.3) equals one never
//! let go: the same merge state byte for byte, and the same series, for every merge kind and op. So does a readable
//! space's, which comes back as the server holds it, from before or past where the device's log is.
//!
//! Case count: `TEISYNC_PROP_CASES` (default 64; run thousands locally).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, Points, RecordId, Seq, SpaceGrant,
    SpaceId, SpaceMode, SpaceStatus, Value,
};
use teisync_merge::{ChangeSet, Op, Record, SeriesChunk};
use teisync_schema::Schema;
use teisync_store::{Opened, Store};

/// A field of every merge kind; `max` and `min` both resettable and not.
const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started" }
[collections.ride.fields]
started  = { tag = 1, type = "i64" }
title    = { tag = 2, type = "text" }
high     = { tag = 3, type = "i64", merge = "max" }
low      = { tag = 4, type = "i64", merge = "min" }
best     = { tag = 5, type = "i64", merge = "max", resettable = true }
least    = { tag = 6, type = "i64", merge = "min", resettable = true }
likes    = { tag = 7, type = "i64", merge = "counter" }
tags     = { tag = 8, type = "set<text>" }
meta     = { tag = 9, type = "map<any>" }
place    = { tag = 10, type = "text", merge = "order" }
friend   = { tag = 11, type = "ref<ride>" }
code     = { tag = 12, type = "text", merge = "immutable" }
pick     = { tag = 13, type = "text", merge = "review" }
top      = { tag = 14, type = "map<i64>", merge = "map<max>" }
bottom   = { tag = 15, type = "map<i64>", merge = "map<min>" }
handle   = { tag = 16, type = "text", merge = "first_wins" }
votes    = { tag = 17, type = "map<i64>", merge = "map<counter>" }
reacts   = { tag = 18, type = "map<set<text>>", merge = "map<set>" }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;
const RIDE: CollectionId = CollectionId(1);
const TRACK: CollectionId = CollectionId(2);
/// One past the last field: a tag the schema doesn't have.
const TAGS: u32 = 19;
const DAY: u64 = 86_400_000;
const START: u64 = 1_600_000_000_000;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// How many kinds of op [`op`] makes.
const OPS: u8 = 18;

/// The op `which` names on field `tag`, with a small value from `v`; it observed the changes `seen`.
fn op(rec: RecordId, which: u8, tag: u32, v: u8, seen: &[ChangeId]) -> Op {
    let (coll, tag) = (RIDE, FieldTag(tag));
    let word = Value::from(["a", "b", "c"][usize::from(v % 3)]);
    let key = ["k", "l"][usize::from(v % 2)].to_owned();
    let n = i64::from(v) - 3;
    // A value the field's type holds, so typed columns take it.
    let value = match tag.0 {
        1 => Value::I64(START as i64 + n),
        3..=7 => Value::I64(n),
        8 => Value::List(vec![word.clone()]),
        9 | 14 | 15 | 17 => Value::Map([(key.clone(), Value::I64(n))].into()),
        11 => Value::Uuid(*RecordId::derived(SpaceId::from_bytes([5; 16]), RIDE, &[v % 3]).as_bytes()),
        18 => Value::Map([(key.clone(), Value::List(vec![word.clone()]))].into()),
        _ => word.clone(),
    };
    match which % OPS {
        0 => Op::Create { coll, rec, fields: vec![(FieldTag(1), Value::I64(START as i64)), (tag, value)] },
        1 | 2 => Op::Set { coll, rec, tag, value },
        3 => Op::Resolve { coll, rec, tag, value },
        4 => Op::Add { coll, rec, tag, delta: n },
        5 => Op::SetAdd { coll, rec, tag, elem: word },
        6 => Op::SetRemove { coll, rec, tag, elem: word, observed: seen.to_vec() },
        7 => Op::Put { coll, rec, tag, key, value: Value::I64(n) },
        8 => Op::Del { coll, rec, tag, key },
        9 => {
            let points = Points::new(2, vec![i64::from(v), n]).unwrap().encode();
            let series = Some(SeriesChunk { parent: rec, seq: u64::from(v % 3) + 1, points });
            Op::Append { coll: TRACK, rec: RecordId::from_bytes([v + 1; 16]), items: vec![], series }
        }
        10 => Op::Delete { coll, rec },
        11 => Op::Restore { coll, rec },
        12 => Op::Move { coll, rec, to_space: SpaceId::from_bytes([v; 16]) },
        13 => Op::Reset { coll, rec, tag, generation: u64::from(v % 3), value },
        14 => Op::MapAdd { coll, rec, tag, key, delta: n },
        15 => Op::MapSetAdd { coll, rec, tag, key, elem: word },
        16 => Op::MapSetRemove { coll, rec, tag, key, elem: word, observed: seen.to_vec() },
        _ if v == 0 => Op::DeleteSeries { coll: TRACK, parent: rec },
        _ => Op::Redirect { coll, rec, to: RecordId::from_bytes([v; 16]) },
    }
}

/// A device of the private space; `keeps`: its schema doesn't load rides by recency, so it never lets one go.
fn device(keeps: bool) -> (Store, Arc<Wall>, SpaceId) {
    device_in(SpaceMode::Private, keeps)
}

fn device_in(mode: SpaceMode, keeps: bool) -> (Store, Arc<Wall>, SpaceId) {
    let load = "load = { instant_within = \"90d\", by = \"started\" }\n";
    let schema = if keeps { SCHEMA.replace(load, "") } else { SCHEMA.to_owned() };
    let wall = Arc::new(Wall(AtomicU64::new(START)));
    let mut s = Store::open_in_memory(Arc::new(Schema::from_toml(&schema).unwrap()), wall.clone()).unwrap();
    let space = SpaceId::from_bytes([5; 16]);
    let g = SpaceGrant { space, kind: "team".into(), mode, status: SpaceStatus::Active, role: 2, parent: None };
    s.set_grants(AccountId::new_random(), &[g]).unwrap();
    s.note_backend_epoch([1; 16]).unwrap();
    (s, wall, space)
}

/// A change of a log, and whether its index names the month of the records.
type Entry = (ChangeSet, bool);

/// `log`'s changes `from..to` as a device opens them, at their seqs in it.
fn opened(log: &[Entry], from: usize, to: usize) -> Vec<(Seq, Opened)> {
    let open = |(cs, named): &Entry| {
        let months = if *named { cs.created_months() } else { BTreeSet::new() };
        Opened::new(cs.clone(), &teisync_proto::change_bytes(cs).unwrap(), months)
    };
    log[from..to].iter().enumerate().map(|(i, e)| (Seq((from + i) as u64 + 1), open(e))).collect()
}

/// What a device holds: each record's merge state and row, and the chunks of their series.
type Held = (Vec<Vec<Value>>, Vec<String>, Vec<Vec<Value>>);

fn held(s: &Store, space: SpaceId, recs: &[RecordId]) -> Held {
    let state = s.query("SELECT id, state FROM _ts_base WHERE coll = 1 ORDER BY id", &[]).unwrap();
    let rows = recs.iter().map(|r| format!("{:?}", s.get(space, "ride", *r).unwrap())).collect();
    (state, rows, s.query("SELECT parent, coll, seq, id, points FROM _ts_series ORDER BY 1, 2, 3, 4", &[]).unwrap())
}

/// What an evicting device does with a log, by how much of it it has applied at each step.
#[derive(Clone, Copy, Debug)]
struct Steps {
    /// The records go after these.
    gone: usize,
    /// They come back after these, by an answer as far.
    back: usize,
    /// The server is restored once the device has applied these; `None`: never.
    restored: Option<usize>,
    /// Of the restored log, the records are asked for again after these. They are away as it is restored when this is
    /// even.
    again: usize,
}

/// Runs `log`, then `restored_log` when the server is restored, on a device that lets records go and one that never
/// does. Returns what each holds of `recs`, and whether all of them were away after `steps.gone`.
fn run(recs: &[RecordId], log: &[Entry], restored_log: &[Entry], steps: Steps) -> ([Held; 2], bool) {
    let (mut a, wall, space) = device(false);
    let (mut b, _, _) = device(true);
    let away = |s: &Store, r: &RecordId| s.is_evicted(space, "ride", *r).unwrap();
    let evict = |s: &mut Store, days: u64| {
        wall.0.store(START + days * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
    };
    let wanted: Vec<_> = recs.iter().map(|r| (RIDE, *r)).collect();
    // An answer as of `to`: the changes the server indexed.
    let fetch = |s: &mut Store, log: &[Entry], to: usize| {
        let answer: Vec<_> = opened(log, 0, to).into_iter().filter(|(q, _)| log[q.0 as usize - 1].1).collect();
        s.fetched_changes(space, Seq(to as u64), &answer, &wanted, false).unwrap();
    };
    let end = steps.restored.unwrap_or(log.len());
    let gone = steps.gone.min(end);
    let back = steps.back.clamp(gone, end);
    a.apply_remote_months(space, &opened(log, 0, gone), &[]).unwrap();
    evict(&mut a, 100);
    let went = recs.iter().all(|r| away(&a, r));
    a.apply_remote_months(space, &opened(log, gone, back), &[]).unwrap();
    if steps.restored.is_none() || steps.again % 2 == 1 {
        fetch(&mut a, log, back);
    }
    a.apply_remote_months(space, &opened(log, back, end), &[]).unwrap();
    b.apply_remote_months(space, &opened(log, 0, end), &[]).unwrap();
    let mut last = log;
    if steps.restored.is_some() {
        last = restored_log;
        for s in [&mut a, &mut b] {
            assert!(s.note_backend_epoch([2; 16]).unwrap());
        }
        evict(&mut a, 200);
        let again = steps.again.min(last.len());
        a.apply_remote_months(space, &opened(last, 0, again), &[]).unwrap();
        fetch(&mut a, last, again);
        evict(&mut a, 300);
        a.apply_remote_months(space, &opened(last, again, last.len()), &[]).unwrap();
        b.apply_remote_months(space, &opened(last, 0, last.len()), &[]).unwrap();
    }
    fetch(&mut a, last, last.len());
    assert!(!recs.iter().any(|r| away(&a, r)), "a whole answer brings them back");
    ([held(&a, space, recs), held(&b, space, recs)], went)
}

/// What an evicting device of a readable space does, by how much of the log it has applied at each step. An answer
/// comes as of a point of the server's log at or past that.
#[derive(Clone, Copy, Debug)]
struct ReadableSteps {
    /// The records go after these.
    gone: usize,
    /// They come back after these, as of this.
    back: (usize, usize),
    /// The server is restored once the device has applied these (all, if it isn't).
    end: usize,
    /// Of the restored log, those away by then come back after these, as of this; `None`: it isn't restored.
    again: Option<(usize, usize)>,
}

/// Runs `log`, then `restored_log` when the server is restored, in a readable space on a device that lets `rec` go and
/// one that never does. Returns what each holds.
fn run_readable(rec: RecordId, log: &[ChangeSet], restored_log: &[ChangeSet], steps: ReadableSteps) -> [Held; 2] {
    let (mut a, wall, space) = device_in(SpaceMode::Readable, false);
    let (mut b, _, _) = device_in(SpaceMode::Readable, true);
    let part = |log: &[ChangeSet], from: usize, to: usize| -> Vec<(Seq, ChangeSet)> {
        (from..to).map(|n| (Seq(n as u64 + 1), log[n].clone())).collect()
    };
    let evict = |s: &mut Store, days: u64| {
        wall.0.store(START + days * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
    };
    // The server merges its log as a device does that reads it from the start.
    let fetch = |s: &mut Store, log: &[ChangeSet], to: usize| {
        let (mut server, _, _) = device_in(SpaceMode::Readable, true);
        server.apply_remote(space, &part(log, 0, to)).unwrap();
        let held = server.query("SELECT state FROM _ts_base WHERE coll = 1", &[]).unwrap();
        let state = |row: &Vec<Value>| match &row[0] {
            Value::Bytes(b) => postcard::from_bytes::<Record>(b).unwrap(),
            v => panic!("{v:?}"),
        };
        let records: Vec<Record> = held.iter().map(state).filter(|r| r.id == rec).collect();
        let chunks: Vec<Op> =
            log[..to].iter().flat_map(|c| &c.ops).filter(|op| op.collection() == TRACK).cloned().collect();
        s.fetched(space, Seq(to as u64), &records, &[], &chunks, false).unwrap();
    };
    a.apply_remote(space, &part(log, 0, steps.gone)).unwrap();
    evict(&mut a, 100);
    assert!(a.is_evicted(space, "ride", rec).unwrap());
    a.apply_remote(space, &part(log, steps.gone, steps.back.0)).unwrap();
    fetch(&mut a, log, steps.back.1);
    a.apply_remote(space, &part(log, steps.back.0, steps.end)).unwrap();
    b.apply_remote(space, &part(log, 0, steps.end)).unwrap();
    let mut last = log;
    if let Some((applied, as_of)) = steps.again {
        last = restored_log;
        for s in [&mut a, &mut b] {
            assert!(s.note_backend_epoch([2; 16]).unwrap());
        }
        evict(&mut a, 200);
        a.apply_remote(space, &part(last, 0, applied)).unwrap();
        fetch(&mut a, last, as_of);
        a.apply_remote(space, &part(last, applied, last.len())).unwrap();
        b.apply_remote(space, &part(last, 0, last.len())).unwrap();
    }
    // Still away, or not: the last answer is the whole log's.
    fetch(&mut a, last, last.len());
    assert!(!a.is_evicted(space, "ride", rec).unwrap());
    [held(&a, space, &[rec]), held(&b, space, &[rec])]
}

/// The change at `n` of a log, written `at` ms after the start.
fn change(n: usize, at: u64, ops: Vec<Op>) -> ChangeSet {
    let mut change_id = [0; 16];
    change_id[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
    ChangeSet {
        change_id: ChangeId::from_bytes(change_id),
        space_id: SpaceId::from_bytes([5; 16]),
        device_id: DeviceId::from_bytes([9; 16]),
        device_seq: DeviceSeq(n as u64 + 1),
        base_seq: Seq(0),
        hlc: Hlc::new(START + at, 0),
        schema: 1,
        mutation: None,
        ops,
    }
}

fn created(rec: RecordId) -> Op {
    Op::Create { coll: RIDE, rec, fields: vec![(FieldTag(1), Value::I64(START as i64))] }
}

/// Every op on every field: written three times, the later in the log at an older stamp, once more after the records
/// went, and once they are back.
#[test]
fn a_record_made_again_equals_one_never_let_go_for_every_op_and_field() {
    for which in 0..OPS {
        let cells: Vec<(RecordId, u32, u8)> = (1..=TAGS)
            .flat_map(|tag| (0..4).map(move |v| (RecordId::new_v7(START + u64::from(tag) * 10 + u64::from(v)), tag, v)))
            .collect();
        let recs: Vec<RecordId> = cells.iter().map(|(r, ..)| *r).collect();
        let mut log = vec![(change(0, 0, recs.iter().map(|r| created(*r)).collect()), true)];
        // First something for an op that removes, picks or resets.
        let mut first = Vec::new();
        for (r, tag, v) in &cells {
            first.extend([(1, 5), (5, *v), (15, *v), (9, *v)].map(|(which, v)| op(*r, which, *tag, v, &[])));
        }
        log.push((change(1, 90, first), true));
        for n in 2..6u8 {
            let seen = [log[1].0.change_id];
            let ops = cells.iter().map(|(r, tag, v)| op(*r, which, *tag, v + n, &seen)).collect();
            log.push((change(usize::from(n), 90 - 10 * u64::from(n), ops), true));
        }
        let ([again, kept], went) = run(&recs, &log, &[], Steps { gone: 4, back: 5, restored: None, again: 0 });
        assert!(went, "op {which}");
        for (n, (_, tag, v)) in cells.iter().enumerate() {
            assert_eq!(again.1[n], kept.1[n], "op {which}, field {tag}, value {v}");
        }
        assert!(again == kept, "op {which}: the states and series");
    }
}

fn claim(rec: RecordId, name: &str) -> Op {
    Op::Set { coll: RIDE, rec, tag: FieldTag(16), value: Value::from(name) }
}

/// `first_wins` claims through a server restore, wherever the record goes, comes back, and the restored log has each,
/// one of them kept on the device meanwhile. Each with a like or not: a counter's change keeps its applied id.
#[test]
fn first_claims_of_a_record_made_again_follow_a_restored_log() {
    let rec = RecordId::new_v7(START);
    for liked in [false, true] {
        let mut log = vec![(change(0, 0, vec![created(rec)]), true)];
        for (n, name) in ["won", "lost", "late", "last"].into_iter().enumerate() {
            let mut ops = vec![claim(rec, name)];
            ops.extend(liked.then_some(Op::Add { coll: RIDE, rec, tag: FieldTag(7), delta: 1 }));
            log.push((change(n + 1, 90 - 10 * n as u64, ops), true));
        }
        for (kept, gone, back, restored) in
            [(None, 3, 3, 4), (Some(3), 2, 4, 5), (Some(2), 2, 5, 5), (Some(1), 1, 3, 3)]
        {
            for again in 1..=5 {
                for (x, y) in [(1, 1), (1, 2), (1, 3), (2, 3), (1, 4)] {
                    let mut log = log.clone();
                    if let Some(k) = kept {
                        log[k].1 = false;
                    }
                    let mut restored_log = log.clone();
                    restored_log.swap(x, y);
                    let steps = Steps { gone, back, restored: Some(restored), again };
                    let ([again, kept], went) = run(&[rec], &log, &restored_log, steps);
                    assert!(went);
                    assert_eq!(again, kept, "{liked} {steps:?}, {x} for {y}");
                }
            }
        }
    }
}

/// A claim kept on the device from before a server restore is pending until the restored log brings it: one that log
/// has comes first, though the old log had them the other way round.
#[test]
fn a_claim_kept_through_a_restore_waits_for_its_seq() {
    let rec = RecordId::new_v7(START);
    let filler = |n| (change(n, n as u64, vec![created(RecordId::new_v7(START + 60 * DAY))]), true);
    let made = (change(0, 0, vec![created(rec)]), true);
    let kept = (change(1, 1, vec![claim(rec, "kept")]), false);
    let other = (change(2, 2, vec![claim(rec, "other")]), true);
    let (log, restored_log) = ([made.clone(), kept.clone()], [made, filler(3), filler(4), other, kept]);
    let mut all = Vec::new();
    for keeps in [false, true] {
        let (mut s, wall, space) = device(keeps);
        s.apply_remote_months(space, &opened(&log, 0, 1), &[]).unwrap();
        wall.0.store(START + 100 * DAY, Ordering::Relaxed);
        s.evict_old().unwrap();
        assert_eq!(s.is_evicted(space, "ride", rec).unwrap(), !keeps);
        s.apply_remote_months(space, &opened(&log, 1, 2), &[]).unwrap();
        assert!(s.note_backend_epoch([2; 16]).unwrap());
        s.apply_remote_months(space, &opened(&restored_log, 0, 4), &[]).unwrap();
        s.fetched_changes(space, Seq(4), &opened(&restored_log, 0, 4), &[(RIDE, rec)], true).unwrap();
        let before = held(&s, space, &[rec]);
        assert!(before.1[0].contains("other"), "{before:?}");
        s.apply_remote_months(space, &opened(&restored_log, 4, 5), &[]).unwrap();
        all.push((before, held(&s, space, &[rec])));
    }
    // The device that let the ride go may have let the fillers go too: the ride's own state.
    let of_ride = |h: &Held| h.1.clone();
    assert_eq!(of_ride(&all[0].0), of_ride(&all[1].0));
    assert_eq!(of_ride(&all[0].1), of_ride(&all[1].1));
}

fn cases() -> u32 {
    std::env::var("TEISYNC_PROP_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(64)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: cases(),
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::WithSource("regressions"))),
        ..ProptestConfig::default()
    })]

    /// Any log, the record going and coming back anywhere in it, changes without their month kept meanwhile, and a
    /// server restored whose log has the changes in another order.
    #[test]
    fn a_record_made_again_equals_one_never_let_go(
        ops in prop::collection::vec(
            (prop::collection::vec((0..OPS, 1..=TAGS, 0u8..6), 1..4), 0u8..50, prop::bool::weighted(0.8)), 1..10),
        gone in 1usize..8,
        back in 1usize..12,
        restored in prop::option::of(1usize..12),
        again in 1usize..12,
        order in any::<prop::sample::Index>(),
    ) {
        let rec = RecordId::new_v7(START);
        let mut log = vec![(change(0, 0, vec![created(rec)]), true)];
        for (n, (made, at, named)) in ops.iter().enumerate() {
            // It observed some of those before it.
            let seen = log.iter().map(|(c, _)| c.change_id).skip(usize::from(at % 3)).step_by(2).collect::<Vec<_>>();
            let made = made.iter().map(|(which, tag, v)| op(rec, *which, *tag, *v, &seen)).collect();
            // The record goes only while every change so far named its month.
            log.push((change(n + 1, u64::from(*at) * 100 + n as u64 + 1, made), *named || n + 1 < gone));
        }
        // What the backup had, then what is pushed again and the rest, turned round.
        let mut restored_log = log.clone();
        let cut = 1 + order.index(log.len());
        restored_log[cut..].reverse();
        let steps = Steps { gone, back, restored: restored.map(|r| r.min(log.len())), again };
        let ([again, kept], _) = run(&[rec], &log, &restored_log, steps);
        prop_assert_eq!(again, kept);
    }

    /// In a readable space: any log, with more likes than a counter remembers in it or not, the record going and coming
    /// back anywhere, as of any point past the device's log, and a server restored to any of its points before.
    #[test]
    fn a_readable_record_that_came_back_equals_one_never_let_go(
        ops in prop::collection::vec((prop::collection::vec((0..OPS, 1..=TAGS, 0u8..6), 1..4), 0u8..50), 1..10),
        likes in prop::option::of(any::<prop::sample::Index>()),
        points in prop::array::uniform6(any::<prop::sample::Index>()),
        restored in any::<bool>(),
    ) {
        let rec = RecordId::new_v7(START);
        // Ids in no order, as devices make them.
        let id = |n: usize| ChangeId::from_bytes([(n * 37 % 251) as u8; 16]);
        let mut made: Vec<(ChangeId, u64, Vec<Op>)> = Vec::new();
        for (n, (ops, at)) in ops.iter().enumerate() {
            // It observed some of those before it, wherever the likes went.
            let seen: Vec<ChangeId> = (0..n).skip(usize::from(at % 2)).step_by(2).map(id).collect();
            let ops = ops.iter().map(|(which, tag, v)| op(rec, *which, *tag, *v, &seen)).collect();
            made.push((id(n), u64::from(*at) * 100 + n as u64 + 1, ops));
        }
        if let Some(at) = likes {
            let like = || Op::Add { coll: RIDE, rec, tag: FieldTag(7), delta: 1 };
            let at = at.index(made.len() + 1);
            made.splice(at..at, (0..90).map(|n| (id(n + 20), n as u64, vec![like()])));
        }
        let mut log = vec![change(0, 0, vec![created(rec)])];
        log.extend(made.into_iter().enumerate().map(|(n, (change_id, at, ops))| {
            ChangeSet { change_id, ..change(n + 1, at, ops) }
        }));
        let between = |i: usize, from: usize, to: usize| from + points[i].index(to - from + 1);
        let len = log.len();
        let gone = between(0, 1, len);
        let applied = between(1, gone, len);
        let end = if restored { between(2, applied, len) } else { len };
        // What the backup had, then what is pushed again and the rest, turned round.
        let mut restored_log = log.clone();
        restored_log[between(3, 1, len)..].reverse();
        let again = between(4, 0, len);
        let steps = ReadableSteps {
            gone,
            back: (applied, between(5, applied, len)),
            end,
            again: restored.then(|| (again, between(0, again.max(1), len))),
        };
        let [again, kept] = run_readable(rec, &log, &restored_log, steps);
        prop_assert_eq!(again, kept, "{:?}", steps);
    }
}
