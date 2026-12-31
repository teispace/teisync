//! A private space's record made again from the changes of its month (load by recency, design §6.3) equals one never
//! let go: the same merge state byte for byte, and the same series, for every merge kind and op. So does a readable
//! space's, which comes back as the server holds it, from before a restore or past where the device's log is.
//!
//! Case count: `TEISYNC_PROP_CASES` (default 64; run thousands locally). The random schedules: `SEEDS` of them (default
//! 2, from `SEED`), of `STEPS` steps each (default 40); run hundreds with `--release`.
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
use teisync_store::{Opened, Quarantined, Store};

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

/// [`device`] of a space of that mode.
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

/// The change at `seq` of a log as a device opens it.
fn open((seq, (cs, named)): (u64, &Entry)) -> (Seq, Opened) {
    let months = if *named { cs.created_months() } else { BTreeSet::new() };
    (Seq(seq), Opened::new(cs.clone(), &teisync_proto::change_bytes(cs).unwrap(), months))
}

/// `log`'s changes `from..to` as a device opens them, at their seqs in it.
fn opened(log: &[Entry], from: usize, to: usize) -> Vec<(Seq, Opened)> {
    log[from..to].iter().zip(from as u64 + 1..).map(|(e, seq)| open((seq, e))).collect()
}

/// What a device holds: each record's merge state and row, and the chunks of their series.
type Held = (Vec<Vec<Value>>, Vec<String>, Vec<Vec<Value>>);

fn held(s: &Store, space: SpaceId, recs: &[RecordId]) -> Held {
    let state = s.query("SELECT id, state FROM _ts_base WHERE coll = 1 ORDER BY id", &[]).unwrap();
    // Not who wrote it, which only its author's device names.
    let shown = |r: &RecordId| {
        let r = s.get(space, "ride", *r).unwrap().unwrap();
        format!("deleted {} {:?} {:?} {:?}", r.deleted, r.redirect_to, r.updated, r.fields)
    };
    let rows = recs.iter().map(shown).collect();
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

/// The `n`th change made, by `device`, `at` ms after the start.
fn change(n: u64, device: u8, at: u64, ops: Vec<Op>) -> ChangeSet {
    // Ids in no order of the log.
    let mut id = [0; 16];
    id[..8].copy_from_slice(&(n + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
    ChangeSet {
        change_id: ChangeId::from_bytes(id),
        space_id: SpaceId::from_bytes([5; 16]),
        device_id: DeviceId::from_bytes([device; 16]),
        device_seq: DeviceSeq(n + 1),
        base_seq: Seq(0),
        // No two alike.
        hlc: Hlc::new(START + at, n as u16),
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
        let mut log = vec![(change(0, 9, 0, recs.iter().map(|r| created(*r)).collect()), true)];
        // First something for an op that removes, picks or resets.
        let mut first = Vec::new();
        for (r, tag, v) in &cells {
            first.extend([(1, 5), (5, *v), (15, *v), (9, *v)].map(|(which, v)| op(*r, which, *tag, v, &[])));
        }
        log.push((change(1, 9, 90, first), true));
        for n in 2..6u8 {
            let seen = [log[1].0.change_id];
            let ops = cells.iter().map(|(r, tag, v)| op(*r, which, *tag, v + n, &seen)).collect();
            log.push((change(u64::from(n), 9, 90 - 10 * u64::from(n), ops), true));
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
        let mut log = vec![(change(0, 9, 0, vec![created(rec)]), true)];
        for (n, name) in ["won", "lost", "late", "last"].into_iter().enumerate() {
            let n = n as u64;
            let mut ops = vec![claim(rec, name)];
            ops.extend(liked.then_some(Op::Add { coll: RIDE, rec, tag: FieldTag(7), delta: 1 }));
            log.push((change(n + 1, 9, 90 - 10 * n, ops), true));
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
    let filler = |n| (change(n, 9, n, vec![created(RecordId::new_v7(START + 60 * DAY))]), true);
    let made = (change(0, 9, 0, vec![created(rec)]), true);
    let kept = (change(1, 9, 1, vec![claim(rec, "kept")]), false);
    let other = (change(2, 9, 2, vec![claim(rec, "other")]), true);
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
        let mut log = vec![(change(0, 9, 0, vec![created(rec)]), true)];
        for (n, (made, at, named)) in ops.iter().enumerate() {
            // It observed some of those before it.
            let seen = log.iter().map(|(c, _)| c.change_id).skip(usize::from(at % 3)).step_by(2).collect::<Vec<_>>();
            let made = made.iter().map(|(which, tag, v)| op(rec, *which, *tag, *v, &seen)).collect();
            // The record goes only while every change so far named its month.
            log.push((change(n as u64 + 1, 9, u64::from(*at) * 100 + n as u64 + 1, made), *named || n + 1 < gone));
        }
        // What the backup had, then what is pushed again and the rest, turned round.
        let mut restored_log = log.clone();
        let cut = 1 + order.index(log.len());
        restored_log[cut..].reverse();
        let steps = Steps { gone, back, restored: restored.map(|r| r.min(log.len())), again };
        let ([again, kept], _) = run(&[rec], &log, &restored_log, steps);
        prop_assert_eq!(again, kept);
    }
}

/// SplitMix64.
struct Rng(u64);
impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.next(n) == 0
    }
}

/// What a random schedule may do, on a device that lets records go and one that never does: writes, reads of the log in
/// parts, evictions, answers, and these.
#[derive(Clone, Copy, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct May {
    /// The space is readable: its server merges the records and hands back their states.
    readable: bool,
    /// The server is restored, and what it lost is pushed again in another order.
    restores: bool,
    /// Changes this device can't open yet.
    quarantine: bool,
    /// Writes of the device that lets records go.
    own: bool,
    /// Bursts of up to this many changes at once.
    burst: u64,
    /// Answers as of a head the device's log hasn't reached.
    ahead: bool,
    /// Bursts of likes, of which a counter keeps only the latest changes' ids.
    likes: bool,
    /// Answers without some of the changes (not chunks alone, which nothing counts).
    short: bool,
}

struct World {
    rng: Rng,
    may: May,
    a: Store,
    b: Store,
    wall: Arc<Wall>,
    day: u64,
    space: SpaceId,
    recs: Vec<RecordId>,
    log: Vec<Entry>,
    /// Lost by a restore, to be pushed again by the others.
    lost: Vec<Entry>,
    /// How much of the log both devices read.
    read: usize,
    locked: BTreeSet<ChangeId>,
    n: u64,
    epoch: u8,
    trace: Vec<String>,
}

impl World {
    fn new(seed: u64, may: May) -> Self {
        let mode = if may.readable { SpaceMode::Readable } else { SpaceMode::Private };
        let (a, wall, space) = device_in(mode, false);
        let (b, bwall, _) = device_in(mode, true);
        bwall.0.store(START, Ordering::Relaxed);
        let mut w = Self {
            rng: Rng(seed),
            may,
            a,
            b,
            wall,
            day: 0,
            space,
            recs: (0..2).map(|n| RecordId::new_v7(START + n)).collect(),
            log: vec![],
            lost: vec![],
            read: 0,
            locked: BTreeSet::new(),
            n: 0,
            epoch: 1,
            trace: vec![],
        };
        for r in w.recs.clone() {
            w.n += 1;
            w.log.push((change(w.n, 9, 0, vec![created(r)]), true));
        }
        w
    }

    fn others_write(&mut self) {
        let many = if self.rng.one_in(4) { 1 + self.rng.next(self.may.burst) } else { 1 };
        let named = !self.rng.one_in(6);
        let likes = many > 5;
        for _ in 0..many {
            self.n += 1;
            let seen: Vec<_> = (0..3).map(|_| self.rng.next(self.log.len().max(1) as u64) as usize).collect();
            let seen: Vec<_> = seen.iter().filter_map(|i| Some(self.log.get(*i)?.0.change_id)).collect();
            let ops = (0..=self.rng.next(3))
                .map(|_| {
                    let rec = self.recs[usize::from(!likes && self.rng.one_in(3))];
                    let (which, tag, v) = if likes {
                        let first = if self.may.likes { 0 } else { 2 };
                        let v = self.rng.next(6) as u8;
                        [(4, 7, 4), (14, 17, 4), (2, 2, v), (5, 8, v)][(first + self.rng.next(4 - first)) as usize]
                    } else {
                        (self.rng.next(OPS.into()) as u8, 1 + self.rng.next(TAGS.into()) as u32, self.rng.next(6) as u8)
                    };
                    op(rec, which, tag, v, &seen)
                })
                .collect();
            let (device, at) = (7 + self.rng.next(3) as u8, self.rng.next(5000));
            self.log.push((change(self.n, device, at, ops), named));
        }
        self.trace.push(format!("others wrote {many}, named {named}: log {}", self.log.len()));
    }

    /// Both read on.
    fn pull(&mut self, to: usize) {
        let to = to.min(self.log.len());
        let (mut run, mut held) = (vec![], vec![]);
        for i in self.read..to {
            let e = &self.log[i];
            let own = e.0.device_id == self.a.device_id();
            if self.may.quarantine && !own && self.rng.one_in(8) {
                self.locked.insert(e.0.change_id);
            }
            if self.locked.contains(&e.0.change_id) {
                let (space, reason) = (self.space, "key".into());
                held.push(Quarantined {
                    space,
                    seq: Seq(i as u64 + 1),
                    change_id: e.0.change_id,
                    reason,
                    body: vec![],
                });
            } else {
                run.push(open((i as u64 + 1, e)));
            }
        }
        for s in [&mut self.a, &mut self.b] {
            if self.may.readable {
                let run: Vec<_> = run.iter().map(|(seq, o)| (*seq, o.change.clone())).collect();
                s.apply_remote(self.space, &run).unwrap();
            } else {
                s.apply_remote_months(self.space, &run, &held).unwrap();
            }
        }
        self.trace.push(format!(
            "read {}..{to}, held {:?}",
            self.read,
            held.iter().map(|q| q.seq.0).collect::<Vec<_>>()
        ));
        self.read = to.max(self.read);
    }

    fn unlock(&mut self) {
        self.locked.clear();
        for s in [&mut self.a, &mut self.b] {
            let run: Vec<_> =
                s.quarantined().unwrap().iter().map(|q| open((q.seq.0, &self.log[q.seq.0 as usize - 1]))).collect();
            s.apply_remote_months(self.space, &run, &[]).unwrap();
        }
        self.trace.push("keys came".into());
    }

    fn evict(&mut self) {
        self.day += 100;
        self.wall.0.store(START + self.day * DAY, Ordering::Relaxed);
        self.a.evict_old().unwrap();
        self.trace.push(format!("evict: away {:?}", self.away()));
    }

    fn away(&self) -> Vec<bool> {
        self.recs.iter().map(|r| self.a.is_evicted(self.space, "ride", *r).unwrap()).collect()
    }

    fn fetch(&mut self, honest: bool) {
        let before = self.away();
        // Opened, a record stays while changes come; otherwise the next one that writes it lets it go again.
        let opened = self.rng.one_in(2);
        let as_of = if self.may.ahead { self.log.len() } else { self.read };
        if self.may.readable {
            // Those that are away, as a device asks: a state would replace what it holds of the others.
            let (mut records, chunks) = self.merged(as_of);
            records.retain(|r| self.a.is_evicted(self.space, "ride", r.id).unwrap());
            self.a.fetched(self.space, Seq(as_of as u64), &records, &[], &chunks, opened).unwrap();
            self.trace.push(format!("answer as of {as_of}, opened {opened}: away {before:?} then {:?}", self.away()));
            return;
        }
        let mut answer: Vec<_> = self.log[..as_of]
            .iter()
            .enumerate()
            .filter(|(_, (c, named))| *named && !self.locked.contains(&c.change_id))
            .map(|(i, e)| open((i as u64 + 1, e)))
            .collect();
        let mut left = vec![];
        if !honest {
            for _ in 0..=self.rng.next(3) {
                if answer.is_empty() {
                    break;
                }
                let i = self.rng.next(answer.len() as u64) as usize;
                if !answer[i].1.change.ops.iter().any(|o| o.series_chunk().is_some()) {
                    left.push(answer.remove(i).0.0);
                }
            }
        }
        let wanted: Vec<_> = self.recs.iter().map(|r| (RIDE, *r)).collect();
        self.a.fetched_changes(self.space, Seq(as_of as u64), &answer, &wanted, opened).unwrap();
        let after = self.away();
        self.trace
            .push(format!("answer as of {as_of}, opened {opened}, without {left:?}: away {before:?} then {after:?}"));
        if self.may.ahead {
            // Asked for at the log's head, a record comes back or waits for another change: it isn't asked for in a loop.
            assert!(self.a.due_fetches(9).unwrap().is_empty(), "{}", self.trace.join("\n"));
            assert!(!honest || self.may.restores || !after.contains(&true), "{}", self.trace.join("\n"));
        }
    }

    /// The records and chunks of a readable space's server, which merges the first `to` changes of its log as a device
    /// does that reads it from the start.
    fn merged(&self, to: usize) -> (Vec<Record>, Vec<Op>) {
        let (mut server, _, _) = device_in(SpaceMode::Readable, true);
        let log: Vec<_> = self.log[..to].iter().zip(1..).map(|((c, _), n)| (Seq(n), c.clone())).collect();
        server.apply_remote(self.space, &log).unwrap();
        let states = server.query("SELECT state FROM _ts_base WHERE coll = 1", &[]).unwrap();
        let state = |row: &Vec<Value>| match &row[0] {
            Value::Bytes(b) => postcard::from_bytes::<Record>(b).unwrap(),
            v => panic!("{v:?}"),
        };
        let ops = log.iter().flat_map(|(_, c)| &c.ops);
        (states.iter().map(state).collect(), ops.filter(|op| op.collection() == TRACK).cloned().collect())
    }

    fn own_write(&mut self) {
        let r = self.recs[self.rng.next(2) as usize];
        let which = self.rng.next(4);
        self.a
            .write(self.space, |w| match which {
                0 => w.add("ride", r, "likes", 1),
                1 => w.set("ride", r, "title", "mine"),
                2 => w.set("ride", r, "handle", "mine"),
                _ => w.set("ride", r, "high", 9),
            })
            .unwrap();
        self.trace.push(format!("own write {which}"));
    }

    fn push(&mut self) {
        let all = self.a.pending_within(self.space, 100, usize::MAX).unwrap();
        for cs in all {
            let id = cs.change_id;
            if let Some(at) = self.log.iter().position(|e| e.0.change_id == id) {
                self.a.ack_duplicate(id, Seq(at as u64 + 1)).unwrap();
            } else {
                self.log.push((cs, true));
                self.a.ack(id, Seq(self.log.len() as u64)).unwrap();
            }
        }
        self.trace.push(format!("pushed: log {}", self.log.len()));
    }

    fn push_again(&mut self, many: u64) {
        for _ in 0..many {
            if self.lost.is_empty() {
                return;
            }
            let e = self.lost.swap_remove(self.rng.next(self.lost.len() as u64) as usize);
            self.log.push(e);
        }
        self.trace.push(format!("others pushed again: log {}, {} still lost", self.log.len(), self.lost.len()));
    }

    fn restore(&mut self) {
        let cut = 1 + self.rng.next(self.log.len() as u64) as usize;
        let me = self.a.device_id();
        let gone = self.log.split_off(cut);
        self.epoch += 1;
        self.locked.clear();
        self.read = 0;
        for s in [&mut self.a, &mut self.b] {
            s.note_backend_epoch([self.epoch; 16]).unwrap();
        }
        // Its own go again from its queue, those older than it keeps from another device that holds them.
        let queued = |c: &ChangeSet| c.device_id == me && self.a.pushed_again(c.change_id).unwrap();
        self.lost.extend(gone.into_iter().filter(|e| !queued(&e.0)));
        self.trace.push(format!("restored to {cut}"));
    }

    /// The records come back while the log here lags, with as many likes as a counter forgets the first of.
    fn written_while_away(&mut self) {
        self.evict();
        self.like(self.may.burst, true);
        self.others_write();
        self.fetch(true);
    }

    /// The records come back from a restored server that lost changes they had here.
    fn restored_while_away(&mut self) {
        self.evict();
        self.restore();
        self.fetch(true);
    }

    fn restore_whole(&mut self) {
        self.epoch += 1;
        self.read = 0;
        for s in [&mut self.a, &mut self.b] {
            s.note_backend_epoch([self.epoch; 16]).unwrap();
        }
    }

    fn step(&mut self) {
        match self.rng.next(16) {
            0..=3 => self.others_write(),
            4..=6 => {
                let to = self.read + 1 + self.rng.next(self.may.burst + 3) as usize;
                self.pull(to);
            }
            7 | 8 => self.evict(),
            10 if self.may.ahead => self.written_while_away(),
            9 | 10 => self.fetch(true),
            11 if self.may.short => self.fetch(false),
            12 if self.may.own => self.own_write(),
            13 if self.may.own => self.push(),
            14 if self.may.quarantine => self.unlock(),
            15 if self.may.restores && self.rng.one_in(2) => self.restore(),
            15 if self.may.restores => self.restored_while_away(),
            _ => {
                let n = 1 + self.rng.next(self.may.burst);
                self.push_again(n);
            }
        }
    }

    /// Everything is pushed, read, opened and asked for: both hold the same.
    fn settle(&mut self) -> Result<(), String> {
        self.push_again(u64::MAX);
        self.push();
        self.pull(usize::MAX);
        self.unlock();
        self.fetch(true);
        if self.away().contains(&true) {
            return Err("a whole answer doesn't bring them back".into());
        }
        if !self.a.due_fetches(9).unwrap().is_empty() {
            return Err("still due".into());
        }
        let (a, b) = (held(&self.a, self.space, &self.recs), held(&self.b, self.space, &self.recs));
        if a != b {
            return Err(format!("rows\n  {}\n  {}\nseries equal {}", a.1.join("\n  "), b.1.join("\n  "), a.2 == b.2));
        }
        Ok(())
    }
}

fn failures(may: May, seeds: std::ops::Range<u64>, steps: u64) -> Vec<(u64, u64, String)> {
    let mut out = vec![];
    for seed in seeds {
        // The shortest schedule that fails with this seed.
        for n in [steps / 4, steps / 2, steps] {
            let mut w = World::new(seed, may);
            let mut end = Ok(());
            for step in 1..=n {
                w.step();
                // A readable server's next answer would put right what is wrong here.
                if may.readable && step % 8 == 0 && end.is_ok() {
                    end = w.settle();
                }
            }
            if let Err(e) = end.and_then(|()| w.settle()) {
                out.push((seed, n, format!("{}\n{e}", w.trace.join("\n"))));
                break;
            }
        }
    }
    out
}

fn check(may: May) {
    let get = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (from, seeds, steps) = (get("SEED", 0), get("SEEDS", 2), get("STEPS", 40));
    let mut bad = failures(may, from..from + seeds, steps);
    bad.sort_by_key(|b| b.2.len());
    assert!(
        bad.is_empty(),
        "{} of {seeds} fail with {may:?}; seed {} after {}:\n{}",
        bad.len(),
        bad[0].0,
        bad[0].1,
        bad[0].2
    );
}

const NONE: May = May {
    readable: false,
    restores: false,
    quarantine: false,
    own: false,
    burst: 4,
    ahead: false,
    likes: true,
    short: false,
};
/// A readable space: its changes open, and its server's states hold them all.
const READABLE: May = May { readable: true, ..NONE };

#[test]
fn schedules_plain() {
    check(NONE);
}

#[test]
fn schedules_short() {
    check(May { short: true, ahead: true, ..NONE });
}

#[test]
fn schedules_quarantine() {
    check(May { quarantine: true, short: true, ahead: true, ..NONE });
}

#[test]
fn schedules_own() {
    check(May { own: true, short: true, ahead: true, ..NONE });
}

#[test]
fn schedules_restores() {
    check(May { restores: true, ..NONE });
}

#[test]
fn schedules_restores_ahead_short() {
    check(May { restores: true, ahead: true, short: true, ..NONE });
}

#[test]
fn schedules_all_small() {
    check(May { restores: true, ahead: true, short: true, own: true, quarantine: true, ..NONE });
}

#[test]
fn schedules_many() {
    check(May { burst: 300, short: true, ..NONE });
}

#[test]
fn schedules_many_own_quarantine() {
    check(May { burst: 300, short: true, own: true, quarantine: true, ..NONE });
}

#[test]
fn schedules_many_ahead() {
    check(May { burst: 300, ahead: true, ..NONE });
}

#[test]
fn schedules_many_restores() {
    check(May { burst: 300, restores: true, ..NONE });
}

#[test]
fn schedules_many_ahead_no_likes() {
    check(May { burst: 300, ahead: true, likes: false, own: true, quarantine: true, short: true, ..NONE });
}

#[test]
fn schedules_many_restores_ahead_no_likes() {
    check(May { burst: 300, restores: true, ahead: true, likes: false, ..NONE });
}

#[test]
fn schedules_readable() {
    check(READABLE);
}

#[test]
fn schedules_readable_ahead_own() {
    check(May { ahead: true, own: true, ..READABLE });
}

#[test]
fn schedules_readable_restores() {
    check(May { restores: true, ..READABLE });
}

#[test]
fn schedules_readable_restores_ahead_own() {
    check(May { restores: true, ahead: true, own: true, ..READABLE });
}

#[test]
fn schedules_readable_many_ahead() {
    check(May { burst: 300, ahead: true, ..READABLE });
}

#[test]
fn schedules_readable_many_restores_ahead_own() {
    check(May { burst: 300, restores: true, ahead: true, own: true, ..READABLE });
}

/// A device that let its ride go, and then read `n` changes of it.
fn past(n: u64) -> World {
    let mut w = World::new(0, NONE);
    w.pull(9);
    w.evict();
    w.like(n, true);
    w.pull(usize::MAX);
    w
}

impl World {
    fn like(&mut self, n: u64, named: bool) {
        for _ in 0..n {
            self.n += 1;
            self.log.push((change(self.n, 9, self.n, vec![op(self.recs[0], 4, 7, 4, &[])]), named));
        }
    }

    /// The log as an answer, as of its end.
    fn answer(&self) -> Vec<(Seq, Opened)> {
        opened(&self.log, 0, self.log.len())
    }

    fn likes(&self, s: &Store) -> Value {
        s.get(self.space, "ride", self.recs[0]).unwrap().unwrap().get("likes")
    }

    /// Whether the ride comes back by `answer`.
    fn takes(&mut self, as_of: u64, answer: &[(Seq, Opened)]) -> bool {
        self.a.fetched_changes(self.space, Seq(as_of), answer, &[(RIDE, self.recs[0])], true).unwrap();
        !self.away()[0]
    }
}

/// The server leaves out a change and gives another twice, at the other's seq.
#[test]
fn one_change_given_twice_doesnt_make_up_for_another() {
    let mut w = past(300);
    let mut answer = w.answer();
    let n = answer.len();
    answer[n - 1].1 = answer[n - 2].1.clone();
    assert!(!w.takes(n as u64, &answer));
}

/// The server leaves out a change and gives one its log hasn't brought yet at that one's seq.
#[test]
fn a_change_the_log_hasnt_brought_doesnt_make_up_for_another() {
    let mut w = past(300);
    w.like(1, true);
    let mut answer = w.answer();
    let n = answer.len();
    answer[n - 2].1 = answer[n - 1].1.clone();
    answer.pop();
    assert!(!w.takes(n as u64 - 1, &answer));
}

/// A change kept here (it named no month) given back, doesn't make up for another.
#[test]
fn a_change_kept_here_doesnt_make_up_for_another() {
    let mut w = past(300);
    w.like(1, false);
    w.pull(usize::MAX);
    let mut answer = w.answer();
    let n = answer.len();
    answer.remove(n - 2);
    assert!(!w.takes(n as u64, &answer));
}

/// After a restore the log brings a change this device can't open yet; once it opens, an answer must hold it.
#[test]
fn a_change_applied_before_that_waits_in_quarantine_is_owed_once_it_opens() {
    let mut w = past(300);
    w.restore_whole();
    let last = w.log.len() - 1;
    w.locked.insert(w.log[last].0.change_id);
    w.pull(usize::MAX);
    w.unlock();
    let mut answer = w.answer();
    answer.pop();
    assert!(!w.takes(last as u64 + 1, &answer));
}

/// After a restore that lost nothing, an answer from before the log is read again leaves out a change (it doesn't
/// open yet): the log then brings it.
#[test]
fn a_change_an_answer_after_a_restore_lacks_applies_as_the_log_brings_it() {
    for at in [10, 301] {
        let mut w = past(300);
        w.restore_whole();
        let mut answer = w.answer();
        answer.remove(at);
        assert!(w.takes(302, &answer));
        w.pull(usize::MAX);
        assert_eq!(w.likes(&w.a), w.likes(&w.b), "the {at}th");
    }
}

/// An answer that is further than the log here counts each like once, however many come by both, whatever seq the server
/// gives them.
#[test]
fn likes_an_answer_brought_before_the_log_count_once() {
    for (read, more) in [(10, 30), (10, 200), (300, 30), (300, 200)] {
        for early in [false, true] {
            let mut w = past(read);
            w.like(more, true);
            let mut answer = w.answer();
            if early {
                answer.iter_mut().skip(read as usize + 2).for_each(|c| c.0 = Seq(1));
            }
            assert!(w.takes(w.log.len() as u64, &answer) && w.a.due_fetches(9).unwrap().is_empty());
            w.pull(usize::MAX);
            assert_eq!(w.likes(&w.a), w.likes(&w.b), "{read} read, {more} more, {early}");
        }
    }
}

/// Of a series, an answer that is further than the log here brings the chunks the log has brought; it brings the rest.
#[test]
fn a_record_made_again_ahead_of_the_log_gets_each_chunk() {
    let mut w = past(1);
    let points = |s: &Store| s.query("SELECT id FROM _ts_series ORDER BY id", &[]).unwrap().len();
    for v in [1, 2] {
        w.log.push((change(1_000 + u64::from(v), 9, 1, vec![op(w.recs[0], 9, 1, v, &[])]), true));
    }
    w.pull(4);
    let answer = w.answer();
    assert!(w.takes(5, &answer));
    assert_eq!(points(&w.a), 1);
    w.pull(5);
    assert_eq!((points(&w.a), points(&w.b)), (2, 2));
}
