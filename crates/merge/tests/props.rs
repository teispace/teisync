//! Property tests for the merge kinds (design §4.2): every op is deterministic, commutative, associative and
//! idempotent per change, so any order of delivery, with any duplicates, gives the same record.
//!
//! Case count: `TEISYNC_PROP_CASES` (default 64, enough for CI; run thousands locally).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use proptest::prelude::*;
use teisync_foundation::{
    ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, KvEntry, MergeKind, Op, Record};

const C: CollectionId = CollectionId(1);
const LWW: FieldTag = FieldTag(1);
const MAX: FieldTag = FieldTag(2);
const MIN: FieldTag = FieldTag(3);
const COUNTER: FieldTag = FieldTag(4);
const SET: FieldTag = FieldTag(5);
const MAP: FieldTag = FieldTag(6);
const ORDER: FieldTag = FieldTag(7);
const REF: FieldTag = FieldTag(8);
const IMMUTABLE: FieldTag = FieldTag(9);
const REVIEW: FieldTag = FieldTag(10);
const UNKNOWN: FieldTag = FieldTag(99);

fn kinds(t: FieldTag) -> Option<MergeKind> {
    Some(match t {
        MAX => MergeKind::Max,
        MIN => MergeKind::Min,
        COUNTER => MergeKind::Counter,
        SET => MergeKind::Set,
        MAP => MergeKind::Map,
        ORDER => MergeKind::Order,
        REF => MergeKind::Ref,
        IMMUTABLE => MergeKind::Immutable,
        REVIEW => MergeKind::Review,
        UNKNOWN => return None,
        _ => MergeKind::Lww,
    })
}

fn cases() -> u32 {
    std::env::var("TEISYNC_PROP_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(64)
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: cases(),
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::WithSource("regressions"))),
        ..ProptestConfig::default()
    }
}

fn rec() -> RecordId {
    RecordId::from_bytes([7; 16])
}

/// Scalars from small domains, so collisions (equal values, equal keys) are common. Mixed types on purpose: a
/// `max` field may meet a null or a value of another type from an older or buggy writer, and must still converge.
fn scalar() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-3i64..3).prop_map(Value::I64),
        prop_oneof![Just(i64::MAX), Just(i64::MIN), Just(9_007_199_254_740_993)].prop_map(Value::I64),
        prop_oneof![
            Just(0.0),
            Just(-0.0),
            Just(1.0),
            Just(-1.5),
            Just(2.5),
            Just(9_007_199_254_740_992.0),
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
        ]
        .prop_map(Value::F64),
        prop_oneof![Just("a"), Just("b"), Just("ab")].prop_map(Value::from),
        prop_oneof![Just(vec![]), Just(vec![0u8]), Just(vec![1u8])].prop_map(Value::Bytes),
        any::<[u8; 2]>().prop_map(|b| Value::Uuid([b[0] % 3, b[1] % 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    scalar().prop_recursive(2, 6, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::List),
            prop::collection::btree_map(prop_oneof![Just("x".to_owned()), Just("y".to_owned())], inner, 0..2)
                .prop_map(Value::Map),
        ]
    })
}

fn key() -> impl Strategy<Value = String> {
    prop_oneof![Just("k1".to_owned()), Just("k2".to_owned()), Just("k3".to_owned())]
}

/// An op without its `observed` list (filled from earlier changes, see [`history`]).
#[derive(Clone, Debug)]
enum Gen {
    Create(Vec<(FieldTag, Value)>),
    Set(FieldTag, Value),
    Resolve(Value),
    Add(i64),
    SetAdd(Value),
    SetRemove(Value, Vec<prop::sample::Index>),
    Put(String, Value),
    Del(String),
    Delete,
    Restore,
    Move,
}

fn register_tag() -> impl Strategy<Value = FieldTag> {
    prop_oneof![Just(LWW), Just(MAX), Just(MIN), Just(ORDER), Just(REF), Just(IMMUTABLE), Just(REVIEW), Just(UNKNOWN)]
}

fn gen_op() -> impl Strategy<Value = Gen> {
    prop_oneof![
        1 => prop::collection::vec(
            prop_oneof![
                (register_tag(), value()),
                (-5i64..5).prop_map(|d| (COUNTER, Value::I64(d))),
                prop::collection::vec(scalar(), 0..3).prop_map(|v| (SET, Value::List(v))),
                prop::collection::btree_map(key(), value(), 0..3).prop_map(|m| (MAP, Value::Map(m.into_iter().collect()))),
            ],
            0..4
        )
        .prop_map(Gen::Create),
        3 => (register_tag(), value()).prop_map(|(t, v)| Gen::Set(t, v)),
        1 => value().prop_map(Gen::Resolve),
        2 => (-5i64..5).prop_map(Gen::Add),
        2 => scalar().prop_map(Gen::SetAdd),
        2 => (scalar(), prop::collection::vec(any::<prop::sample::Index>(), 0..3)).prop_map(|(v, o)| Gen::SetRemove(v, o)),
        2 => (key(), value()).prop_map(|(k, v)| Gen::Put(k, v)),
        1 => key().prop_map(Gen::Del),
        1 => Just(Gen::Delete),
        1 => Just(Gen::Restore),
        1 => Just(Gen::Move),
    ]
}

/// A history of change sets from up to four devices, in the server's order. Every stamp is unique (a device's
/// clock never repeats), and a remove only names adds from earlier change sets, as a device can only observe what
/// it has seen.
fn history(max: usize) -> impl Strategy<Value = Vec<ChangeSet>> {
    prop::collection::vec((0u8..4, 0u64..6, prop::collection::vec(gen_op(), 1..4)), 1..max).prop_map(|raw| {
        let rec = rec();
        let mut out: Vec<ChangeSet> = Vec::new();
        for (i, (dev, ms, ops)) in raw.into_iter().enumerate() {
            let earlier: Vec<ChangeId> = out.iter().map(|c| c.change_id).collect();
            let ops = ops
                .into_iter()
                .map(|g| match g {
                    Gen::Create(fields) => Op::Create { coll: C, rec, fields },
                    Gen::Set(tag, value) => Op::Set { coll: C, rec, tag, value },
                    Gen::Resolve(value) => Op::Resolve { coll: C, rec, tag: REVIEW, value },
                    Gen::Add(delta) => Op::Add { coll: C, rec, tag: COUNTER, delta },
                    Gen::SetAdd(elem) => Op::SetAdd { coll: C, rec, tag: SET, elem },
                    Gen::SetRemove(elem, picks) => {
                        let observed = if earlier.is_empty() {
                            Vec::new()
                        } else {
                            picks.iter().map(|p| *p.get(&earlier)).collect()
                        };
                        Op::SetRemove { coll: C, rec, tag: SET, elem, observed }
                    }
                    Gen::Put(key, value) => Op::Put { coll: C, rec, tag: MAP, key, value },
                    Gen::Del(key) => Op::Del { coll: C, rec, tag: MAP, key },
                    Gen::Delete => Op::Delete { coll: C, rec },
                    Gen::Restore => Op::Restore { coll: C, rec },
                    Gen::Move => Op::Move { coll: C, rec, to_space: SpaceId::from_bytes([9; 16]) },
                })
                .collect();
            let mut cs = ChangeSet {
                change_id: ChangeId::from_bytes([(i as u8).wrapping_add(1); 16]),
                space_id: SpaceId::nil(),
                device_id: DeviceId::from_bytes([dev; 16]),
                device_seq: DeviceSeq(i as u64 + 1),
                base_seq: Seq::ZERO,
                hlc: Hlc::new(ms, i as u16),
                schema: 1,
                mutation: None,
                ops,
            };
            cs.squash_adds();
            out.push(cs);
        }
        out
    })
}

fn apply(r: &mut Record, cs: &ChangeSet, policy: DeletePolicy) {
    r.apply_change(cs, &kinds, policy);
}

fn run<'a>(order: impl IntoIterator<Item = &'a ChangeSet>, policy: DeletePolicy) -> Record {
    let mut r = Record::new(C, rec());
    for cs in order {
        apply(&mut r, cs, policy);
    }
    r
}

/// Records compared by their canonical encoding (so NaN equals NaN and nothing hides behind float equality).
fn canon(r: &Record) -> Vec<u8> {
    postcard::to_stdvec(r).unwrap()
}

/// A history and a delivery order for it: a permutation, plus duplicates to mix in.
fn delivered(max: usize) -> impl Strategy<Value = (Vec<ChangeSet>, Vec<usize>, Vec<usize>)> {
    history(max).prop_flat_map(|h| {
        let n = h.len();
        (Just(h), Just((0..n).collect::<Vec<_>>()).prop_shuffle(), prop::collection::vec(0..n, 0..=n))
    })
}

fn with_dups(perm: &[usize], dups: &[usize]) -> Vec<usize> {
    let mut out = perm.to_vec();
    for (i, d) in dups.iter().enumerate() {
        // Insert each duplicate anywhere after (or before) its original: both happen with retries.
        let at = (i * 7 + d * 3) % (out.len() + 1);
        out.insert(at, *d);
    }
    out
}

fn policies() -> impl Strategy<Value = DeletePolicy> {
    prop_oneof![Just(DeletePolicy::DeleteWins), Just(DeletePolicy::EditRestores)]
}

proptest! {
    #![proptest_config(config())]

    /// Any order, with duplicates anywhere, gives the same record as the server's order. This includes orders a
    /// server never sends (a remove before the add it observed, a resolve before the conflicts it settled): a
    /// device can still see them, when a change waits in quarantine for its key.
    #[test]
    fn converges_in_any_order_with_duplicates((h, perm, dups) in delivered(12), policy in policies()) {
        let reference = canon(&run(&h, policy));
        let got = run(with_dups(&perm, &dups).iter().map(|&i| &h[i]), policy);
        prop_assert_eq!(canon(&got), reference);
    }

    /// An outline answers as the whole record does whether it is there, deleted, moved or redirected, before and after
    /// any later changes, ops that don't fit the field they write among them.
    #[test]
    fn an_outline_lives_and_dies_as_the_record_does(
        h in history(12),
        split in any::<prop::sample::Index>(),
        misfits in any::<bool>(),
        policy in policies(),
    ) {
        let shifted = |t: FieldTag| kinds(FieldTag(t.0 % 10 + 1));
        let (before, after) = h.split_at(split.index(h.len() + 1));
        let mut whole = run(before, policy);
        let mut outline = whole.clone().outline();
        let shown = |r: &Record| {
            (r.created, r.updated, r.deleted, r.moved_to, r.redirect, r.fields.keys().copied().collect::<Vec<_>>())
        };
        prop_assert_eq!(shown(&outline), shown(&whole));
        for cs in after {
            for r in [&mut whole, &mut outline] {
                r.apply_change(cs, if misfits { &shifted } else { &kinds }, policy);
            }
            prop_assert_eq!(shown(&outline), shown(&whole));
        }
        prop_assert!(whole.outline().fields.values().all(|s| postcard::to_stdvec(s).unwrap().len() <= 64));
    }

    /// Applying a change set again, at once or later, changes nothing.
    #[test]
    fn idempotent(h in history(8), again in any::<prop::sample::Index>(), policy in policies()) {
        let mut once = Record::new(C, rec());
        let mut twice = Record::new(C, rec());
        let j = again.index(h.len());
        for (i, cs) in h.iter().enumerate() {
            apply(&mut once, cs, policy);
            apply(&mut twice, cs, policy);
            if i == j {
                apply(&mut twice, cs, policy);
            }
        }
        apply(&mut twice, &h[j], policy);
        prop_assert_eq!(canon(&twice), canon(&once));
    }

    /// Two devices that saw disjoint halves, then each other's half, agree (the sync case: A's then B's changes,
    /// or B's then A's).
    #[test]
    fn two_replicas_agree(h in history(10), split in any::<prop::sample::Index>(), policy in policies()) {
        let k = split.index(h.len() + 1);
        let (left, right) = h.split_at(k);
        let a = run(left.iter().chain(right), policy);
        let b = run(right.iter().chain(left), policy);
        prop_assert_eq!(canon(&a), canon(&b));
    }

    /// Counters: the value is the sum of every change's delta, each counted once.
    #[test]
    fn counter_sums_each_change_once(deltas in prop::collection::vec(-1000i64..1000, 1..12), dups in prop::collection::vec(any::<prop::sample::Index>(), 0..6)) {
        let r = rec();
        let h: Vec<ChangeSet> = deltas
            .iter()
            .enumerate()
            .map(|(i, d)| ChangeSet {
                change_id: ChangeId::from_bytes([i as u8 + 1; 16]),
                space_id: SpaceId::nil(),
                device_id: DeviceId::from_bytes([(i % 3) as u8; 16]),
                device_seq: DeviceSeq(1),
                base_seq: Seq::ZERO,
                hlc: Hlc::new(1, i as u16),
                schema: 1,
                mutation: None,
                ops: vec![Op::Add { coll: C, rec: r, tag: COUNTER, delta: *d }],
            })
            .collect();
        let mut order: Vec<&ChangeSet> = h.iter().rev().collect();
        order.extend(dups.iter().map(|d| &h[d.index(h.len())]));
        let got = run(order, DeletePolicy::DeleteWins);
        prop_assert_eq!(got.get(COUNTER), Some(Value::I64(deltas.iter().sum())));
    }

    /// `squash_adds` keeps the sum of a change's adds per field and leaves other ops alone.
    #[test]
    fn squash_keeps_sums(deltas in prop::collection::vec((0u32..3, -100i64..100), 0..10)) {
        let r = rec();
        let ops: Vec<Op> = deltas.iter().map(|(t, d)| Op::Add { coll: C, rec: r, tag: FieldTag(*t), delta: *d }).collect();
        let mut cs = ChangeSet {
            change_id: ChangeId::from_bytes([1; 16]),
            space_id: SpaceId::nil(),
            device_id: DeviceId::nil(),
            device_seq: DeviceSeq(1),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(1, 0),
            schema: 1,
            mutation: None,
            ops,
        };
        cs.squash_adds();
        for t in 0..3u32 {
            let want: i64 = deltas.iter().filter(|(x, _)| *x == t).map(|(_, d)| d).sum();
            let adds: Vec<i64> = cs.ops.iter().filter_map(|o| match o {
                Op::Add { tag, delta, .. } if tag.0 == t => Some(*delta),
                _ => None,
            }).collect();
            prop_assert!(adds.len() <= 1);
            prop_assert_eq!(adds.first().copied().unwrap_or(0), want);
        }
    }

    /// kv entries: last writer wins is a join (commutative, associative, idempotent).
    #[test]
    fn kv_entry_merge_is_a_join(writes in prop::collection::vec((prop::option::of(value()), 0u64..4, 0u8..3, prop::option::of(0u64..10)), 1..8), perm_seed in any::<prop::sample::Index>()) {
        // Unique stamps, as one device's clock never repeats.
        let writes: Vec<_> = writes
            .into_iter()
            .enumerate()
            .map(|(i, (v, ms, d, exp))| (v, Stamp::new(Hlc::new(ms, i as u16), DeviceId::from_bytes([d; 16])), exp))
            .collect();
        let fold = |order: &mut dyn Iterator<Item = &(Option<Value>, Stamp, Option<u64>)>| {
            let mut e = None;
            for (v, s, x) in order {
                KvEntry::merge(&mut e, v.clone(), *s, *x);
            }
            e.map(|e| postcard::to_stdvec(&e).unwrap())
        };
        let forward = fold(&mut writes.iter());
        let backward = fold(&mut writes.iter().rev());
        let k = perm_seed.index(writes.len());
        let rotated = fold(&mut writes[k..].iter().chain(&writes[..k]).chain(&writes[..k]));
        prop_assert_eq!(&forward, &backward);
        prop_assert_eq!(&forward, &rotated);
    }
}
