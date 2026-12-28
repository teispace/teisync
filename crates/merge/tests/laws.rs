//! The merge laws per kind (design §4.2), and the authors a record's stamps name (design §14.1, G1).
//!
//! `props.rs` checks that whole histories mixing every kind converge. Here each kind gets a history of its own, dense
//! with collisions on one field, and two sets of laws:
//!
//! - **Ops:** from any state a history reaches, two changes applied in either order give the same record, and a
//!   change delivered again (at once or later) changes nothing. This holds for every kind, `review` and the delete
//!   layer included.
//! - **States:** for kinds whose state is itself a set of writes (registers, counters, sets, maps, the delete
//!   register), joining two replicas, by writing one's state into the other, is commutative, associative and
//!   idempotent, and agrees with delivering both replicas' changes. A `review` field has no such form: the floor of
//!   its newest resolve is no single write, so it gets the op laws only.
//!
//! Resettable `max` and `min` fields (written by `set` and by `reset` at a generation) get both sets of laws: their
//! state is one ranked write, (generation, value, stamp).
//!
//! `map<counter>` and `map<set>` get both sets of laws too: each key is a counter or a set, so their state rebuilds
//! from each key's deltas, adds and removes.
//!
//! Merge groups (fields that change together, written whole by the device store) are never torn: both fields hold one
//! change's values in any delivery order.
//!
//! The authorship laws: `created` is the earliest create's stamp and `updated` the newest stamp of any op on the
//! record, whatever the delivery order and duplicates, and when the newest change wrote a last-writer-wins field, the
//! last writer is that field's winner.
//!
//! Case count: `TEISYNC_PROP_CASES` (default 64, enough for CI; run thousands locally).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::sample::Index;
use teisync_foundation::{
    ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, FieldState, MergeKind, Op, Record};

const C: CollectionId = CollectionId(1);
/// Where `append` writes its items.
const APPEND: FieldTag = FieldTag(0);
const LWW: FieldTag = FieldTag(1);
const MAX: FieldTag = FieldTag(2);
const MIN: FieldTag = FieldTag(3);
const ORDER: FieldTag = FieldTag(4);
const REF: FieldTag = FieldTag(5);
const IMMUTABLE: FieldTag = FieldTag(6);
const REVIEW: FieldTag = FieldTag(7);
const COUNTER: FieldTag = FieldTag(8);
const SET: FieldTag = FieldTag(9);
const MAP: FieldTag = FieldTag(10);
const MAP_MAX: FieldTag = FieldTag(11);
const MAP_MIN: FieldTag = FieldTag(12);
/// Resettable `max` and `min` (`resettable = true`): the kinds are `max` and `min`, written by `set` and `reset`.
const MAX_RESET: FieldTag = FieldTag(13);
const MIN_RESET: FieldTag = FieldTag(14);
/// `first_wins`: the server's order (each change's seq) decides.
const FIRST: FieldTag = FieldTag(15);
/// `map<counter>` and `map<set>`: each key a counter or a set.
const MAP_COUNTER: FieldTag = FieldTag(16);
const MAP_SET: FieldTag = FieldTag(17);

/// The change id of writes a state join makes up (registers, maps, removes and the delete register don't read it).
const JOIN: ChangeId = ChangeId::from_bytes([0xee; 16]);

#[allow(clippy::unnecessary_wraps)] // the signature `Record::apply_change` takes
fn kinds(t: FieldTag) -> Option<MergeKind> {
    Some(match t {
        APPEND | IMMUTABLE => MergeKind::Immutable,
        MAX | MAX_RESET => MergeKind::Max,
        MIN | MIN_RESET => MergeKind::Min,
        FIRST => MergeKind::FirstWins,
        ORDER => MergeKind::Order,
        REF => MergeKind::Ref,
        REVIEW => MergeKind::Review,
        COUNTER => MergeKind::Counter,
        SET => MergeKind::Set,
        MAP => MergeKind::Map,
        MAP_MAX => MergeKind::MapMax,
        MAP_MIN => MergeKind::MapMin,
        MAP_COUNTER => MergeKind::MapCounter,
        MAP_SET => MergeKind::MapSet,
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

/// Scalars from small domains, so equal values and keys are common; mixed kinds on purpose, as in `props.rs`.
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
            Just(9_007_199_254_740_992.0),
            Just(f64::INFINITY),
            Just(f64::NAN),
        ]
        .prop_map(Value::F64),
        prop_oneof![Just("a"), Just("b"), Just("ab")].prop_map(Value::from),
        prop_oneof![Just(vec![]), Just(vec![0u8]), Just(vec![1u8])].prop_map(Value::Bytes),
        any::<u8>().prop_map(|b| Value::Uuid([b % 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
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

/// The kinds, and the delete layer, each tested on its own field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum K {
    Lww,
    Max,
    Min,
    Order,
    Ref,
    Immutable,
    Review,
    Counter,
    Set,
    Map,
    MapMax,
    MapMin,
    /// Resettable `max` and `min`: creates and sets (generation 0) among resets of a few generations.
    MaxReset,
    MinReset,
    MapCounter,
    MapSet,
    Append,
    /// The record's deleted register: deletes, restores, moves, and edits (which restore under `EditRestores`).
    Deletion,
}

fn tag(k: K) -> FieldTag {
    match k {
        K::Lww | K::Deletion => LWW,
        K::Max => MAX,
        K::Min => MIN,
        K::Order => ORDER,
        K::Ref => REF,
        K::Immutable => IMMUTABLE,
        K::Review => REVIEW,
        K::Counter => COUNTER,
        K::Set => SET,
        K::Map => MAP,
        K::MapMax => MAP_MAX,
        K::MapMin => MAP_MIN,
        K::MaxReset => MAX_RESET,
        K::MinReset => MIN_RESET,
        K::MapCounter => MAP_COUNTER,
        K::MapSet => MAP_SET,
        K::Append => APPEND,
    }
}

/// An op without its `observed` list (filled from earlier changes).
#[derive(Clone, Debug)]
enum Gen {
    Create(Vec<(FieldTag, Value)>),
    Set(FieldTag, Value),
    Resolve(Value),
    Add(i64),
    SetAdd(Value),
    SetRemove(Value, Vec<Index>),
    Put(FieldTag, String, Value),
    Del(FieldTag, String),
    /// A write at a generation (a set writes at the one its device shows, a reset at one more).
    Reset(FieldTag, u64, Value),
    MapAdd(String, i64),
    MapSetAdd(String, Value),
    MapSetRemove(String, Value, Vec<Index>),
    Append(Vec<Value>),
    Delete,
    Restore,
    Move(u8),
    /// A write to another record in the same change.
    Elsewhere(Value),
}

/// The ops a history of kind `k` is made of.
fn gen_op(k: K) -> BoxedStrategy<Gen> {
    match k {
        K::Lww | K::Max | K::Min | K::Order | K::Ref | K::Immutable => {
            let t = tag(k);
            prop_oneof![
                1 => value().prop_map(move |v| Gen::Create(vec![(t, v)])),
                3 => value().prop_map(move |v| Gen::Set(t, v)),
            ]
            .boxed()
        }
        K::Review => prop_oneof![
            1 => value().prop_map(|v| Gen::Create(vec![(REVIEW, v)])),
            3 => value().prop_map(|v| Gen::Set(REVIEW, v)),
            2 => value().prop_map(Gen::Resolve),
        ]
        .boxed(),
        K::Counter => prop_oneof![
            1 => prop_oneof![(-5i64..5).prop_map(Value::I64), Just(Value::Null)]
                .prop_map(|v| Gen::Create(vec![(COUNTER, v)])),
            3 => (-5i64..5).prop_map(Gen::Add),
        ]
        .boxed(),
        K::Set => prop_oneof![
            1 => prop::collection::vec(scalar(), 0..3).prop_map(|v| Gen::Create(vec![(SET, Value::List(v))])),
            3 => scalar().prop_map(Gen::SetAdd),
            2 => (scalar(), prop::collection::vec(any::<Index>(), 0..3)).prop_map(|(v, o)| Gen::SetRemove(v, o)),
        ]
        .boxed(),
        K::Map => prop_oneof![
            1 => prop::collection::btree_map(key(), value(), 0..3)
                .prop_map(|m| Gen::Create(vec![(MAP, Value::Map(m))])),
            3 => (key(), value()).prop_map(|(k, v)| Gen::Put(MAP, k, v)),
            2 => key().prop_map(|k| Gen::Del(MAP, k)),
        ]
        .boxed(),
        // Keys are only put: a del doesn't fit `map<max>` and `map<min>` (and is skipped like any op that doesn't).
        K::MapMax | K::MapMin => {
            let t = tag(k);
            prop_oneof![
                1 => prop::collection::btree_map(key(), value(), 0..3)
                    .prop_map(move |m| Gen::Create(vec![(t, Value::Map(m))])),
                4 => (key(), value()).prop_map(move |(k, v)| Gen::Put(t, k, v)),
                1 => key().prop_map(move |k| Gen::Del(t, k)),
            ]
            .boxed()
        }
        K::MaxReset | K::MinReset => {
            let t = tag(k);
            prop_oneof![
                1 => value().prop_map(move |v| Gen::Create(vec![(t, v)])),
                2 => value().prop_map(move |v| Gen::Set(t, v)),
                4 => (0u64..3, value()).prop_map(move |(g, v)| Gen::Reset(t, g, v)),
            ]
            .boxed()
        }
        // A create gives keys their first deltas (null counts 0); a key's adds may be several in one change.
        K::MapCounter => prop_oneof![
            1 => prop::collection::btree_map(key(), prop_oneof![(-5i64..5).prop_map(Value::I64), Just(Value::Null)], 0..3)
                .prop_map(|m| Gen::Create(vec![(MAP_COUNTER, Value::Map(m))])),
            4 => (key(), -5i64..5).prop_map(|(k, d)| Gen::MapAdd(k, d)),
        ]
        .boxed(),
        K::MapSet => prop_oneof![
            1 => prop::collection::btree_map(key(), prop::collection::vec(scalar(), 0..3).prop_map(Value::List), 0..3)
                .prop_map(|m| Gen::Create(vec![(MAP_SET, Value::Map(m))])),
            3 => (key(), scalar()).prop_map(|(k, v)| Gen::MapSetAdd(k, v)),
            2 => (key(), scalar(), prop::collection::vec(any::<Index>(), 0..3))
                .prop_map(|(k, v, o)| Gen::MapSetRemove(k, v, o)),
        ]
        .boxed(),
        K::Append => prop::collection::vec(scalar(), 0..3).prop_map(Gen::Append).boxed(),
        K::Deletion => prop_oneof![
            2 => Just(Gen::Delete),
            2 => Just(Gen::Restore),
            1 => (0u8..2).prop_map(Gen::Move),
            2 => value().prop_map(|v| Gen::Set(LWW, v)),
            1 => value().prop_map(|v| Gen::Create(vec![(LWW, v)])),
        ]
        .boxed(),
    }
}

/// Change sets from up to three devices over a few milliseconds, in the server's order. Every stamp is unique (a
/// device's clock never repeats), and a remove only names earlier changes, as a device only observes what it saw.
fn build(raw: Vec<(u8, u64, Vec<Gen>)>) -> Vec<ChangeSet> {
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
                    let observed =
                        if earlier.is_empty() { Vec::new() } else { picks.iter().map(|p| *p.get(&earlier)).collect() };
                    Op::SetRemove { coll: C, rec, tag: SET, elem, observed }
                }
                Gen::Put(tag, key, value) => Op::Put { coll: C, rec, tag, key, value },
                Gen::Del(tag, key) => Op::Del { coll: C, rec, tag, key },
                Gen::Reset(tag, generation, value) => Op::Reset { coll: C, rec, tag, generation, value },
                Gen::MapAdd(key, delta) => Op::MapAdd { coll: C, rec, tag: MAP_COUNTER, key, delta },
                Gen::MapSetAdd(key, elem) => Op::MapSetAdd { coll: C, rec, tag: MAP_SET, key, elem },
                Gen::MapSetRemove(key, elem, picks) => {
                    let observed =
                        if earlier.is_empty() { Vec::new() } else { picks.iter().map(|p| *p.get(&earlier)).collect() };
                    Op::MapSetRemove { coll: C, rec, tag: MAP_SET, key, elem, observed }
                }
                Gen::Append(items) => Op::Append { coll: C, rec, items, series: None },
                Gen::Delete => Op::Delete { coll: C, rec },
                Gen::Restore => Op::Restore { coll: C, rec },
                Gen::Move(to) => Op::Move { coll: C, rec, to_space: SpaceId::from_bytes([to + 1; 16]) },
                Gen::Elsewhere(value) => Op::Set { coll: C, rec: RecordId::from_bytes([8; 16]), tag: LWW, value },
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
}

fn history(k: K, max: usize) -> impl Strategy<Value = Vec<ChangeSet>> {
    prop::collection::vec((0u8..3, 0u64..4, prop::collection::vec(gen_op(k), 1..3)), 1..max).prop_map(build)
}

fn policies() -> impl Strategy<Value = DeletePolicy> {
    prop_oneof![Just(DeletePolicy::DeleteWins), Just(DeletePolicy::EditRestores)]
}

fn stamp(cs: &ChangeSet) -> Stamp {
    Stamp::new(cs.hlc, cs.device_id)
}

fn run<'a>(order: impl IntoIterator<Item = &'a ChangeSet>, policy: DeletePolicy) -> Record {
    let mut r = Record::new(C, rec());
    for cs in order {
        r.apply_change(cs, &kinds, policy);
    }
    r
}

/// Records compared by their encoding (so NaN equals NaN and nothing hides behind float equality).
fn canon<T: serde::Serialize>(v: &T) -> Vec<u8> {
    postcard::to_stdvec(v).unwrap()
}

/// The part of a record kind `k` decides.
fn part(k: K, r: &Record) -> Vec<u8> {
    match k {
        K::Deletion => canon(&(r.deleted, r.moved_to)),
        _ => canon(&r.fields.get(&tag(k))),
    }
}

fn change(id: ChangeId, at: Stamp, ops: Vec<Op>) -> ChangeSet {
    ChangeSet {
        change_id: id,
        space_id: SpaceId::nil(),
        device_id: at.device,
        device_seq: DeviceSeq(1),
        base_seq: Seq::ZERO,
        hlc: at.hlc,
        schema: 1,
        mutation: None,
        ops,
    }
}

/// A create that gives field `t` the empty `value`.
fn empty(t: FieldTag, value: Value) -> ChangeSet {
    change(JOIN, Stamp::default(), vec![Op::Create { coll: C, rec: rec(), fields: vec![(t, value)] }])
}

/// Writes that rebuild the part of `y` kind `k` decides: a register's value at its stamp, a counter's deltas under
/// their changes, a set's adds under their changes and the adds it saw removed (after an empty create), a map's keys
/// (likewise) at their stamps, the deleted register at its stamp.
fn as_writes(k: K, y: &Record) -> Vec<ChangeSet> {
    let (rec, t) = (rec(), tag(k));
    if k == K::Deletion {
        let (deleted, at) = y.deleted;
        if at == Stamp::default() {
            return Vec::new();
        }
        let op = match (deleted, y.moved_to) {
            (true, Some(to_space)) => Op::Move { coll: C, rec, to_space },
            (true, None) => Op::Delete { coll: C, rec },
            (false, _) => Op::Restore { coll: C, rec },
        };
        return vec![change(JOIN, at, vec![op])];
    }
    match y.fields.get(&t) {
        None => Vec::new(),
        Some(FieldState::Register { value, stamp }) => {
            vec![change(JOIN, *stamp, vec![Op::Set { coll: C, rec, tag: t, value: value.clone() }])]
        }
        Some(FieldState::Ranked { value, stamp, generation }) => vec![change(
            JOIN,
            *stamp,
            vec![Op::Reset { coll: C, rec, tag: t, generation: *generation, value: value.clone() }],
        )],
        Some(FieldState::Counter(tally)) => {
            // Histories here are far shorter than `COUNTER_RECENT`: nothing folds.
            assert_eq!(tally.total, 0);
            tally
                .recent
                .iter()
                .map(|(id, delta)| change(*id, Stamp::default(), vec![Op::Add { coll: C, rec, tag: t, delta: *delta }]))
                .collect()
        }
        // An empty create first: a set or map that a create made empty is there, holding nothing.
        Some(FieldState::Set(m)) => std::iter::once(empty(t, Value::List(Vec::new())))
            .chain(m.values().flat_map(|e| {
                let removed = Op::SetRemove {
                    coll: C,
                    rec,
                    tag: t,
                    elem: e.value.clone(),
                    observed: e.removed.iter().copied().collect(),
                };
                e.adds
                    .iter()
                    .map(|id| {
                        change(*id, Stamp::default(), vec![Op::SetAdd { coll: C, rec, tag: t, elem: e.value.clone() }])
                    })
                    .chain([change(JOIN, Stamp::default(), vec![removed])])
                    .collect::<Vec<_>>()
            }))
            .collect(),
        Some(FieldState::Map(m)) => {
            let mut by_stamp: BTreeMap<Stamp, Vec<Op>> = BTreeMap::new();
            for (key, (at, v)) in m {
                let key = key.clone();
                by_stamp.entry(*at).or_default().push(match v {
                    Some(value) => Op::Put { coll: C, rec, tag: t, key, value: value.clone() },
                    None => Op::Del { coll: C, rec, tag: t, key },
                });
            }
            std::iter::once(empty(t, Value::Map(BTreeMap::new())))
                .chain(by_stamp.into_iter().map(|(at, ops)| change(JOIN, at, ops)))
                .collect()
        }
        Some(FieldState::MapCounter(m)) => map_counter_writes(t, m),
        Some(FieldState::MapSet(m)) => map_set_writes(t, m),
        Some(s) => panic!("no write rebuilds {s:?}"),
    }
}

/// Rebuilds a `map<counter>`: each key's deltas under their changes (one change per id, adding to every key it
/// counted in), after an empty create.
fn map_counter_writes(t: FieldTag, m: &BTreeMap<String, teisync_merge::Tally>) -> Vec<ChangeSet> {
    let rec = rec();
    let mut by_change: BTreeMap<ChangeId, Vec<Op>> = BTreeMap::new();
    for (key, tally) in m {
        assert_eq!(tally.total, 0);
        for (id, delta) in &tally.recent {
            by_change.entry(*id).or_default().push(Op::MapAdd {
                coll: C,
                rec,
                tag: t,
                key: key.clone(),
                delta: *delta,
            });
        }
    }
    std::iter::once(empty(t, Value::Map(BTreeMap::new())))
        .chain(by_change.into_iter().map(|(id, ops)| change(id, Stamp::default(), ops)))
        .collect()
}

/// Rebuilds a `map<set>`: a create of every key, empty, then each key's adds and removes as a set's.
fn map_set_writes(t: FieldTag, m: &BTreeMap<String, BTreeMap<Vec<u8>, teisync_merge::SetElement>>) -> Vec<ChangeSet> {
    let rec = rec();
    let keys = m.keys().map(|k| (k.clone(), Value::List(Vec::new()))).collect();
    let mut out = vec![empty(t, Value::Map(keys))];
    for (key, elems) in m {
        for e in elems.values() {
            for id in &e.adds {
                let add = Op::MapSetAdd { coll: C, rec, tag: t, key: key.clone(), elem: e.value.clone() };
                out.push(change(*id, Stamp::default(), vec![add]));
            }
            let observed = e.removed.iter().copied().collect();
            let removed = Op::MapSetRemove { coll: C, rec, tag: t, key: key.clone(), elem: e.value.clone(), observed };
            out.push(change(JOIN, Stamp::default(), vec![removed]));
        }
    }
    out
}

/// Replica `x` after taking replica `y`'s state.
fn join(k: K, x: &Record, y: &Record, policy: DeletePolicy) -> Record {
    let mut r = x.clone();
    for cs in as_writes(k, y) {
        r.apply_change(&cs, &kinds, policy);
    }
    r
}

/// A history, and three replicas of it: each holds some of its changes, delivered in some order.
fn replicas(k: K) -> impl Strategy<Value = (Vec<ChangeSet>, [Vec<usize>; 3])> {
    history(k, 8)
        .prop_flat_map(|h| {
            let n = h.len();
            let one =
                move || (Just((0..n).collect::<Vec<_>>()).prop_shuffle(), prop::collection::vec(any::<bool>(), n));
            (Just(h), one(), one(), one())
        })
        .prop_map(|(h, a, b, c)| {
            let pick = |(order, mask): (Vec<usize>, Vec<bool>)| order.into_iter().filter(|i| mask[*i]).collect();
            (h, [pick(a), pick(b), pick(c)])
        })
}

fn at<'a>(h: &'a [ChangeSet], order: &'a [usize]) -> impl Iterator<Item = &'a ChangeSet> + 'a {
    order.iter().map(|&i| &h[i])
}

/// The op laws for every kind.
macro_rules! op_laws {
    ($($name:ident => $k:expr),* $(,)?) => {$(
        mod $name {
            use super::*;

            proptest! {
                #![proptest_config(config())]

                /// From any state a prefix of the history reaches, two changes commute.
                #[test]
                fn changes_commute(h in history($k, 8), prefix in any::<Index>(), a in any::<Index>(), b in any::<Index>(), policy in policies()) {
                    let s = run(&h[..prefix.index(h.len() + 1)], policy);
                    let (a, b) = (&h[a.index(h.len())], &h[b.index(h.len())]);
                    let mut ab = s.clone();
                    ab.apply_change(a, &kinds, policy);
                    ab.apply_change(b, &kinds, policy);
                    let mut ba = s;
                    ba.apply_change(b, &kinds, policy);
                    ba.apply_change(a, &kinds, policy);
                    prop_assert_eq!(canon(&ab), canon(&ba));
                }

                /// A change delivered again, anywhere in the history, changes nothing.
                #[test]
                fn redelivery_changes_nothing(h in history($k, 8), which in any::<Index>(), place in any::<Index>(), policy in policies()) {
                    let once = run(&h, policy);
                    let mut order: Vec<&ChangeSet> = h.iter().collect();
                    order.insert(place.index(h.len() + 1), &h[which.index(h.len())]);
                    prop_assert_eq!(canon(&run(order, policy)), canon(&once));
                }
            }
        }
    )*};
}

/// The state laws for kinds whose state rebuilds from writes ([`as_writes`]).
macro_rules! join_laws {
    ($($name:ident => $k:expr),* $(,)?) => {$(
        mod $name {
            use super::*;

            proptest! {
                #![proptest_config(config())]

                /// Joining two replicas agrees with delivering both replicas' changes, duplicates included.
                #[test]
                fn join_is_delivery((h, [x, y, _]) in replicas($k), policy in policies()) {
                    let (rx, ry) = (run(at(&h, &x), policy), run(at(&h, &y), policy));
                    let both = run(at(&h, &x).chain(at(&h, &y)), policy);
                    prop_assert_eq!(part($k, &join($k, &rx, &ry, policy)), part($k, &both));
                }

                #[test]
                fn join_commutes((h, [x, y, _]) in replicas($k), policy in policies()) {
                    let (rx, ry) = (run(at(&h, &x), policy), run(at(&h, &y), policy));
                    prop_assert_eq!(part($k, &join($k, &rx, &ry, policy)), part($k, &join($k, &ry, &rx, policy)));
                }

                #[test]
                fn join_associates((h, [x, y, z]) in replicas($k), policy in policies()) {
                    let (rx, ry, rz) = (run(at(&h, &x), policy), run(at(&h, &y), policy), run(at(&h, &z), policy));
                    let left = join($k, &join($k, &rx, &ry, policy), &rz, policy);
                    let right = join($k, &rx, &join($k, &ry, &rz, policy), policy);
                    prop_assert_eq!(part($k, &left), part($k, &right));
                }

                #[test]
                fn join_is_idempotent((h, [x, _, _]) in replicas($k), policy in policies()) {
                    let rx = run(at(&h, &x), policy);
                    prop_assert_eq!(part($k, &join($k, &rx, &rx, policy)), part($k, &rx));
                }
            }
        }
    )*};
}

op_laws! {
    lww => K::Lww,
    max => K::Max,
    min => K::Min,
    order => K::Order,
    reference => K::Ref,
    immutable => K::Immutable,
    review => K::Review,
    counter => K::Counter,
    set => K::Set,
    map => K::Map,
    map_max => K::MapMax,
    map_min => K::MapMin,
    max_reset => K::MaxReset,
    min_reset => K::MinReset,
    map_counter => K::MapCounter,
    map_set => K::MapSet,
    append => K::Append,
    deletion => K::Deletion,
}

join_laws! {
    lww_state => K::Lww,
    max_state => K::Max,
    min_state => K::Min,
    order_state => K::Order,
    reference_state => K::Ref,
    immutable_state => K::Immutable,
    counter_state => K::Counter,
    set_state => K::Set,
    map_state => K::Map,
    map_max_state => K::MapMax,
    map_min_state => K::MapMin,
    max_reset_state => K::MaxReset,
    min_reset_state => K::MinReset,
    map_counter_state => K::MapCounter,
    map_set_state => K::MapSet,
    append_state => K::Append,
    deletion_state => K::Deletion,
}

/// A history for the authorship laws: creates, appends, edits of several kinds, deletes, and writes to another
/// record in the same changes.
fn authored(max: usize) -> impl Strategy<Value = Vec<ChangeSet>> {
    let op = prop_oneof![
        1 => (value(), -5i64..5).prop_map(|(v, d)| Gen::Create(vec![(LWW, v), (COUNTER, Value::I64(d))])),
        1 => prop::collection::vec(scalar(), 0..3).prop_map(Gen::Append),
        3 => value().prop_map(|v| Gen::Set(LWW, v)),
        2 => (-5i64..5).prop_map(Gen::Add),
        1 => Just(Gen::Delete),
        2 => value().prop_map(Gen::Elsewhere),
    ];
    prop::collection::vec((0u8..3, 0u64..4, prop::collection::vec(op, 1..3)), 1..max).prop_map(build)
}

/// A history and a delivery order for it: a permutation, with duplicates mixed in.
fn delivered(max: usize) -> impl Strategy<Value = (Vec<ChangeSet>, Vec<usize>)> {
    delivered_from(authored(max))
}

/// A delivery order for histories from `h`: a permutation, with duplicates mixed in.
fn delivered_from(h: impl Strategy<Value = Vec<ChangeSet>>) -> impl Strategy<Value = (Vec<ChangeSet>, Vec<usize>)> {
    h.prop_flat_map(|h| {
        let n = h.len();
        (Just(h), Just((0..n).collect::<Vec<_>>()).prop_shuffle(), prop::collection::vec((0..n, any::<Index>()), 0..=n))
    })
    .prop_map(|(h, mut order, dups)| {
        for (d, place) in dups {
            order.insert(place.index(order.len() + 1), d);
        }
        (h, order)
    })
}

fn on_record(o: &Op) -> bool {
    o.collection() == C && o.record() == Some(rec())
}

fn writes_lww(cs: &ChangeSet) -> bool {
    cs.ops.iter().any(|o| match o {
        Op::Set { tag, .. } => on_record(o) && *tag == LWW,
        Op::Create { fields, .. } => on_record(o) && fields.iter().any(|(t, _)| *t == LWW),
        _ => false,
    })
}

/// A merge group (design §4.2) of the lww and ref fields, written as the device store writes one: every change that
/// writes the group writes all of it with its one stamp (the part the app left out carries the value the device
/// shows), in either op order, among deletes and writes to another record.
fn grouped(max: usize) -> impl Strategy<Value = (Vec<ChangeSet>, Vec<usize>)> {
    let op = prop_oneof![
        1 => (value(), value()).prop_map(|(a, b)| vec![Gen::Create(vec![(LWW, a), (REF, b)])]),
        2 => (value(), value()).prop_map(|(a, b)| vec![Gen::Set(LWW, a), Gen::Set(REF, b)]),
        2 => (value(), value()).prop_map(|(a, b)| vec![Gen::Set(REF, b), Gen::Elsewhere(a.clone()), Gen::Set(LWW, a)]),
        1 => Just(vec![Gen::Delete]),
    ];
    delivered_from(prop::collection::vec((0u8..3, 0u64..4, op), 1..max).prop_map(build))
}

/// What change `cs` wrote to `tag` on the record (its first write, as a register keeps).
fn written(cs: &ChangeSet, tag: FieldTag) -> Option<&Value> {
    cs.ops.iter().filter(|o| on_record(o)).find_map(|o| match o {
        Op::Set { tag: t, value, .. } if *t == tag => Some(value),
        Op::Create { fields, .. } => fields.iter().find(|(t, _)| *t == tag).map(|(_, v)| v),
        _ => None,
    })
}

proptest! {
    #![proptest_config(config())]

    /// A merge group is never torn: whatever the delivery order and duplicates, both fields hold the values of one
    /// change, the newest that wrote the group, so concurrent edits never mix halves of two writes.
    #[test]
    fn a_merge_group_is_one_write_in_any_order((h, order) in grouped(10), policy in policies()) {
        let r = run(at(&h, &order), policy);
        prop_assert_eq!(canon(&r.fields), canon(&run(&h, policy).fields));
        let reg = |t: FieldTag| match r.fields.get(&t) {
            Some(FieldState::Register { value, stamp }) => Some((value.clone(), *stamp)),
            _ => None,
        };
        let newest = h.iter().filter(|cs| written(cs, LWW).is_some()).max_by_key(|cs| stamp(cs));
        match (reg(LWW), reg(REF), newest) {
            (Some((a, sa)), Some((b, sb)), Some(cs)) => {
                prop_assert_eq!(sa, sb);
                prop_assert_eq!(sa, stamp(cs));
                prop_assert_eq!(canon(&Some(&a)), canon(&written(cs, LWW)));
                prop_assert_eq!(canon(&Some(&b)), canon(&written(cs, REF)));
            }
            (None, None, None) => {}
            other => prop_assert!(false, "a torn group: {:?}", other),
        }
    }

    /// `created` (whose device names `created_by`) is the stamp of the earliest create or append of the record,
    /// whichever arrives first, with duplicates: the first writer, never the first to arrive.
    #[test]
    fn created_is_the_first_writer_in_any_order((h, order) in delivered(10), policy in policies()) {
        let want = h
            .iter()
            .filter(|cs| cs.ops.iter().any(|o| on_record(o) && matches!(o, Op::Create { .. } | Op::Append { .. })))
            .map(stamp)
            .min();
        let r = run(at(&h, &order), policy);
        prop_assert_eq!(r.created, want);
        prop_assert_eq!(r.created, run(&h, policy).created);
    }

    /// `updated` (whose device names `updated_by`) is the newest stamp of any change with an op on the record, won or
    /// not; a change that only writes other records doesn't count.
    #[test]
    fn updated_is_the_last_writer_in_any_order((h, order) in delivered(10), policy in policies()) {
        let want = h.iter().filter(|cs| cs.ops.iter().any(on_record)).map(stamp).max().unwrap_or_default();
        let r = run(at(&h, &order), policy);
        prop_assert_eq!(r.updated, want);
        prop_assert_eq!(r.updated, run(&h, policy).updated);
    }

    /// The last writer agrees with last-writer-wins: no field's winning write is newer than it, and when the newest
    /// change on the record wrote the lww field, that field's winner is the last writer.
    #[test]
    fn last_writer_agrees_with_the_lww_winner((h, order) in delivered(10), policy in policies()) {
        let r = run(at(&h, &order), policy);
        let lww = match r.fields.get(&LWW) {
            Some(FieldState::Register { stamp, .. }) => Some(*stamp),
            _ => None,
        };
        if let Some(s) = lww {
            prop_assert!(s <= r.updated);
        }
        let newest = h.iter().filter(|cs| cs.ops.iter().any(on_record)).max_by_key(|cs| stamp(cs));
        if let Some(cs) = newest.filter(|cs| writes_lww(cs)) {
            prop_assert_eq!(lww, Some(r.updated));
            prop_assert_eq!(r.updated.device, cs.device_id);
        }
    }
}

/// `first_wins` histories: creates and sets of the field (nulls among them, which claim nothing), each change at
/// the seq of its place in the server's order.
fn claims(max: usize) -> impl Strategy<Value = Vec<ChangeSet>> {
    let op = prop_oneof![
        1 => value().prop_map(|v| Gen::Create(vec![(FIRST, v)])),
        3 => value().prop_map(|v| Gen::Set(FIRST, v)),
        1 => Just(Gen::Set(FIRST, Value::Null)),
        1 => value().prop_map(Gen::Elsewhere),
    ];
    prop::collection::vec((0u8..3, 0u64..4, prop::collection::vec(op, 1..3)), 1..max).prop_map(build)
}

/// The first non-null value change `cs` writes to the `first_wins` field: what it claims.
fn claimed(cs: &ChangeSet) -> Option<&Value> {
    cs.ops.iter().filter(|o| on_record(o)).find_map(|o| match o {
        Op::Set { tag: FIRST, value, .. } if !value.is_null() => Some(value),
        Op::Create { fields, .. } => fields.iter().find(|(t, v)| *t == FIRST && !v.is_null()).map(|(_, v)| v),
        _ => None,
    })
}

/// The seq of a change of a `first_wins` history: its place in the server's order (from 1).
fn seq_of(h: &[ChangeSet], cs: &ChangeSet) -> Seq {
    Seq(h.iter().position(|c| c.change_id == cs.change_id).map_or(0, |i| i as u64 + 1))
}

fn sequenced<'a>(h: &[ChangeSet], order: impl IntoIterator<Item = &'a ChangeSet>) -> Record {
    let mut r = Record::new(C, rec());
    for cs in order {
        r.apply_sequenced(cs, seq_of(h, cs), &kinds, DeletePolicy::DeleteWins);
    }
    r
}

/// Replica `x` after taking replica `y`'s claim: its winning write, at its seq, under its change.
fn join_claim(x: &Record, y: &Record) -> Record {
    let mut r = x.clone();
    if let Some(FieldState::Claim { value, stamp, seq, change: id }) = y.fields.get(&FIRST) {
        let cs = change(*id, *stamp, vec![Op::Set { coll: C, rec: rec(), tag: FIRST, value: value.clone() }]);
        match seq {
            Some(s) => r.apply_sequenced(&cs, *s, &kinds, DeletePolicy::DeleteWins),
            None => r.apply_change(&cs, &kinds, DeletePolicy::DeleteWins),
        }
    }
    r
}

/// Three replicas of a `first_wins` history, each holding some of its changes in some order.
fn claim_replicas() -> impl Strategy<Value = (Vec<ChangeSet>, [Vec<usize>; 3])> {
    claims(8)
        .prop_flat_map(|h| {
            let n = h.len();
            let one =
                move || (Just((0..n).collect::<Vec<_>>()).prop_shuffle(), prop::collection::vec(any::<bool>(), n));
            (Just(h), one(), one(), one())
        })
        .prop_map(|(h, a, b, c)| {
            let pick = |(order, mask): (Vec<usize>, Vec<bool>)| order.into_iter().filter(|i| mask[*i]).collect();
            (h, [pick(a), pick(b), pick(c)])
        })
}

proptest! {
    #![proptest_config(config())]

    /// The first non-null claim in the server's order wins, whatever order (and how often) a device applies the
    /// changes in, with their seqs.
    #[test]
    fn first_wins_is_the_lowest_seq_in_any_order((h, order) in delivered_from(claims(10))) {
        let r = sequenced(&h, at(&h, &order));
        prop_assert_eq!(canon(&r.fields.get(&FIRST)), canon(&sequenced(&h, &h).fields.get(&FIRST)));
        let first = h.iter().find_map(|cs| claimed(cs).map(|v| (cs, v)));
        match (r.fields.get(&FIRST), first) {
            (Some(FieldState::Claim { value, seq, change, .. }), Some((cs, v))) => {
                prop_assert_eq!(canon(value), canon(v));
                prop_assert_eq!((*seq, *change), (Some(seq_of(&h, cs)), cs.change_id));
            }
            (None, None) => {}
            other => prop_assert!(false, "{:?}", other),
        }
    }

    /// A device's own pending claims (no seq yet) rank after every sequenced one, and once their changes come
    /// back sequenced the state is the one the log gives.
    #[test]
    fn pending_claims_are_tentative((h, order) in delivered_from(claims(10)), mine in prop::collection::vec(any::<bool>(), 10)) {
        let mut r = Record::new(C, rec());
        for (cs, _) in h.iter().zip(&mine).filter(|(_, m)| **m) {
            r.apply_change(cs, &kinds, DeletePolicy::DeleteWins);
        }
        let mut sequenced_claim = false;
        for cs in at(&h, &order) {
            r.apply_sequenced(cs, seq_of(&h, cs), &kinds, DeletePolicy::DeleteWins);
            sequenced_claim |= claimed(cs).is_some();
            if sequenced_claim {
                let pending = matches!(r.fields.get(&FIRST), Some(FieldState::Claim { seq: None, .. }));
                prop_assert!(!pending, "a pending claim beat a sequenced one");
            }
        }
        prop_assert_eq!(canon(&r.fields.get(&FIRST)), canon(&sequenced(&h, &h).fields.get(&FIRST)));
    }

    /// Joining two replicas' claims is commutative, associative and idempotent, and agrees with delivering both.
    #[test]
    fn claim_joins_are_a_semilattice((h, [x, y, z]) in claim_replicas()) {
        let part = |r: &Record| canon(&r.fields.get(&FIRST));
        let (rx, ry, rz) = (sequenced(&h, at(&h, &x)), sequenced(&h, at(&h, &y)), sequenced(&h, at(&h, &z)));
        prop_assert_eq!(part(&join_claim(&rx, &ry)), part(&sequenced(&h, at(&h, &x).chain(at(&h, &y)))));
        prop_assert_eq!(part(&join_claim(&rx, &ry)), part(&join_claim(&ry, &rx)));
        prop_assert_eq!(part(&join_claim(&join_claim(&rx, &ry), &rz)), part(&join_claim(&rx, &join_claim(&ry, &rz))));
        prop_assert_eq!(part(&join_claim(&rx, &rx)), part(&rx));
    }
}
