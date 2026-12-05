//! One field's merge state and the rules that combine writes to it (design §4.2).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{ChangeId, Stamp, Value};

/// How concurrent writes to a field combine. Declared per field in the schema; never changed in place.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum MergeKind {
    /// Highest stamp wins.
    #[default]
    Lww,
    /// The larger value wins (odometers, last seen).
    Max,
    /// The smaller value wins.
    Min,
    /// Sum of deltas, each counted once.
    Counter,
    /// Observed-remove set: an add wins over a concurrent remove.
    Set,
    /// Last writer wins per key.
    Map,
    /// Fractional position, last writer wins.
    Order,
    /// A reference to another record, last writer wins; may dangle.
    Ref,
    /// Set once at create: the earliest write (by stamp) wins, so two devices creating the same record (a
    /// derived id) agree.
    Immutable,
    /// Last writer wins, but concurrent values are kept until a person picks one.
    Review,
}

/// A field's merged state: enough to merge any later write without the history.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub enum FieldState {
    /// `lww`, `max`, `min`, `order`, `ref`, `immutable`: one value and the stamp that set it.
    Register {
        /// The current value.
        value: Value,
        /// The stamp of the write that set it.
        stamp: Stamp,
    },
    /// `review`: the winning value, plus concurrent values a person hasn't resolved.
    Review {
        /// The value shown until someone picks.
        value: Value,
        /// Its stamp.
        stamp: Stamp,
        /// Other values written concurrently (not after seeing the winner), by stamp.
        conflicts: BTreeMap<Stamp, Value>,
        /// The newest resolve: values written before it are settled and never come back as conflicts, in
        /// whatever order they arrive.
        resolved: Stamp,
    },
    /// `counter`: each change's delta, so a re-applied change counts once.
    Counter(BTreeMap<ChangeId, i64>),
    /// `set`: each element, keyed by its canonical encoding.
    Set(BTreeMap<Vec<u8>, SetElement>),
    /// `map`: each key's value (or deletion) and stamp.
    Map(BTreeMap<String, (Stamp, Option<Value>)>),
}

/// One element of a `set` field (observed-remove set).
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct SetElement {
    /// The element (floats normalised, so equal elements look the same whichever add arrived first).
    pub value: Value,
    /// The changes that added it and that no remove has observed.
    pub adds: BTreeSet<ChangeId>,
    /// Adds that a remove observed. Kept so an add that arrives after its remove (a change held in quarantine, a
    /// redelivery) stays removed: the set converges in any order.
    pub removed: BTreeSet<ChangeId>,
}

impl SetElement {
    /// A new element with no adds yet.
    pub fn new(value: &Value) -> Self {
        Self { value: normalized(value), adds: BTreeSet::new(), removed: BTreeSet::new() }
    }

    /// Whether the element is in the set.
    pub fn present(&self) -> bool {
        !self.adds.is_empty()
    }

    /// Records an add by `change`, unless a remove already observed it.
    pub fn add(&mut self, change: ChangeId) {
        if !self.removed.contains(&change) {
            self.adds.insert(change);
        }
    }

    /// Removes the adds a remove observed, now or when they arrive.
    pub fn remove(&mut self, observed: &[ChangeId]) {
        for c in observed {
            self.adds.remove(c);
            self.removed.insert(*c);
        }
    }
}

/// Equal floats (`-0.0` and `0.0`, NaNs) in one form, so a set element doesn't depend on which add came first.
fn normalized(v: &Value) -> Value {
    match v {
        Value::F64(f) if f.is_nan() => Value::F64(f64::NAN),
        Value::F64(f) if *f == 0.0 => Value::F64(0.0),
        Value::List(items) => Value::List(items.iter().map(normalized).collect()),
        Value::Map(m) => Value::Map(m.iter().map(|(k, v)| (k.clone(), normalized(v))).collect()),
        v => v.clone(),
    }
}

/// The order `max` and `min` fields merge by: a total order over every value, so the result doesn't depend on
/// arrival order even when a field holds a null or values of different kinds. Values of one kind compare
/// naturally ([`Value::cmp_for_merge`]); different kinds by kind; lists, maps and files by canonical encoding.
fn merge_cmp(a: &Value, b: &Value) -> Ordering {
    fn rank(v: &Value) -> u8 {
        match v {
            Value::Null => 0,
            Value::Bool(_) => 1,
            Value::I64(_) | Value::F64(_) => 2,
            Value::Text(_) => 3,
            Value::Bytes(_) => 4,
            Value::Uuid(_) => 5,
            Value::List(_) => 6,
            Value::Map(_) => 7,
            Value::Blob(_) => 8,
        }
    }
    rank(a).cmp(&rank(b)).then_with(|| a.cmp_for_merge(b).unwrap_or_else(|| a.canonical().cmp(&b.canonical())))
}

/// Whether a write of `new` at `stamp` replaces `cur` at `cur_stamp` in a `max` (or `min`) field. A null never
/// beats a value; equal values go to the newer stamp.
fn extreme_wins(max: bool, new: &Value, stamp: Stamp, cur: &Value, cur_stamp: Stamp) -> bool {
    let by_value = match (new.is_null(), cur.is_null()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) if max => merge_cmp(new, cur),
        (false, false) => merge_cmp(cur, new),
    };
    by_value.then(stamp.cmp(&cur_stamp)).is_gt()
}

impl FieldState {
    /// The value an app reads.
    pub fn value(&self) -> Value {
        match self {
            Self::Register { value, .. } | Self::Review { value, .. } => value.clone(),
            Self::Counter(d) => Value::I64(d.values().fold(0i64, |a, b| a.saturating_add(*b))),
            Self::Set(m) => Value::List(m.values().filter(|e| e.present()).map(|e| e.value.clone()).collect()),
            Self::Map(m) => Value::Map(m.iter().filter_map(|(k, (_, v))| v.clone().map(|v| (k.clone(), v))).collect()),
        }
    }

    /// Merges a `set(value)` write into a register-like field (or starts one).
    pub(crate) fn set(this: Option<&mut Self>, kind: MergeKind, value: Value, stamp: Stamp) -> Option<Self> {
        let Some(cur) = this else {
            return Some(match kind {
                MergeKind::Review => {
                    Self::Review { value, stamp, conflicts: BTreeMap::new(), resolved: Stamp::default() }
                }
                _ => Self::Register { value, stamp },
            });
        };
        match (kind, cur) {
            (MergeKind::Immutable, Self::Register { value: v, stamp: s }) => {
                if stamp < *s {
                    *v = value;
                    *s = stamp;
                }
            }
            (MergeKind::Max | MergeKind::Min, Self::Register { value: v, stamp: s }) => {
                if extreme_wins(kind == MergeKind::Max, &value, stamp, v, *s) {
                    *v = value;
                    *s = stamp;
                }
            }
            (MergeKind::Review, Self::Review { value: v, stamp: s, conflicts, resolved }) => {
                if stamp == *s {
                    return None;
                }
                let (loser, at) = if stamp > *s {
                    let old = std::mem::replace(v, value);
                    (old, std::mem::replace(s, stamp))
                } else {
                    (value, stamp)
                };
                // One change writing a field twice: its first value stands, as in a register.
                if at >= *resolved {
                    conflicts.entry(at).or_insert(loser);
                }
            }
            (_, Self::Register { value: v, stamp: s }) if stamp > *s => {
                *v = value;
                *s = stamp;
            }
            _ => {}
        }
        None
    }

    /// Settles a review field's values written before `upto`, the stamp of a person's pick (they had seen
    /// them). A value written at or after it stays a conflict, as one the person hadn't seen.
    pub(crate) fn resolve(&mut self, upto: Stamp) {
        if let Self::Review { conflicts, resolved, .. } = self {
            *resolved = (*resolved).max(upto);
            let floor = *resolved;
            conflicts.retain(|s, _| *s >= floor);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teisync_foundation::{DeviceId, Hlc};

    fn st(ms: u64) -> Stamp {
        Stamp::new(Hlc::new(ms, 0), DeviceId::from_bytes([1; 16]))
    }

    #[test]
    fn lww_max_immutable() {
        let mut f = FieldState::set(None, MergeKind::Lww, Value::I64(1), st(5)).unwrap();
        FieldState::set(Some(&mut f), MergeKind::Lww, Value::I64(2), st(4));
        assert_eq!(f.value(), Value::I64(1));
        let mut m = FieldState::set(None, MergeKind::Max, Value::I64(10), st(1)).unwrap();
        FieldState::set(Some(&mut m), MergeKind::Max, Value::I64(7), st(9));
        assert_eq!(m.value(), Value::I64(10));
        let mut i = FieldState::set(None, MergeKind::Immutable, Value::I64(1), st(1)).unwrap();
        FieldState::set(Some(&mut i), MergeKind::Immutable, Value::I64(2), st(9));
        assert_eq!(i.value(), Value::I64(1));
        // The earliest write wins whichever arrives first (two devices creating one derived-id record).
        let mut late_first = FieldState::set(None, MergeKind::Immutable, Value::I64(2), st(9)).unwrap();
        FieldState::set(Some(&mut late_first), MergeKind::Immutable, Value::I64(1), st(1));
        assert_eq!(late_first.value(), Value::I64(1));
    }

    #[test]
    fn max_and_min_converge_with_nulls_and_mixed_kinds() {
        // Before: 1@9, null@5, 2@1 gave 2 in this order and 1 in the reverse (nulls fell back to the stamp).
        let writes = [(Value::I64(1), st(9)), (Value::Null, st(5)), (Value::I64(2), st(1)), ("a".into(), st(3))];
        for kind in [MergeKind::Max, MergeKind::Min] {
            let fold = |order: &mut dyn Iterator<Item = &(Value, Stamp)>| {
                let mut f: Option<FieldState> = None;
                for (v, s) in order {
                    if let Some(n) = FieldState::set(f.as_mut(), kind, v.clone(), *s) {
                        f = Some(n);
                    }
                }
                f.map(|f| f.value())
            };
            let forward = fold(&mut writes.iter());
            assert_eq!(forward, fold(&mut writes.iter().rev()));
            // Text ranks above numbers; a null never wins.
            assert_eq!(forward, Some(if kind == MergeKind::Max { "a".into() } else { Value::I64(1) }));
        }
    }

    #[test]
    fn review_keeps_losers_until_resolved() {
        let mut r = FieldState::set(None, MergeKind::Review, "a".into(), st(1)).unwrap();
        FieldState::set(Some(&mut r), MergeKind::Review, "b".into(), st(2));
        assert_eq!(r.value(), Value::from("b"));
        let FieldState::Review { conflicts, .. } = &r else { panic!() };
        assert_eq!(conflicts.len(), 1);
        r.resolve(st(2));
        let FieldState::Review { conflicts, .. } = &r else { panic!() };
        assert!(conflicts.is_empty());
        // A value written before the pick but arriving after it stays settled.
        FieldState::set(Some(&mut r), MergeKind::Review, "late".into(), st(1));
        let FieldState::Review { conflicts, .. } = &r else { panic!() };
        assert!(conflicts.is_empty());
    }
}
