//! One field's merge state and the rules that combine writes to it (design §4.2).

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
    /// Set once at create; later sets are ignored.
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
    },
    /// `counter`: each change's delta, so a re-applied change counts once.
    Counter(BTreeMap<ChangeId, i64>),
    /// `set`: each element (keyed by its canonical encoding) with the ids of the changes that added it and
    /// haven't been removed.
    Set(BTreeMap<Vec<u8>, (Value, BTreeSet<ChangeId>)>),
    /// `map`: each key's value (or deletion) and stamp.
    Map(BTreeMap<String, (Stamp, Option<Value>)>),
}

impl FieldState {
    /// The value an app reads.
    pub fn value(&self) -> Value {
        match self {
            Self::Register { value, .. } | Self::Review { value, .. } => value.clone(),
            Self::Counter(d) => Value::I64(d.values().fold(0i64, |a, b| a.saturating_add(*b))),
            Self::Set(m) => {
                Value::List(m.values().filter(|(_, adds)| !adds.is_empty()).map(|(v, _)| v.clone()).collect())
            }
            Self::Map(m) => Value::Map(m.iter().filter_map(|(k, (_, v))| v.clone().map(|v| (k.clone(), v))).collect()),
        }
    }

    /// Merges a `set(value)` write into a register-like field (or starts one).
    pub(crate) fn set(this: Option<&mut Self>, kind: MergeKind, value: Value, stamp: Stamp) -> Option<Self> {
        let Some(cur) = this else {
            return Some(match kind {
                MergeKind::Review => Self::Review { value, stamp, conflicts: BTreeMap::new() },
                _ => Self::Register { value, stamp },
            });
        };
        match (kind, cur) {
            (MergeKind::Immutable, _) => {}
            (MergeKind::Max | MergeKind::Min, Self::Register { value: v, stamp: s }) => {
                // Equal or incomparable values (a null, mixed types) fall back to last writer wins.
                let wins = match value.cmp_for_merge(v) {
                    Some(o) if !o.is_eq() => (kind == MergeKind::Max) == o.is_gt(),
                    _ => stamp > *s,
                };
                if wins {
                    *v = value;
                    *s = stamp;
                }
            }
            (MergeKind::Review, Self::Review { value: v, stamp: s, conflicts }) => {
                if stamp == *s {
                    return None;
                }
                if stamp > *s {
                    let old = std::mem::replace(v, value);
                    conflicts.insert(*s, old);
                    *s = stamp;
                } else {
                    conflicts.insert(stamp, value);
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

    /// Clears a review field's conflicts that a person resolved by writing at `stamp` (after seeing them).
    pub(crate) fn resolve(&mut self, upto: Stamp) {
        if let Self::Review { conflicts, .. } = self {
            conflicts.retain(|s, _| *s > upto);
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
    }
}
