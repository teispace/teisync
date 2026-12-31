//! A record's merged state and how ops apply to it (design §4.2). Deletion is its own last-writer-wins register
//! that field ops never touch, unless the collection's policy lets edits restore.

use std::collections::BTreeMap;

use teisync_foundation::{ChangeId, CollectionId, FieldTag, RecordId, Seq, SpaceId, Stamp, Value};

use crate::change::{ChangeSet, Op};
use crate::field::{FieldState, MergeKind, SetElement, Tally, extreme_wins};

/// The most redirects a read follows from one record to the one that stands for it (design §4.3). Each step goes to a
/// smaller id, so a chain always ends; this only bounds the work.
pub const MAX_REDIRECT_HOPS: usize = 16;

/// What happens when an edit and a delete are concurrent.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, serde::Serialize, serde::Deserialize)]
pub enum DeletePolicy {
    /// The record stays deleted (in Trash); the edit is kept underneath.
    #[default]
    DeleteWins,
    /// An edit newer than the delete brings the record back.
    EditRestores,
}

/// An op that can't apply to this record. Every device skips it the same way, so they still converge.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApplyError {
    /// The op is for another record or collection, or isn't a record op.
    #[error("op is not for this record")]
    WrongRecord,
    /// The op doesn't fit the field's merge kind (an `Add` to a text field…).
    #[error("op does not fit field {tag}'s merge kind")]
    KindMismatch {
        /// The field.
        tag: FieldTag,
    },
    /// Not built into this version (collaborative text without the `text` feature).
    #[error("op not supported by this build")]
    Unsupported,
    /// A redirect to an id that isn't smaller than the record's own (design §4.3).
    #[error("a redirect points to a smaller id")]
    RedirectNotSmaller,
}

/// The counter fields one change has already counted on one record while its ops apply one at a time
/// ([`Record::apply_op`]).
///
/// A change counts once per counter field, as the sum of everything it gave the field: a create's value, a second
/// create, `add`s. The first contribution counts the change ([`Tally::add`]); later ones join it ([`Tally::bump`]),
/// so the state is the same whether the change is still recent or already folded (issue #99). If the first finds the
/// change already counted (applied again), the later ones are skipped too.
///
/// Each key of a `map<counter>` field is a counter of its own, counted the same way.
#[derive(Clone, Debug, Default)]
pub struct Counted(BTreeMap<(FieldTag, Option<String>), bool>);

impl Counted {
    /// For a change that `rec` may hold already: it doesn't count again in a counter that knows it, or may have folded
    /// it. That stays so while other changes are applied to `rec` first, which can have the counter forget it.
    #[must_use]
    pub fn maybe_in(rec: &Record, change: ChangeId) -> Self {
        let mut out = BTreeMap::new();
        for (tag, state) in &rec.fields {
            match state {
                FieldState::Counter(t) if t.may_count(change) => {
                    out.insert((*tag, None), false);
                }
                FieldState::MapCounter(m) => {
                    let there = m.iter().filter(|(_, t)| t.may_count(change));
                    out.extend(there.map(|(k, _)| ((*tag, Some(k.clone())), false)));
                }
                _ => {}
            }
        }
        Self(out)
    }

    /// Counts `delta` from `change` in `t` (the counter field `tag`, or its key `key` in a `map<counter>`), the
    /// first contribution of the change or a later one.
    fn count(&mut self, t: &mut Tally, (tag, key): (FieldTag, Option<&str>), change: ChangeId, delta: i64) {
        let at = (tag, key.map(str::to_owned));
        match self.0.get(&at) {
            None => {
                let counted = t.add(change, delta);
                self.0.insert(at, counted);
            }
            Some(true) => t.bump(change, delta),
            Some(false) => {}
        }
    }
}

/// A record's merged state.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct Record {
    /// Its collection.
    pub coll: CollectionId,
    /// Its id.
    pub id: RecordId,
    /// The stamp of its create, once seen (its device is the author).
    pub created: Option<Stamp>,
    /// The newest stamp of any write to it (its device is the last writer).
    pub updated: Stamp,
    /// Whether it's deleted, and the stamp that decided.
    pub deleted: (bool, Stamp),
    /// Where it moved, if a move deleted it.
    pub moved_to: Option<SpaceId>,
    /// Field states by tag, including tags this schema doesn't know (kept and passed through).
    pub fields: BTreeMap<FieldTag, FieldState>,
    /// The record that stands for this one, when a redirect made it a duplicate (design §4.3): a register that keeps
    /// the smallest target any redirect named, so concurrent redirects agree in any order. Always smaller than `id`.
    /// Stored state from before redirects reads `None`.
    #[serde(default, deserialize_with = "trailing_option")]
    pub redirect: Option<RecordId>,
}

/// Reads an optional field added at the end of a stored struct: state encoded before the field existed ends before
/// it (postcard has no field names), and reads `None`.
#[allow(clippy::unnecessary_wraps)] // serde's `deserialize_with` signature
fn trailing_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(d).unwrap_or(None))
}

impl Record {
    /// An empty record that nothing has written yet.
    pub fn new(coll: CollectionId, id: RecordId) -> Self {
        Self {
            coll,
            id,
            created: None,
            updated: Stamp::default(),
            deleted: (false, Stamp::default()),
            moved_to: None,
            fields: BTreeMap::new(),
            redirect: None,
        }
    }

    /// The record without what its fields hold: enough to tell whether it exists, is deleted or redirects, now and
    /// after any ops applied to it. It takes a few bytes a field, however large the record is.
    #[must_use]
    pub fn outline(mut self) -> Self {
        self.fields = self.fields.into_iter().map(|(tag, state)| (tag, state.outline())).collect();
        self
    }

    /// Whether it's deleted.
    pub fn is_deleted(&self) -> bool {
        self.deleted.0
    }

    /// A field's current value.
    pub fn get(&self, tag: FieldTag) -> Option<Value> {
        self.fields.get(&tag).map(FieldState::value)
    }

    /// Whether a field holds a state this build doesn't know ([`FieldState::Unknown`]).
    pub fn holds_unknown(&self) -> bool {
        self.fields.values().any(|s| matches!(s, FieldState::Unknown(_)))
    }

    /// What of `op` this record skips because the field it writes holds a state this build doesn't know (design
    /// §4.3): the op itself, or for a create only the fields in that case. `None` when every write of it applies (or
    /// it writes no field of this record). A build that knows the state applies this part again.
    pub fn blocked(&self, op: &Op) -> Option<Op> {
        if op.collection() != self.coll || op.record() != Some(self.id) {
            return None;
        }
        let unknown = |t: &FieldTag| matches!(self.fields.get(t), Some(FieldState::Unknown(_)));
        match op {
            Op::Create { coll, rec, fields } => {
                let fields: Vec<_> = fields.iter().filter(|(t, _)| unknown(t)).cloned().collect();
                (!fields.is_empty()).then_some(Op::Create { coll: *coll, rec: *rec, fields })
            }
            _ => op.tag().filter(unknown).map(|_| op.clone()),
        }
    }

    /// Applies one op written at `stamp` by change `change`, a change with no other op on this record and no seq
    /// yet (pending). `kind_of` gives each field's merge kind from the schema; a tag it doesn't know is merged
    /// last-writer-wins and kept. A change with several ops here goes through [`Record::apply_change`] or
    /// [`Record::apply_op`], so a counter counts it once.
    pub fn apply(
        &mut self,
        op: &Op,
        stamp: Stamp,
        change: ChangeId,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
    ) -> Result<(), ApplyError> {
        self.apply_op(op, stamp, change, None, kind_of, policy, &mut Counted::default())
    }

    /// Applies every op of `cs` that is for this record, in order, as a change still pending (no seq yet; see
    /// [`Record::apply_sequenced`]). An op that can't apply is skipped, the same way on every device.
    pub fn apply_change(
        &mut self,
        cs: &ChangeSet,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
    ) {
        self.apply_change_at(cs, None, kind_of, policy, Counted::default());
    }

    /// [`Record::apply_change`] for a change the record may hold already: `counted` says in which counters it counts
    /// no more ([`Counted::maybe_in`]).
    pub fn apply_change_again(
        &mut self,
        cs: &ChangeSet,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
        counted: Counted,
    ) {
        self.apply_change_at(cs, None, kind_of, policy, counted);
    }

    /// Applies every op of `cs` that is for this record, in order, as the server sequenced it at `seq`: only
    /// `first_wins` fields read the seq (the lowest wins).
    pub fn apply_sequenced(
        &mut self,
        cs: &ChangeSet,
        seq: Seq,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
    ) {
        self.apply_change_at(cs, Some(seq), kind_of, policy, Counted::default());
    }

    fn apply_change_at(
        &mut self,
        cs: &ChangeSet,
        seq: Option<Seq>,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
        mut counted: Counted,
    ) {
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        let (coll, id) = (self.coll, self.id);
        for op in cs.ops.iter().filter(|o| o.collection() == coll && o.record() == Some(id)) {
            let _ = self.apply_op(op, stamp, cs.change_id, seq, kind_of, policy, &mut counted);
        }
    }

    /// Gives the `first_wins` claims `cs` makes on this record the seq `seq`, and nothing else: a change applied
    /// before and met again at another seq (a server restored from a backup orders what it lost again). Claims
    /// rank by their latest seq that way, as a device that only read the new log ranks them.
    pub fn sequence_claims(&mut self, cs: &ChangeSet, seq: Seq, kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>) {
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        for op in cs.ops.iter().filter(|o| o.collection() == self.coll && o.record() == Some(self.id)) {
            let written: Vec<(FieldTag, &Value)> = match op {
                Op::Create { fields, .. } => fields.iter().map(|(t, v)| (*t, v)).collect(),
                Op::Set { tag, value, .. } => vec![(*tag, value)],
                _ => continue,
            };
            for (tag, value) in written.into_iter().filter(|(t, _)| kind_of(*t) == Some(MergeKind::FirstWins)) {
                let claim = FieldState::claim(self.fields.get_mut(&tag), value.clone(), stamp, Some(seq), cs.change_id);
                if let Some(new) = claim {
                    self.fields.insert(tag, new);
                }
            }
        }
    }

    /// Makes every `first_wins` claim on this record pending again (no seq): the server's order they came from is
    /// gone (it was restored from a backup), and the log read again gives them their seqs anew
    /// ([`Record::sequence_claims`]). Returns whether there was one.
    pub fn unsequence_claims(&mut self) -> bool {
        let mut any = false;
        for state in self.fields.values_mut() {
            if let FieldState::Claim { seq, .. } = state {
                *seq = None;
                any = true;
            }
        }
        any
    }

    /// Applies one op of a change whose ops on this record apply one at a time; `counted` is the same for all of
    /// them, from the first to the last ([`Counted`]). `seq`: where the server put the change in its order, `None`
    /// while it is pending on this device (only `first_wins` fields read it).
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)] // one arm per op
    pub fn apply_op(
        &mut self,
        op: &Op,
        stamp: Stamp,
        change: ChangeId,
        seq: Option<Seq>,
        kind_of: &dyn Fn(FieldTag) -> Option<MergeKind>,
        policy: DeletePolicy,
        counted: &mut Counted,
    ) -> Result<(), ApplyError> {
        if op.collection() != self.coll || op.record() != Some(self.id) {
            return Err(ApplyError::WrongRecord);
        }
        if let Op::Redirect { to, .. } = op
            && *to >= self.id
        {
            return Err(ApplyError::RedirectNotSmaller);
        }
        let kind = |t: FieldTag| kind_of(t).unwrap_or(MergeKind::Lww);
        self.updated = self.updated.max(stamp);
        match op {
            Op::Create { fields, .. } => {
                self.created = Some(self.created.map_or(stamp, |c| c.min(stamp)));
                for (tag, value) in fields {
                    self.write(*tag, kind(*tag), value.clone(), (stamp, seq), change, counted)?;
                }
                self.touch(stamp, policy);
            }
            Op::Append { items, .. } => {
                self.created = Some(self.created.map_or(stamp, |c| c.min(stamp)));
                let items = Value::List(items.clone());
                self.write(FieldTag(0), MergeKind::Immutable, items, (stamp, seq), change, counted)?;
            }
            Op::Set { tag, value, .. } => {
                self.write(*tag, kind(*tag), value.clone(), (stamp, seq), change, counted)?;
                self.touch(stamp, policy);
            }
            Op::Resolve { tag, value, .. } => {
                if kind(*tag) != MergeKind::Review {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                self.write(*tag, MergeKind::Review, value.clone(), (stamp, seq), change, counted)?;
                if let Some(f) = self.fields.get_mut(tag) {
                    f.resolve(stamp);
                }
                self.touch(stamp, policy);
            }
            Op::Add { tag, delta, .. } => {
                if kind(*tag) != MergeKind::Counter {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                match self.fields.entry(*tag).or_insert_with(|| FieldState::Counter(Tally::default())) {
                    FieldState::Counter(t) => counted.count(t, (*tag, None), change, *delta),
                    _ => return Err(ApplyError::KindMismatch { tag: *tag }),
                }
                self.touch(stamp, policy);
            }
            Op::SetAdd { tag, elem, .. } | Op::SetRemove { tag, elem, .. } => {
                if kind(*tag) != MergeKind::Set {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                let FieldState::Set(m) = self.fields.entry(*tag).or_insert_with(|| FieldState::Set(BTreeMap::new()))
                else {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                };
                let entry = m.entry(elem.canonical()).or_insert_with(|| SetElement::new(elem));
                match op {
                    Op::SetAdd { .. } => entry.add(change),
                    Op::SetRemove { observed, .. } => entry.remove(observed),
                    _ => {}
                }
                self.touch(stamp, policy);
            }
            Op::Put { tag, key, .. } | Op::Del { tag, key, .. } => {
                let k = kind(*tag);
                let deletes = matches!(op, Op::Del { .. });
                if !(k == MergeKind::Map || (matches!(k, MergeKind::MapMax | MergeKind::MapMin) && !deletes)) {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                let FieldState::Map(m) = self.fields.entry(*tag).or_insert_with(|| FieldState::Map(BTreeMap::new()))
                else {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                };
                let value = if let Op::Put { value, .. } = op { Some(value.clone()) } else { None };
                map_write(m, k, key, stamp, value);
                self.touch(stamp, policy);
            }
            Op::Reset { tag, generation, value, .. } => {
                let k = kind(*tag);
                if !matches!(k, MergeKind::Max | MergeKind::Min) {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                if let Some(new) =
                    FieldState::rank(self.fields.get_mut(tag), k == MergeKind::Max, *generation, value.clone(), stamp)
                {
                    self.fields.insert(*tag, new);
                }
                self.touch(stamp, policy);
            }
            Op::MapAdd { .. } | Op::MapSetAdd { .. } | Op::MapSetRemove { .. } => {
                self.apply_keyed(op, &kind, change, counted)?;
                self.touch(stamp, policy);
            }
            Op::Text { .. } => return Err(ApplyError::Unsupported),
            Op::Delete { .. } => self.set_deleted(true, stamp, None),
            Op::Restore { .. } => self.set_deleted(false, stamp, None),
            Op::Move { to_space, .. } => self.set_deleted(true, stamp, Some(*to_space)),
            Op::Redirect { to, .. } => self.redirect = Some(self.redirect.map_or(*to, |r| r.min(*to))),
            Op::KvPut { .. } | Op::KvDel { .. } | Op::DeleteSeries { .. } | Op::Unknown { .. } => {
                return Err(ApplyError::WrongRecord);
            }
        }
        Ok(())
    }

    /// Applies an op on one key of a `map<counter>` (`MapAdd`) or a `map<set>` (`MapSetAdd`, `MapSetRemove`): the
    /// key is a counter or a set of its own.
    fn apply_keyed(
        &mut self,
        op: &Op,
        kind: &dyn Fn(FieldTag) -> MergeKind,
        change: ChangeId,
        counted: &mut Counted,
    ) -> Result<(), ApplyError> {
        match op {
            Op::MapAdd { tag, key, delta, .. } => {
                if kind(*tag) != MergeKind::MapCounter {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                let FieldState::MapCounter(m) =
                    self.fields.entry(*tag).or_insert_with(|| FieldState::MapCounter(BTreeMap::new()))
                else {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                };
                counted.count(m.entry(key.clone()).or_default(), (*tag, Some(key)), change, *delta);
            }
            Op::MapSetAdd { tag, key, elem, .. } | Op::MapSetRemove { tag, key, elem, .. } => {
                if kind(*tag) != MergeKind::MapSet {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                }
                let FieldState::MapSet(m) =
                    self.fields.entry(*tag).or_insert_with(|| FieldState::MapSet(BTreeMap::new()))
                else {
                    return Err(ApplyError::KindMismatch { tag: *tag });
                };
                let elems = m.entry(key.clone()).or_default();
                let entry = elems.entry(elem.canonical()).or_insert_with(|| SetElement::new(elem));
                match op {
                    Op::MapSetRemove { observed, .. } => entry.remove(observed),
                    _ => entry.add(change),
                }
            }
            _ => return Err(ApplyError::WrongRecord),
        }
        Ok(())
    }

    fn write(
        &mut self,
        tag: FieldTag,
        kind: MergeKind,
        value: Value,
        (stamp, seq): (Stamp, Option<Seq>),
        change: ChangeId,
        counted: &mut Counted,
    ) -> Result<(), ApplyError> {
        match kind {
            MergeKind::FirstWins => {
                if let Some(new) = FieldState::claim(self.fields.get_mut(&tag), value, stamp, seq, change) {
                    self.fields.insert(tag, new);
                }
            }
            MergeKind::Counter => {
                let delta = match value {
                    Value::I64(d) => d,
                    Value::Null => 0,
                    _ => return Err(ApplyError::KindMismatch { tag }),
                };
                if let FieldState::Counter(t) =
                    self.fields.entry(tag).or_insert_with(|| FieldState::Counter(Tally::default()))
                {
                    counted.count(t, (tag, None), change, delta);
                }
            }
            // Initial values on create: each key counts the change's delta to it once.
            MergeKind::MapCounter => {
                let kv = match value {
                    Value::Map(kv) => kv,
                    Value::Null => return Ok(()),
                    _ => return Err(ApplyError::KindMismatch { tag }),
                };
                let mut deltas = Vec::with_capacity(kv.len());
                for (k, v) in kv {
                    match v {
                        Value::I64(d) => deltas.push((k, d)),
                        Value::Null => deltas.push((k, 0)),
                        _ => return Err(ApplyError::KindMismatch { tag }),
                    }
                }
                if let FieldState::MapCounter(m) =
                    self.fields.entry(tag).or_insert_with(|| FieldState::MapCounter(BTreeMap::new()))
                {
                    for (k, d) in deltas {
                        let t = m.entry(k.clone()).or_default();
                        counted.count(t, (tag, Some(&k)), change, d);
                    }
                }
            }
            // Each key's elements, as if added by this change.
            MergeKind::MapSet => {
                let kv = match value {
                    Value::Map(kv) => kv,
                    Value::Null => return Ok(()),
                    _ => return Err(ApplyError::KindMismatch { tag }),
                };
                if kv.values().any(|v| !matches!(v, Value::List(_) | Value::Null)) {
                    return Err(ApplyError::KindMismatch { tag });
                }
                if let FieldState::MapSet(m) =
                    self.fields.entry(tag).or_insert_with(|| FieldState::MapSet(BTreeMap::new()))
                {
                    for (k, v) in kv {
                        let Value::List(items) = v else { continue };
                        let elems = m.entry(k).or_default();
                        for e in items {
                            elems.entry(e.canonical()).or_insert_with(|| SetElement::new(&e)).add(change);
                        }
                    }
                }
            }
            MergeKind::Set | MergeKind::Map | MergeKind::MapMax | MergeKind::MapMin => {
                // Initial values on create: each element or key is written as if added by this change.
                match (kind, value) {
                    (MergeKind::Set, Value::List(items)) => {
                        let st = self.fields.entry(tag).or_insert_with(|| FieldState::Set(BTreeMap::new()));
                        if let FieldState::Set(m) = st {
                            for e in items {
                                m.entry(e.canonical()).or_insert_with(|| SetElement::new(&e)).add(change);
                            }
                        }
                    }
                    (MergeKind::Map | MergeKind::MapMax | MergeKind::MapMin, Value::Map(kv)) => {
                        let st = self.fields.entry(tag).or_insert_with(|| FieldState::Map(BTreeMap::new()));
                        if let FieldState::Map(m) = st {
                            for (k, v) in kv {
                                map_write(m, kind, &k, stamp, Some(v));
                            }
                        }
                    }
                    (_, Value::Null) => {}
                    _ => return Err(ApplyError::KindMismatch { tag }),
                }
            }
            _ => {
                if let Some(new) = FieldState::set(self.fields.get_mut(&tag), kind, value, stamp) {
                    self.fields.insert(tag, new);
                }
            }
        }
        Ok(())
    }

    fn set_deleted(&mut self, deleted: bool, stamp: Stamp, moved_to: Option<SpaceId>) {
        if stamp > self.deleted.1 {
            self.deleted = (deleted, stamp);
            self.moved_to = if deleted { moved_to } else { None };
        }
    }

    /// Under [`DeletePolicy::EditRestores`], an edit counts as an "alive" write to the deletion register.
    fn touch(&mut self, stamp: Stamp, policy: DeletePolicy) {
        if policy == DeletePolicy::EditRestores {
            self.set_deleted(false, stamp, None);
        }
    }
}

/// Writes one key of a map field. `map`: the newer write wins; an equal stamp is the same change, whose later op
/// wins, so a put then a del of one key in one write removes it (and applying the change again ends the same way).
/// `map<max>` and `map<min>`: the larger (smaller) value wins, as in a `max` (`min`) field.
fn map_write(
    m: &mut BTreeMap<String, (Stamp, Option<Value>)>,
    kind: MergeKind,
    key: &str,
    stamp: Stamp,
    value: Option<Value>,
) {
    let wins = match (kind, m.get(key), &value) {
        (_, None, _) => true,
        (MergeKind::MapMax | MergeKind::MapMin, Some((s, Some(cur))), Some(new)) => {
            extreme_wins(kind == MergeKind::MapMax, new, stamp, cur, *s)
        }
        (_, Some((s, _)), _) => *s <= stamp,
    };
    if wins {
        m.insert(key.to_owned(), (stamp, value));
    }
}

#[cfg(test)]
#[allow(clippy::many_single_char_names, clippy::unnecessary_wraps)]
mod tests {
    use super::*;
    use crate::change::ChangeSet;
    use teisync_foundation::{DeviceId, DeviceSeq, Hlc, Seq};

    const C: CollectionId = CollectionId(1);
    const TITLE: FieldTag = FieldTag(1);
    const ODO: FieldTag = FieldTag(2);
    const LIKES: FieldTag = FieldTag(3);
    const TAGS: FieldTag = FieldTag(4);
    const META: FieldTag = FieldTag(5);

    fn kinds(t: FieldTag) -> Option<MergeKind> {
        Some(match t.0 {
            2 => MergeKind::Max,
            3 => MergeKind::Counter,
            4 => MergeKind::Set,
            5 => MergeKind::Map,
            _ => MergeKind::Lww,
        })
    }

    fn change(dev: u8, ms: u64, ops: Vec<Op>) -> ChangeSet {
        ChangeSet {
            change_id: ChangeId::from_bytes([dev ^ (ms as u8); 16]),
            space_id: SpaceId::nil(),
            device_id: DeviceId::from_bytes([dev; 16]),
            device_seq: DeviceSeq(1),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(ms, 0),
            schema: 1,
            mutation: None,
            ops,
        }
    }

    fn apply_all(rec: RecordId, changes: &[&ChangeSet], policy: DeletePolicy) -> Record {
        let mut r = Record::new(C, rec);
        for c in changes {
            r.apply_change(c, &kinds, policy);
        }
        r
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let x = rest.remove(i);
            for mut p in permutations(&rest) {
                p.insert(0, x.clone());
                out.push(p);
            }
        }
        out
    }

    /// A change that may be in a counter already doesn't count again where the counter forgot its older changes, and
    /// counts where it still knows them all.
    #[test]
    fn a_change_maybe_counted_counts_once() {
        let rec = RecordId::from_bytes([1; 16]);
        let like = |n: u8| {
            let ops = vec![Op::Add { coll: C, rec, tag: LIKES, delta: 1 }];
            ChangeSet { change_id: ChangeId::from_bytes([n; 16]), ..change(1, 5, ops) }
        };
        let again = |r: &Record, cs: &ChangeSet| {
            let (mut r, mut counted) = (r.clone(), Counted::maybe_in(r, cs.change_id));
            let stamp = Stamp::new(cs.hlc, cs.device_id);
            r.apply_op(&cs.ops[0], stamp, cs.change_id, None, &kinds, DeletePolicy::default(), &mut counted).unwrap();
            r.get(LIKES)
        };
        let all: Vec<ChangeSet> = (10..200).map(like).collect();
        let few = apply_all(rec, &all[..30].iter().collect::<Vec<_>>(), DeletePolicy::default());
        assert_eq!(again(&few, &all[0]), Some(Value::I64(30)), "it is among the recent ones");
        assert_eq!(again(&few, &like(1)), Some(Value::I64(31)), "none was forgotten, so it is new");
        let many = apply_all(rec, &all.iter().collect::<Vec<_>>(), DeletePolicy::default());
        assert_eq!(again(&many, &all[0]), Some(Value::I64(190)));
        assert_eq!(again(&many, &like(250)), Some(Value::I64(191)), "later than one it still knows");
        // One it knows, that others laid on top of it first have the counter forget.
        let (mut top, first) = (many.clone(), &all[all.len() - 64]);
        for cs in (200..205).map(like).chain([first.clone()]) {
            top.apply_change_again(&cs, &kinds, DeletePolicy::default(), Counted::maybe_in(&many, cs.change_id));
        }
        assert_eq!(top.get(LIKES), Some(Value::I64(195)));
    }

    #[test]
    fn every_order_converges() {
        let rec = RecordId::new_v7(1);
        let s = |tag, v: Value| Op::Set { coll: C, rec, tag, value: v };
        let create =
            change(1, 10, vec![Op::Create { coll: C, rec, fields: vec![(TITLE, "a".into()), (LIKES, 0i64.into())] }]);
        let a = change(
            1,
            20,
            vec![s(TITLE, "phone".into()), s(ODO, 100i64.into()), Op::Add { coll: C, rec, tag: LIKES, delta: 1 }],
        );
        let b = change(
            2,
            20,
            vec![s(TITLE, "tablet".into()), s(ODO, 90i64.into()), Op::Add { coll: C, rec, tag: LIKES, delta: 2 }],
        );
        let c = change(
            3,
            15,
            vec![
                Op::SetAdd { coll: C, rec, tag: TAGS, elem: "trip".into() },
                Op::Put { coll: C, rec, tag: META, key: "k".into(), value: 1i64.into() },
            ],
        );
        let d = change(2, 30, vec![Op::Delete { coll: C, rec }]);
        let all = [&create, &a, &b, &c, &d];
        let first = apply_all(rec, &all, DeletePolicy::DeleteWins);
        for p in permutations(&all) {
            assert_eq!(apply_all(rec, &p, DeletePolicy::DeleteWins), first);
        }
        assert_eq!(first.get(TITLE), Some("tablet".into())); // same hlc: higher device id wins
        assert_eq!(first.get(ODO), Some(100i64.into()));
        assert_eq!(first.get(LIKES), Some(3i64.into()));
        assert_eq!(first.get(TAGS), Some(Value::List(vec!["trip".into()])));
        assert!(first.is_deleted());
    }

    #[test]
    fn delete_policies() {
        let rec = RecordId::new_v7(1);
        let del = change(1, 10, vec![Op::Delete { coll: C, rec }]);
        let edit = change(2, 20, vec![Op::Set { coll: C, rec, tag: TITLE, value: "x".into() }]);
        for p in permutations(&[&del, &edit]) {
            assert!(apply_all(rec, &p, DeletePolicy::DeleteWins).is_deleted());
            assert!(!apply_all(rec, &p, DeletePolicy::EditRestores).is_deleted());
        }
    }

    #[test]
    fn set_add_beats_concurrent_remove_and_counters_are_idempotent() {
        let rec = RecordId::new_v7(1);
        let add1 = change(1, 10, vec![Op::SetAdd { coll: C, rec, tag: TAGS, elem: "x".into() }]);
        let remove = change(
            2,
            20,
            vec![Op::SetRemove { coll: C, rec, tag: TAGS, elem: "x".into(), observed: vec![add1.change_id] }],
        );
        let add2 = change(3, 15, vec![Op::SetAdd { coll: C, rec, tag: TAGS, elem: "x".into() }]);
        let r = apply_all(rec, &[&add1, &add2, &remove], DeletePolicy::DeleteWins);
        assert_eq!(r.get(TAGS), Some(Value::List(vec!["x".into()])));

        let mut inc = change(
            1,
            10,
            vec![Op::Add { coll: C, rec, tag: LIKES, delta: 1 }, Op::Add { coll: C, rec, tag: LIKES, delta: 4 }],
        );
        inc.squash_adds();
        assert_eq!(inc.ops.len(), 1);
        let twice = apply_all(rec, &[&inc, &inc], DeletePolicy::DeleteWins);
        assert_eq!(twice.get(LIKES), Some(5i64.into()));
    }

    /// Regression (#83): a counter kept every add's delta forever. Now its state stays small, the value is every
    /// delta once, and two replicas that saw the same adds in different orders hold the same state.
    #[test]
    fn a_counter_folds_old_adds_and_converges() {
        use crate::field::COUNTER_RECENT;
        let n = COUNTER_RECENT * 4;
        let ids: Vec<ChangeId> = (0..n as u128).map(|i| ChangeId::from_bytes((i + 1).to_be_bytes())).collect();
        let delta = |i: usize| i as i64 % 7 - 2;
        let mut forward = Tally::default();
        let mut backward = Tally::default();
        let mut shuffled = Tally::default();
        for (i, c) in ids.iter().enumerate() {
            forward.add(*c, delta(i));
        }
        for (i, c) in ids.iter().enumerate().rev() {
            backward.add(*c, delta(i));
        }
        // A stride walk: late arrivals of old changes (an offline device) count too.
        for k in 0..n {
            let i = (k * 37) % n;
            shuffled.add(ids[i], delta(i));
        }
        let want: i64 = (0..n).map(delta).sum();
        for t in [&forward, &backward, &shuffled] {
            assert_eq!(t.value(), want);
            assert_eq!(t.recent.len(), COUNTER_RECENT);
        }
        assert_eq!(forward, backward);
        assert_eq!(forward, shuffled);
        // A recent change applied again counts once.
        let last = *ids.last().unwrap();
        forward.add(last, 1_000);
        assert_eq!(forward.value(), want);

        // A second add in the same transaction (`bump`) ends as if the change had carried the sum, whether the change
        // is still recent or already folded.
        for (bumped, by) in [(last, 5), (ids[0], 9)] {
            let (mut a, mut b) = (Tally::default(), Tally::default());
            for (i, c) in ids.iter().enumerate() {
                a.add(*c, delta(i));
                b.add(*c, delta(i) + if *c == bumped { by } else { 0 });
            }
            a.bump(bumped, by);
            assert_eq!(a, b);
        }
    }

    /// Regression (#99): a change that gives a counter field more than one contribution (a create's value, a
    /// second create, an add) counted the later ones only if the change was already folded when it arrived, so two
    /// replicas that applied the same changes in different orders held different totals. Now every contribution
    /// counts, as one sum for the change, in any order, and applying the change again still counts it once.
    #[test]
    fn a_change_counts_its_counter_contributions_once_as_a_sum() {
        use crate::field::COUNTER_RECENT;
        let rec = RecordId::new_v7(1);
        let create = |stars: i64| Op::Create { coll: C, rec, fields: vec![(LIKES, Value::I64(stars))] };
        // The smallest change id, so it folds as soon as the counter is full.
        let mut multi = change(1, 10, vec![create(1), create(1), Op::Add { coll: C, rec, tag: LIKES, delta: 3 }]);
        multi.change_id = ChangeId::from_bytes([0; 16]);
        let others: Vec<ChangeSet> = (0..COUNTER_RECENT as u8)
            .map(|i| {
                let mut c = change(2, 20 + u64::from(i), vec![Op::Add { coll: C, rec, tag: LIKES, delta: 1 }]);
                c.change_id = ChangeId::from_bytes([i + 1; 16]);
                c
            })
            .collect();
        let want = 1 + 1 + 3 + COUNTER_RECENT as i64;
        let apply = |order: &[&ChangeSet]| {
            let mut r = Record::new(C, rec);
            for c in order {
                r.apply_change(c, &kinds, DeletePolicy::DeleteWins);
            }
            r
        };
        let first: Vec<&ChangeSet> = std::iter::once(&multi).chain(&others).collect();
        let last: Vec<&ChangeSet> = others.iter().chain(std::iter::once(&multi)).collect();
        let (early, late) = (apply(&first), apply(&last));
        assert_eq!(early.get(LIKES), Some(want.into()));
        assert_eq!(late.get(LIKES), Some(want.into()));
        assert_eq!(early, late);

        // Applied again while still recent, it counts once.
        let mut again = Record::new(C, rec);
        again.apply_change(&multi, &kinds, DeletePolicy::DeleteWins);
        again.apply_change(&multi, &kinds, DeletePolicy::DeleteWins);
        assert_eq!(again.get(LIKES), Some(5i64.into()));
        // Op by op with one `Counted` is the same as the whole change.
        let mut steps = Record::new(C, rec);
        let mut counted = Counted::default();
        for op in &multi.ops {
            steps
                .apply_op(
                    op,
                    Stamp::new(multi.hlc, multi.device_id),
                    multi.change_id,
                    None,
                    &kinds,
                    DeletePolicy::DeleteWins,
                    &mut counted,
                )
                .unwrap();
        }
        assert_eq!(steps.get(LIKES), Some(5i64.into()));
    }

    /// Regression: a remove applied before the add it observed (the add waited in quarantine for its key) let the
    /// add bring the element back on this device only.
    #[test]
    fn a_remove_before_its_add_keeps_the_element_removed() {
        let rec = RecordId::new_v7(1);
        let add = change(1, 10, vec![Op::SetAdd { coll: C, rec, tag: TAGS, elem: "x".into() }]);
        let remove = change(
            2,
            20,
            vec![Op::SetRemove { coll: C, rec, tag: TAGS, elem: "x".into(), observed: vec![add.change_id] }],
        );
        for p in permutations(&[&add, &remove, &add]) {
            assert_eq!(apply_all(rec, &p, DeletePolicy::DeleteWins).get(TAGS), Some(Value::List(vec![])));
        }
    }

    /// Regression: one change writing a review field twice kept its first value as the winner but its second as
    /// the conflict when a newer write arrived first.
    #[test]
    fn review_written_twice_in_one_change_converges() {
        let rec = RecordId::new_v7(1);
        let twice = change(
            1,
            10,
            vec![
                Op::Resolve { coll: C, rec, tag: FieldTag(6), value: "a".into() },
                Op::Resolve { coll: C, rec, tag: FieldTag(6), value: "b".into() },
            ],
        );
        let newer = change(2, 20, vec![Op::Set { coll: C, rec, tag: FieldTag(6), value: "c".into() }]);
        let review = |t: FieldTag| if t.0 == 6 { Some(MergeKind::Review) } else { kinds(t) };
        let run = |order: &[&ChangeSet]| {
            let mut r = Record::new(C, rec);
            for c in order {
                for op in &c.ops {
                    let _ = r.apply(op, Stamp::new(c.hlc, c.device_id), c.change_id, &review, DeletePolicy::DeleteWins);
                }
            }
            r
        };
        let first = run(&[&twice, &newer]);
        assert_eq!(run(&[&newer, &twice]), first);
        assert_eq!(run(&[&twice, &newer, &twice]), first);
    }

    /// `map<max>` (read receipts): each key keeps its largest value in any order, and a del doesn't fit it.
    #[test]
    fn a_max_map_keeps_each_keys_largest_value() {
        let rec = RecordId::new_v7(1);
        let seen = FieldTag(7);
        let kinds = |t: FieldTag| if t == seen { Some(MergeKind::MapMax) } else { kinds(t) };
        let put = |dev, ms, key: &str, v: i64| {
            change(dev, ms, vec![Op::Put { coll: C, rec, tag: seen, key: key.into(), value: v.into() }])
        };
        let create = change(
            1,
            5,
            vec![Op::Create {
                coll: C,
                rec,
                fields: vec![(
                    seen,
                    Value::Map(BTreeMap::from([("ana".into(), 4i64.into()), ("bo".into(), 9i64.into())])),
                )],
            }],
        );
        let (a, b, c) = (put(1, 10, "ana", 7), put(2, 20, "ana", 3), put(3, 15, "bo", 2));
        let all = [&create, &a, &b, &c];
        let want = Value::Map(BTreeMap::from([("ana".into(), 7i64.into()), ("bo".into(), 9i64.into())]));
        for p in permutations(&all) {
            let mut r = Record::new(C, rec);
            for cs in &p {
                r.apply_change(cs, &kinds, DeletePolicy::DeleteWins);
            }
            assert_eq!(r.get(seen), Some(want.clone()), "a newer, smaller value never wins");
        }
        let mut r = Record::new(C, rec);
        let del = Op::Del { coll: C, rec, tag: seen, key: "ana".into() };
        assert_eq!(
            r.apply(&del, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
            Err(ApplyError::KindMismatch { tag: seen })
        );
    }

    /// `map<counter>` (votes per option): each key sums its deltas, each change counted once per key, in any order;
    /// a create's value and a later add of the same change make one contribution.
    #[test]
    fn a_counter_map_sums_each_key() {
        let rec = RecordId::new_v7(1);
        let votes = FieldTag(7);
        let kinds = |t: FieldTag| if t == votes { Some(MergeKind::MapCounter) } else { kinds(t) };
        let add = |key: &str, delta| Op::MapAdd { coll: C, rec, tag: votes, key: key.into(), delta };
        let create = change(
            1,
            5,
            vec![
                Op::Create {
                    coll: C,
                    rec,
                    fields: vec![(
                        votes,
                        Value::Map(BTreeMap::from([("yes".into(), 2i64.into()), ("no".into(), Value::Null)])),
                    )],
                },
                add("yes", 1),
            ],
        );
        let (a, b) = (change(2, 10, vec![add("yes", 3), add("no", -1)]), change(3, 7, vec![add("maybe", 4)]));
        let all = [&create, &a, &b, &a];
        let want = Value::Map(BTreeMap::from([
            ("maybe".into(), 4i64.into()),
            ("no".into(), (-1i64).into()),
            ("yes".into(), 6i64.into()),
        ]));
        for p in permutations(&all) {
            let mut r = Record::new(C, rec);
            for cs in &p {
                r.apply_change(cs, &kinds, DeletePolicy::DeleteWins);
            }
            assert_eq!(r.get(votes), Some(want.clone()));
        }
        // A plain counter's add, a set's add and a text value don't fit it.
        let mut r = Record::new(C, rec);
        for op in [
            Op::Add { coll: C, rec, tag: votes, delta: 1 },
            Op::MapSetAdd { coll: C, rec, tag: votes, key: "k".into(), elem: 1i64.into() },
            Op::Create { coll: C, rec, fields: vec![(votes, Value::Map(BTreeMap::from([("k".into(), "x".into())])))] },
        ] {
            assert_eq!(
                r.apply(&op, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
                Err(ApplyError::KindMismatch { tag: votes })
            );
        }
        assert_eq!(r.get(votes), None, "a refused create writes no key");
    }

    /// `map<set>` (reactions): each key is an observed-remove set, so an add wins over a concurrent remove, a removed
    /// add stays removed in any order, and a key whose set is empty doesn't show.
    #[test]
    fn a_set_map_is_a_set_per_key() {
        let rec = RecordId::new_v7(1);
        let reacts = FieldTag(7);
        let kinds = |t: FieldTag| if t == reacts { Some(MergeKind::MapSet) } else { kinds(t) };
        let create = change(
            1,
            5,
            vec![Op::Create {
                coll: C,
                rec,
                fields: vec![(
                    reacts,
                    Value::Map(BTreeMap::from([("👍".into(), Value::List(vec!["ana".into(), "bo".into()]))])),
                )],
            }],
        );
        // Bo takes back the 👍 they saw; concurrently Cy adds one, and Ana adds a ❤️ and takes it back.
        let unthumb = change(
            2,
            10,
            vec![Op::MapSetRemove {
                coll: C,
                rec,
                tag: reacts,
                key: "👍".into(),
                elem: "bo".into(),
                observed: vec![create.change_id],
            }],
        );
        let cy = change(3, 9, vec![Op::MapSetAdd { coll: C, rec, tag: reacts, key: "👍".into(), elem: "cy".into() }]);
        let heart =
            change(4, 8, vec![Op::MapSetAdd { coll: C, rec, tag: reacts, key: "❤️".into(), elem: "ana".into() }]);
        let unheart = change(
            4,
            11,
            vec![Op::MapSetRemove {
                coll: C,
                rec,
                tag: reacts,
                key: "❤️".into(),
                elem: "ana".into(),
                observed: vec![heart.change_id],
            }],
        );
        let all = [&create, &unthumb, &cy, &heart, &unheart];
        // Elements read in the order of their canonical encoding.
        let want = Value::Map(BTreeMap::from([("👍".into(), Value::List(vec!["cy".into(), "ana".into()]))]));
        for p in permutations(&all) {
            let mut r = Record::new(C, rec);
            for cs in &p {
                r.apply_change(cs, &kinds, DeletePolicy::DeleteWins);
            }
            assert_eq!(r.get(reacts), Some(want.clone()), "{p:?}");
        }
        let mut r = Record::new(C, rec);
        let op = Op::SetAdd { coll: C, rec, tag: reacts, elem: "x".into() };
        assert_eq!(
            r.apply(&op, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
            Err(ApplyError::KindMismatch { tag: reacts })
        );
    }

    #[test]
    fn wrong_kind_is_refused() {
        let rec = RecordId::new_v7(1);
        let mut r = Record::new(C, rec);
        let op = Op::Add { coll: C, rec, tag: TITLE, delta: 1 };
        assert_eq!(
            r.apply(&op, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
            Err(ApplyError::KindMismatch { tag: TITLE })
        );
        let other = Op::Delete { coll: C, rec: RecordId::new_v7(2) };
        assert_eq!(
            r.apply(&other, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
            Err(ApplyError::WrongRecord)
        );
    }

    #[test]
    fn a_put_then_del_in_one_write_removes_the_key() {
        let rec = RecordId::new_v7(1);
        let both = change(
            1,
            10,
            vec![
                Op::Put { coll: C, rec, tag: META, key: "k".into(), value: 1i64.into() },
                Op::Del { coll: C, rec, tag: META, key: "k".into() },
                Op::Put { coll: C, rec, tag: META, key: "j".into(), value: 2i64.into() },
            ],
        );
        let once = apply_all(rec, &[&both], DeletePolicy::DeleteWins);
        let twice = apply_all(rec, &[&both, &both], DeletePolicy::DeleteWins);
        assert_eq!(twice.get(META), once.get(META), "applying the change again changes nothing");
        let Some(Value::Map(m)) = once.get(META) else { panic!("{:?}", once.get(META)) };
        assert!(!m.iter().any(|(k, _)| k == "k"), "the later del wins: {m:?}");
        assert!(m.iter().any(|(k, v)| k == "j" && *v == Value::I64(2)));
    }

    #[test]
    fn unknown_ops_and_states_are_skipped_the_same_way_everywhere() {
        let rec = RecordId::new_v7(1);
        let unknown = Op::Unknown { bytes: vec![0x9a, 0x06, 0x00] };
        assert_eq!(unknown.collection(), CollectionId(0));
        assert_eq!((unknown.record(), unknown.tag()), (None, None));
        let mixed = change(1, 10, vec![unknown.clone(), s_op(rec, TITLE, "a".into()), unknown.clone()]);
        let r = apply_all(rec, &[&mixed], DeletePolicy::DeleteWins);
        assert_eq!(r.get(TITLE), Some("a".into()), "the known op applies");
        let mut alone = Record::new(C, rec);
        assert_eq!(
            alone.apply(&unknown, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
            Err(ApplyError::WrongRecord)
        );
        assert_eq!(alone, Record::new(C, rec), "an unknown op changes nothing");

        // A field whose state is from a newer kind keeps it: no write this build knows changes it.
        let state = FieldState::Unknown(vec![0x9a, 0x06, 0x00]);
        for tag in [TITLE, ODO, LIKES, TAGS, META] {
            let mut r = Record::new(C, rec);
            r.fields.insert(tag, state.clone());
            let writes = change(
                2,
                20,
                vec![
                    Op::Create { coll: C, rec, fields: vec![(tag, Value::I64(1))] },
                    s_op(rec, tag, Value::I64(2)),
                    Op::Add { coll: C, rec, tag, delta: 1 },
                    Op::SetAdd { coll: C, rec, tag, elem: "x".into() },
                    Op::Put { coll: C, rec, tag, key: "k".into(), value: 1i64.into() },
                ],
            );
            r.apply_change(&writes, &kinds, DeletePolicy::DeleteWins);
            assert_eq!(r.fields.get(&tag), Some(&state), "tag {tag:?}");
            assert_eq!(r.get(tag), Some(Value::Null));
        }
    }

    #[test]
    fn concurrent_redirects_keep_the_smallest_target_in_any_order() {
        let (a, b, c) = (RecordId::from_bytes([1; 16]), RecordId::from_bytes([2; 16]), RecordId::from_bytes([9; 16]));
        let create = change(1, 10, vec![Op::Create { coll: C, rec: c, fields: vec![(TITLE, "bike".into())] }]);
        let to_b = change(2, 20, vec![Op::Redirect { coll: C, rec: c, to: b }]);
        let to_a = change(3, 15, vec![Op::Redirect { coll: C, rec: c, to: a }]);
        let edit = change(1, 30, vec![s_op(c, TITLE, "late".into())]);
        let all = [&create, &to_b, &to_a, &edit, &to_b];
        let want = apply_all(c, &all, DeletePolicy::DeleteWins);
        assert_eq!(want.redirect, Some(a), "the smallest target, whatever the stamps");
        assert_eq!(want.get(TITLE), Some("late".into()), "a late write lands on the loser, kept");
        for order in permutations(&all) {
            assert_eq!(apply_all(c, &order, DeletePolicy::DeleteWins), want);
        }
    }

    #[test]
    fn a_redirect_only_points_down() {
        let (small, big) = (RecordId::from_bytes([1; 16]), RecordId::from_bytes([2; 16]));
        for to in [big, small] {
            let mut r = Record::new(C, small);
            let up = Op::Redirect { coll: C, rec: small, to };
            assert_eq!(
                r.apply(&up, Stamp::default(), ChangeId::nil(), &kinds, DeletePolicy::DeleteWins),
                Err(ApplyError::RedirectNotSmaller)
            );
            assert_eq!(r, Record::new(C, small), "a refused redirect changes nothing");
        }
    }

    #[test]
    fn state_stored_before_redirects_reads_without_one() {
        // The layout before `redirect` was added, encoded the same way (postcard).
        #[derive(serde::Serialize)]
        struct Before {
            coll: CollectionId,
            id: RecordId,
            created: Option<Stamp>,
            updated: Stamp,
            deleted: (bool, Stamp),
            moved_to: Option<SpaceId>,
            fields: BTreeMap<FieldTag, FieldState>,
        }
        let id = RecordId::from_bytes([7; 16]);
        let mut fields = BTreeMap::new();
        fields.insert(TITLE, FieldState::set(None, MergeKind::Lww, "a".into(), Stamp::default()).unwrap());
        let old = Before {
            coll: C,
            id,
            created: Some(Stamp::default()),
            updated: Stamp::default(),
            deleted: (true, Stamp::default()),
            moved_to: None,
            fields: fields.clone(),
        };
        let r: Record = postcard::from_bytes(&postcard::to_stdvec(&old).unwrap()).unwrap();
        assert_eq!((r.redirect, r.fields, r.deleted.0), (None, fields, true));
        let mut now = Record::new(C, id);
        now.redirect = Some(RecordId::from_bytes([1; 16]));
        let back: Record = postcard::from_bytes(&postcard::to_stdvec(&now).unwrap()).unwrap();
        assert_eq!(back, now, "a redirect is kept");
    }

    #[test]
    fn blocked_names_the_writes_an_unknown_state_skips() {
        let rec = RecordId::new_v7(1);
        let mut r = Record::new(C, rec);
        assert!(!r.holds_unknown());
        r.fields.insert(ODO, FieldState::Unknown(vec![0x9a, 0x06, 0x00]));
        assert!(r.holds_unknown());
        let create = Op::Create { coll: C, rec, fields: vec![(TITLE, "a".into()), (ODO, Value::I64(3))] };
        assert_eq!(r.blocked(&create), Some(Op::Create { coll: C, rec, fields: vec![(ODO, Value::I64(3))] }));
        let set = s_op(rec, ODO, Value::I64(4));
        assert_eq!(r.blocked(&set), Some(set));
        assert_eq!(r.blocked(&s_op(rec, TITLE, "b".into())), None, "another field applies");
        assert_eq!(r.blocked(&s_op(RecordId::new_v7(2), ODO, Value::I64(4))), None, "another record");
        assert_eq!(r.blocked(&Op::Delete { coll: C, rec }), None);
        assert_eq!(r.blocked(&Op::Unknown { bytes: vec![0x9a, 0x06, 0x00] }), None);
    }

    fn s_op(rec: RecordId, tag: FieldTag, value: Value) -> Op {
        Op::Set { coll: C, rec, tag, value }
    }
}
