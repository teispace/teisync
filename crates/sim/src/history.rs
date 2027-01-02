//! An Elle-style history checker (#206): what the devices wrote, checked against what they read and what they end
//! with, by the merge rules (design §4.2) worked out from the history alone.
//!
//! The run records every change set a device commits, as its outbox holds it (ops, stamp, change id), and the
//! server's acknowledgements. From that history this module computes, for every record and kv key, what each merge
//! kind must give once every accepted change is in, with its own small model of the rules rather than
//! `teisync_merge`: the highest stamp for `lww` (the first write when one change writes a field twice), the lowest
//! for `immutable`, the largest value for `max`, the sum of every contribution for `counter`, an observed-remove set
//! from the removes' observed adds, the highest stamp per key for `map` (the last write within a change) and for kv
//! entries (the first), the largest (smallest) integer per key for `map<max>` (`map<min>`), a counter and an
//! observed-remove set per key for `map<counter>` and `map<set>`, the delete register, and who created and last wrote
//! each record. Then:
//!
//! - **no accepted write lost, no phantom value:** the converged state equals that model, field by field, so a write
//!   the server acknowledged that went missing, one counted twice, or a value nobody wrote all show up;
//! - **no torn merge group:** the fields of a merge group end with the values of one change, the newest that wrote
//!   the group (every device writes a group whole);
//! - **no phantom write:** every change in the server's log is one a device committed;
//! - **monotonic reads:** as the run goes, no device ever reads a state older than one it read before (an `lww`
//!   stamp, a `max` value, a delete stamp, a map key's or kv entry's stamp going back; a set forgetting an add it
//!   had seen; a record it held vanishing);
//! - **read your writes:** right after a device commits, its own reads show every write of that change (or a newer
//!   one).

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{ChangeId, CollectionId, FieldTag, RecordId, Seq, SpaceId, Stamp, Value};
use teisync_merge::{ChangeSet, DeletePolicy, FieldState, KvEntry, MergeKind, Op, Record};
use teisync_schema::{Schema, merge_name};

type R<T> = Result<T, String>;

/// One record as the history says it must end.
#[derive(Default, Debug)]
struct Want {
    created: Option<Stamp>,
    updated: Stamp,
    deleted: (bool, Stamp),
    /// `lww`, `ref`, `order` and `immutable`: the winning stamp and value.
    registers: BTreeMap<FieldTag, (Stamp, Value)>,
    /// `max` and `min` over integers: the winning value.
    extremes: BTreeMap<FieldTag, i64>,
    /// Resettable `max` and `min` over integers: the winning generation and value (a set writes at generation 0 or
    /// the one its device showed, a reset at one more).
    ranked: BTreeMap<FieldTag, (u64, i64)>,
    /// `first_wins`: the winning claim, the first non-null write in the server's order, and its seq.
    claims: BTreeMap<FieldTag, (Seq, Value)>,
    /// `counter`: the sum of every change's contributions.
    counters: BTreeMap<FieldTag, i64>,
    /// `set`: per element (canonical bytes), the changes that added it and the adds removes observed.
    sets: BTreeMap<FieldTag, SetWant>,
    /// `map`: per key, the winning stamp and value (`None`: deleted).
    maps: BTreeMap<FieldTag, BTreeMap<String, (Stamp, Option<Value>)>>,
    /// `map<counter>`: per key, the sum of every change's contributions.
    map_counters: BTreeMap<FieldTag, BTreeMap<String, i64>>,
    /// `map<set>`: per key, a set's elements.
    map_sets: BTreeMap<FieldTag, BTreeMap<String, SetWant>>,
    /// The smallest target any redirect of it named (design §4.3).
    redirect: Option<RecordId>,
}

/// A kv key's winning write.
type KvWant = (Stamp, Option<Value>);

/// A set field: per element (canonical bytes), the changes that added it and the adds removes observed.
type SetWant = BTreeMap<Vec<u8>, (BTreeSet<ChangeId>, BTreeSet<ChangeId>)>;

/// A space as the history says it must end: records by collection and id, kv entries by collection and key.
type SpaceWant = (BTreeMap<(CollectionId, RecordId), Want>, BTreeMap<(u32, Vec<u8>), KvWant>);

/// What a device read last, per record and kv key, for monotonic reads.
#[derive(Default)]
struct Seen {
    records: BTreeMap<(SpaceId, CollectionId, RecordId), Record>,
    kv: BTreeMap<(SpaceId, u32, Vec<u8>), Stamp>,
}

/// The run's history: every committed change set, and what each device read.
pub(crate) struct History {
    schema: std::sync::Arc<Schema>,
    /// Every change set a device committed, by change id: the device and the change set.
    changes: BTreeMap<ChangeId, (usize, ChangeSet)>,
    seen: Vec<Seen>,
    /// Reads checked (records and kv entries, each time a device's state was read).
    pub(crate) reads: u64,
    /// Whether the server was restored from a backup: the restored server orders what it lost anew, so a
    /// `first_wins` claim's seq (and its winner) may change once, as devices read the new log.
    restored: bool,
    /// Changes the server refused for good. A device pushes an empty copy of one again after a restore, to take its
    /// turn in its sequence: in the log it is empty.
    refused: BTreeSet<ChangeId>,
}

impl History {
    pub(crate) fn new(schema: std::sync::Arc<Schema>, devices: usize) -> Self {
        Self {
            schema,
            changes: BTreeMap::new(),
            seen: (0..devices).map(|_| Seen::default()).collect(),
            reads: 0,
            restored: false,
            refused: BTreeSet::new(),
        }
    }

    /// The server was restored from a backup: from now on a `first_wins` claim's seq may change (design §6.5).
    pub(crate) fn server_restored(&mut self) {
        self.restored = true;
    }

    /// Device `dev` committed `cs`.
    pub(crate) fn committed(&mut self, dev: usize, cs: ChangeSet) -> R<()> {
        let id = cs.change_id;
        if let Some((other, _)) = self.changes.insert(id, (dev, cs)) {
            return Err(format!("change {id} committed twice (dev{other} and dev{dev})"));
        }
        Ok(())
    }

    /// Whether changes `a` and `b` write the same in the same space, with the same stamp.
    pub(crate) fn same_write(&self, a: ChangeId, b: ChangeId) -> bool {
        let of = |c| self.changes.get(&c).map(|(dev, cs)| (dev, cs.space_id, cs.hlc, &cs.ops));
        of(a).is_some() && of(a) == of(b)
    }

    /// Whether `change` only takes elements out of sets that the changes `added` put there.
    pub(crate) fn only_takes_out(&self, change: ChangeId, added: &[ChangeId]) -> bool {
        self.changes.get(&change).is_some_and(|(_, cs)| {
            cs.ops.iter().all(|op| match op {
                Op::SetRemove { observed, .. } | Op::MapSetRemove { observed, .. } => {
                    !observed.is_empty() && observed.iter().all(|c| added.contains(c))
                }
                _ => false,
            })
        })
    }

    /// The server refused device `dev`'s change `change` for good (a strict ref at no live record): the device undoes
    /// its effects, so what it read of the records the change wrote may go back. Their reads start over.
    pub(crate) fn refused(&mut self, dev: usize, change: ChangeId) {
        self.refused.insert(change);
        let Some((_, cs)) = self.changes.get(&change) else { return };
        let space = cs.space_id;
        let touched: BTreeSet<(CollectionId, RecordId)> =
            cs.ops.iter().filter_map(|op| op.record().map(|r| (op.collection(), r))).collect();
        let keys: BTreeSet<(u32, &[u8])> = cs
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::KvPut { coll, key, .. } | Op::KvDel { coll, key } => Some((coll.0, key.as_slice())),
                _ => None,
            })
            .collect();
        let seen = &mut self.seen[dev];
        seen.records.retain(|(s, c, r), _| *s != space || !touched.contains(&(*c, *r)));
        seen.kv.retain(|(s, c, k), _| *s != space || !keys.contains(&(*c, k.as_slice())));
    }

    fn kind(&self, coll: CollectionId, tag: FieldTag) -> MergeKind {
        self.schema.by_id(coll).and_then(|c| c.merge_kind(tag)).unwrap_or(MergeKind::Lww)
    }

    /// Whether a field is a resettable `max` or `min` (`resettable = true`).
    fn resettable(&self, coll: CollectionId, tag: FieldTag) -> bool {
        self.schema.by_id(coll).and_then(|c| c.field_by_tag(tag)).is_some_and(|f| f.resettable)
    }

    /// A resettable field's write at `generation`: the higher generation wins, then the larger (smaller) value.
    fn rank(&self, w: &mut Want, coll: CollectionId, tag: FieldTag, generation: u64, value: &Value) {
        let Some(v) = int(value) else { return };
        let max = self.kind(coll, tag) == MergeKind::Max;
        let cur = w.ranked.entry(tag).or_insert((generation, v));
        let better = match generation.cmp(&cur.0) {
            std::cmp::Ordering::Equal => (max && v > cur.1) || (!max && v < cur.1),
            o => o.is_gt(),
        };
        if better {
            *cur = (generation, v);
        }
    }

    fn policy(&self, coll: CollectionId) -> DeletePolicy {
        self.schema.by_id(coll).map(|c| c.delete).unwrap_or_default()
    }

    /// A read of device `dev`'s state: each record and kv entry it holds in `space` (the collections it holds in
    /// full). Fails if it is older than what the device read before.
    pub(crate) fn read(
        &mut self,
        dev: usize,
        space: SpaceId,
        records: &[Record],
        kv: &[(u32, Vec<u8>, KvEntry)],
        full: &[CollectionId],
    ) -> R<()> {
        let mut now: BTreeSet<(SpaceId, CollectionId, RecordId)> = BTreeSet::new();
        for rec in records {
            let key = (space, rec.coll, rec.id);
            now.insert(key);
            self.reads += 1;
            if let Some(old) = self.seen[dev].records.get(&key) {
                self.monotonic(old, rec).map_err(|e| format!("dev{dev} read record {} going back: {e}", rec.id))?;
            }
            self.seen[dev].records.insert(key, rec.clone());
        }
        // A record a device held in a collection it holds in full never leaves it (deleting only marks it).
        if let Some((_, c, id)) =
            self.seen[dev].records.keys().find(|k| k.0 == space && full.contains(&k.1) && !now.contains(*k)).copied()
        {
            return Err(format!("dev{dev}: record {id} of collection {} vanished from space {space}", c.0));
        }
        for (coll, key, entry) in kv {
            self.reads += 1;
            let k = (space, *coll, key.clone());
            if let Some(old) = self.seen[dev].kv.get(&k)
                && entry.stamp < *old
            {
                return Err(format!("dev{dev} read kv key {key:?} going back: stamp {:?} after {old:?}", entry.stamp));
            }
            self.seen[dev].kv.insert(k, entry.stamp);
        }
        Ok(())
    }

    /// Whether `new` is at least as recent as `old`, field by field.
    fn monotonic(&self, old: &Record, new: &Record) -> R<()> {
        if new.deleted.1 < old.deleted.1 {
            return Err(format!("the delete register went from {:?} to {:?}", old.deleted, new.deleted));
        }
        if new.updated < old.updated {
            return Err(format!("its last write went from {:?} to {:?}", old.updated, new.updated));
        }
        if let (Some(o), Some(n)) = (old.created, new.created)
            && n > o
        {
            return Err(format!("its create went from {o:?} to {n:?}"));
        }
        if old.created.is_some() && new.created.is_none() {
            return Err("its create was forgotten".to_owned());
        }
        for (tag, o) in &old.fields {
            let Some(n) = new.fields.get(tag) else {
                return Err(format!("field {} was forgotten", tag.0));
            };
            let kind = self.kind(old.coll, *tag);
            match (kind, o, n) {
                (_, o, n) if self.resettable(old.coll, *tag) => ranked_forward(kind == MergeKind::Max, o, n, *tag)?,
                (MergeKind::FirstWins, o, n) if !self.restored => claim_forward(o, n, *tag)?,
                (
                    MergeKind::Immutable,
                    FieldState::Register { stamp: a, .. },
                    FieldState::Register { stamp: b, .. },
                ) if b > a => {
                    return Err(format!("immutable field {} went from stamp {a:?} to {b:?}", tag.0));
                }
                (MergeKind::Max, FieldState::Register { value: a, .. }, FieldState::Register { value: b, .. })
                    if int(b) < int(a) =>
                {
                    return Err(format!("max field {} went from {a:?} to {b:?}", tag.0));
                }
                (MergeKind::Min, FieldState::Register { value: a, .. }, FieldState::Register { value: b, .. })
                    if int(b) > int(a) =>
                {
                    return Err(format!("min field {} went from {a:?} to {b:?}", tag.0));
                }
                (
                    MergeKind::Lww | MergeKind::Ref | MergeKind::Order,
                    FieldState::Register { stamp: a, .. },
                    FieldState::Register { stamp: b, .. },
                ) if b < a => {
                    return Err(format!("field {} went from stamp {a:?} to {b:?}", tag.0));
                }
                (_, FieldState::Set(a), FieldState::Set(b)) => set_forward(a, b, *tag)?,
                (_, FieldState::MapSet(a), FieldState::MapSet(b)) => {
                    let empty = BTreeMap::new();
                    for (key, old_elems) in a {
                        set_forward(old_elems, b.get(key).unwrap_or(&empty), *tag)
                            .map_err(|e| format!("{e} (key {key:?})"))?;
                    }
                }
                (kind @ (MergeKind::MapMax | MergeKind::MapMin), FieldState::Map(a), FieldState::Map(b)) => {
                    // A key's value only moves one way; its stamp may go back (a larger, older write).
                    for (key, (_, va)) in a {
                        let (old, new) =
                            (va.as_ref().and_then(int), b.get(key).and_then(|(_, v)| v.as_ref()).and_then(int));
                        let back = match (old, new) {
                            (Some(was), Some(now)) => {
                                if kind == MergeKind::MapMax {
                                    now < was
                                } else {
                                    now > was
                                }
                            }
                            (Some(_), None) => true,
                            _ => false,
                        };
                        if back {
                            return Err(format!(
                                "{} field {} key {key:?} went from {old:?} to {new:?}",
                                merge_name(kind),
                                tag.0
                            ));
                        }
                    }
                }
                (_, FieldState::Map(a), FieldState::Map(b)) => {
                    for (k, (sa, _)) in a {
                        match b.get(k) {
                            Some((sb, _)) if sb >= sa => {}
                            other => {
                                return Err(format!(
                                    "map field {} key {k:?} went from stamp {sa:?} to {:?}",
                                    tag.0,
                                    other.map(|o| o.0)
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Read your writes: device `dev`'s state right after it committed `change` shows every write of it to the
    /// collections `colls` and to kv entries, or a newer one.
    pub(crate) fn reads_own_write(
        &self,
        dev: usize,
        change: ChangeId,
        colls: &[CollectionId],
        records: &BTreeMap<(CollectionId, RecordId), Record>,
        kv: &BTreeMap<(u32, Vec<u8>), KvEntry>,
    ) -> R<()> {
        let Some((_, cs)) = self.changes.get(&change) else { return Ok(()) };
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        let fail = |what: String| Err(format!("dev{dev} doesn't read its own change {change}: {what}"));
        for op in &cs.ops {
            if let Op::KvPut { coll, key, .. } | Op::KvDel { coll, key } = op {
                match kv.get(&(coll.0, key.clone())) {
                    Some(e) if e.stamp >= stamp => {}
                    other => return fail(format!("kv key {key:?} is at {:?}", other.map(|e| e.stamp))),
                }
                continue;
            }
            let (Some(rec), coll) = (op.record(), op.collection()) else { continue };
            if !colls.contains(&coll) {
                continue;
            }
            let Some(r) = records.get(&(coll, rec)) else {
                return fail(format!("record {rec} isn't there"));
            };
            if r.updated < stamp {
                return fail(format!("record {rec} was last written at {:?}", r.updated));
            }
            match op {
                Op::Delete { .. } | Op::Restore { .. } if r.deleted.1 < stamp => {
                    return fail(format!("record {rec}'s delete register is at {:?}", r.deleted.1));
                }
                Op::Set { tag, value, .. } => match (self.kind(coll, *tag), r.fields.get(tag)) {
                    (
                        MergeKind::Lww | MergeKind::Ref | MergeKind::Order,
                        Some(FieldState::Register { stamp: s, .. }),
                    ) if *s >= stamp => {}
                    (MergeKind::Max, Some(FieldState::Register { value: v, .. })) if int(v) >= int(value) => {}
                    (MergeKind::Min, Some(FieldState::Register { value: v, .. })) if int(v) <= int(value) => {}
                    // A claim shows its own write while pending, or an earlier one in the server's order.
                    (MergeKind::Immutable | MergeKind::Review, Some(_))
                    | (MergeKind::FirstWins, Some(FieldState::Claim { .. })) => {}
                    (MergeKind::FirstWins, None) if value.is_null() => {}
                    (_, other) => return fail(format!("field {} of {rec} is {other:?}", tag.0)),
                },
                _ => {}
            }
        }
        Ok(())
    }

    /// The server's log of `space` holds exactly changes a device committed.
    pub(crate) fn no_phantom_writes(&self, space: SpaceId, logged: &[ChangeId]) -> R<()> {
        for c in logged {
            match self.changes.get(c) {
                Some((_, cs)) if cs.space_id == space => {}
                Some((dev, cs)) => {
                    return Err(format!("change {c} (dev{dev}, space {}) is in the log of space {space}", cs.space_id));
                }
                None => return Err(format!("the log of space {space} holds change {c}, which no device committed")),
            }
        }
        Ok(())
    }

    /// What `space` must hold once `logged` (its accepted changes) are in: records by collection and id, and kv
    /// entries by collection and key.
    fn want(&self, space: SpaceId, logged: &BTreeMap<ChangeId, Seq>) -> SpaceWant {
        let mut records: BTreeMap<(CollectionId, RecordId), Want> = BTreeMap::new();
        let mut kv: BTreeMap<(u32, Vec<u8>), KvWant> = BTreeMap::new();
        for (id, (_, cs)) in &self.changes {
            let Some(&seq) = logged.get(id).filter(|_| cs.space_id == space && !self.refused.contains(id)) else {
                continue;
            };
            let stamp = Stamp::new(cs.hlc, cs.device_id);
            // A counter counts a change once, as the sum of what it gave the field.
            for op in &cs.ops {
                match op {
                    Op::KvPut { coll, key, value, .. } => {
                        kv_merge(&mut kv, (coll.0, key.clone()), stamp, Some(value.clone()));
                    }
                    Op::KvDel { coll, key } => kv_merge(&mut kv, (coll.0, key.clone()), stamp, None),
                    _ => {
                        let (Some(rec), coll) = (op.record(), op.collection()) else { continue };
                        let w = records.entry((coll, rec)).or_default();
                        self.apply(w, coll, op, (stamp, seq), *id);
                    }
                }
            }
        }
        (records, kv)
    }

    fn apply(&self, w: &mut Want, coll: CollectionId, op: &Op, (stamp, seq): (Stamp, Seq), change: ChangeId) {
        // A redirect to an id that isn't smaller is skipped whole.
        if let Op::Redirect { rec, to, .. } = op
            && to >= rec
        {
            return;
        }
        w.updated = w.updated.max(stamp);
        let edit = |w: &mut Want| {
            if self.policy(coll) == DeletePolicy::EditRestores {
                set_deleted(w, false, stamp);
            }
        };
        match op {
            Op::Create { fields, .. } => {
                w.created = Some(w.created.map_or(stamp, |c| c.min(stamp)));
                for (tag, value) in fields {
                    self.write(w, coll, *tag, value, (stamp, seq), change);
                }
                edit(w);
            }
            Op::Set { tag, value, .. } => {
                self.write(w, coll, *tag, value, (stamp, seq), change);
                edit(w);
            }
            Op::Add { tag, delta, .. } => {
                *w.counters.entry(*tag).or_default() += delta;
                edit(w);
            }
            Op::MapAdd { tag, key, delta, .. } => {
                *w.map_counters.entry(*tag).or_default().entry(key.clone()).or_default() += delta;
                edit(w);
            }
            Op::MapSetAdd { tag, key, elem, .. } => {
                let keyed = w.map_sets.entry(*tag).or_default().entry(key.clone()).or_default();
                keyed.entry(elem.canonical()).or_default().0.insert(change);
                edit(w);
            }
            Op::MapSetRemove { tag, key, elem, observed, .. } => {
                let keyed = w.map_sets.entry(*tag).or_default().entry(key.clone()).or_default();
                keyed.entry(elem.canonical()).or_default().1.extend(observed.iter().copied());
                edit(w);
            }
            Op::Reset { tag, generation, value, .. } => {
                self.rank(w, coll, *tag, *generation, value);
                edit(w);
            }
            Op::SetAdd { tag, elem, .. } => {
                let e = w.sets.entry(*tag).or_default().entry(elem.canonical()).or_default();
                e.0.insert(change);
                edit(w);
            }
            Op::SetRemove { tag, elem, observed, .. } => {
                let e = w.sets.entry(*tag).or_default().entry(elem.canonical()).or_default();
                e.1.extend(observed.iter().copied());
                edit(w);
            }
            Op::Put { tag, key, value, .. } => {
                match self.kind(coll, *tag) {
                    k @ (MergeKind::MapMax | MergeKind::MapMin) => {
                        extreme_merge(w.maps.entry(*tag).or_default(), k == MergeKind::MapMax, key, stamp, value);
                    }
                    _ => map_merge(w.maps.entry(*tag).or_default(), key, stamp, Some(value.clone())),
                }
                edit(w);
            }
            Op::Del { tag, key, .. } => {
                map_merge(w.maps.entry(*tag).or_default(), key, stamp, None);
                edit(w);
            }
            Op::Delete { .. } | Op::Move { .. } => set_deleted(w, true, stamp),
            Op::Restore { .. } => set_deleted(w, false, stamp),
            Op::Redirect { to, .. } => w.redirect = Some(w.redirect.map_or(*to, |r| r.min(*to))),
            _ => {}
        }
    }

    fn write(
        &self,
        w: &mut Want,
        coll: CollectionId,
        tag: FieldTag,
        value: &Value,
        (stamp, seq): (Stamp, Seq),
        change: ChangeId,
    ) {
        match self.kind(coll, tag) {
            // The lowest seq wins; within one change the first write stands; a null claims nothing.
            MergeKind::FirstWins if !value.is_null() => match w.claims.get(&tag) {
                Some((s, _)) if *s <= seq => {}
                _ => {
                    w.claims.insert(tag, (seq, value.clone()));
                }
            },
            MergeKind::FirstWins => {}
            MergeKind::Counter => *w.counters.entry(tag).or_default() += int(value).unwrap_or(0),
            MergeKind::MapCounter => {
                if let Value::Map(kv) = value {
                    let m = w.map_counters.entry(tag).or_default();
                    for (k, v) in kv {
                        *m.entry(k.clone()).or_default() += int(v).unwrap_or(0);
                    }
                }
            }
            MergeKind::MapSet => {
                if let Value::Map(kv) = value {
                    let m = w.map_sets.entry(tag).or_default();
                    for (k, v) in kv {
                        let keyed = m.entry(k.clone()).or_default();
                        if let Value::List(items) = v {
                            for e in items {
                                keyed.entry(e.canonical()).or_default().0.insert(change);
                            }
                        }
                    }
                }
            }
            MergeKind::Max | MergeKind::Min if self.resettable(coll, tag) => self.rank(w, coll, tag, 0, value),
            MergeKind::Max | MergeKind::Min => {
                let max = self.kind(coll, tag) == MergeKind::Max;
                if let Some(v) = int(value) {
                    let cur = w.extremes.entry(tag).or_insert(v);
                    *cur = if max { (*cur).max(v) } else { (*cur).min(v) };
                }
            }
            MergeKind::Set => {
                if let Value::List(items) = value {
                    let s = w.sets.entry(tag).or_default();
                    for e in items {
                        s.entry(e.canonical()).or_default().0.insert(change);
                    }
                }
            }
            kind @ (MergeKind::Map | MergeKind::MapMax | MergeKind::MapMin) => {
                if let Value::Map(kv) = value {
                    let m = w.maps.entry(tag).or_default();
                    for (k, v) in kv {
                        if kind == MergeKind::Map {
                            map_merge(m, k, stamp, Some(v.clone()));
                        } else {
                            extreme_merge(m, kind == MergeKind::MapMax, k, stamp, v);
                        }
                    }
                }
            }
            MergeKind::Immutable => match w.registers.get(&tag) {
                Some((s, _)) if *s <= stamp => {}
                _ => {
                    w.registers.insert(tag, (stamp, value.clone()));
                }
            },
            _ => match w.registers.get(&tag) {
                // The first value a change writes stands (equal stamps: the same change).
                Some((s, _)) if *s >= stamp => {}
                _ => {
                    w.registers.insert(tag, (stamp, value.clone()));
                }
            },
        }
    }

    /// Checks the converged records and kv entries of `space` against what the history of its accepted changes
    /// (`logged`) says they must be. `colls` are the collections `records` holds in full.
    pub(crate) fn check_space(
        &self,
        space: SpaceId,
        logged: &BTreeMap<ChangeId, Seq>,
        colls: &[CollectionId],
        records: &BTreeMap<(CollectionId, RecordId), Record>,
        kv: Option<&BTreeMap<(u32, Vec<u8>), KvEntry>>,
    ) -> R<()> {
        let (want, want_kv) = self.want(space, logged);
        for ((coll, id), w) in want.iter().filter(|((c, _), _)| colls.contains(c)) {
            let Some(r) = records.get(&(*coll, *id)) else {
                return Err(format!("space {space}: record {id} was written and accepted but isn't there"));
            };
            self.check_record(w, r).map_err(|e| format!("space {space}: record {id}: {e}"))?;
        }
        if let Some((c, id)) = records.keys().find(|k| colls.contains(&k.0) && !want.contains_key(k)) {
            return Err(format!("space {space}: record {id} of collection {} was never written", c.0));
        }
        let Some(kv) = kv else { return Ok(()) };
        for (key, (stamp, value)) in &want_kv {
            match kv.get(key) {
                Some(e) if e.stamp == *stamp && e.value == *value => {}
                other => {
                    return Err(format!(
                        "space {space}: kv key {:?} is {:?}, but the history says {value:?} at {stamp:?}",
                        key.1,
                        other.map(|e| (&e.value, e.stamp))
                    ));
                }
            }
        }
        if let Some(key) = kv.keys().find(|k| !want_kv.contains_key(*k)) {
            return Err(format!("space {space}: kv key {:?} was never written", key.1));
        }
        Ok(())
    }

    fn check_record(&self, w: &Want, r: &Record) -> R<()> {
        self.group_whole(w, r.coll)?;
        if r.created != w.created {
            return Err(format!("created at {:?}, but its first create was at {:?}", r.created, w.created));
        }
        if r.updated != w.updated {
            return Err(format!("last written at {:?}, but its last write was at {:?}", r.updated, w.updated));
        }
        if r.deleted != w.deleted {
            return Err(format!("deleted is {:?}, but the history says {:?}", r.deleted, w.deleted));
        }
        if r.redirect != w.redirect {
            return Err(format!("redirected to {:?}, but the history says {:?}", r.redirect, w.redirect));
        }
        let mut tags: BTreeSet<FieldTag> = r.fields.keys().copied().collect();
        tags.extend(w.registers.keys().chain(w.extremes.keys()).chain(w.ranked.keys()).chain(w.counters.keys()));
        tags.extend(w.claims.keys());
        tags.extend(w.sets.keys().chain(w.maps.keys()));
        tags.extend(w.map_counters.keys().chain(w.map_sets.keys()));
        for tag in tags {
            let have = r.fields.get(&tag);
            let ok = match self.kind(r.coll, tag) {
                MergeKind::Counter => match have {
                    Some(f @ FieldState::Counter(_)) => {
                        int(&f.value()) == Some(w.counters.get(&tag).copied().unwrap_or(0))
                    }
                    None => w.counters.get(&tag).is_none_or(|v| *v == 0),
                    Some(_) => false,
                },
                MergeKind::Max | MergeKind::Min if self.resettable(r.coll, tag) => match (have, w.ranked.get(&tag)) {
                    (
                        Some(st @ (FieldState::Register { .. } | FieldState::Ranked { .. })),
                        Some((generation, value)),
                    ) => (st.generation(), int(&st.value())) == (*generation, Some(*value)),
                    (None, None) => true,
                    _ => false,
                },
                MergeKind::Max | MergeKind::Min => match (have, w.extremes.get(&tag)) {
                    (Some(FieldState::Register { value, .. }), Some(v)) => int(value) == Some(*v),
                    (None, None) => true,
                    // A non-integer value: not modelled.
                    (Some(FieldState::Register { value, .. }), None) => int(value).is_none(),
                    _ => false,
                },
                MergeKind::Set => match have {
                    Some(FieldState::Set(m)) => set_is(m, w.sets.get(&tag)),
                    None => w.sets.get(&tag).is_none_or(BTreeMap::is_empty),
                    _ => false,
                },
                MergeKind::MapCounter => match (have, w.map_counters.get(&tag)) {
                    (Some(FieldState::MapCounter(m)), want) => {
                        let empty = BTreeMap::new();
                        let want = want.unwrap_or(&empty);
                        m.len() == want.len() && want.iter().all(|(k, v)| m.get(k).is_some_and(|t| t.value() == *v))
                    }
                    (None, want) => want.is_none_or(BTreeMap::is_empty),
                    _ => false,
                },
                MergeKind::MapSet => match (have, w.map_sets.get(&tag)) {
                    (Some(FieldState::MapSet(m)), want) => {
                        let empty = BTreeMap::new();
                        let want = want.unwrap_or(&empty);
                        m.len() == want.len()
                            && want.iter().all(|(k, elems)| m.get(k).is_some_and(|h| set_is(h, Some(elems))))
                    }
                    (None, want) => want.is_none_or(BTreeMap::is_empty),
                    _ => false,
                },
                MergeKind::Map | MergeKind::MapMax | MergeKind::MapMin => match (have, w.maps.get(&tag)) {
                    (Some(FieldState::Map(m)), Some(want)) => m == want,
                    (Some(FieldState::Map(m)), None) => m.is_empty(),
                    (None, want) => want.is_none_or(BTreeMap::is_empty),
                    _ => false,
                },
                MergeKind::Review => true,
                MergeKind::FirstWins => match (have, w.claims.get(&tag)) {
                    (Some(FieldState::Claim { value, seq, .. }), Some((s, v))) => *seq == Some(*s) && value == v,
                    (None, None) => true,
                    _ => false,
                },
                _ => match (have, w.registers.get(&tag)) {
                    (Some(FieldState::Register { value, stamp }), Some((s, v))) => stamp == s && value == v,
                    (None, None) => true,
                    _ => false,
                },
            };
            if !ok {
                return Err(format!(
                    "field {} is {have:?}, but the history says {}",
                    tag.0,
                    self.describe(w, r.coll, tag)
                ));
            }
        }
        Ok(())
    }

    /// Every merge group of the record's collection is one write: its fields' winning writes share one stamp (the
    /// model keeps the first write within a change, so a change that wrote a field twice can't hide a torn group).
    fn group_whole(&self, w: &Want, coll: CollectionId) -> R<()> {
        let Some(c) = self.schema.by_id(coll) else { return Ok(()) };
        for f in c.live_fields() {
            let group = c.merge_group(f.tag);
            let stamps: BTreeSet<Option<Stamp>> = group.iter().map(|t| w.registers.get(t).map(|(s, _)| *s)).collect();
            if stamps.len() > 1 {
                return Err(format!(
                    "merge group of field {} is torn: its fields were last written at {stamps:?}",
                    f.tag.0
                ));
            }
        }
        Ok(())
    }

    fn describe(&self, w: &Want, coll: CollectionId, tag: FieldTag) -> String {
        match self.kind(coll, tag) {
            MergeKind::Counter => format!("a sum of {:?}", w.counters.get(&tag)),
            MergeKind::Max | MergeKind::Min if self.resettable(coll, tag) => {
                format!("(generation, value) {:?}", w.ranked.get(&tag))
            }
            MergeKind::Max | MergeKind::Min => format!("{:?}", w.extremes.get(&tag)),
            MergeKind::Set => format!("{:?}", w.sets.get(&tag)),
            MergeKind::Map | MergeKind::MapMax | MergeKind::MapMin => format!("{:?}", w.maps.get(&tag)),
            MergeKind::FirstWins => format!("the claim (seq, value) {:?}", w.claims.get(&tag)),
            MergeKind::MapCounter => format!("sums per key {:?}", w.map_counters.get(&tag)),
            MergeKind::MapSet => format!("sets per key {:?}", w.map_sets.get(&tag)),
            _ => format!("{:?}", w.registers.get(&tag)),
        }
    }
}

/// A resettable field's (generation, value) only moves forward: to a higher generation, or within one to a larger
/// (smaller, for `min`) value.
fn ranked_forward(max: bool, old: &FieldState, new: &FieldState, tag: FieldTag) -> R<()> {
    let (was, now) = ((old.generation(), int(&old.value())), (new.generation(), int(&new.value())));
    let worse = match (was.1, now.1) {
        (Some(before), Some(after)) => (max && after < before) || (!max && after > before),
        (Some(_), None) => true,
        _ => false,
    };
    if now.0 < was.0 || (now.0 == was.0 && worse) {
        return Err(format!("resettable field {} went from {was:?} to {now:?}", tag.0));
    }
    Ok(())
}

/// A `first_wins` claim's rank only moves forward: from pending to sequenced, or to a lower seq (an earlier claim in
/// the server's order arriving later).
fn claim_forward(old: &FieldState, new: &FieldState, tag: FieldTag) -> R<()> {
    let rank = |f: &FieldState| match f {
        FieldState::Claim { seq, stamp, .. } => Some((seq.is_none(), *seq, *stamp)),
        _ => None,
    };
    match (rank(old), rank(new)) {
        (Some(was), Some(now)) if now > was => {
            Err(format!("first_wins field {} went from {:?} to {:?}", tag.0, was.1, now.1))
        }
        _ => Ok(()),
    }
}

/// A set's elements once seen stay: removes only grow, and an add once seen is either still there or removed since.
fn set_forward(
    a: &BTreeMap<Vec<u8>, teisync_merge::SetElement>,
    b: &BTreeMap<Vec<u8>, teisync_merge::SetElement>,
    tag: FieldTag,
) -> R<()> {
    for (e, old_e) in a {
        let Some(new_e) = b.get(e) else {
            return Err(format!("set field {} forgot an element", tag.0));
        };
        if !old_e.removed.is_subset(&new_e.removed)
            || old_e.adds.iter().any(|c| !new_e.adds.contains(c) && !new_e.removed.contains(c))
        {
            return Err(format!("set field {} forgot an add or a remove it had seen", tag.0));
        }
    }
    Ok(())
}

/// Whether a set's elements are what the history says: each element's adds no remove observed, and its removes.
fn set_is(m: &BTreeMap<Vec<u8>, teisync_merge::SetElement>, want: Option<&SetWant>) -> bool {
    let empty = BTreeMap::new();
    let want = want.unwrap_or(&empty);
    m.len() == want.len()
        && want.iter().all(|(e, (adds, removed))| {
            m.get(e).is_some_and(|el| el.removed == *removed && el.adds == adds.difference(removed).copied().collect())
        })
}

fn int(v: &Value) -> Option<i64> {
    if let Value::I64(i) = v { Some(*i) } else { None }
}

/// The delete register: the highest stamp decides; within one change the first op stands.
fn set_deleted(w: &mut Want, deleted: bool, stamp: Stamp) {
    if stamp > w.deleted.1 {
        w.deleted = (deleted, stamp);
    }
}

/// A map key: the highest stamp wins; within one change the last op does.
fn map_merge(m: &mut BTreeMap<String, (Stamp, Option<Value>)>, key: &str, stamp: Stamp, value: Option<Value>) {
    match m.get(key) {
        Some((s, _)) if *s > stamp => {}
        _ => {
            m.insert(key.to_owned(), (stamp, value));
        }
    }
}

/// A `map<max>` (`map<min>`) key, over integers: the largest (smallest) value wins, an equal one at the higher stamp.
fn extreme_merge(m: &mut BTreeMap<String, (Stamp, Option<Value>)>, max: bool, key: &str, stamp: Stamp, value: &Value) {
    let Some(v) = int(value) else { return };
    let wins = match m.get(key).and_then(|(s, cur)| Some((*s, int(cur.as_ref()?)?))) {
        None => true,
        Some((s, cur)) => (if max { v.cmp(&cur) } else { cur.cmp(&v) }).then(stamp.cmp(&s)).is_gt(),
    };
    if wins {
        m.insert(key.to_owned(), (stamp, Some(value.clone())));
    }
}

/// A kv key: the highest stamp wins; within one change the first op stands.
fn kv_merge(kv: &mut BTreeMap<(u32, Vec<u8>), KvWant>, key: (u32, Vec<u8>), stamp: Stamp, value: Option<Value>) {
    match kv.get(&key) {
        Some((s, _)) if *s >= stamp => {}
        _ => {
            kv.insert(key, (stamp, value));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use teisync_foundation::{DeviceId, DeviceSeq, Hlc, Seq};

    use super::*;

    const NOTE: CollectionId = CollectionId(1);
    const TITLE: FieldTag = FieldTag(1);
    const ODO: FieldTag = FieldTag(2);
    const STARS: FieldTag = FieldTag(3);
    const TAGS: FieldTag = FieldTag(4);

    fn bytes(n: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[15] = n;
        b
    }

    fn space() -> SpaceId {
        SpaceId::from_bytes(bytes(1))
    }

    fn rec() -> RecordId {
        RecordId::from_bytes(bytes(2))
    }

    fn history() -> History {
        History::new(Arc::new(Schema::from_toml(crate::SCHEMA).unwrap()), 2)
    }

    fn change(n: u8, dev: u8, ms: u64, ops: Vec<Op>) -> ChangeSet {
        ChangeSet {
            change_id: ChangeId::from_bytes(bytes(n)),
            space_id: space(),
            device_id: DeviceId::from_bytes(bytes(dev)),
            device_seq: DeviceSeq(u64::from(n)),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(ms, 0),
            schema: 1,
            mutation: None,
            ops,
        }
    }

    /// Two devices: a create, a concurrent title and an add, a tag added then removed, a later odo.
    fn changes() -> Vec<ChangeSet> {
        let (coll, rec) = (NOTE, rec());
        vec![
            change(1, 1, 10, vec![Op::Create { coll, rec, fields: vec![(TITLE, "a".into()), (STARS, 1i64.into())] }]),
            change(
                2,
                2,
                20,
                vec![
                    Op::Set { coll, rec, tag: TITLE, value: "b".into() },
                    Op::Set { coll, rec, tag: TITLE, value: "c".into() },
                    Op::Add { coll, rec, tag: STARS, delta: 4 },
                    Op::SetAdd { coll, rec, tag: TAGS, elem: "x".into() },
                ],
            ),
            change(
                3,
                1,
                15,
                vec![
                    Op::Set { coll, rec, tag: ODO, value: 7i64.into() },
                    Op::SetRemove {
                        coll,
                        rec,
                        tag: TAGS,
                        elem: "x".into(),
                        observed: vec![ChangeId::from_bytes(bytes(2))],
                    },
                ],
            ),
        ]
    }

    /// What `teisync_merge` makes of `changes`: the state a replica that got them all holds.
    fn merged(h: &History, changes: &[ChangeSet]) -> BTreeMap<(CollectionId, RecordId), Record> {
        let mut r = Record::new(NOTE, rec());
        let kinds = |t: FieldTag| h.schema.by_id(NOTE).and_then(|c| c.merge_kind(t));
        for (cs, n) in changes.iter().zip(1..) {
            r.apply_sequenced(cs, Seq(n), &kinds, h.policy(NOTE));
        }
        BTreeMap::from([((NOTE, rec()), r)])
    }

    /// The changes in the server's log: `changes` in order, at seqs 1, 2, 3…
    fn logged(changes: &[ChangeSet]) -> BTreeMap<ChangeId, Seq> {
        changes.iter().zip(1..).map(|(c, n)| (c.change_id, Seq(n))).collect()
    }

    fn committed(changes: &[ChangeSet]) -> History {
        let mut h = history();
        for c in changes {
            h.committed(usize::from(c.device_id.as_bytes()[15] - 1), c.clone()).unwrap();
        }
        h
    }

    /// A resettable `max`: the history says a reset beats the larger value before it; a state that kept the larger
    /// value (a reset lost) is found, and so is a read going back a generation.
    #[test]
    fn a_lost_reset_is_found() {
        const BEST: FieldTag = FieldTag(10);
        let (coll, rec) = (NOTE, rec());
        let all = vec![
            change(1, 1, 10, vec![Op::Create { coll, rec, fields: vec![(BEST, 90i64.into())] }]),
            change(2, 2, 20, vec![Op::Reset { coll, rec, tag: BEST, generation: 1, value: 5i64.into() }]),
            change(3, 1, 30, vec![Op::Reset { coll, rec, tag: BEST, generation: 0, value: 70i64.into() }]),
        ];
        let mut h = committed(&all);
        let good = merged(&h, &all);
        assert_eq!(good[&(NOTE, rec)].get(BEST), Some(Value::I64(5)));
        h.check_space(space(), &logged(&all), &[NOTE], &good, None).unwrap();
        let mut lost = good.clone();
        if let Some(r) = lost.get_mut(&(NOTE, rec)) {
            r.fields.insert(BEST, FieldState::Register { value: 90i64.into(), stamp: Stamp::default() });
        }
        assert!(h.check_space(space(), &logged(&all), &[NOTE], &lost, None).is_err());
        h.read(0, space(), &good.values().cloned().collect::<Vec<_>>(), &[], &[NOTE]).unwrap();
        assert!(h.read(0, space(), &lost.values().cloned().collect::<Vec<_>>(), &[], &[NOTE]).is_err());
    }

    /// A change the server refused counts for nothing, even once its empty copy is in the log (pushed again after a
    /// restore to take its turn); and the device that undid it may read its records going back.
    #[test]
    fn a_refused_change_counts_for_nothing() {
        let all = changes();
        let mut h = committed(&all);
        let undone = merged(&h, &all[..2]);
        h.read(0, space(), &merged(&h, &all).into_values().collect::<Vec<_>>(), &[], &[NOTE]).unwrap();
        assert!(h.check_space(space(), &logged(&all), &[NOTE], &undone, None).is_err());
        h.refused(0, all[2].change_id);
        h.check_space(space(), &logged(&all), &[NOTE], &undone, None).unwrap();
        h.read(0, space(), &undone.into_values().collect::<Vec<_>>(), &[], &[NOTE]).unwrap();
    }

    #[test]
    fn a_converged_state_matches_its_history() {
        let all = changes();
        let h = committed(&all);
        h.check_space(space(), &logged(&all), &[NOTE], &merged(&h, &all), None).unwrap();
        h.no_phantom_writes(space(), &all.iter().map(|c| c.change_id).collect::<Vec<_>>()).unwrap();
    }

    #[test]
    fn a_lost_write_is_found() {
        let all = changes();
        let h = committed(&all);
        // The last change was accepted, but the state never got it.
        let e = h.check_space(space(), &logged(&all), &[NOTE], &merged(&h, &all[..2]), None).unwrap_err();
        assert!(e.contains("record"), "{e}");
    }

    #[test]
    fn a_value_nobody_wrote_is_found() {
        let all = changes();
        let h = committed(&all);
        let mut state = merged(&h, &all);
        if let Some(FieldState::Register { value, .. }) =
            state.get_mut(&(NOTE, rec())).and_then(|r| r.fields.get_mut(&TITLE))
        {
            *value = "z".into();
        }
        let e = h.check_space(space(), &logged(&all), &[NOTE], &state, None).unwrap_err();
        assert!(e.contains("field 1"), "{e}");
    }

    #[test]
    fn a_torn_merge_group_is_found() {
        let (coll, rec) = (NOTE, rec());
        let (lat, lon) = (FieldTag(7), FieldTag(8));
        let both = |n, dev, ms| {
            let set = |tag, v: f64| Op::Set { coll, rec, tag, value: v.into() };
            change(n, dev, ms, vec![set(lat, 1.0), set(lon, 2.0)])
        };
        let whole = vec![both(1, 1, 10), both(2, 2, 20)];
        let h = committed(&whole);
        h.check_space(space(), &logged(&whole), &[NOTE], &merged(&h, &whole), None).unwrap();
        // A device that wrote half the group, after the whole writes: each field merges, but the group is torn.
        let mut torn = whole.clone();
        torn.push(change(3, 1, 30, vec![Op::Set { coll, rec, tag: lat, value: 5.0.into() }]));
        let h = committed(&torn);
        let e = h.check_space(space(), &logged(&torn), &[NOTE], &merged(&h, &torn), None).unwrap_err();
        assert!(e.contains("torn"), "{e}");
    }

    #[test]
    fn a_write_counted_twice_is_found() {
        let all = changes();
        let h = committed(&all);
        let mut state = merged(&h, &all);
        if let Some(FieldState::Counter(t)) = state.get_mut(&(NOTE, rec())).and_then(|r| r.fields.get_mut(&STARS)) {
            t.total += 4;
        }
        let e = h.check_space(space(), &logged(&all), &[NOTE], &state, None).unwrap_err();
        assert!(e.contains("field 3"), "{e}");
    }

    #[test]
    fn a_change_no_device_committed_is_found() {
        let all = changes();
        let h = committed(&all[..2]);
        assert!(h.no_phantom_writes(space(), &[all[2].change_id]).is_err());
    }

    #[test]
    fn reading_older_state_is_found() {
        let all = changes();
        let mut h = committed(&all);
        let newer: Vec<Record> = merged(&h, &all).into_values().collect();
        let older: Vec<Record> = merged(&h, &all[..1]).into_values().collect();
        h.read(0, space(), &older, &[], &[NOTE]).unwrap();
        h.read(0, space(), &newer, &[], &[NOTE]).unwrap();
        assert!(h.read(0, space(), &older, &[], &[NOTE]).is_err());
        // Another device reading the older state first is fine.
        h.read(1, space(), &older, &[], &[NOTE]).unwrap();
        // A record a device held doesn't vanish.
        assert!(h.read(1, space(), &[], &[], &[NOTE]).is_err());
    }

    #[test]
    fn a_device_reads_its_own_writes() {
        let all = changes();
        let h = committed(&all);
        let first = merged(&h, &all[..1]);
        let id = all[1].change_id;
        assert!(h.reads_own_write(1, id, &[NOTE], &first, &BTreeMap::new()).is_err());
        h.reads_own_write(1, id, &[NOTE], &merged(&h, &all[..2]), &BTreeMap::new()).unwrap();
    }

    #[test]
    fn kv_entries_follow_the_highest_stamp() {
        let coll = CollectionId(2);
        let put = |n, dev, ms, v: &str| {
            change(n, dev, ms, vec![Op::KvPut { coll, key: b"k".to_vec(), value: v.into(), expires_at: None }])
        };
        let all = vec![
            put(1, 1, 10, "a"),
            put(2, 2, 30, "b"),
            change(3, 1, 20, vec![Op::KvDel { coll, key: b"k".to_vec() }]),
        ];
        let h = committed(&all);
        let stamp = Stamp::new(Hlc::new(30, 0), DeviceId::from_bytes(bytes(2)));
        let entry = |v: &str| KvEntry { value: Some(v.into()), stamp, expires_at: None };
        let kv = BTreeMap::from([((2, b"k".to_vec()), entry("b"))]);
        h.check_space(space(), &logged(&all), &[NOTE], &BTreeMap::new(), Some(&kv)).unwrap();
        let wrong = BTreeMap::from([((2, b"k".to_vec()), entry("a"))]);
        assert!(h.check_space(space(), &logged(&all), &[NOTE], &BTreeMap::new(), Some(&wrong)).is_err());
    }
}
