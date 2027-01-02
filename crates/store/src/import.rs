//! Importing a local space into a synced one (design §8b): guest data before sign-in becomes the account's.
//!
//! Each record merges by id and stamp: a record the target lacks is created; one it has takes only the fields this
//! device wrote later than the target's (registers and map keys by stamp; set elements and counters it lacks). The
//! writes go up as ordinary changes named `space.import@1`, at most [`IMPORT_BATCH`] records and 1 MiB each (more only
//! for one record, or when that many point strict refs at each other), and series chunks one per change (they go
//! alone). A record goes after those its strict refs point at. Importing again writes nothing new: the target already
//! has every value, with a newer stamp. Records the target holds under another id with the same values come back as
//! likely duplicates, for the app to merge or keep.

use std::collections::{BTreeMap, HashMap};

use rusqlite::params;
use teisync_foundation::{FieldTag, RecordId, SpaceId, Value};
use teisync_merge::{FieldState, KvEntry, MergeKind, Op, Record};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::codec::{dec, enc};
use crate::local::is_local_space;
use crate::store::load_visible;
use crate::{SeriesRange, Store, StoreError};

/// The mutation an import's changes carry.
pub const IMPORT_MUTATION: &str = "space.import";

/// The most records one import change carries.
pub const IMPORT_BATCH: usize = 100;

/// What [`Store::import_local`] did.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct Imported {
    /// Records created or updated in the target.
    pub records: usize,
    /// kv entries written in the target.
    pub entries: usize,
    /// Series chunks appended in the target.
    pub chunks: usize,
    /// Records of the target that hold the same values as an imported record under another id: likely the same
    /// thing made twice (a guest list and the account's list of the same name).
    pub duplicates: Vec<Duplicate>,
}

/// A likely duplicate found by an import.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Duplicate {
    /// The collection.
    pub collection: String,
    /// The record imported from the local space.
    pub imported: RecordId,
    /// The record the target already had.
    pub existing: RecordId,
}

/// The writes one record needs in the target.
struct RecordWrites {
    ops: Vec<Op>,
}

impl Store {
    /// Imports the local space `from` into the synced space `into`, merging by record id and stamp (see the module
    /// docs), and reports likely duplicates. Idempotent: run it again after a crash or to check, and nothing new is
    /// written. A batch move is this followed by [`Store::delete_local_space`], once the changes have synced: a record
    /// the server refuses (too large for a change, say) is listed in [`Store::couldnt_sync`], and `from` still has it.
    /// Fails with [`StoreError::Invalid`]
    /// unless `from` is a local space and `into` isn't.
    pub fn import_local(&mut self, from: SpaceId, into: SpaceId) -> Result<Imported, StoreError> {
        if !is_local_space(&self.conn, from)? || is_local_space(&self.conn, into)? {
            return Err(StoreError::Invalid("an import goes from a local space to a space that syncs".into()));
        }
        let schema = self.schema.clone();
        let mut out = Imported::default();
        let mut writes: Vec<RecordWrites> = Vec::new();
        for c in schema.collections.values().filter(|c| c.sync) {
            match c.kind {
                CollectionKind::Kv => self.import_kv(c, from, into, &mut out)?,
                CollectionKind::Append if c.parent.is_some() => self.import_series(c, from, into, &mut out)?,
                _ => {
                    let theirs = self.records(c, into)?;
                    let mut by_values: HashMap<Vec<u8>, Vec<RecordId>> = HashMap::new();
                    for r in theirs.values().filter(|r| !r.is_deleted()) {
                        if let Some(k) = values_key(c, r)? {
                            by_values.entry(k).or_default().push(r.id);
                        }
                    }
                    for mine in self.records(c, from)?.values().filter(|r| !r.is_deleted()) {
                        if let Some(k) = values_key(c, mine)? {
                            for &existing in by_values.get(&k).into_iter().flatten().filter(|id| **id != mine.id) {
                                out.duplicates.push(Duplicate {
                                    collection: c.name.clone(),
                                    imported: mine.id,
                                    existing,
                                });
                            }
                        }
                        let ops = merge_ops(c, mine, theirs.get(&mine.id));
                        if !ops.is_empty() {
                            writes.push(RecordWrites { ops });
                        }
                    }
                }
            }
        }
        out.records = writes.len();
        let ops = writes.into_iter().flat_map(|r| r.ops).collect();
        self.write_ops(into, (IMPORT_MUTATION, &Value::Null), ops, IMPORT_BATCH, None)?;
        Ok(out)
    }

    /// The records of a table or plain append collection in a space, by id.
    fn records(&self, c: &Collection, space: SpaceId) -> Result<BTreeMap<RecordId, Record>, StoreError> {
        let mut st =
            self.conn.prepare_cached(&format!("SELECT id FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
        let ids: Vec<Vec<u8>> = st.query_map([space.as_bytes()], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = BTreeMap::new();
        for id in ids.iter().filter_map(|b| RecordId::from_slice(b)) {
            if let Some(r) = load_visible(&self.conn, &self.schema, space, c.id, id)? {
                out.insert(id, r);
            }
        }
        Ok(out)
    }

    /// kv entries this device wrote later than the target's, written as puts and deletes.
    fn import_kv(
        &mut self,
        c: &Collection,
        from: SpaceId,
        into: SpaceId,
        out: &mut Imported,
    ) -> Result<(), StoreError> {
        let entries = |s: &Self, space: SpaceId| -> Result<BTreeMap<Vec<u8>, KvEntry>, StoreError> {
            let mut st = s.conn.prepare_cached("SELECT key, entry FROM _ts_kv WHERE space = ?1 AND coll = ?2")?;
            let rows = st.query_map(params![space.as_bytes(), c.id.0], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.map(|r| {
                let (k, e) = r?;
                Ok((k, dec::<KvEntry>(&e)?))
            })
            .collect()
        };
        let (mine, theirs) = (entries(self, from)?, entries(self, into)?);
        let (now, ttl) = (self.now_ms(), c.kv_ttl_ms());
        // The import is a new write, so an entry keeps the time it lapses at (its collection's TTL counts from its
        // first write). One that has lapsed goes as a delete when the target holds an older entry it hid, and stays
        // out otherwise.
        let ops: Vec<Op> = mine
            .into_iter()
            .filter(|(k, e)| theirs.get(k).is_none_or(|t| e.stamp > t.stamp))
            .filter_map(|(key, e)| {
                let lapses = e.lapses_at(ttl);
                let hides = theirs.contains_key(&key);
                match e.value {
                    Some(_) if lapses.is_some_and(|at| at <= now) => hides.then_some(Op::KvDel { coll: c.id, key }),
                    Some(value) => Some(Op::KvPut { coll: c.id, key, value, expires_at: lapses }),
                    None => hides.then_some(Op::KvDel { coll: c.id, key }),
                }
            })
            .collect();
        out.entries += ops.len();
        // A collection that keeps only its latest entries takes one key per write.
        let per_write = if c.latest() { 1 } else { IMPORT_BATCH };
        for batch in ops.chunks(per_write) {
            self.write_ops(into, (IMPORT_MUTATION, &Value::Null), batch.to_vec(), IMPORT_BATCH, None)?;
        }
        Ok(())
    }

    /// The chunks of each series the target doesn't have yet, appended in order: a series of a guest ride goes
    /// with the ride. Chunks are appended in series order, so the first ones the target has are the ones an earlier
    /// import already took.
    fn import_series(
        &mut self,
        c: &Collection,
        from: SpaceId,
        into: SpaceId,
        out: &mut Imported,
    ) -> Result<(), StoreError> {
        let parents: Vec<RecordId> = {
            let mut st =
                self.conn.prepare_cached("SELECT DISTINCT parent FROM _ts_series WHERE space = ?1 AND coll = ?2")?;
            let rows = st.query_map(params![from.as_bytes(), c.id.0], |r| r.get::<_, Vec<u8>>(0))?;
            rows.filter_map(|r| r.map(|b| RecordId::from_slice(&b)).transpose()).collect::<Result<_, _>>()?
        };
        for parent in parents {
            let all = SeriesRange { from: None, to: None, limit: 0 };
            let have = self.read_series(into, &c.name, parent, all)?.parts.len();
            let parts = self.read_series(from, &c.name, parent, all)?.parts;
            for part in parts.into_iter().skip(have) {
                self.write(into, |w| w.append_series(&c.name, parent, &part.points))?;
                out.chunks += 1;
            }
        }
        Ok(())
    }
}

/// The ops that bring the target's record (if any) up to date with ours: a create (or append) when it has none;
/// otherwise the fields we wrote later than it did. Our redirect (design §4.3) goes too, unless theirs is already as
/// small.
pub(crate) fn merge_ops(c: &Collection, mine: &Record, theirs: Option<&Record>) -> Vec<Op> {
    let (coll, rec) = (c.id, mine.id);
    let redirect = mine
        .redirect
        .filter(|to| c.kind == CollectionKind::Table && theirs.and_then(|t| t.redirect).is_none_or(|have| *to < have))
        .map(|to| Op::Redirect { coll, rec, to });
    let Some(theirs) = theirs else {
        if c.kind == CollectionKind::Append {
            let items = match mine.get(FieldTag(0)) {
                Some(Value::List(items)) => items,
                _ => Vec::new(),
            };
            return vec![Op::Append { coll, rec, items, series: None }];
        }
        // A state this build doesn't know has no op to write it with: it stays behind. A field a reset wrote goes
        // at its generation, after the create.
        let fields = mine
            .fields
            .iter()
            .filter(|(_, s)| !matches!(s, FieldState::Unknown(_) | FieldState::Ranked { .. }))
            .map(|(t, s)| (*t, s.value()));
        let resets = mine.fields.iter().filter_map(|(t, s)| match s {
            FieldState::Ranked { value, generation, .. } => {
                Some(Op::Reset { coll, rec, tag: *t, generation: *generation, value: value.clone() })
            }
            _ => None,
        });
        return std::iter::once(Op::Create { coll, rec, fields: fields.collect() })
            .chain(resets)
            .chain(redirect)
            .collect();
    };
    if theirs.is_deleted() || c.kind != CollectionKind::Table {
        return Vec::new();
    }
    let mut ops = Vec::new();
    for (&tag, state) in &mine.fields {
        let have = theirs.fields.get(&tag);
        match state {
            FieldState::Register { value, stamp } | FieldState::Review { value, stamp, .. } => {
                let newer = match have {
                    Some(FieldState::Register { stamp: t, .. } | FieldState::Review { stamp: t, .. }) => stamp > t,
                    _ => true,
                };
                if newer {
                    ops.push(Op::Set { coll, rec, tag, value: value.clone() });
                }
            }
            // A resettable `max` or `min` a reset wrote: its write at its generation, and the merge decides.
            FieldState::Ranked { value, generation, .. } => {
                let same = matches!(have, Some(FieldState::Ranked { value: v, generation: g, .. })
                    if g == generation && v == value);
                if !same {
                    ops.push(Op::Reset { coll, rec, tag, generation: *generation, value: value.clone() });
                }
            }
            // A `first_wins` claim: claimed again here, in this space's order (it may lose to a claim already there).
            FieldState::Claim { value, .. } => {
                if have.is_none_or(|h| h.value() != *value) {
                    ops.push(Op::Set { coll, rec, tag, value: value.clone() });
                }
            }
            FieldState::Counter(t) if have.is_none() => {
                ops.push(Op::Add { coll, rec, tag, delta: t.value() });
            }
            // A state this build doesn't know has no op to write it with.
            FieldState::Counter(_) | FieldState::Unknown(_) => {}
            FieldState::Set(elems) => {
                let present = |v: &Value| match have {
                    Some(FieldState::Set(t)) => t.values().any(|e| e.present() && e.value == *v),
                    _ => false,
                };
                for e in elems.values().filter(|e| e.present() && !present(&e.value)) {
                    ops.push(Op::SetAdd { coll, rec, tag, elem: e.value.clone() });
                }
            }
            FieldState::MapCounter(_) | FieldState::MapSet(_) => keyed_ops(coll, rec, tag, state, have, &mut ops),
            FieldState::Map(keys) => {
                // `map<max>` and `map<min>` keep each key's extreme, whatever its stamp: a put of every key whose
                // value differs lets the merge decide.
                let extreme = matches!(c.merge_kind(tag), Some(MergeKind::MapMax | MergeKind::MapMin));
                for (key, (stamp, value)) in keys {
                    let newer = match have {
                        Some(FieldState::Map(t)) if extreme => t.get(key).is_none_or(|(_, v)| v != value),
                        Some(FieldState::Map(t)) => t.get(key).is_none_or(|(s, _)| stamp > s),
                        _ => true,
                    };
                    match (newer, value) {
                        (true, Some(v)) => ops.push(Op::Put { coll, rec, tag, key: key.clone(), value: v.clone() }),
                        (true, None) if have.is_some() => ops.push(Op::Del { coll, rec, tag, key: key.clone() }),
                        _ => {}
                    }
                }
            }
        }
    }
    ops.extend(redirect);
    // The target holds edits of a record whose create the server refused: they alone would leave it without an author.
    // It is created now, with the fields they don't have.
    if theirs.created.is_none() {
        let (sets, rest): (Vec<Op>, Vec<Op>) = ops.into_iter().partition(|op| matches!(op, Op::Set { .. }));
        let fields = sets.into_iter().filter_map(|op| match op {
            Op::Set { tag, value, .. } => Some((tag, value)),
            _ => None,
        });
        ops = std::iter::once(Op::Create { coll, rec, fields: fields.collect() }).chain(rest).collect();
    }
    ops
}

/// The ops that bring a `map<counter>` or `map<set>` of theirs (`have`) up to date with ours, key by key: a counter
/// key they don't have yet goes over with its value; a set key's elements they don't hold, each.
fn keyed_ops(
    coll: teisync_foundation::CollectionId,
    rec: RecordId,
    tag: FieldTag,
    state: &FieldState,
    have: Option<&FieldState>,
    ops: &mut Vec<Op>,
) {
    match state {
        FieldState::MapCounter(keys) => {
            for (key, t) in keys {
                if !matches!(have, Some(FieldState::MapCounter(h)) if h.contains_key(key)) {
                    ops.push(Op::MapAdd { coll, rec, tag, key: key.clone(), delta: t.value() });
                }
            }
        }
        FieldState::MapSet(keys) => {
            let present = |key: &str, v: &Value| match have {
                Some(FieldState::MapSet(t)) => {
                    t.get(key).is_some_and(|elems| elems.values().any(|e| e.present() && e.value == *v))
                }
                _ => false,
            };
            for (key, elems) in keys {
                for e in elems.values().filter(|e| e.present() && !present(key, &e.value)) {
                    ops.push(Op::MapSetAdd { coll, rec, tag, key: key.clone(), elem: e.value.clone() });
                }
            }
        }
        _ => {}
    }
}

/// What makes two records look like the same thing: the values of their synced fields. `None` for a record with
/// none set.
fn values_key(c: &Collection, r: &Record) -> Result<Option<Vec<u8>>, StoreError> {
    let values: Vec<(FieldTag, Value)> = c
        .live_fields()
        .into_iter()
        .filter(|f| !f.local)
        .filter_map(|f| r.get(f.tag).filter(|v| *v != Value::Null).map(|v| (f.tag, v)))
        .collect();
    if values.is_empty() { Ok(None) } else { Ok(Some(enc(&(r.coll, values))?)) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use teisync_foundation::{DeviceId, Hlc, RecordId, Stamp};
    use teisync_schema::Schema;

    use super::*;

    /// A `map<max>` key keeps its largest value whatever the stamps, so an import puts every key whose value
    /// differs and lets the merge decide (a `map` key goes over only when it is newer).
    #[test]
    fn an_import_keeps_a_max_maps_larger_older_value() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.c]\nid = 1\nfields = { seen = { tag = 1, type = \"map<i64>\", merge = \"map<max>\" }, \
             notes = { tag = 2, type = \"map<i64>\" } }",
        )
        .unwrap();
        let c = schema.collection("c").unwrap();
        let at = |ms| Stamp::new(Hlc::new(ms, 0), DeviceId::from_bytes([1; 16]));
        let record = |ms, v: i64| {
            let mut r = Record::new(c.id, RecordId::from_bytes([2; 16]));
            r.created = Some(at(1));
            for tag in [FieldTag(1), FieldTag(2)] {
                r.fields
                    .insert(tag, FieldState::Map(BTreeMap::from([("ana".to_owned(), (at(ms), Some(Value::I64(v))))])));
            }
            r
        };
        let (mine, theirs) = (record(5, 9), record(10, 3));
        let ops = merge_ops(c, &mine, Some(&theirs));
        assert!(
            matches!(&ops[..], [Op::Put { tag: FieldTag(1), value: Value::I64(9), .. }]),
            "only the max map's larger, older value goes over: {ops:?}"
        );
    }

    /// A field a reset wrote goes over at its generation, after a create or on its own.
    #[test]
    fn an_import_keeps_a_resets_generation() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.c]\nid = 1\nfields = { best = { tag = 1, type = \"i64\", merge = \"max\", \
             resettable = true } }",
        )
        .unwrap();
        let c = schema.collection("c").unwrap();
        let mut mine = Record::new(c.id, RecordId::from_bytes([2; 16]));
        let ranked = FieldState::Ranked { value: Value::I64(5), stamp: Stamp::default(), generation: 2 };
        mine.fields.insert(FieldTag(1), ranked);
        let reset = |ops: &[Op]| ops.iter().any(|o| matches!(o, Op::Reset { generation: 2, value: Value::I64(5), .. }));
        let created = merge_ops(c, &mine, None);
        assert!(
            matches!(&created[0], Op::Create { fields, .. } if fields.is_empty()) && reset(&created),
            "{created:?}"
        );
        let theirs = Record::new(c.id, mine.id);
        assert!(reset(&merge_ops(c, &mine, Some(&theirs))));
    }
}
