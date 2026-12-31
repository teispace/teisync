//! The write API inside one local transaction. Each call checks names against the schema, applies the op to the
//! visible state at once (so later calls in the same transaction see it), and records it for the change set.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use teisync_foundation::{ChangeId, CollectionId, FieldTag, Points, RecordId, SeriesKey, SpaceId, Stamp, Value};
use teisync_merge::{FieldState, MergeKind, MutationCall, Op, Record, SeriesChunk};
use teisync_schema::{Collection, CollectionKind, Field, Schema, merge_name};

use crate::store::{CountedIn, apply_visible, load_visible};
use crate::{ChangeTags, StoreError};

/// What completes the merge groups (design §4.2) that ops write part of on one record.
struct GroupRest {
    coll: CollectionId,
    rec: RecordId,
    /// The op that creates the record, when one does: the fields go in it.
    create: Option<usize>,
    fields: Vec<(FieldTag, Value)>,
}

/// The rest of every merge group `ops` write part of, with the values this device shows in `space` (null for one never
/// written), whether `ops` are applied yet or not. Fails for a record that `ops` don't create and the device doesn't
/// hold, or didn't before them (`held`).
fn group_rests(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    ops: &[Op],
    held: impl Fn((CollectionId, RecordId)) -> bool,
) -> Result<Vec<GroupRest>, StoreError> {
    let mut written: BTreeMap<(CollectionId, RecordId), (Option<usize>, BTreeSet<FieldTag>)> = BTreeMap::new();
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Set { coll, rec, tag, .. } => {
                written.entry((*coll, *rec)).or_default().1.insert(*tag);
            }
            Op::Create { coll, rec, fields } => {
                let (create, tags) = written.entry((*coll, *rec)).or_default();
                create.get_or_insert(i);
                tags.extend(fields.iter().map(|(t, _)| *t));
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for ((coll, rec), (create, tags)) in written {
        let Some(c) = schema.by_id(coll) else { continue };
        let rest = c.merge_group_rest(&tags);
        if rest.is_empty() {
            continue;
        }
        let shown = match load_visible(conn, schema, space, coll, rec)? {
            None if create.is_some() && !crate::recent::is_evicted(conn, space, coll, rec)? => {
                Some(Record::new(coll, rec))
            }
            shown => shown.filter(|_| create.is_some() || held((coll, rec))),
        };
        let Some(shown) = shown else {
            let names: Vec<&str> = rest.iter().filter_map(|t| c.field_by_tag(*t)).map(|f| f.name.as_str()).collect();
            return Err(StoreError::Invalid(format!(
                "record {rec} of `{}` isn't on this device: write the rest of its merge group too ({})",
                c.name,
                names.join(", ")
            )));
        };
        let fields = rest.into_iter().map(|t| (t, shown.get(t).unwrap_or(Value::Null))).collect();
        out.push(GroupRest { coll, rec, create, fields });
    }
    Ok(out)
}

/// Adds to `ops`, not written yet, what a [`Writer`] would add to complete their merge groups: they then say all that
/// the write carries.
pub(crate) fn complete_groups(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    ops: &mut Vec<Op>,
) -> Result<(), StoreError> {
    for GroupRest { coll, rec, create, fields } in group_rests(conn, schema, space, ops, |_| true)? {
        if let Some(Op::Create { fields: created, .. }) = create.and_then(|i| ops.get_mut(i)) {
            created.extend(fields);
        } else {
            ops.extend(fields.into_iter().map(|(tag, value)| Op::Set { coll, rec, tag, value }));
        }
    }
    Ok(())
}

/// Writes in one transaction of one space. Made by [`crate::Store::write`].
pub struct Writer<'a> {
    conn: &'a Connection,
    schema: &'a Schema,
    space: SpaceId,
    stamp: Stamp,
    change: ChangeId,
    ops: Vec<Op>,
    mutation: Option<MutationCall>,
    tags: ChangeTags,
    counted: CountedIn,
    /// The wall clock when the write started (ms): Trash expiry is counted by it, as `Store::trash` counts.
    now_ms: u64,
    before: crate::history::Before,
    /// Records this transaction wrote merge group fields of, and whether the device held them before it.
    held: BTreeMap<(CollectionId, RecordId), bool>,
    /// Signs creates in `signed` collections (design §7.8).
    signer: Option<&'a dyn crate::RecordSigner>,
}

impl std::fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer").field("space", &self.space).field("ops", &self.ops.len()).finish_non_exhaustive()
    }
}

impl<'a> Writer<'a> {
    pub(crate) fn new(
        conn: &'a Connection,
        schema: &'a Schema,
        space: SpaceId,
        stamp: Stamp,
        change: ChangeId,
        now_ms: u64,
        signer: Option<&'a dyn crate::RecordSigner>,
    ) -> Self {
        Self {
            conn,
            schema,
            space,
            stamp,
            change,
            ops: Vec::new(),
            mutation: None,
            tags: ChangeTags::default(),
            counted: CountedIn::new(),
            now_ms,
            before: crate::history::Before::default(),
            held: BTreeMap::new(),
            signer,
        }
    }

    /// Notes that this write undoes `change` (record history, #172).
    pub(crate) fn undoes(&self, change: ChangeId) -> Result<(), StoreError> {
        crate::sql::Cached::exec(
            self.conn,
            "INSERT OR REPLACE INTO _ts_undone (change_id, undo) VALUES (?1, ?2)",
            [change.as_bytes(), self.change.as_bytes()],
        )?;
        Ok(())
    }

    pub(crate) fn finish(
        mut self,
    ) -> Result<(Vec<Op>, Option<MutationCall>, ChangeTags, crate::history::Before), StoreError> {
        self.complete_merge_groups()?;
        Ok((self.ops, self.mutation, self.tags, self.before))
    }

    /// Writes the rest of every merge group this transaction wrote part of ([`group_rests`]), so the whole group carries
    /// this change's stamp: concurrent writes to a group never mix halves of two writes. A record created in this
    /// transaction gets them in its create. Fails when the device didn't hold the record before this transaction: the
    /// app writes the whole group then.
    fn complete_merge_groups(&mut self) -> Result<(), StoreError> {
        let held = |key| self.held.get(&key) == Some(&true);
        for GroupRest { coll, rec, create, fields } in group_rests(self.conn, self.schema, self.space, &self.ops, held)?
        {
            if let Some(i) = create {
                // Part of the create, so the change stays a create for permits and rules.
                self.apply(&Op::Create { coll, rec, fields: fields.clone() })?;
                if let Some(Op::Create { fields: created, .. }) = self.ops.get_mut(i) {
                    created.extend(fields);
                }
            } else {
                for (tag, value) in fields {
                    self.push(Op::Set { coll, rec, tag, value })?;
                }
            }
        }
        Ok(())
    }

    /// The space written to.
    pub fn space(&self) -> SpaceId {
        self.space
    }

    fn coll(&self, name: &str, kind: CollectionKind) -> Result<&'a Collection, StoreError> {
        let c = self
            .schema
            .collection(name)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: name.into() })?;
        if c.kind != kind {
            return Err(StoreError::Invalid(format!("collection `{name}` is not a {kind:?} collection")));
        }
        Ok(c)
    }

    /// A field's tag for an op only some merge kinds take (`add` a counter, `set_add` a set…): any other field is
    /// refused here, as every device's merge would drop the op.
    fn tag_of(c: &Collection, field: &str, op: &str, kinds: &[MergeKind]) -> Result<FieldTag, StoreError> {
        let tag = Self::tag(c, field)?;
        match c.merge_kind(tag) {
            Some(k) if kinds.contains(&k) => Ok(tag),
            k => Err(StoreError::Invalid(format!(
                "`{op}` doesn't apply to field `{}.{field}`, which merges as {}",
                c.name,
                k.map_or("nothing", merge_name)
            ))),
        }
    }

    fn tag(c: &Collection, field: &str) -> Result<FieldTag, StoreError> {
        let f = c
            .field_named(field)
            .ok_or_else(|| StoreError::Unknown { what: "field", name: format!("{}.{field}", c.name) })?;
        if f.retired {
            return Err(StoreError::Invalid(format!("field `{}.{field}` is retired", c.name)));
        }
        Ok(f.tag)
    }

    fn push(&mut self, op: Op) -> Result<(), StoreError> {
        // Whether the device held a record before this transaction wrote part of a merge group on it, for
        // `complete_merge_groups`.
        if let (Op::Set { coll, rec, tag, .. }, Some(c)) = (&op, self.schema.by_id(op.collection()))
            && !self.held.contains_key(&(*coll, *rec))
            && !c.merge_group(*tag).is_empty()
        {
            let held = load_visible(self.conn, self.schema, self.space, *coll, *rec)?.is_some();
            self.held.insert((*coll, *rec), held);
        }
        self.apply(&op)?;
        self.ops.push(op);
        Ok(())
    }

    /// Applies an op to the visible state, without recording it.
    fn apply(&mut self, op: &Op) -> Result<(), StoreError> {
        // A record this device let go of for its age: the op goes to the outbox, and shows once the record is back.
        if crate::recent::skip(
            self.conn,
            self.schema,
            self.space,
            op,
            (teisync_foundation::Seq(0), self.stamp),
            &mut self.tags,
        )? {
            return Ok(());
        }
        // A counter counts each change once, as the sum of what the change gave the field (a create's value, adds):
        // `counted` carries that across this transaction's ops, as every other device applies them. Adds to one
        // field are summed into one when the change set is made. Records whose collection keeps history are noted
        // as they were first.
        self.before.note(self.conn, self.schema, self.space, op)?;
        apply_visible(
            self.conn,
            self.schema,
            self.space,
            op,
            (None, self.stamp),
            self.change,
            &mut self.tags,
            &mut self.counted,
        )
    }

    /// Applies and records an op made elsewhere in the store (an import).
    pub(crate) fn push_op(&mut self, op: Op) -> Result<(), StoreError> {
        self.push(op)
    }

    fn table(&self, coll: &str) -> Result<(&'a Collection, CollectionId), StoreError> {
        let c = self.coll(coll, CollectionKind::Table)?;
        Ok((c, c.id))
    }

    /// Creates a record with a new time-ordered id.
    pub fn create<'f>(
        &mut self,
        coll: &str,
        fields: impl IntoIterator<Item = (&'f str, Value)>,
    ) -> Result<RecordId, StoreError> {
        let id = RecordId::new_v7(self.stamp.hlc.ms());
        self.create_with_id(coll, id, fields)?;
        Ok(id)
    }

    /// Creates a record with a given id (imported data, or [`RecordId::derived`] for rows that must exist once).
    pub fn create_with_id<'f>(
        &mut self,
        coll: &str,
        id: RecordId,
        fields: impl IntoIterator<Item = (&'f str, Value)>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let mut fields =
            fields.into_iter().map(|(n, v)| Ok((Self::written(c, n)?, v))).collect::<Result<Vec<_>, StoreError>>()?;
        if let Some(sig) = c.signature_field() {
            let bundle = self.sign(c, id, &fields)?;
            fields.push((sig.tag, Value::Bytes(bundle)));
        }
        self.push(Op::Create { coll: cid, rec: id, fields })
    }

    /// Creates a record copied from elsewhere (an import of an export): its signature, when it has one, comes along
    /// as it is, and nothing is signed (design §7.8).
    pub(crate) fn create_copy<'f>(
        &mut self,
        coll: &str,
        id: RecordId,
        fields: impl IntoIterator<Item = (&'f str, Value)>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let fields =
            fields.into_iter().map(|(n, v)| Ok((Self::tag(c, n)?, v))).collect::<Result<Vec<_>, StoreError>>()?;
        self.push(Op::Create { coll: cid, rec: id, fields })
    }

    /// A field the app writes: not a record's signature, which only the store writes (design §7.8).
    fn written(c: &Collection, field: &str) -> Result<FieldTag, StoreError> {
        let tag = Self::tag(c, field)?;
        if c.field_by_tag(tag).is_some_and(|f| f.signature) {
            return Err(StoreError::Invalid(format!(
                "field `{}.{field}` holds the record's signature: the store writes it when this device creates the record",
                c.name
            )));
        }
        Ok(tag)
    }

    /// The signature of a record of a `signed` collection this transaction creates with `fields` (design §7.8): over
    /// the values the record shows after the create, of the fields a signature covers.
    fn sign(&self, c: &Collection, id: RecordId, fields: &[(FieldTag, Value)]) -> Result<Vec<u8>, StoreError> {
        let signer = self.signer.ok_or_else(|| {
            StoreError::Invalid(format!(
                "collection `{}` is signed: creating its records needs this device's keys (an account)",
                c.name
            ))
        })?;
        let mut shown = Record::new(c.id, id);
        let create = Op::Create { coll: c.id, rec: id, fields: fields.to_vec() };
        shown.apply(&create, self.stamp, self.change, &|t| c.merge_kind(t), c.delete)?;
        let covered: BTreeSet<FieldTag> =
            fields.iter().map(|(t, _)| *t).filter(|t| c.field_by_tag(*t).is_some_and(Field::signable)).collect();
        let values: Vec<(FieldTag, Value)> =
            covered.into_iter().map(|t| (t, shown.get(t).unwrap_or(Value::Null))).collect();
        signer.sign(c.id, id, self.stamp.hlc.ms(), &values).map_err(StoreError::Invalid)
    }

    /// The id of the one record for `key` in table collection `coll` of this space: [`RecordId::derived`], which
    /// every device and the server derive the same way (design §14.1).
    pub fn derived_id(&self, coll: &str, key: &[u8]) -> Result<RecordId, StoreError> {
        let (_, cid) = self.table(coll)?;
        Ok(RecordId::derived(self.space, cid, key))
    }

    /// The one record for `key` in `coll` (a settings row, one metric per day): creates it with `fields` under its
    /// [derived id](Self::derived_id) unless this device already holds its create (live, in Trash, or let go of
    /// for its age), and returns the id. Calling it again leaves the record and its later edits as they are;
    /// [`Writer::create_with_id`] writes the fields over it instead. Devices that create it while offline converge
    /// to one record, each field by its merge kind (for `lww`, the latest create's value).
    ///
    /// It knows only what this device holds: on a device that hasn't caught up with the space yet (a new install,
    /// a second device), a record made elsewhere isn't held, so its create counts like any other (its `lww` values
    /// win over older edits, its `counter` values add). Ensure such records once the space has synced, or give it
    /// only the fields a record can't be without.
    pub fn ensure<'f>(
        &mut self,
        coll: &str,
        key: &[u8],
        fields: impl IntoIterator<Item = (&'f str, Value)>,
    ) -> Result<RecordId, StoreError> {
        let id = self.derived_id(coll, key)?;
        let (_, cid) = self.table(coll)?;
        // A row holding only ops that arrived before the create (a set, a restore) isn't the record yet.
        let held = load_visible(self.conn, self.schema, self.space, cid, id)?.is_some_and(|r| r.created.is_some())
            || crate::recent::is_evicted(self.conn, self.space, cid, id)?;
        if !held {
            self.create_with_id(coll, id, fields)?;
        }
        Ok(id)
    }

    /// Writes a register field. In a resettable `max` or `min` field (`resettable = true`) it writes at the
    /// generation this device shows (a [`Op::Reset`] at that generation), so it loses to a reset it hadn't seen.
    pub fn set(&mut self, coll: &str, rec: RecordId, field: &str, value: impl Into<Value>) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::written(c, field)?;
        if c.field_by_tag(tag).is_some_and(|f| f.resettable) {
            let generation = self.generation(c, rec, tag, field)?;
            return self.push(Op::Reset { coll: cid, rec, tag, generation, value: value.into() });
        }
        self.push(Op::Set { coll: cid, rec, tag, value: value.into() })
    }

    /// Resets a resettable `max` or `min` field (`resettable = true`, design §4.2) to `value`: it writes at one
    /// generation past the one this device shows, so it beats every value written before it, larger or not (a
    /// season's best starting over). Values written at the new generation merge as `max` (`min`) again; a set that
    /// hadn't seen the reset loses to it.
    pub fn reset(&mut self, coll: &str, rec: RecordId, field: &str, value: impl Into<Value>) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag(c, field)?;
        if !c.field_by_tag(tag).is_some_and(|f| f.resettable) {
            return Err(StoreError::Invalid(format!("field `{}.{field}` isn't resettable", c.name)));
        }
        let generation = self
            .generation(c, rec, tag, field)?
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid(format!("field `{}.{field}` is at its last generation", c.name)))?;
        self.push(Op::Reset { coll: cid, rec, tag, generation, value: value.into() })
    }

    /// The generation a resettable field of a record shows on this device (0 before any reset). A record the
    /// device doesn't hold (not loaded yet, or let go of for its age) is refused: its field may be at a later
    /// generation than the device can see, and a write at an older one would be lost.
    fn generation(&self, c: &Collection, rec: RecordId, tag: FieldTag, field: &str) -> Result<u64, StoreError> {
        let evicted = crate::recent::is_evicted(self.conn, self.space, c.id, rec)?;
        let Some(shown) = load_visible(self.conn, self.schema, self.space, c.id, rec)?.filter(|_| !evicted) else {
            return Err(StoreError::Invalid(format!(
                "record {rec} of `{}` isn't on this device: a resettable field (`{field}`) is written at the \
                 generation the device shows",
                c.name
            )));
        };
        Ok(shown.fields.get(&tag).map_or(0, FieldState::generation))
    }

    /// Picks the value of a `review` field, clearing the conflicts shown to the person.
    pub fn resolve(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        value: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "resolve", &[MergeKind::Review])?;
        self.push(Op::Resolve { coll: cid, rec, tag, value: value.into() })
    }

    /// Adds to a `counter` field.
    pub fn add(&mut self, coll: &str, rec: RecordId, field: &str, delta: i64) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "add", &[MergeKind::Counter])?;
        self.push(Op::Add { coll: cid, rec, tag, delta })
    }

    /// Adds an element to a `set` field.
    pub fn set_add(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        elem: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "set_add", &[MergeKind::Set])?;
        self.push(Op::SetAdd { coll: cid, rec, tag, elem: elem.into() })
    }

    /// Removes an element from a `set` field (the adds this device has seen).
    pub fn set_remove(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        elem: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "set_remove", &[MergeKind::Set])?;
        let elem = elem.into();
        let observed = match load_visible(self.conn, self.schema, self.space, cid, rec)?
            .and_then(|r| r.fields.get(&tag).cloned())
        {
            Some(FieldState::Set(m)) => {
                m.get(&elem.canonical()).map(|e| e.adds.iter().copied().collect()).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        self.push(Op::SetRemove { coll: cid, rec, tag, elem, observed })
    }

    /// Adds to one key of a `map<counter>` field (design §4.2): each key is a counter.
    pub fn map_add(&mut self, coll: &str, rec: RecordId, field: &str, key: &str, delta: i64) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "map_add", &[MergeKind::MapCounter])?;
        self.push(Op::MapAdd { coll: cid, rec, tag, key: key.into(), delta })
    }

    /// Adds an element to one key of a `map<set>` field (design §4.2): each key is a set.
    pub fn map_set_add(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        key: &str,
        elem: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "map_set_add", &[MergeKind::MapSet])?;
        self.push(Op::MapSetAdd { coll: cid, rec, tag, key: key.into(), elem: elem.into() })
    }

    /// Removes an element from one key of a `map<set>` field (the adds this device has seen).
    pub fn map_set_remove(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        key: &str,
        elem: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "map_set_remove", &[MergeKind::MapSet])?;
        let elem = elem.into();
        let observed = match load_visible(self.conn, self.schema, self.space, cid, rec)?
            .and_then(|r| r.fields.get(&tag).cloned())
        {
            Some(FieldState::MapSet(m)) => m
                .get(key)
                .and_then(|elems| elems.get(&elem.canonical()))
                .map(|e| e.adds.iter().copied().collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        self.push(Op::MapSetRemove { coll: cid, rec, tag, key: key.into(), elem, observed })
    }

    /// Puts a key in a `map` field.
    pub fn put(
        &mut self,
        coll: &str,
        rec: RecordId,
        field: &str,
        key: &str,
        value: impl Into<Value>,
    ) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag_of(c, field, "put", &[MergeKind::Map, MergeKind::MapMax, MergeKind::MapMin])?;
        self.push(Op::Put { coll: cid, rec, tag, key: key.into(), value: value.into() })
    }

    /// Deletes a key from a `map` field (not `map<max>` or `map<min>`, whose keys are only put).
    pub fn del_key(&mut self, coll: &str, rec: RecordId, field: &str, key: &str) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag(c, field)?;
        if matches!(c.merge_kind(tag), Some(MergeKind::MapMax | MergeKind::MapMin)) {
            return Err(StoreError::Invalid(format!(
                "field `{}.{field}` keeps each key's extreme: keys aren't deleted",
                c.name
            )));
        }
        Self::tag_of(c, field, "del_key", &[MergeKind::Map])?;
        self.push(Op::Del { coll: cid, rec, tag, key: key.into() })
    }

    /// Deletes a record (to Trash). Its series in append collections that cascade (`on_delete = "cascade"`, the
    /// default for a parent) are deleted for good in the same change: restoring the record doesn't bring them back.
    pub fn delete(&mut self, coll: &str, rec: RecordId) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        self.push(Op::Delete { coll: cid, rec })?;
        let schema = self.schema;
        for child in c.cascades(schema) {
            self.push(Op::DeleteSeries { coll: child.id, parent: rec })?;
        }
        Ok(())
    }

    /// Marks record `rec` a duplicate of record `to` in the same collection (two devices created one bike offline
    /// under different ids, design §4.3): reads of `rec` answer with `to` from then on, lists and searches leave `rec`
    /// out, and references to it resolve to `to` ([`crate::Store::resolve`]). `to` must be the smaller id, so every
    /// device and the server pick the same survivor whichever duplicate they see first; when several redirects name
    /// targets for one record, the smallest wins. `rec`'s fields stay as they were and aren't merged: copy what should
    /// survive into `to` in the same write. A redirect isn't undone; make a new record instead.
    pub fn redirect(&mut self, coll: &str, rec: RecordId, to: RecordId) -> Result<(), StoreError> {
        let (_, cid) = self.table(coll)?;
        if to >= rec {
            return Err(StoreError::Invalid(format!(
                "a redirect points to a smaller id: {to} is not smaller than {rec}"
            )));
        }
        self.push(Op::Redirect { coll: cid, rec, to })
    }

    /// Brings a deleted record back. [`StoreError::Expired`] when it is past its collection's `retention_days` in
    /// Trash (design §6.5): it left Trash for good, and the server would refuse the restore.
    pub fn restore(&mut self, coll: &str, rec: RecordId) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        if let Some(r) = load_visible(self.conn, self.schema, self.space, cid, rec)?
            && crate::history::expired(c, &r, self.now_ms)
        {
            return Err(StoreError::Expired { collection: c.name.clone(), id: rec });
        }
        self.push(Op::Restore { coll: cid, rec })
    }

    /// Writes one chunk of an `append` collection (samples, messages). Collections with a parent take series
    /// chunks instead ([`Writer::append_series`]).
    pub fn append(&mut self, coll: &str, items: Vec<Value>) -> Result<RecordId, StoreError> {
        let c = self.coll(coll, CollectionKind::Append)?;
        if c.parent.is_some() {
            return Err(StoreError::Invalid(format!("collection `{coll}` holds series: use append_series")));
        }
        let rec = RecordId::new_v7(self.stamp.hlc.ms());
        self.append_with_id(coll, rec, items)?;
        Ok(rec)
    }

    /// Writes one chunk of an `append` collection with a given id (imported data).
    pub fn append_with_id(&mut self, coll: &str, rec: RecordId, items: Vec<Value>) -> Result<(), StoreError> {
        let c = self.coll(coll, CollectionKind::Append)?;
        if c.parent.is_some() {
            return Err(StoreError::Invalid(format!("collection `{coll}` holds series: use append_series")));
        }
        self.push(Op::Append { coll: c.id, rec, items, series: None })
    }

    /// Writes one chunk of `parent`'s series in append collection `coll` (a ride's track points, say), numbered
    /// one past the series' last chunk on this device. Returns the chunk's number. A write that adds a chunk adds
    /// nothing else (other series or ops): batch a series' points into chunks of a few hundred, one write each. A
    /// deleted series takes no more chunks.
    pub fn append_series(&mut self, coll: &str, parent: RecordId, points: &Points) -> Result<u64, StoreError> {
        let c = crate::series::series_collection(self.schema, coll)?;
        let key = SeriesKey { coll: c.id, parent };
        if crate::series::is_deleted(self.conn, self.space, key)? {
            return Err(StoreError::Invalid(format!("the series of {parent} in `{coll}` was deleted")));
        }
        let seq = crate::series::next_seq(self.conn, self.space, key)?;
        let rec = RecordId::new_v7(self.stamp.hlc.ms());
        let series = Some(SeriesChunk { parent, seq, points: points.encode() });
        self.push(Op::Append { coll: c.id, rec, items: Vec::new(), series })?;
        Ok(seq)
    }

    /// Deletes every chunk of `parent`'s series in append collection `coll`, for good. The server drops them from
    /// its log (they stop counting for quotas) and refuses chunks of the series written afterwards.
    pub fn delete_series(&mut self, coll: &str, parent: RecordId) -> Result<(), StoreError> {
        let c = crate::series::series_collection(self.schema, coll)?;
        self.push(Op::DeleteSeries { coll: c.id, parent })
    }

    /// Puts an entry in a `kv` collection.
    pub fn kv_put(
        &mut self,
        coll: &str,
        key: &[u8],
        value: impl Into<Value>,
        expires_at: Option<u64>,
    ) -> Result<(), StoreError> {
        let c = self.coll(coll, CollectionKind::Kv)?;
        self.push(Op::KvPut { coll: c.id, key: key.to_vec(), value: value.into(), expires_at })
    }

    /// Deletes an entry from a `kv` collection.
    pub fn kv_del(&mut self, coll: &str, key: &[u8]) -> Result<(), StoreError> {
        let c = self.coll(coll, CollectionKind::Kv)?;
        self.push(Op::KvDel { coll: c.id, key: key.to_vec() })
    }

    /// Names the intent of this transaction (`task.finish@2`), for servers that re-run it.
    pub fn mutation(&mut self, name: &str, version: u32, args: Value) {
        self.mutation = Some(MutationCall { name: name.into(), version, args });
    }
}
