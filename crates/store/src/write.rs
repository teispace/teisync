//! The write API inside one local transaction. Each call checks names against the schema, applies the op to the
//! visible state at once (so later calls in the same transaction see it), and records it for the change set.

use rusqlite::Connection;
use teisync_foundation::{ChangeId, CollectionId, FieldTag, RecordId, SpaceId, Stamp, Value};
use teisync_merge::{FieldState, MutationCall, Op};
use teisync_schema::{Collection, CollectionKind, Schema};

use crate::store::{apply_visible, flush_visible, load_visible};
use crate::{ChangeTags, StoreError};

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
    ) -> Self {
        Self { conn, schema, space, stamp, change, ops: Vec::new(), mutation: None, tags: ChangeTags::default() }
    }

    pub(crate) fn finish(self) -> (Vec<Op>, Option<MutationCall>, ChangeTags) {
        (self.ops, self.mutation, self.tags)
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

    fn tag(c: &Collection, field: &str) -> Result<FieldTag, StoreError> {
        let f = c
            .fields
            .get(field)
            .ok_or_else(|| StoreError::Unknown { what: "field", name: format!("{}.{field}", c.name) })?;
        if f.retired {
            return Err(StoreError::Invalid(format!("field `{}.{field}` is retired", c.name)));
        }
        Ok(f.tag)
    }

    fn push(&mut self, op: Op) -> Result<(), StoreError> {
        // A counter counts each change once, so a second `add` to the same field in this transaction joins the
        // latest earlier write to it (an `add`, or the value a create gave it). The visible state ends as every
        // other device's will: as if the change had carried the sum.
        if let Op::Add { coll, rec, tag, delta } = op {
            let earlier = self.ops.iter_mut().rev().find_map(|o| match o {
                Op::Add { coll: c, rec: r, tag: t, delta: d } if *c == coll && *r == rec && *t == tag => Some(d),
                Op::Create { coll: c, rec: r, fields } if *c == coll && *r == rec => fields
                    .iter_mut()
                    .find(|(t, v)| *t == tag && matches!(v, Value::I64(_)))
                    .and_then(|(_, v)| if let Value::I64(d) = v { Some(d) } else { None }),
                _ => None,
            });
            if let Some(d) = earlier {
                *d = d.saturating_add(delta);
                if let Some(mut r) = load_visible(self.conn, self.schema, self.space, coll, rec)? {
                    r.bump_counter(tag, self.change, delta);
                    flush_visible(self.conn, self.schema, self.space, &r)?;
                }
                self.tags.record(self.space, coll, rec);
                return Ok(());
            }
        }
        apply_visible(self.conn, self.schema, self.space, &op, self.stamp, self.change, &mut self.tags)?;
        self.ops.push(op);
        Ok(())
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
        let fields =
            fields.into_iter().map(|(n, v)| Ok((Self::tag(c, n)?, v))).collect::<Result<Vec<_>, StoreError>>()?;
        self.push(Op::Create { coll: cid, rec: id, fields })
    }

    /// Writes a register field.
    pub fn set(&mut self, coll: &str, rec: RecordId, field: &str, value: impl Into<Value>) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag(c, field)?;
        self.push(Op::Set { coll: cid, rec, tag, value: value.into() })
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
        let tag = Self::tag(c, field)?;
        self.push(Op::Resolve { coll: cid, rec, tag, value: value.into() })
    }

    /// Adds to a `counter` field.
    pub fn add(&mut self, coll: &str, rec: RecordId, field: &str, delta: i64) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag(c, field)?;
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
        let tag = Self::tag(c, field)?;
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
        let tag = Self::tag(c, field)?;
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
        let tag = Self::tag(c, field)?;
        self.push(Op::Put { coll: cid, rec, tag, key: key.into(), value: value.into() })
    }

    /// Deletes a key from a `map` field.
    pub fn del_key(&mut self, coll: &str, rec: RecordId, field: &str, key: &str) -> Result<(), StoreError> {
        let (c, cid) = self.table(coll)?;
        let tag = Self::tag(c, field)?;
        self.push(Op::Del { coll: cid, rec, tag, key: key.into() })
    }

    /// Deletes a record (to Trash).
    pub fn delete(&mut self, coll: &str, rec: RecordId) -> Result<(), StoreError> {
        let (_, cid) = self.table(coll)?;
        self.push(Op::Delete { coll: cid, rec })
    }

    /// Brings a deleted record back.
    pub fn restore(&mut self, coll: &str, rec: RecordId) -> Result<(), StoreError> {
        let (_, cid) = self.table(coll)?;
        self.push(Op::Restore { coll: cid, rec })
    }

    /// Writes one chunk of an `append` collection (GPS points, samples, messages).
    pub fn append(&mut self, coll: &str, items: Vec<Value>) -> Result<RecordId, StoreError> {
        let c = self.coll(coll, CollectionKind::Append)?;
        let rec = RecordId::new_v7(self.stamp.hlc.ms());
        self.push(Op::Append { coll: c.id, rec, items })?;
        Ok(rec)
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
