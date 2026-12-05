//! Conversions between `teisync.client.v1` messages and the engine's types. Pure and safe.

use teisync::{ChangeTags, RecordId, Row, Schema, SpaceId, SyncStatus, Value};
use teisync_client_proto::ValueMsg;
use teisync_client_proto::pb::{self, write_op};
use teisync_foundation::ErrorKind;

/// A failed call's reply.
pub(crate) type Fail = pb::Error;

/// An `Invalid` error.
pub(crate) fn invalid(message: impl Into<String>) -> Fail {
    pb::Error::new(ErrorKind::Invalid, message)
}

/// A 16-byte space id.
pub(crate) fn space(bytes: &[u8]) -> Result<SpaceId, Fail> {
    SpaceId::from_slice(bytes).ok_or_else(|| invalid(format!("space has {} bytes, expected 16", bytes.len())))
}

/// A 16-byte record id.
pub(crate) fn record(bytes: &[u8]) -> Result<RecordId, Fail> {
    RecordId::from_slice(bytes).ok_or_else(|| invalid(format!("record id has {} bytes, expected 16", bytes.len())))
}

/// A value; an absent message is `Null`.
pub(crate) fn value(msg: Option<ValueMsg>) -> Result<Value, Fail> {
    msg.map_or(Ok(Value::Null), |m| Value::try_from(m).map_err(|e| invalid(e.to_string())))
}

/// One write op, checked and converted before the transaction starts.
#[derive(Debug)]
pub(crate) enum Op {
    Create { coll: String, id: Option<RecordId>, fields: Vec<(String, Value)> },
    Set { coll: String, id: RecordId, field: String, value: Value },
    Resolve { coll: String, id: RecordId, field: String, value: Value },
    Add { coll: String, id: RecordId, field: String, delta: i64 },
    SetAdd { coll: String, id: RecordId, field: String, elem: Value },
    SetRemove { coll: String, id: RecordId, field: String, elem: Value },
    Put { coll: String, id: RecordId, field: String, key: String, value: Value },
    Del { coll: String, id: RecordId, field: String, key: String },
    Delete { coll: String, id: RecordId },
    Restore { coll: String, id: RecordId },
    KvPut { coll: String, key: Vec<u8>, value: Value, expires_at: Option<u64> },
    KvDel { coll: String, key: Vec<u8> },
    Append { coll: String, items: Vec<Value> },
}

impl TryFrom<pb::WriteOp> for Op {
    type Error = Fail;

    fn try_from(op: pb::WriteOp) -> Result<Self, Fail> {
        use write_op::Op as W;
        Ok(match op.op.ok_or_else(|| invalid("a write op is empty"))? {
            W::Create(c) => Self::Create {
                id: if c.id.is_empty() { None } else { Some(record(&c.id)?) },
                fields: c.fields.into_iter().map(|(k, v)| Ok((k, value(Some(v))?))).collect::<Result<_, Fail>>()?,
                coll: c.collection,
            },
            W::Set(s) => Self::Set { id: record(&s.id)?, value: value(s.value)?, coll: s.collection, field: s.field },
            W::Resolve(s) => {
                Self::Resolve { id: record(&s.id)?, value: value(s.value)?, coll: s.collection, field: s.field }
            }
            W::Add(a) => Self::Add { id: record(&a.id)?, delta: a.delta, coll: a.collection, field: a.field },
            W::SetAdd(e) => {
                Self::SetAdd { id: record(&e.id)?, elem: value(e.elem)?, coll: e.collection, field: e.field }
            }
            W::SetRemove(e) => {
                Self::SetRemove { id: record(&e.id)?, elem: value(e.elem)?, coll: e.collection, field: e.field }
            }
            W::Put(p) => {
                Self::Put { id: record(&p.id)?, value: value(p.value)?, coll: p.collection, field: p.field, key: p.key }
            }
            W::Del(d) => Self::Del { id: record(&d.id)?, coll: d.collection, field: d.field, key: d.key },
            W::Delete(r) => Self::Delete { id: record(&r.id)?, coll: r.collection },
            W::Restore(r) => Self::Restore { id: record(&r.id)?, coll: r.collection },
            W::KvPut(k) => {
                Self::KvPut { value: value(k.value)?, coll: k.collection, key: k.key, expires_at: k.expires_at_ms }
            }
            W::KvDel(k) => Self::KvDel { coll: k.collection, key: k.key },
            W::Append(a) => Self::Append {
                items: a.items.into_iter().map(|v| value(Some(v))).collect::<Result<_, _>>()?,
                coll: a.collection,
            },
        })
    }
}

/// A row for the wire.
pub(crate) fn row(r: Row) -> pb::Row {
    pb::Row {
        space: r.space.as_bytes().to_vec(),
        id: r.id.as_bytes().to_vec(),
        deleted: r.deleted,
        fields: r.fields.into_iter().map(|(k, v)| (k, v.into())).collect(),
        created_hlc: r.created.map_or(0, |s| s.hlc.as_u64()),
        updated_hlc: r.updated.hlc.as_u64(),
    }
}

/// The sync status for the wire.
pub(crate) fn status(s: SyncStatus) -> pb::SyncStatus {
    match s {
        SyncStatus::Stopped => pb::SyncStatus::Stopped,
        SyncStatus::Offline => pb::SyncStatus::Offline,
        SyncStatus::Connecting => pb::SyncStatus::Connecting,
        SyncStatus::Live => pb::SyncStatus::Live,
    }
}

/// What changed, with collection names from the schema.
pub(crate) fn changes(schema: &Schema, tags: &ChangeTags) -> pb::ChangesItem {
    let name = |c| schema.by_id(c).map(|c| c.name.clone()).unwrap_or_default();
    pb::ChangesItem {
        records: tags
            .records
            .iter()
            .map(|((s, c), ids)| pb::Touched {
                space: s.as_bytes().to_vec(),
                collection: name(*c),
                ids: ids.iter().map(|id| id.as_bytes().to_vec()).collect(),
            })
            .collect(),
        kv: tags
            .kv
            .iter()
            .map(|(s, c)| pb::Touched { space: s.as_bytes().to_vec(), collection: name(*c), ids: vec![] })
            .collect(),
        lagged: false,
    }
}
