//! Change sets and ops (design §4.3). One local transaction makes one change set: the unit of acceptance,
//! encryption and signature. The ops are the truth for merging; the optional named mutation carries the intent.

use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId, Value};

/// A named, versioned intent (`ride.finish@2`) that a server re-runs in readable and server spaces.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct MutationCall {
    /// The mutation's name, such as `ride.finish`.
    pub name: String,
    /// Its version; the server keeps upcasters for old versions.
    pub version: u32,
    /// Its arguments (ids are passed in, never made by the mutation).
    pub args: Value,
}

/// One deterministic effect. Record ops carry their collection so they apply without a lookup.
///
/// A change set holds at most one `Add` per field (the builder sums them), which keeps counters idempotent per
/// change.
///
/// Fields: `coll` is the collection, `rec` the record, `tag` the field, `value`/`elem`/`delta`/`key` the
/// argument, and `observed` the add changes a remove had seen.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[allow(missing_docs)] // the fields are described once above
pub enum Op {
    /// Creates a record with initial field values.
    Create { coll: CollectionId, rec: RecordId, fields: Vec<(FieldTag, Value)> },
    /// Writes a register field (`lww`, `max`, `min`, `order`, `ref`, `immutable`, `review`).
    Set { coll: CollectionId, rec: RecordId, tag: FieldTag, value: Value },
    /// Picks a value for a `review` field, clearing the conflicts its writer saw.
    Resolve { coll: CollectionId, rec: RecordId, tag: FieldTag, value: Value },
    /// Adds to a `counter` field.
    Add { coll: CollectionId, rec: RecordId, tag: FieldTag, delta: i64 },
    /// Adds an element to a `set` field.
    SetAdd { coll: CollectionId, rec: RecordId, tag: FieldTag, elem: Value },
    /// Removes an element from a `set` field: only the adds its writer had seen.
    SetRemove { coll: CollectionId, rec: RecordId, tag: FieldTag, elem: Value, observed: Vec<ChangeId> },
    /// Puts a key in a `map` field.
    Put { coll: CollectionId, rec: RecordId, tag: FieldTag, key: String, value: Value },
    /// Deletes a key from a `map` field.
    Del { coll: CollectionId, rec: RecordId, tag: FieldTag, key: String },
    /// Writes one immutable chunk of an `append` collection.
    Append { coll: CollectionId, rec: RecordId, items: Vec<Value> },
    /// A collaborative text update (feature `text`).
    Text { coll: CollectionId, rec: RecordId, tag: FieldTag, update: Vec<u8> },
    /// Moves a record to Trash (or deletes it; see the collection's delete policy).
    Delete { coll: CollectionId, rec: RecordId },
    /// Brings a deleted record back.
    Restore { coll: CollectionId, rec: RecordId },
    /// Moves a record to another space: a tombstone here, and a `Create` there in its own change set.
    Move { coll: CollectionId, rec: RecordId, to_space: SpaceId },
    /// Puts an entry in a `kv` collection.
    KvPut { coll: CollectionId, key: Vec<u8>, value: Value, expires_at: Option<u64> },
    /// Deletes an entry from a `kv` collection.
    KvDel { coll: CollectionId, key: Vec<u8> },
}

impl Op {
    /// The collection the op writes to.
    pub fn collection(&self) -> CollectionId {
        match self {
            Self::Create { coll, .. }
            | Self::Set { coll, .. }
            | Self::Resolve { coll, .. }
            | Self::Add { coll, .. }
            | Self::SetAdd { coll, .. }
            | Self::SetRemove { coll, .. }
            | Self::Put { coll, .. }
            | Self::Del { coll, .. }
            | Self::Append { coll, .. }
            | Self::Text { coll, .. }
            | Self::Delete { coll, .. }
            | Self::Restore { coll, .. }
            | Self::Move { coll, .. }
            | Self::KvPut { coll, .. }
            | Self::KvDel { coll, .. } => *coll,
        }
    }

    /// The record the op writes to; `None` for kv ops.
    pub fn record(&self) -> Option<RecordId> {
        match self {
            Self::Create { rec, .. }
            | Self::Set { rec, .. }
            | Self::Resolve { rec, .. }
            | Self::Add { rec, .. }
            | Self::SetAdd { rec, .. }
            | Self::SetRemove { rec, .. }
            | Self::Put { rec, .. }
            | Self::Del { rec, .. }
            | Self::Append { rec, .. }
            | Self::Text { rec, .. }
            | Self::Delete { rec, .. }
            | Self::Restore { rec, .. }
            | Self::Move { rec, .. } => Some(*rec),
            Self::KvPut { .. } | Self::KvDel { .. } => None,
        }
    }
}

/// One local transaction's changes to one space.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct ChangeSet {
    /// Random; the idempotency key.
    pub change_id: ChangeId,
    /// The space written to.
    pub space_id: SpaceId,
    /// The writing device.
    pub device_id: DeviceId,
    /// The device's count of change sets in this space (1, 2, 3…).
    pub device_seq: DeviceSeq,
    /// The space sequence the device had applied when it wrote (hints at possible conflicts).
    pub base_seq: Seq,
    /// One stamp for every op in the set.
    pub hlc: Hlc,
    /// The writer's schema version.
    pub schema: u32,
    /// The named intent, if any.
    pub mutation: Option<MutationCall>,
    /// The effects, in order.
    pub ops: Vec<Op>,
}

impl ChangeSet {
    /// Sums `Add` ops to the same field, keeping the first one's position, so a change holds one `Add` per field.
    pub fn squash_adds(&mut self) {
        let mut out: Vec<Op> = Vec::with_capacity(self.ops.len());
        for op in self.ops.drain(..) {
            if let Op::Add { coll, rec, tag, delta } = op {
                if let Some(Op::Add { delta: d, .. }) = out.iter_mut().find(
                    |o| matches!(o, Op::Add { coll: c, rec: r, tag: t, .. } if *c == coll && *r == rec && *t == tag),
                ) {
                    *d = d.saturating_add(delta);
                    continue;
                }
                out.push(Op::Add { coll, rec, tag, delta });
            } else {
                out.push(op);
            }
        }
        self.ops = out;
    }
}
