//! Change sets and ops (design §4.3). One local transaction makes one change set: the unit of acceptance,
//! encryption and signature. The ops are the truth for merging; the optional named mutation carries the intent.

use teisync_foundation::{
    ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SeriesKey, SpaceId, Value,
};

/// The most ops a change may hold, unless a server's own setting says otherwise. Every device and server applies a
/// change whole, so one change is one step of work for each of them.
pub const MAX_CHANGE_OPS: usize = 10_000;

/// A named, versioned intent (`task.finish@2`) that a server re-runs in readable and server spaces.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct MutationCall {
    /// The mutation's name, such as `task.finish`.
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
    /// Writes a register field (`lww`, `max`, `min`, `order`, `ref`, `immutable`, `review`). In a resettable `max`
    /// or `min` field it writes at generation 0 ([`Op::Reset`]).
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
    /// Writes one immutable chunk of an `append` collection: `items`, or, in a collection with a parent, a
    /// series chunk (`series`, with no items).
    Append { coll: CollectionId, rec: RecordId, items: Vec<Value>, series: Option<SeriesChunk> },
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
    /// Deletes every chunk of a series (the parent's points in append collection `coll`), for good.
    DeleteSeries { coll: CollectionId, parent: RecordId },
    /// An op this build doesn't know, from a newer device (design §14.1 G2/G3): `bytes` is its `OpMsg` encoding,
    /// kept so the change is stored and passed on unchanged. Every apply skips it, the same way on every device; it
    /// names no collection ([`Op::collection`] gives `CollectionId(0)`, which no schema uses) and no record.
    Unknown { bytes: Vec<u8> },
    /// Writes a resettable `max` or `min` field (`resettable = true`, design §4.2) at a generation: a value of a
    /// higher generation wins whatever it is, and within one generation the field merges as `max` (`min`). A set
    /// writes at the generation its writer showed, a reset at one more. (After `Unknown` so the device store's
    /// encoding of earlier ops doesn't move.)
    Reset { coll: CollectionId, rec: RecordId, tag: FieldTag, generation: u64, value: Value },
    /// Adds to one key of a `map<counter>` field (design §4.2): each key is a `counter`. (After `Reset` so the
    /// device store's encoding of earlier ops doesn't move.)
    MapAdd { coll: CollectionId, rec: RecordId, tag: FieldTag, key: String, delta: i64 },
    /// Adds an element to one key of a `map<set>` field: each key is an observed-remove `set`.
    MapSetAdd { coll: CollectionId, rec: RecordId, tag: FieldTag, key: String, elem: Value },
    /// Removes an element from one key of a `map<set>` field: only the adds its writer had seen.
    MapSetRemove { coll: CollectionId, rec: RecordId, tag: FieldTag, key: String, elem: Value, observed: Vec<ChangeId> },
    /// Points a duplicate record (`rec`) at the record that stands for it (`to`) in the same space and collection
    /// (design §4.3). `to` must be the smaller id: a redirect to a larger one is refused (server) and skipped
    /// (devices). Readers resolve the loser to its target; its fields stay as they were and aren't merged. (After
    /// `MapSetRemove` so the device store's encoding of earlier ops doesn't move.)
    Redirect { coll: CollectionId, rec: RecordId, to: RecordId },
}

/// A series chunk (design §4.3): points of one parent record, numbered per parent.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct SeriesChunk {
    /// The parent record (of the collection the schema declares as the append collection's parent).
    pub parent: RecordId,
    /// The chunk's number in its series: 1, 2, 3… as the writing device saw it (two devices writing one series
    /// offline may repeat a number; readers order by `(seq, rec)`).
    pub seq: u64,
    /// The points, packed ([`teisync_foundation::Points::encode`]).
    pub points: Vec<u8>,
}

/// What a change set says about series, in the clear (design §7.2): the server keeps an index of chunks by
/// series, and deletes a series' chunks from its log when a change deletes the series.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SeriesIndex {
    /// The series and first chunk number, when the change set holds only chunks of that one series (the
    /// server may then drop the whole change once the series is deleted).
    pub chunk: Option<(SeriesKey, u64)>,
    /// The series the change set deletes, in order, without repeats.
    pub deleted: Vec<SeriesKey>,
}

impl SeriesIndex {
    /// Whether it says nothing.
    pub fn is_empty(&self) -> bool {
        self.chunk.is_none() && self.deleted.is_empty()
    }
}

impl Op {
    /// The collection the op writes to; `CollectionId(0)` (no collection) for an unknown op.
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
            | Self::KvDel { coll, .. }
            | Self::DeleteSeries { coll, .. }
            | Self::Reset { coll, .. }
            | Self::MapAdd { coll, .. }
            | Self::MapSetAdd { coll, .. }
            | Self::MapSetRemove { coll, .. }
            | Self::Redirect { coll, .. } => *coll,
            Self::Unknown { .. } => CollectionId(0),
        }
    }

    /// Whether this build doesn't know the op ([`Op::Unknown`]).
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// The field the op writes to; `None` for ops on a whole record, kv ops and series ops.
    pub fn tag(&self) -> Option<FieldTag> {
        match self {
            Self::Set { tag, .. }
            | Self::Resolve { tag, .. }
            | Self::Add { tag, .. }
            | Self::SetAdd { tag, .. }
            | Self::SetRemove { tag, .. }
            | Self::Put { tag, .. }
            | Self::Del { tag, .. }
            | Self::Text { tag, .. }
            | Self::Reset { tag, .. }
            | Self::MapAdd { tag, .. }
            | Self::MapSetAdd { tag, .. }
            | Self::MapSetRemove { tag, .. } => Some(*tag),
            _ => None,
        }
    }

    /// The series chunk's key, when the op writes one.
    pub fn series_chunk(&self) -> Option<(SeriesKey, &SeriesChunk)> {
        match self {
            Self::Append { coll, series: Some(s), .. } => Some((SeriesKey { coll: *coll, parent: s.parent }, s)),
            _ => None,
        }
    }

    /// The record the op writes to; `None` for kv ops, series deletes and unknown ops.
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
            | Self::Move { rec, .. }
            | Self::Reset { rec, .. }
            | Self::MapAdd { rec, .. }
            | Self::MapSetAdd { rec, .. }
            | Self::MapSetRemove { rec, .. }
            | Self::Redirect { rec, .. } => Some(*rec),
            Self::KvPut { .. } | Self::KvDel { .. } | Self::DeleteSeries { .. } | Self::Unknown { .. } => None,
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
    /// What the change set says about series (see [`SeriesIndex`]).
    pub fn series_index(&self) -> SeriesIndex {
        series_index(&self.ops)
    }

    /// The kv entry the change set writes, when it writes that one key and nothing else (see [`kv_key`]).
    pub fn kv_key(&self) -> Option<(CollectionId, &[u8])> {
        kv_key(&self.ops)
    }

    /// The months the records it touches were made in (see [`created_months`]).
    pub fn created_months(&self) -> std::collections::BTreeSet<u32> {
        created_months(&self.ops)
    }

    /// Sums `Add` ops to the same field (and `MapAdd` ops to the same key of one), keeping the first one's position,
    /// so a change holds one `Add` per field and one `MapAdd` per key.
    pub fn squash_adds(&mut self) {
        let mut out: Vec<Op> = Vec::with_capacity(self.ops.len());
        for op in self.ops.drain(..) {
            match op {
                Op::Add { coll, rec, tag, delta } => {
                    if let Some(Op::Add { delta: d, .. }) = out.iter_mut().find(
                        |o| matches!(o, Op::Add { coll: c, rec: r, tag: t, .. } if *c == coll && *r == rec && *t == tag),
                    ) {
                        *d = d.saturating_add(delta);
                        continue;
                    }
                    out.push(Op::Add { coll, rec, tag, delta });
                }
                Op::MapAdd { coll, rec, tag, key, delta } => {
                    if let Some(Op::MapAdd { delta: d, .. }) = out.iter_mut().find(|o| {
                        matches!(o, Op::MapAdd { coll: c, rec: r, tag: t, key: k, .. }
                            if *c == coll && *r == rec && *t == tag && *k == key)
                    }) {
                        *d = d.saturating_add(delta);
                        continue;
                    }
                    out.push(Op::MapAdd { coll, rec, tag, key, delta });
                }
                op => out.push(op),
            }
        }
        self.ops = out;
    }
}

/// The kv entry `ops` write, when they are puts and deletes of that one key of one collection and nothing else: the
/// shape of a write to a kv collection that keeps only its latest entries, whose change the server drops once a
/// newer one for the key arrives (design §5).
pub fn kv_key(ops: &[Op]) -> Option<(CollectionId, &[u8])> {
    let mut out: Option<(CollectionId, &[u8])> = None;
    for op in ops {
        let (Op::KvPut { coll, key, .. } | Op::KvDel { coll, key }) = op else { return None };
        match out {
            Some((c, k)) if c != *coll || k != key.as_slice() => return None,
            Some(_) => {}
            None => out = Some((*coll, key.as_slice())),
        }
    }
    out
}

/// The most months one sealed change's months index names: a change touching records made over more months carries
/// none, and its records stay whole on every device (design §6.3).
pub const MAX_MONTHS: usize = 1024;

/// The months the records `ops` touch were made in ([`RecordId::created_month`]): each op's record, or for a series
/// chunk or a series delete its parent; ids that aren't UUIDv7 have none. A sealed change's months index (design §6.3,
/// §7.2) may name only these.
pub fn created_months(ops: &[Op]) -> std::collections::BTreeSet<u32> {
    ops.iter()
        .filter_map(|op| match (op, op.series_chunk()) {
            (_, Some((key, _))) => Some(key.parent),
            (Op::DeleteSeries { parent, .. }, None) => Some(*parent),
            _ => op.record(),
        })
        .filter_map(|id| id.created_month())
        .collect()
}

/// What `ops` say about series (see [`SeriesIndex`]).
pub fn series_index(ops: &[Op]) -> SeriesIndex {
    let mut chunk: Option<(SeriesKey, u64)> = None;
    let mut only_chunks = !ops.is_empty();
    let mut deleted: Vec<SeriesKey> = Vec::new();
    for op in ops {
        match (op, op.series_chunk()) {
            (_, Some((key, c))) => match &mut chunk {
                Some((k, first)) if *k == key => *first = (*first).min(c.seq),
                Some(_) => only_chunks = false,
                None => chunk = Some((key, c.seq)),
            },
            (Op::DeleteSeries { coll, parent }, None) => {
                only_chunks = false;
                let key = SeriesKey { coll: *coll, parent: *parent };
                if !deleted.contains(&key) {
                    deleted.push(key);
                }
            }
            _ => only_chunks = false,
        }
    }
    SeriesIndex { chunk: chunk.filter(|_| only_chunks), deleted }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_key_is_one_key_and_nothing_else() {
        let (a, b) = (CollectionId(1), CollectionId(2));
        let put = |coll, key: &[u8]| Op::KvPut { coll, key: key.to_vec(), value: Value::I64(1), expires_at: None };
        let del = |coll, key: &[u8]| Op::KvDel { coll, key: key.to_vec() };
        assert_eq!(kv_key(&[put(a, b"k")]), Some((a, &b"k"[..])));
        assert_eq!(kv_key(&[put(a, b"k"), del(a, b"k"), put(a, b"k")]), Some((a, &b"k"[..])));
        assert_eq!(kv_key(&[]), None);
        assert_eq!(kv_key(&[put(a, b"k"), put(a, b"j")]), None);
        assert_eq!(kv_key(&[put(a, b"k"), put(b, b"k")]), None);
        let other = Op::Delete { coll: a, rec: RecordId::from_bytes([1; 16]) };
        assert_eq!(kv_key(&[put(a, b"k"), other]), None);
    }
}
