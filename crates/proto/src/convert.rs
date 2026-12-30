//! Lossless conversions between the generated messages and the engine's types. Ids travel as 16 bytes; anything
//! else is refused with [`ProtoError::IdLength`]. Engine to wire is infallible except for ops this protocol
//! version can't carry; wire to engine checks every id and required field.

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{
    BlobRefBytes, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq, SeriesKey,
    SpaceId, Stamp, Value, collect_map,
};
use teisync_merge::{ChangeSet, FieldState, MutationCall, Op, Record, SeriesChunk, SeriesIndex, SetElement, Tally};

use crate::error::ProtoError;
use crate::pb::{
    ChangeSetMsg, ErrorCode, FieldStateMsg, FieldValue, KvIndexMsg, MonthsIndexMsg, MutationCallMsg, OpMsg, RecordMsg,
    SeriesIndexMsg, SeriesRef, StampMsg, ValueList, ValueMap, ValueMsg, field_state_msg as fs, op_msg, value_msg,
};

fn id16(field: &'static str, bytes: &[u8]) -> Result<[u8; 16], ProtoError> {
    <[u8; 16]>::try_from(bytes).map_err(|_| ProtoError::IdLength { field, len: bytes.len() })
}

fn record_id(field: &'static str, bytes: &[u8]) -> Result<RecordId, ProtoError> {
    id16(field, bytes).map(RecordId::from_bytes)
}

fn change_id(field: &'static str, bytes: &[u8]) -> Result<ChangeId, ProtoError> {
    id16(field, bytes).map(ChangeId::from_bytes)
}

fn value(field: &'static str, v: Option<ValueMsg>) -> Result<Value, ProtoError> {
    v.ok_or(ProtoError::Missing(field))?.try_into()
}

fn stamp(field: &'static str, s: Option<StampMsg>) -> Result<Stamp, ProtoError> {
    s.ok_or(ProtoError::Missing(field))?.try_into()
}

// ---- values ----

impl From<Value> for ValueMsg {
    fn from(v: Value) -> Self {
        use value_msg::Kind;
        let kind = match v {
            Value::Null => Kind::NullValue(true),
            Value::Bool(b) => Kind::BoolValue(b),
            Value::I64(i) => Kind::I64Value(i),
            Value::F64(f) => Kind::F64Value(f),
            Value::Text(t) => Kind::TextValue(t),
            Value::Bytes(b) => Kind::BytesValue(b),
            Value::Uuid(u) => Kind::UuidValue(u.to_vec()),
            Value::List(items) => Kind::ListValue(ValueList { items: items.into_iter().map(Into::into).collect() }),
            Value::Map(m) => {
                Kind::MapValue(ValueMap { entries: collect_map(m.into_iter().map(|(k, v)| (k, v.into())).collect()) })
            }
            Value::Blob(b) => Kind::BlobValue(b.0),
        };
        Self { kind: Some(kind) }
    }
}

impl TryFrom<ValueMsg> for Value {
    type Error = ProtoError;

    fn try_from(m: ValueMsg) -> Result<Self, ProtoError> {
        use value_msg::Kind;
        Ok(match m.kind.ok_or(ProtoError::Missing("ValueMsg.kind"))? {
            Kind::NullValue(_) => Self::Null,
            Kind::BoolValue(b) => Self::Bool(b),
            Kind::I64Value(i) => Self::I64(i),
            Kind::F64Value(f) => Self::F64(f),
            Kind::TextValue(t) => Self::Text(t),
            Kind::BytesValue(b) => Self::Bytes(b),
            Kind::UuidValue(u) => Self::Uuid(id16("ValueMsg.uuid_value", &u)?),
            Kind::ListValue(l) => Self::List(l.items.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?),
            Kind::MapValue(m) => {
                Self::Map(collect_map(m.entries.into_iter().map(|(k, v)| Ok((k, v.try_into()?))).collect::<Result<
                    _,
                    ProtoError,
                >>(
                )?))
            }
            Kind::BlobValue(b) => Self::Blob(BlobRefBytes(b)),
        })
    }
}

// ---- stamps ----

impl From<Stamp> for StampMsg {
    fn from(s: Stamp) -> Self {
        Self { hlc: s.hlc.as_u64(), device_id: s.device.as_bytes().to_vec() }
    }
}

impl TryFrom<StampMsg> for Stamp {
    type Error = ProtoError;

    fn try_from(m: StampMsg) -> Result<Self, ProtoError> {
        Ok(Self::new(Hlc::from_u64(m.hlc), DeviceId::from_bytes(id16("StampMsg.device_id", &m.device_id)?)))
    }
}

// ---- mutations and ops ----

impl From<MutationCall> for MutationCallMsg {
    fn from(m: MutationCall) -> Self {
        Self { name: m.name, version: m.version, args: Some(m.args.into()) }
    }
}

impl TryFrom<MutationCallMsg> for MutationCall {
    type Error = ProtoError;

    fn try_from(m: MutationCallMsg) -> Result<Self, ProtoError> {
        Ok(Self { name: m.name, version: m.version, args: value("MutationCallMsg.args", m.args)? })
    }
}

impl TryFrom<Op> for OpMsg {
    type Error = ProtoError;

    #[allow(clippy::too_many_lines)] // one arm per op
    fn try_from(op: Op) -> Result<Self, ProtoError> {
        use op_msg::Op as P;
        let r = |rec: RecordId| rec.as_bytes().to_vec();
        let op = match op {
            Op::Create { coll, rec, fields } => P::Create(op_msg::Create {
                coll: coll.0,
                rec: r(rec),
                fields: fields.into_iter().map(|(t, v)| FieldValue { tag: t.0, value: Some(v.into()) }).collect(),
            }),
            Op::Set { coll, rec, tag, value } => {
                P::Set(op_msg::Set { coll: coll.0, rec: r(rec), tag: tag.0, value: Some(value.into()) })
            }
            Op::Resolve { coll, rec, tag, value } => {
                P::Resolve(op_msg::Resolve { coll: coll.0, rec: r(rec), tag: tag.0, value: Some(value.into()) })
            }
            Op::Add { coll, rec, tag, delta } => P::Add(op_msg::Add { coll: coll.0, rec: r(rec), tag: tag.0, delta }),
            Op::SetAdd { coll, rec, tag, elem } => {
                P::SetAdd(op_msg::SetAdd { coll: coll.0, rec: r(rec), tag: tag.0, elem: Some(elem.into()) })
            }
            Op::SetRemove { coll, rec, tag, elem, observed } => P::SetRemove(op_msg::SetRemove {
                coll: coll.0,
                rec: r(rec),
                tag: tag.0,
                elem: Some(elem.into()),
                observed: observed.iter().map(|c| c.as_bytes().to_vec()).collect(),
            }),
            Op::Put { coll, rec, tag, key, value } => {
                P::Put(op_msg::Put { coll: coll.0, rec: r(rec), tag: tag.0, key, value: Some(value.into()) })
            }
            Op::Del { coll, rec, tag, key } => P::Del(op_msg::Del { coll: coll.0, rec: r(rec), tag: tag.0, key }),
            Op::Append { coll, rec, items, series } => {
                let (parent, seq, points) =
                    series.map_or((Vec::new(), 0, Vec::new()), |s| (r(s.parent), s.seq, s.points));
                P::Append(op_msg::Append {
                    coll: coll.0,
                    rec: r(rec),
                    items: items.into_iter().map(Into::into).collect(),
                    parent,
                    seq,
                    points,
                })
            }
            Op::Text { coll, rec, tag, update } => {
                P::Text(op_msg::Text { coll: coll.0, rec: r(rec), tag: tag.0, update })
            }
            Op::Delete { coll, rec } => P::Delete(op_msg::Delete { coll: coll.0, rec: r(rec) }),
            Op::Restore { coll, rec } => P::Restore(op_msg::Restore { coll: coll.0, rec: r(rec) }),
            Op::Move { coll, rec, to_space } => {
                P::Move(op_msg::Move { coll: coll.0, rec: r(rec), to_space: to_space.as_bytes().to_vec() })
            }
            Op::KvPut { coll, key, value, expires_at } => {
                P::KvPut(op_msg::KvPut { coll: coll.0, key, value: Some(value.into()), expires_at })
            }
            Op::KvDel { coll, key } => P::KvDel(op_msg::KvDel { coll: coll.0, key }),
            Op::DeleteSeries { coll, parent } => {
                P::DeleteSeries(op_msg::DeleteSeries { coll: coll.0, parent: r(parent) })
            }
            Op::Reset { coll, rec, tag, generation, value } => {
                P::Reset(op_msg::Reset { coll: coll.0, rec: r(rec), tag: tag.0, generation, value: Some(value.into()) })
            }
            Op::MapAdd { coll, rec, tag, key, delta } => {
                P::MapAdd(op_msg::MapAdd { coll: coll.0, rec: r(rec), tag: tag.0, key, delta })
            }
            Op::MapSetAdd { coll, rec, tag, key, elem } => {
                P::MapSetAdd(op_msg::MapSetAdd { coll: coll.0, rec: r(rec), tag: tag.0, key, elem: Some(elem.into()) })
            }
            Op::MapSetRemove { coll, rec, tag, key, elem, observed } => P::MapSetRemove(op_msg::MapSetRemove {
                coll: coll.0,
                rec: r(rec),
                tag: tag.0,
                key,
                elem: Some(elem.into()),
                observed: observed.iter().map(|c| c.as_bytes().to_vec()).collect(),
            }),
            Op::Redirect { coll, rec, to } => P::Redirect(op_msg::Redirect { coll: coll.0, rec: r(rec), to: r(to) }),
            // Passed on as it came; bytes that don't read back as an unknown op would change what it is.
            Op::Unknown { bytes } => {
                let back =
                    <Self as prost::Message>::decode(bytes.as_slice()).map_err(|_| ProtoError::Bad("OpMsg.unknown"))?;
                if back.op.is_some() || back.unknown.is_empty() || back.unknown != bytes {
                    return Err(ProtoError::Bad("OpMsg.unknown"));
                }
                return Ok(back);
            }
            _ => return Err(ProtoError::UnsupportedOp),
        };
        Ok(Self { op: Some(op), unknown: Vec::new() })
    }
}

impl TryFrom<OpMsg> for Op {
    type Error = ProtoError;

    #[allow(clippy::too_many_lines)] // one arm per op
    fn try_from(m: OpMsg) -> Result<Self, ProtoError> {
        use op_msg::Op as P;
        let c = CollectionId;
        let t = FieldTag;
        let op = match m.op {
            Some(op) => op,
            // An op newer than this build: kept as it came, and skipped by every apply (design §14.1 G2/G3).
            None if !m.unknown.is_empty() => return Ok(Self::Unknown { bytes: m.unknown }),
            None => return Err(ProtoError::Missing("OpMsg.op")),
        };
        Ok(match op {
            P::Create(o) => Self::Create {
                coll: c(o.coll),
                rec: record_id("Create.rec", &o.rec)?,
                fields: o
                    .fields
                    .into_iter()
                    .map(|f| Ok((t(f.tag), value("FieldValue.value", f.value)?)))
                    .collect::<Result<_, ProtoError>>()?,
            },
            P::Set(o) => Self::Set {
                coll: c(o.coll),
                rec: record_id("Set.rec", &o.rec)?,
                tag: t(o.tag),
                value: value("Set.value", o.value)?,
            },
            P::Resolve(o) => Self::Resolve {
                coll: c(o.coll),
                rec: record_id("Resolve.rec", &o.rec)?,
                tag: t(o.tag),
                value: value("Resolve.value", o.value)?,
            },
            P::Add(o) => {
                Self::Add { coll: c(o.coll), rec: record_id("Add.rec", &o.rec)?, tag: t(o.tag), delta: o.delta }
            }
            P::SetAdd(o) => Self::SetAdd {
                coll: c(o.coll),
                rec: record_id("SetAdd.rec", &o.rec)?,
                tag: t(o.tag),
                elem: value("SetAdd.elem", o.elem)?,
            },
            P::SetRemove(o) => Self::SetRemove {
                coll: c(o.coll),
                rec: record_id("SetRemove.rec", &o.rec)?,
                tag: t(o.tag),
                elem: value("SetRemove.elem", o.elem)?,
                observed: o.observed.iter().map(|b| change_id("SetRemove.observed", b)).collect::<Result<_, _>>()?,
            },
            P::Put(o) => Self::Put {
                coll: c(o.coll),
                rec: record_id("Put.rec", &o.rec)?,
                tag: t(o.tag),
                key: o.key,
                value: value("Put.value", o.value)?,
            },
            P::Del(o) => Self::Del { coll: c(o.coll), rec: record_id("Del.rec", &o.rec)?, tag: t(o.tag), key: o.key },
            P::Append(o) => Self::Append {
                coll: c(o.coll),
                rec: record_id("Append.rec", &o.rec)?,
                series: if o.parent.is_empty() {
                    None
                } else {
                    if !o.items.is_empty() {
                        return Err(ProtoError::Bad("Append.items (a series chunk has none)"));
                    }
                    Some(SeriesChunk { parent: record_id("Append.parent", &o.parent)?, seq: o.seq, points: o.points })
                },
                items: o.items.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
            },
            P::Text(o) => {
                Self::Text { coll: c(o.coll), rec: record_id("Text.rec", &o.rec)?, tag: t(o.tag), update: o.update }
            }
            P::Delete(o) => Self::Delete { coll: c(o.coll), rec: record_id("Delete.rec", &o.rec)? },
            P::Restore(o) => Self::Restore { coll: c(o.coll), rec: record_id("Restore.rec", &o.rec)? },
            P::Move(o) => Self::Move {
                coll: c(o.coll),
                rec: record_id("Move.rec", &o.rec)?,
                to_space: SpaceId::from_bytes(id16("Move.to_space", &o.to_space)?),
            },
            P::KvPut(o) => Self::KvPut {
                coll: c(o.coll),
                key: o.key,
                value: value("KvPut.value", o.value)?,
                expires_at: o.expires_at,
            },
            P::KvDel(o) => Self::KvDel { coll: c(o.coll), key: o.key },
            P::DeleteSeries(o) => {
                Self::DeleteSeries { coll: c(o.coll), parent: record_id("DeleteSeries.parent", &o.parent)? }
            }
            P::Reset(o) => Self::Reset {
                coll: c(o.coll),
                rec: record_id("Reset.rec", &o.rec)?,
                tag: t(o.tag),
                generation: o.generation,
                value: value("Reset.value", o.value)?,
            },
            op @ (P::MapAdd(_) | P::MapSetAdd(_) | P::MapSetRemove(_)) => keyed(op)?,
            P::Redirect(o) => Self::Redirect {
                coll: c(o.coll),
                rec: record_id("Redirect.rec", &o.rec)?,
                to: record_id("Redirect.to", &o.to)?,
            },
        })
    }
}

/// An op on one key of a `map<counter>` or `map<set>` field.
fn keyed(op: op_msg::Op) -> Result<Op, ProtoError> {
    use op_msg::Op as P;
    let (c, t) = (CollectionId, FieldTag);
    Ok(match op {
        P::MapAdd(o) => Op::MapAdd {
            coll: c(o.coll),
            rec: record_id("MapAdd.rec", &o.rec)?,
            tag: t(o.tag),
            key: o.key,
            delta: o.delta,
        },
        P::MapSetAdd(o) => Op::MapSetAdd {
            coll: c(o.coll),
            rec: record_id("MapSetAdd.rec", &o.rec)?,
            tag: t(o.tag),
            key: o.key,
            elem: value("MapSetAdd.elem", o.elem)?,
        },
        P::MapSetRemove(o) => Op::MapSetRemove {
            coll: c(o.coll),
            rec: record_id("MapSetRemove.rec", &o.rec)?,
            tag: t(o.tag),
            key: o.key,
            elem: value("MapSetRemove.elem", o.elem)?,
            observed: o.observed.iter().map(|b| change_id("MapSetRemove.observed", b)).collect::<Result<_, _>>()?,
        },
        _ => return Err(ProtoError::Bad("not a map key op")),
    })
}

// ---- series index (the sealed header's ext slot) ----

/// The sealed header's `ext` key that carries a change's [`SeriesIndex`] (design §7.2).
pub const EXT_SERIES: u32 = 2;

/// The sealed header's `ext` key that carries a franked message's record and commitment
/// (`teisync_crypto::franking::Franking`, 48 bytes; design §7.6).
pub const EXT_FRANKING: u32 = 1;

/// The sealed header's `ext` key that carries the blinded key a change writes in a kv collection that keeps only its
/// latest entries (design §5, §7.2).
pub const EXT_KV: u32 = 3;

/// The sealed header's `ext` key that carries the months the records a change touches were made in, for load by
/// recency in private spaces (design §6.3, §7.2).
pub const EXT_MONTHS: u32 = 4;

/// The most months one change's months index names: a change touching records made over more months carries none.
pub const MAX_MONTHS: usize = teisync_merge::MAX_MONTHS;

/// The sealed change's stamp key that carries the server's franking tag (32 bytes; design §7.6).
pub const STAMP_FRANKING_TAG: u32 = 1;

fn series_ref(k: SeriesKey) -> SeriesRef {
    SeriesRef { coll: k.coll.0, parent: k.parent.as_bytes().to_vec() }
}

fn series_key(m: &SeriesRef) -> Result<SeriesKey, ProtoError> {
    Ok(SeriesKey { coll: CollectionId(m.coll), parent: record_id("SeriesRef.parent", &m.parent)? })
}

/// The ext entry for a change's series index; `None` when the change says nothing about series.
pub fn series_ext(index: &SeriesIndex) -> Option<Vec<u8>> {
    use prost::Message as _;
    if index.is_empty() {
        return None;
    }
    let msg = SeriesIndexMsg {
        chunk: index.chunk.map(|(k, _)| series_ref(k)),
        chunk_seq: index.chunk.map_or(0, |(_, s)| s),
        deleted: index.deleted.iter().copied().map(series_ref).collect(),
    };
    Some(msg.encode_to_vec())
}

/// Reads the series index from a sealed header's ext slot (empty when absent).
pub fn series_from_ext(ext: &BTreeMap<u32, Vec<u8>>) -> Result<SeriesIndex, ProtoError> {
    use prost::Message as _;
    let Some(b) = ext.get(&EXT_SERIES) else { return Ok(SeriesIndex::default()) };
    let m = SeriesIndexMsg::decode(b.as_slice())?;
    let index = SeriesIndex {
        chunk: m.chunk.as_ref().map(series_key).transpose()?.map(|k| (k, m.chunk_seq)),
        deleted: m.deleted.iter().map(series_key).collect::<Result<_, _>>()?,
    };
    if index.is_empty() {
        return Err(ProtoError::Bad("SeriesIndexMsg (empty)"));
    }
    Ok(index)
}

/// The ext entry for the blinded key a change writes in kv collection `coll`, a collection that keeps only its
/// latest entries.
pub fn kv_ext(coll: CollectionId, key: [u8; 16]) -> Vec<u8> {
    use prost::Message as _;
    KvIndexMsg { coll: coll.0, key: key.to_vec() }.encode_to_vec()
}

/// Reads the blinded kv key from a sealed header's ext slot (`None` when absent).
pub fn kv_from_ext(ext: &BTreeMap<u32, Vec<u8>>) -> Result<Option<(CollectionId, [u8; 16])>, ProtoError> {
    use prost::Message as _;
    let Some(b) = ext.get(&EXT_KV) else { return Ok(None) };
    let m = KvIndexMsg::decode(b.as_slice())?;
    let key = <[u8; 16]>::try_from(m.key.as_slice()).map_err(|_| ProtoError::Bad("KvIndexMsg.key"))?;
    Ok(Some((CollectionId(m.coll), key)))
}

/// The ext entry for the blinded months a change's records were made in (see [`MonthsIndexMsg`]); `None` when it
/// names none or more than [`MAX_MONTHS`].
pub fn months_ext(buckets: &BTreeSet<[u8; 16]>) -> Option<Vec<u8>> {
    use prost::Message as _;
    if buckets.is_empty() || buckets.len() > MAX_MONTHS {
        return None;
    }
    Some(MonthsIndexMsg { buckets: buckets.iter().map(|b| b.to_vec()).collect() }.encode_to_vec())
}

/// Reads the blinded months index from a sealed header's ext slot (`None` when absent). Refuses one that names no
/// bucket or more than [`MAX_MONTHS`], a bucket that isn't 16 bytes, or buckets not in ascending order each once.
pub fn months_from_ext(ext: &BTreeMap<u32, Vec<u8>>) -> Result<Option<BTreeSet<[u8; 16]>>, ProtoError> {
    use prost::Message as _;
    let Some(b) = ext.get(&EXT_MONTHS) else { return Ok(None) };
    let m = MonthsIndexMsg::decode(b.as_slice())?;
    let bad = ProtoError::Bad("MonthsIndexMsg.buckets");
    if m.buckets.is_empty() || m.buckets.len() > MAX_MONTHS || !m.buckets.windows(2).all(|w| w[0] < w[1]) {
        return Err(bad);
    }
    let buckets = m.buckets.iter().map(|b| <[u8; 16]>::try_from(b.as_slice())).collect::<Result<_, _>>();
    buckets.map(Some).map_err(|_| bad)
}

// ---- change sets ----

impl TryFrom<ChangeSet> for ChangeSetMsg {
    type Error = ProtoError;

    fn try_from(c: ChangeSet) -> Result<Self, ProtoError> {
        Ok(Self {
            change_id: c.change_id.as_bytes().to_vec(),
            space_id: c.space_id.as_bytes().to_vec(),
            device_id: c.device_id.as_bytes().to_vec(),
            device_seq: c.device_seq.0,
            base_seq: c.base_seq.0,
            hlc: c.hlc.as_u64(),
            schema: c.schema,
            mutation: c.mutation.map(Into::into),
            ops: c.ops.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
        })
    }
}

/// `change` encoded, as sealing encodes it: the bytes its device signs. The same change always gives the same bytes, in
/// a build that knows more fields too (a field that isn't set isn't written).
pub fn change_bytes(change: &ChangeSet) -> Result<Vec<u8>, ProtoError> {
    Ok(prost::Message::encode_to_vec(&ChangeSetMsg::try_from(change.clone())?))
}

impl TryFrom<ChangeSetMsg> for ChangeSet {
    type Error = ProtoError;

    fn try_from(m: ChangeSetMsg) -> Result<Self, ProtoError> {
        Ok(Self {
            change_id: change_id("ChangeSetMsg.change_id", &m.change_id)?,
            space_id: SpaceId::from_bytes(id16("ChangeSetMsg.space_id", &m.space_id)?),
            device_id: DeviceId::from_bytes(id16("ChangeSetMsg.device_id", &m.device_id)?),
            device_seq: DeviceSeq(m.device_seq),
            base_seq: Seq(m.base_seq),
            hlc: Hlc::from_u64(m.hlc),
            schema: m.schema,
            mutation: m.mutation.map(TryInto::try_into).transpose()?,
            ops: m.ops.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
        })
    }
}

// ---- record state ----

impl From<FieldState> for FieldStateMsg {
    fn from(f: FieldState) -> Self {
        use fs::State;
        let state = match f {
            FieldState::Register { value, stamp } => {
                State::Register(fs::Register { value: Some(value.into()), stamp: Some(stamp.into()) })
            }
            FieldState::Review { value, stamp, conflicts, resolved } => State::Review(fs::Review {
                value: Some(value.into()),
                stamp: Some(stamp.into()),
                conflicts: conflicts
                    .into_iter()
                    .map(|(s, v)| fs::Conflict { stamp: Some(s.into()), value: Some(v.into()) })
                    .collect(),
                resolved: Some(resolved.into()),
            }),
            FieldState::Counter(t) => State::Counter(counter_msg(t)),
            FieldState::Set(elements) => State::Set(set_msg(elements)),
            FieldState::MapCounter(keys) => State::MapCounter(fs::MapCounter {
                entries: keys.into_iter().map(|(k, t)| (k, counter_msg(t))).collect(),
            }),
            FieldState::MapSet(keys) => {
                State::MapSet(fs::MapSet { entries: keys.into_iter().map(|(k, e)| (k, set_msg(e))).collect() })
            }
            FieldState::Unknown(bytes) => return Self { state: None, unknown: bytes },
            FieldState::Ranked { value, stamp, generation } => {
                State::Ranked(fs::Ranked { value: Some(value.into()), stamp: Some(stamp.into()), generation })
            }
            FieldState::Claim { value, stamp, seq, change } => State::Claim(fs::Claim {
                value: Some(value.into()),
                stamp: Some(stamp.into()),
                seq: seq.map_or(0, |s| s.0),
                change_id: change.as_bytes().to_vec(),
            }),
            FieldState::Map(entries) => State::Map(fs::Map {
                entries: entries
                    .into_iter()
                    .map(|(k, (s, v))| (k, fs::Entry { stamp: Some(s.into()), value: v.map(Into::into) }))
                    .collect(),
            }),
        };
        Self { state: Some(state), unknown: Vec::new() }
    }
}

/// A counter's state (`counter`, and each key of a `map<counter>`).
fn counter_msg(t: Tally) -> fs::Counter {
    fs::Counter {
        total: t.total,
        deltas: t.recent.into_iter().map(|(c, delta)| fs::Delta { change_id: c.as_bytes().to_vec(), delta }).collect(),
    }
}

/// A set's elements (`set`, and each key of a `map<set>`).
fn set_msg(elements: BTreeMap<Vec<u8>, SetElement>) -> fs::Set {
    fs::Set {
        elements: elements
            .into_values()
            .map(|e| fs::Element {
                value: Some(e.value.into()),
                adds: e.adds.iter().map(|c| c.as_bytes().to_vec()).collect(),
                removed: e.removed.iter().map(|c| c.as_bytes().to_vec()).collect(),
            })
            .collect(),
    }
}

/// A counter read back through `add`, so a peer's oversized list folds the same way ours would.
fn tally(c: fs::Counter) -> Result<Tally, ProtoError> {
    let mut t = Tally { total: c.total, recent: BTreeMap::new() };
    for d in c.deltas {
        t.add(change_id("Delta.change_id", &d.change_id)?, d.delta);
    }
    Ok(t)
}

/// A set's elements read back, keyed by their canonical encoding.
fn set_elements(s: fs::Set) -> Result<BTreeMap<Vec<u8>, SetElement>, ProtoError> {
    let mut out = BTreeMap::new();
    for e in s.elements {
        let v = value("Element.value", e.value)?;
        let adds = e.adds.iter().map(|b| change_id("Element.adds", b)).collect::<Result<BTreeSet<_>, _>>()?;
        let removed = e.removed.iter().map(|b| change_id("Element.removed", b)).collect::<Result<BTreeSet<_>, _>>()?;
        let mut el = SetElement::new(&v);
        el.adds = adds;
        el.removed = removed;
        out.insert(v.canonical(), el);
    }
    Ok(out)
}

impl TryFrom<FieldStateMsg> for FieldState {
    type Error = ProtoError;

    fn try_from(m: FieldStateMsg) -> Result<Self, ProtoError> {
        use fs::State;
        let state = match m.state {
            Some(state) => state,
            // A state newer than this build: kept as it came (design §14.1 G2/G3).
            None if !m.unknown.is_empty() => return Ok(Self::Unknown(m.unknown)),
            None => return Err(ProtoError::Missing("FieldStateMsg.state")),
        };
        Ok(match state {
            State::Register(r) => {
                Self::Register { value: value("Register.value", r.value)?, stamp: stamp("Register.stamp", r.stamp)? }
            }
            State::Review(r) => Self::Review {
                value: value("Review.value", r.value)?,
                stamp: stamp("Review.stamp", r.stamp)?,
                conflicts: r
                    .conflicts
                    .into_iter()
                    .map(|c| Ok((stamp("Conflict.stamp", c.stamp)?, value("Conflict.value", c.value)?)))
                    .collect::<Result<_, ProtoError>>()?,
                // Absent from older writers: nothing resolved yet.
                resolved: r.resolved.map(Stamp::try_from).transpose()?.unwrap_or_default(),
            },
            State::Counter(c) => Self::Counter(tally(c)?),
            State::Set(s) => Self::Set(set_elements(s)?),
            State::MapCounter(m) => Self::MapCounter(
                m.entries.into_iter().map(|(k, c)| Ok((k, tally(c)?))).collect::<Result<_, ProtoError>>()?,
            ),
            State::MapSet(m) => Self::MapSet(
                m.entries.into_iter().map(|(k, s)| Ok((k, set_elements(s)?))).collect::<Result<_, ProtoError>>()?,
            ),
            State::Map(m) => Self::Map(
                m.entries
                    .into_iter()
                    .map(|(k, e)| {
                        let v = e.value.map(Value::try_from).transpose()?;
                        Ok((k, (stamp("Entry.stamp", e.stamp)?, v)))
                    })
                    .collect::<Result<_, ProtoError>>()?,
            ),
            State::Ranked(r) => Self::Ranked {
                value: value("Ranked.value", r.value)?,
                stamp: stamp("Ranked.stamp", r.stamp)?,
                generation: r.generation,
            },
            State::Claim(c) => Self::Claim {
                value: value("Claim.value", c.value)?,
                stamp: stamp("Claim.stamp", c.stamp)?,
                seq: (c.seq != 0).then_some(Seq(c.seq)),
                change: change_id("Claim.change_id", &c.change_id)?,
            },
        })
    }
}

impl From<Record> for RecordMsg {
    fn from(r: Record) -> Self {
        Self {
            coll: r.coll.0,
            id: r.id.as_bytes().to_vec(),
            created: r.created.map(Into::into),
            updated: Some(r.updated.into()),
            deleted: r.deleted.0,
            deleted_stamp: Some(r.deleted.1.into()),
            moved_to: r.moved_to.map(|s| s.as_bytes().to_vec()).unwrap_or_default(),
            fields: r.fields.into_iter().map(|(t, f)| (t.0, f.into())).collect(),
            redirect_to: r.redirect.map(|id| id.as_bytes().to_vec()).unwrap_or_default(),
        }
    }
}

impl TryFrom<RecordMsg> for Record {
    type Error = ProtoError;

    fn try_from(m: RecordMsg) -> Result<Self, ProtoError> {
        Ok(Self {
            coll: CollectionId(m.coll),
            id: record_id("RecordMsg.id", &m.id)?,
            created: m.created.map(Stamp::try_from).transpose()?,
            updated: stamp("RecordMsg.updated", m.updated)?,
            deleted: (m.deleted, stamp("RecordMsg.deleted_stamp", m.deleted_stamp)?),
            moved_to: if m.moved_to.is_empty() {
                None
            } else {
                Some(SpaceId::from_bytes(id16("RecordMsg.moved_to", &m.moved_to)?))
            },
            fields: m
                .fields
                .into_iter()
                .map(|(t, f)| Ok((FieldTag(t), f.try_into()?)))
                .collect::<Result<_, ProtoError>>()?,
            redirect: if m.redirect_to.is_empty() {
                None
            } else {
                Some(record_id("RecordMsg.redirect_to", &m.redirect_to)?)
            },
        })
    }
}

// ---- error codes ----

impl From<ErrorKind> for ErrorCode {
    fn from(k: ErrorKind) -> Self {
        match k {
            ErrorKind::Retry => Self::Retry,
            ErrorKind::Conflict => Self::Conflict,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::Unauthorized => Self::Unauthorized,
            ErrorKind::Forbidden => Self::Forbidden,
            ErrorKind::Quota => Self::Quota,
            ErrorKind::Invalid => Self::Invalid,
            ErrorKind::TooLarge => Self::TooLarge,
            ErrorKind::ClockAhead => Self::ClockAhead,
            ErrorKind::MustResync => Self::MustResync,
            ErrorKind::UpgradeRequired => Self::UpgradeRequired,
            ErrorKind::Corrupt => Self::Corrupt,
            ErrorKind::Io => Self::Io,
            ErrorKind::Unsupported => Self::Unsupported,
            // A kind newer than this protocol version: the closest honest code.
            _ => Self::Internal,
        }
    }
}

impl TryFrom<ErrorCode> for ErrorKind {
    type Error = ProtoError;

    fn try_from(c: ErrorCode) -> Result<Self, ProtoError> {
        Ok(match c {
            ErrorCode::Unspecified => return Err(ProtoError::UnknownEnum { field: "ErrorCode", value: 0 }),
            ErrorCode::Retry => Self::Retry,
            ErrorCode::Conflict => Self::Conflict,
            ErrorCode::NotFound => Self::NotFound,
            ErrorCode::Unauthorized => Self::Unauthorized,
            ErrorCode::Forbidden => Self::Forbidden,
            ErrorCode::Quota => Self::Quota,
            ErrorCode::Invalid => Self::Invalid,
            ErrorCode::TooLarge => Self::TooLarge,
            ErrorCode::ClockAhead => Self::ClockAhead,
            ErrorCode::MustResync => Self::MustResync,
            ErrorCode::UpgradeRequired => Self::UpgradeRequired,
            ErrorCode::Corrupt => Self::Corrupt,
            ErrorCode::Io => Self::Io,
            ErrorCode::Unsupported => Self::Unsupported,
            ErrorCode::Internal => Self::Internal,
        })
    }
}

impl ErrorCode {
    /// The error kind for a raw wire value; unknown values (from newer peers) are an error.
    pub fn kind_of(raw: i32) -> Result<ErrorKind, ProtoError> {
        Self::try_from(raw).map_err(|_| ProtoError::UnknownEnum { field: "ErrorCode", value: raw })?.try_into()
    }
}
