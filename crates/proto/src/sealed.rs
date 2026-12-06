//! The sealed change (design §7.2) to and from `SealedChange`. Lossless both ways, so the device signature over
//! the header still verifies after a trip through the wire: a first change's all-zero `prev_hash` travels empty,
//! and exposed metadata travels as bytes values.

use teisync_crypto::sealed::{SealedChange, SealedHeader};
use teisync_foundation::{ChangeId, DeviceId, Hlc, SpaceId};

use crate::error::ProtoError;
use crate::pb::{self, ValueMsg, value_msg::Kind};

fn fixed<const N: usize>(field: &'static str, b: &[u8]) -> Result<[u8; N], ProtoError> {
    <[u8; N]>::try_from(b).map_err(|_| ProtoError::Bad(field))
}

fn id16(field: &'static str, b: &[u8]) -> Result<[u8; 16], ProtoError> {
    <[u8; 16]>::try_from(b).map_err(|_| ProtoError::IdLength { field, len: b.len() })
}

fn narrow<T: TryFrom<u64>>(field: &'static str, v: impl Into<u64>) -> Result<T, ProtoError> {
    T::try_from(v.into()).map_err(|_| ProtoError::Bad(field))
}

impl From<SealedHeader> for pb::SealedHeader {
    fn from(h: SealedHeader) -> Self {
        Self {
            v: h.v.into(),
            suite: h.suite.into(),
            space_id: h.space.as_bytes().to_vec(),
            epoch: h.epoch.into(),
            change_id: h.change_id.as_bytes().to_vec(),
            device_id: h.device.as_bytes().to_vec(),
            device_seq: h.device_seq,
            collection: h.collection.to_vec(),
            prev_hash: if h.prev_hash == [0; 32] { Vec::new() } else { h.prev_hash.to_vec() },
            exposed: h.exposed.into_iter().map(|(k, v)| (k, ValueMsg { kind: Some(Kind::BytesValue(v)) })).collect(),
            size_class: h.size_class.into(),
            ext: h.ext.into_iter().collect(),
            hlc: h.hlc.as_u64(),
        }
    }
}

impl TryFrom<pb::SealedHeader> for SealedHeader {
    type Error = ProtoError;

    fn try_from(m: pb::SealedHeader) -> Result<Self, ProtoError> {
        Ok(Self {
            v: narrow("SealedHeader.v", m.v)?,
            suite: u8::try_from(m.suite).map_err(|_| ProtoError::Bad("SealedHeader.suite"))?,
            space: SpaceId::from_bytes(id16("SealedHeader.space_id", &m.space_id)?),
            epoch: narrow("SealedHeader.epoch", m.epoch)?,
            change_id: ChangeId::from_bytes(id16("SealedHeader.change_id", &m.change_id)?),
            device: DeviceId::from_bytes(id16("SealedHeader.device_id", &m.device_id)?),
            device_seq: m.device_seq,
            hlc: Hlc::from_u64(m.hlc),
            collection: fixed("SealedHeader.collection", &m.collection)?,
            prev_hash: if m.prev_hash.is_empty() { [0; 32] } else { fixed("SealedHeader.prev_hash", &m.prev_hash)? },
            exposed: m
                .exposed
                .into_iter()
                .map(|(k, v)| match v.kind {
                    Some(Kind::BytesValue(b)) => Ok((k, b)),
                    _ => Err(ProtoError::Bad("SealedHeader.exposed")),
                })
                .collect::<Result<_, _>>()?,
            size_class: narrow("SealedHeader.size_class", m.size_class)?,
            ext: m.ext.into_iter().collect(),
        })
    }
}

impl From<SealedChange> for pb::SealedChange {
    fn from(s: SealedChange) -> Self {
        Self {
            header: Some(s.header.into()),
            nonce: s.nonce.to_vec(),
            ciphertext: s.ciphertext,
            sig: s.sig.to_vec(),
            stamps: s.stamps.into_iter().collect(),
        }
    }
}

impl TryFrom<pb::SealedChange> for SealedChange {
    type Error = ProtoError;

    fn try_from(m: pb::SealedChange) -> Result<Self, ProtoError> {
        Ok(Self {
            header: m.header.ok_or(ProtoError::Missing("SealedChange.header"))?.try_into()?,
            nonce: fixed("SealedChange.nonce", &m.nonce)?,
            ciphertext: m.ciphertext,
            sig: fixed("SealedChange.sig", &m.sig)?,
            stamps: m.stamps.into_iter().collect(),
        })
    }
}
