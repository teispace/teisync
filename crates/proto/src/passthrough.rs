//! `OpMsg` and `FieldStateMsg`, hand-written so a oneof member newer than this build survives (design §14.1
//! G2/G3: merge kinds are additive by tag, and old devices keep unknown ops and pass them through).
//!
//! prost skips fields it doesn't know, so the generated types would decode a newer op as an `OpMsg` with no op,
//! and the change would be refused. These keep the fields they don't declare as they were encoded (key and value,
//! in order) in `unknown`, and write them back after the known member: a message that held only unknown fields
//! encodes to the same bytes it was decoded from. The oneofs and the messages they carry are prost's.

use prost::bytes::{Buf, BufMut};
use prost::encoding::{DecodeContext, WireType, encode_key, encode_varint, encoded_len_varint};
use prost::{DecodeError, Message};

use crate::pb::{field_state_msg, op_msg};

pub(crate) mod tags {
    include!(concat!(env!("OUT_DIR"), "/known/tags.rs"));
}

/// One deterministic effect (`teisync.sync.v1.OpMsg`).
#[derive(Clone, PartialEq, Default, Debug)]
pub struct OpMsg {
    /// The op, when this build knows its kind.
    pub op: Option<op_msg::Op>,
    /// The fields this build doesn't know, as encoded (each key and value, in the order they came): a newer op.
    pub unknown: Vec<u8>,
}

/// A field's merged state (`teisync.sync.v1.FieldStateMsg`).
#[derive(Clone, PartialEq, Default, Debug)]
pub struct FieldStateMsg {
    /// The state, when this build knows its kind.
    pub state: Option<field_state_msg::State>,
    /// The fields this build doesn't know, as encoded (each key and value, in the order they came): a newer state.
    pub unknown: Vec<u8>,
}

impl Message for OpMsg {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if let Some(op) = &self.op {
            op.encode(buf);
        }
        buf.put_slice(&self.unknown);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        if tags::OPMSG.contains(&tag) {
            op_msg::Op::merge(&mut self.op, tag, wire_type, buf, ctx)
        } else {
            keep(&mut self.unknown, tag, wire_type, buf, ctx)
        }
    }

    fn encoded_len(&self) -> usize {
        self.op.as_ref().map_or(0, op_msg::Op::encoded_len) + self.unknown.len()
    }

    fn clear(&mut self) {
        self.op = None;
        self.unknown.clear();
    }
}

impl Message for FieldStateMsg {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if let Some(state) = &self.state {
            state.encode(buf);
        }
        buf.put_slice(&self.unknown);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        if tags::FIELDSTATEMSG.contains(&tag) {
            field_state_msg::State::merge(&mut self.state, tag, wire_type, buf, ctx)
        } else {
            keep(&mut self.unknown, tag, wire_type, buf, ctx)
        }
    }

    fn encoded_len(&self) -> usize {
        self.state.as_ref().map_or(0, field_state_msg::State::encoded_len) + self.unknown.len()
    }

    fn clear(&mut self) {
        self.state = None;
        self.unknown.clear();
    }
}

/// Appends one field this build doesn't know to `out`: its key, then its value as it was on the wire. Lengths and
/// varints are written back in their shortest form, as every protobuf encoder writes them. proto3 has no groups:
/// one is refused, as prost refuses a field of the wrong wire type.
fn keep(
    out: &mut Vec<u8>,
    tag: u32,
    wire_type: WireType,
    buf: &mut impl Buf,
    ctx: DecodeContext,
) -> Result<(), DecodeError> {
    use prost::encoding::{bytes, fixed32, fixed64, uint64};
    match wire_type {
        WireType::Varint => {
            let mut v = 0;
            uint64::merge(wire_type, &mut v, buf, ctx)?;
            encode_key(tag, wire_type, out);
            encode_varint(v, out);
        }
        WireType::SixtyFourBit => {
            let mut v = 0;
            fixed64::merge(wire_type, &mut v, buf, ctx)?;
            encode_key(tag, wire_type, out);
            out.put_u64_le(v);
        }
        WireType::ThirtyTwoBit => {
            let mut v = 0;
            fixed32::merge(wire_type, &mut v, buf, ctx)?;
            encode_key(tag, wire_type, out);
            out.put_u32_le(v);
        }
        WireType::LengthDelimited => {
            let mut v: Vec<u8> = Vec::new();
            bytes::merge(wire_type, &mut v, buf, ctx)?;
            encode_key(tag, wire_type, out);
            out.reserve(encoded_len_varint(v.len() as u64) + v.len());
            encode_varint(v.len() as u64, out);
            out.extend_from_slice(&v);
        }
        // Refused with prost's own error for a field of the wrong wire type.
        WireType::StartGroup | WireType::EndGroup => {
            prost::encoding::check_wire_type(WireType::LengthDelimited, wire_type)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field this build doesn't declare, of every wire type, between known ones.
    #[test]
    fn unknown_fields_are_kept_and_written_back() {
        let mut wire = Vec::new();
        encode_key(97, WireType::LengthDelimited, &mut wire);
        encode_varint(3, &mut wire);
        wire.extend_from_slice(&[0x08, 0x96, 0x01]);
        encode_key(98, WireType::Varint, &mut wire);
        encode_varint(300, &mut wire);
        encode_key(99, WireType::SixtyFourBit, &mut wire);
        wire.put_u64_le(7);
        encode_key(100, WireType::ThirtyTwoBit, &mut wire);
        wire.put_u32_le(9);
        let m = OpMsg::decode(wire.as_slice()).unwrap();
        assert_eq!((m.op.is_none(), m.unknown.as_slice()), (true, wire.as_slice()));
        assert_eq!(m.encode_to_vec(), wire);
        assert_eq!(m.encoded_len(), wire.len());

        let s = FieldStateMsg::decode(wire.as_slice()).unwrap();
        assert_eq!((s.state.is_none(), s.encode_to_vec()), (true, wire));
    }

    #[test]
    fn known_members_decode_as_before() {
        let known =
            OpMsg { op: Some(op_msg::Op::Delete(op_msg::Delete { coll: 1, rec: vec![1; 16] })), unknown: Vec::new() };
        let back = OpMsg::decode(known.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, known);
    }

    #[test]
    fn groups_and_truncated_fields_are_refused() {
        let mut group = Vec::new();
        encode_key(97, WireType::StartGroup, &mut group);
        encode_key(97, WireType::EndGroup, &mut group);
        assert!(OpMsg::decode(group.as_slice()).is_err());
        let mut short = Vec::new();
        encode_key(97, WireType::LengthDelimited, &mut short);
        encode_varint(5, &mut short);
        short.push(1);
        assert!(OpMsg::decode(short.as_slice()).is_err());
        let mut fixed = Vec::new();
        encode_key(97, WireType::SixtyFourBit, &mut fixed);
        fixed.push(1);
        assert!(FieldStateMsg::decode(fixed.as_slice()).is_err());
    }
}
