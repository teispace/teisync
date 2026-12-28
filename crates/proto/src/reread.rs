//! Reading stored unknowns again (design §4.3). An op or field state an earlier build didn't know is stored as
//! its encoding ([`Op::Unknown`], [`FieldState::Unknown`]); a build that knows it reads that encoding again and gets
//! the op or state a build that knew it from the start would have stored.

use prost::Message;
use teisync_merge::{ChangeSet, FieldState, Op, Record};

use crate::passthrough::tags;
use crate::pb::{FieldStateMsg, OpMsg};

/// What this build reads: the field numbers of `OpMsg` and `FieldStateMsg`, a digest of the protocol files it was
/// made from (so a new value kind or a new field of an op counts too) and this crate's version, encoded. Stores
/// keep it and read their unknowns again when it changes (an upgrade, or a downgrade).
pub fn known_members() -> Vec<u8> {
    let mut out = Vec::with_capacity(4 * (tags::OPMSG.len() + tags::FIELDSTATEMSG.len()) + 32);
    for list in [tags::OPMSG, tags::FIELDSTATEMSG] {
        out.extend(list.iter().flat_map(|t| t.to_le_bytes()));
        out.push(0xff);
    }
    out.extend(tags::PROTO_DIGEST.to_le_bytes());
    out.extend(env!("CARGO_PKG_VERSION").as_bytes());
    out
}

/// The known op an unknown op reads as in this build; `None` when `op` isn't unknown, this build doesn't know it
/// either, or its encoding doesn't make a valid op (it stays unknown, and is skipped as before).
pub fn reread_op(op: &Op) -> Option<Op> {
    let Op::Unknown { bytes } = op else { return None };
    let msg = OpMsg::decode(bytes.as_slice()).ok()?;
    msg.op.as_ref()?;
    Op::try_from(msg).ok().filter(|op| !op.is_unknown())
}

/// The known state an unknown field state reads as in this build; `None` as for [`reread_op`].
pub fn reread_state(state: &FieldState) -> Option<FieldState> {
    let FieldState::Unknown(bytes) = state else { return None };
    let msg = FieldStateMsg::decode(bytes.as_slice()).ok()?;
    msg.state.as_ref()?;
    FieldState::try_from(msg).ok().filter(|s| !matches!(s, FieldState::Unknown(_)))
}

/// Reads `rec`'s unknown field states again, in place. Returns whether one became known.
pub fn reread_record(rec: &mut Record) -> bool {
    let mut any = false;
    for state in rec.fields.values_mut() {
        if let Some(known) = reread_state(state) {
            *state = known;
            any = true;
        }
    }
    any
}

/// Reads `cs`'s unknown ops again, in place. Returns whether one became known.
pub fn reread_change(cs: &mut ChangeSet) -> bool {
    let mut any = false;
    for op in &mut cs.ops {
        if let Some(known) = reread_op(op) {
            *op = known;
            any = true;
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{ChangeId, CollectionId, FieldTag, Hlc, RecordId, Seq, Stamp, Value};

    use super::*;

    fn reset(rec: RecordId) -> Op {
        Op::Reset { coll: CollectionId(1), rec, tag: FieldTag(2), generation: 3, value: Value::I64(5) }
    }

    /// What a build before `Reset` stored of one: its whole `OpMsg` encoding.
    fn stored_by_an_older_build(op: Op) -> Op {
        Op::Unknown { bytes: OpMsg::try_from(op).unwrap().encode_to_vec() }
    }

    #[test]
    fn an_op_stored_unknown_reads_as_the_op() {
        let rec = RecordId::new_v7(1);
        assert_eq!(reread_op(&stored_by_an_older_build(reset(rec))), Some(reset(rec)));
        assert_eq!(reread_op(&reset(rec)), None, "a known op stays");
        let newer = Op::Unknown { bytes: vec![0x9a, 0x06, 0x00] };
        assert_eq!(reread_op(&newer), None, "still unknown here");

        let mut cs = ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: teisync_foundation::SpaceId::new_v7(1),
            device_id: teisync_foundation::DeviceId::new_random(),
            device_seq: teisync_foundation::DeviceSeq(1),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(1, 0),
            schema: 1,
            mutation: None,
            ops: vec![stored_by_an_older_build(reset(rec)), newer.clone()],
        };
        assert!(reread_change(&mut cs));
        assert_eq!(cs.ops, vec![reset(rec), newer]);
        assert!(!reread_change(&mut cs), "nothing more to read");
    }

    #[test]
    fn a_state_stored_unknown_reads_as_the_state() {
        let ranked = FieldState::Ranked { value: Value::I64(7), stamp: Stamp::default(), generation: 2 };
        let stored = FieldState::Unknown(FieldStateMsg::from(ranked.clone()).encode_to_vec());
        assert_eq!(reread_state(&stored), Some(ranked.clone()));
        let mut rec = Record::new(CollectionId(1), RecordId::new_v7(1));
        rec.fields.insert(FieldTag(2), stored);
        rec.fields.insert(FieldTag(3), FieldState::Unknown(vec![0x9a, 0x06, 0x00]));
        assert!(reread_record(&mut rec));
        assert_eq!(rec.fields.get(&FieldTag(2)), Some(&ranked));
        assert!(rec.holds_unknown(), "the newer one stays");
        assert!(!reread_record(&mut rec));
    }

    #[test]
    fn the_known_members_name_reset_and_ranked() {
        let known = known_members();
        assert!(known.windows(4).any(|w| w == 17u32.to_le_bytes()));
        assert_eq!(known, known_members(), "stable");
    }
}
