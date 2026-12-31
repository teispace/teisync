//! A part of a move or an import that the server refused, written again where that helps: one that was too large in
//! smaller parts, and one that pointed a strict ref (design §4.2) at a record of such a part after it. The handshake
//! doesn't say how large a change the server takes, and an app built before copies were cut by size may have left
//! larger parts in the outbox.
//!
//! The new parts keep the refused change's stamp. The refusal comes right after connecting, often before what other
//! devices wrote meanwhile, and with a stamp of now the old values would win over their edits. With their own they do
//! what the refused change would have done, had the server taken it: whatever was written since, on this device or
//! another, still wins (§4.2). A server takes any stamp that isn't ahead of its time (§3), as it does from a device
//! that was offline, and tells changes apart by their ids and device seqs (§4.5), which are new.

use std::collections::BTreeSet;

use teisync_foundation::ErrorKind;
use teisync_merge::{ChangeSet, Op};

use crate::codec::{dec, enc};
use crate::split::{Key, PART_BYTES, key, strict_target};
use crate::{IMPORT_MUTATION, LEAVE_MUTATION, Store, StoreError};

impl Store {
    /// Writes the ops of `cs`, refused with `code` and undone here, again if it is a part of a move or an import, or
    /// any change that points a strict ref at a record of such a part still in the outbox: one the app wrote while the
    /// part waited, say. Returns whether it did. Each time the parts are half as large, so a record that is too large
    /// by itself ends up refused alone.
    pub(crate) fn write_again(&mut self, cs: &ChangeSet, code: &str) -> Result<bool, StoreError> {
        let parts = if code == ErrorKind::TooLarge.code() && is_part(cs) {
            self.parts(cs.space_id, cs.ops.clone(), usize::MAX, PART_BYTES.min(enc(cs)?.len() / 2))?
        } else if code == ErrorKind::Invalid.code() && self.waits_for_a_pending_record(cs)? {
            vec![cs.ops.clone()]
        } else {
            return Ok(false);
        };
        if parts.len() < 2 && code == ErrorKind::TooLarge.code() {
            return Ok(false);
        }
        for ops in parts {
            self.write_part(cs.space_id, cs.mutation.as_ref(), ops, Some(cs.hlc))?;
        }
        Ok(true)
    }

    /// Whether a strict ref `cs` writes points at a record that a part of a move or an import still in the outbox
    /// makes.
    fn waits_for_a_pending_record(&self, cs: &ChangeSet) -> Result<bool, StoreError> {
        let mut targets = BTreeSet::new();
        for op in &cs.ops {
            match op {
                Op::Create { coll, fields, .. } => {
                    targets.extend(fields.iter().filter_map(|(tag, v)| strict_target(&self.schema, *coll, *tag, v)));
                }
                Op::Set { coll, tag, value, .. } => targets.extend(strict_target(&self.schema, *coll, *tag, value)),
                _ => {}
            }
        }
        let made: BTreeSet<Key> = cs.ops.iter().filter(|op| makes(op)).filter_map(key).collect();
        targets.retain(|t| !made.contains(t));
        if targets.is_empty() {
            return Ok(false);
        }
        let mut st = self.conn.prepare_cached("SELECT body FROM _ts_outbox WHERE space = ?1")?;
        let bodies = st.query_map([cs.space_id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
        for body in bodies {
            let waiting: ChangeSet = dec(&body?)?;
            if is_part(&waiting)
                && waiting.ops.iter().any(|op| makes(op) && key(op).is_some_and(|k| targets.contains(&k)))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn is_part(cs: &ChangeSet) -> bool {
    cs.mutation.as_ref().is_some_and(|m| [IMPORT_MUTATION, LEAVE_MUTATION].contains(&m.name.as_str()))
}

fn makes(op: &Op) -> bool {
    matches!(op, Op::Create { .. } | Op::Append { .. })
}
