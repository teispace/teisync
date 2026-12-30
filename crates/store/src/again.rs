//! A part of a move or an import that the server refused, written again where that helps: one that was too large in
//! smaller parts, and one that pointed a strict ref (design §4.2) at a record of such a part after it. The handshake
//! doesn't say how large a change the server takes, and an app built before copies were cut by size may have left
//! larger parts in the outbox.

use std::collections::BTreeSet;

use teisync_foundation::ErrorKind;
use teisync_merge::{ChangeSet, Op};

use crate::codec::{dec, enc};
use crate::split::{Key, PART_BYTES, key, strict_target};
use crate::store::load_visible;
use crate::{IMPORT_MUTATION, LEAVE_MUTATION, Store, StoreError};

impl Store {
    /// Writes the ops of `cs`, refused with `code` and undone here, again. Returns whether it did. Only for a part of a
    /// move or an import that made its records, when nothing is left of them here: whatever this device or another
    /// wrote to them since stays as it is. Each time the parts are half as large, so a record that is too large by
    /// itself ends up refused alone.
    pub(crate) fn write_again(&mut self, cs: &ChangeSet, code: &str) -> Result<bool, StoreError> {
        let Some(call) = cs.mutation.as_ref().filter(|m| [IMPORT_MUTATION, LEAVE_MUTATION].contains(&m.name.as_str()))
        else {
            return Ok(false);
        };
        let made: BTreeSet<Key> = cs.ops.iter().filter(|op| makes(op)).filter_map(key).collect();
        if self.outbox_closed || !cs.ops.iter().all(|op| key(op).is_some_and(|k| made.contains(&k))) {
            return Ok(false);
        }
        for (coll, rec) in &made {
            if load_visible(&self.conn, &self.schema, cs.space_id, *coll, *rec)?.is_some() {
                return Ok(false);
            }
        }
        let parts = if code == ErrorKind::TooLarge.code() {
            let parts = self.parts(cs.space_id, cs.ops.clone(), usize::MAX, PART_BYTES.min(enc(cs)?.len() / 2))?;
            if parts.len() < 2 {
                return Ok(false);
            }
            parts
        } else if code == ErrorKind::Invalid.code() && self.waits_for_a_pending_record(cs, &made)? {
            vec![cs.ops.clone()]
        } else {
            return Ok(false);
        };
        for ops in parts {
            self.write_part(cs.space_id, &call.name, &call.args, ops)?;
        }
        Ok(true)
    }

    /// Whether a strict ref `cs` writes points at a record a change still in the outbox makes.
    fn waits_for_a_pending_record(&self, cs: &ChangeSet, made: &BTreeSet<Key>) -> Result<bool, StoreError> {
        let mut targets = BTreeSet::new();
        for op in &cs.ops {
            if let Op::Create { coll, fields, .. } = op {
                targets.extend(fields.iter().filter_map(|(tag, v)| strict_target(&self.schema, *coll, *tag, v)));
            }
        }
        targets.retain(|t| !made.contains(t));
        if targets.is_empty() {
            return Ok(false);
        }
        let mut st = self.conn.prepare_cached("SELECT body FROM _ts_outbox WHERE space = ?1")?;
        let bodies = st.query_map([cs.space_id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
        for body in bodies {
            let waiting: ChangeSet = dec(&body?)?;
            if waiting.ops.iter().any(|op| makes(op) && key(op).is_some_and(|k| targets.contains(&k))) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn makes(op: &Op) -> bool {
    matches!(op, Op::Create { .. } | Op::Append { .. })
}
