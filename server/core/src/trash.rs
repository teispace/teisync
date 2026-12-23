//! Writes to records that expired from Trash (design §6.5). In a readable or server space, the retention pass
//! removes a table collection's tombstones `retention_days` after their delete and remembers them as expired. A
//! later change that writes one (a late edit or restore from a device that was offline, or a create of the same id)
//! is refused for good (`not_found`): folded into an empty record it would bring back a partial record, while
//! devices that still hold the tombstone keep it deleted. A delete of one goes through, since it agrees with what
//! happened (a device that missed the delete may batch it with other writes). Every table collection is checked,
//! not only those with `retention_days` now: records that expired before a schema dropped it stay expired.

use std::collections::HashSet;

use teisync_merge::{ChangeSet, Op};
use teisync_schema::{CollectionKind, Schema};
use teisync_storage::{RecordKey, SpaceWrite};

use crate::CoreError;
use crate::materialise::record_op;

/// Why a write to an expired record is refused.
pub(crate) const RECORD_EXPIRED: &str = "the record was deleted and expired from Trash";

/// The records a push writes that expired from Trash.
pub(crate) struct TrashGate {
    expired: HashSet<RecordKey>,
}

impl TrashGate {
    /// Reads which of the records `changes` write in table collections have expired: `None` when none has.
    pub(crate) async fn load<'c, W: SpaceWrite + Send>(
        w: &mut W,
        schema: &Schema,
        changes: impl IntoIterator<Item = &'c ChangeSet>,
    ) -> Result<Option<Self>, CoreError> {
        let mut keys: Vec<RecordKey> = changes
            .into_iter()
            .flat_map(|cs| &cs.ops)
            .filter(|op| !matches!(op, Op::Delete { .. }))
            .filter_map(record_op)
            .filter(|k| schema.by_id(k.coll).is_some_and(|c| c.kind == CollectionKind::Table))
            .collect();
        if keys.is_empty() {
            return Ok(None);
        }
        keys.sort_unstable();
        keys.dedup();
        let expired: HashSet<RecordKey> = w.expired(&keys).await?.into_iter().collect();
        Ok((!expired.is_empty()).then_some(Self { expired }))
    }

    /// Refuses `cs` when it writes a record that expired from Trash, other than to delete it.
    pub(crate) fn check(&self, cs: &ChangeSet) -> Result<(), String> {
        let mut written = cs.ops.iter().filter(|op| !matches!(op, Op::Delete { .. })).filter_map(record_op);
        if written.any(|k| self.expired.contains(&k)) { Err(RECORD_EXPIRED.into()) } else { Ok(()) }
    }
}
