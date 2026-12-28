//! The applied-change dedupe (`_ts_applied`, #385): one row per change this device applied, by change id, with the
//! seq it came at. Without pruning it grows with every change, in every space, for as long as the device lives.
//!
//! A row is what keeps a change from applying twice, so it can go only once that can't happen, or can't matter:
//!
//! - The log never brings it again: its seq is at or below the space's applied seq. A device reads its log after
//!   that seq and drops what comes at or below it, so only a change at a higher seq (one of its own, acked before
//!   the log reaches it) meets the row there.
//! - Only a server restore brings it again (design §6.5): the applied seqs go back to 0 and a space whose restored
//!   log holds it reads it again. Applying a change again changes nothing for every merge kind but a counter (a
//!   counter keeps the ids of its latest changes only, so an older one would count twice), and a remote change's
//!   history entry stays as it is. So a change with no counter in it ([`again`]) may apply again.
//! - Not one of this device's own changes kept to push again after a restore (`_ts_acked`, `_ts_repush`): whether
//!   one is applied decides if its effects and history entry are redone. Not one in quarantine either.
//!
//! Rows written before the `again` column read NULL, so they stay. [`prune_due`] runs at most once an hour.

use rusqlite::Connection;
use teisync_merge::{MergeKind, Op};
use teisync_schema::Schema;

use crate::StoreError;
use crate::sql::Cached;
use crate::store::{meta, set_meta};

/// The meta key of when `_ts_applied` was last pruned.
const PRUNED: &str = "applied_pruned_ms";

/// How often `_ts_applied` is pruned.
const PRUNE_EVERY_MS: u64 = 3_600_000;

/// Whether a change with `ops` may apply again harmlessly: it writes no counter (nor a `map<counter>`). An op on a
/// collection or field this schema doesn't know counts as one, to be safe.
pub(crate) fn again<'a>(schema: &Schema, ops: impl IntoIterator<Item = &'a Op>) -> bool {
    ops.into_iter().all(|op| {
        let counter = |c: &teisync_schema::Collection, tag| {
            c.merge_kind(tag).is_none_or(|k| matches!(k, MergeKind::Counter | MergeKind::MapCounter))
        };
        match (op, schema.by_id(op.collection())) {
            (Op::Add { .. } | Op::MapAdd { .. }, _) => false,
            (Op::Create { fields, .. }, Some(c)) => !fields.iter().any(|(t, _)| counter(c, *t)),
            (Op::Set { tag, .. } | Op::Resolve { tag, .. }, Some(c)) => !counter(c, *tag),
            (_, None) => op.record().is_none(),
            _ => true,
        }
    })
}

/// Prunes `_ts_applied` (see the module docs) when it wasn't in the last hour.
pub(crate) fn prune_due(conn: &Connection, now_ms: u64) -> Result<(), StoreError> {
    let last = meta(conn, PRUNED)?.and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok()).map_or(0, u64::from_be_bytes);
    if now_ms.saturating_sub(last) < PRUNE_EVERY_MS {
        return Ok(());
    }
    conn.exec(
        "DELETE FROM _ts_applied WHERE again = 1 \
         AND seq <= (SELECT applied_seq FROM _ts_space s WHERE s.space = _ts_applied.space) \
         AND NOT EXISTS (SELECT 1 FROM _ts_acked k WHERE k.change_id = _ts_applied.change_id) \
         AND NOT EXISTS (SELECT 1 FROM _ts_repush r WHERE r.change_id = _ts_applied.change_id) \
         AND NOT EXISTS (SELECT 1 FROM _ts_quarantine q WHERE q.change_id = _ts_applied.change_id)",
        [],
    )?;
    set_meta(conn, PRUNED, &now_ms.to_be_bytes())
}
