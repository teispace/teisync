//! Spaces the account lost access to (design §8b): left, removed, banned, or deleted. The handshake's list of spaces
//! no longer has them, so this device drops what it holds of each and forgets how far it read its log; if the account
//! is back in the space later, it reads the space from the start.

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, ErrorKind, SpaceId};
use teisync_merge::ChangeSet;
use teisync_schema::Schema;

use crate::codec::{dec, enc};
use crate::local::drop_visible;
use crate::sql::Cached;
use crate::store::{emptied, is_discarded};
use crate::{ChangeTags, Store, StoreError};

/// The message "Couldn't sync" shows for a change made in a space the account lost access to.
pub const LEFT_MESSAGE: &str = "this account no longer has access to the space";

/// A space this device dropped because the account lost access to it, as [`Store::left_spaces`] lists it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LeftSpace {
    /// The space.
    pub space: SpaceId,
    /// Its kind, as the last handshake that listed it said; empty when none did (the account joined and lost it
    /// between two lists).
    pub kind: String,
    /// When this device dropped it, in milliseconds since the Unix epoch.
    pub left_ms: u64,
    /// How many changes made here and not yet synced went to "Couldn't sync" ([`Store::couldnt_sync`]).
    pub couldnt_sync: u32,
}

impl Store {
    /// The spaces this device dropped because the account lost access to them (it left, was removed or banned, or
    /// the space was deleted), oldest first, so the app can tell the person. A space stays listed until
    /// [`Store::dismiss_left_spaces`], or until a handshake lists it again.
    pub fn left_spaces(&self) -> Result<Vec<LeftSpace>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT space, kind, left_ms, couldnt_sync FROM _ts_left ORDER BY left_ms, space")?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
        })?;
        rows.map(|row| {
            let (space, kind, left_ms, couldnt_sync) = row?;
            Ok(LeftSpace {
                space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                kind,
                left_ms: u64::try_from(left_ms).unwrap_or(0),
                couldnt_sync: u32::try_from(couldnt_sync).unwrap_or(u32::MAX),
            })
        })
        .collect()
    }

    /// Takes spaces off [`Store::left_spaces`] once the app has told the person. Spaces not listed are skipped.
    pub fn dismiss_left_spaces(&mut self, spaces: &[SpaceId]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        for s in spaces {
            tx.exec("DELETE FROM _ts_left WHERE space = ?1", [s.as_bytes()])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// For a space the account is out of that no handshake lists: what was written in it since it was dropped goes to
    /// "Couldn't sync", as [`Store::set_grants`] does when it drops a space. Nothing changes when a list has the space,
    /// or nothing waits in it.
    pub fn refuse_left(&mut self, space: SpaceId) -> Result<ChangeTags, StoreError> {
        if self.space_kind(space)?.is_some() || !pending_in(&self.conn, space)? {
            return Ok(ChangeTags::default());
        }
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let tags = drop_left(&tx, &self.schema, space, "", now)?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }
}

/// Drops what this device holds of `space`, which the account lost access to, in the caller's transaction:
///
/// - each change still pending, or going again after a server restore that may have lost it (design §6.5), goes to
///   "Couldn't sync" (`forbidden`), and an empty change keeps its turn in the
///   outbox, so the server's device sequence for the space has no gap if the account comes back (the server refuses
///   it for good meanwhile, which takes the turn). The change stays listed when the server takes the empty one: only
///   a server that has the change itself takes it off ([`synced_after_all`]);
/// - its records, kv entries, series, merge state (`local = true` fields included), the changes marked applied,
///   quarantined changes, window and rule bookkeeping, a snapshot in progress and franking go;
/// - its log position goes back to 0, so a later grant reads it from the start (the device sequence stays).
///
/// Its keyring rows stay: the key log is a signed chain this device checks one event at a time, and it reads on from
/// its cursor if the account is back. Files queued for upload are left to their own retries.
pub(crate) fn drop_left(
    tx: &Connection,
    schema: &Schema,
    space: SpaceId,
    kind: &str,
    now_ms: u64,
) -> Result<ChangeTags, StoreError> {
    let s = space.as_bytes().as_slice();
    let pending: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut st = tx.prepare_cached("SELECT change_id, body FROM _ts_outbox WHERE space = ?1 ORDER BY n")?;
        st.query_map([s], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
    };
    // The old server took these, and the restored one may have lost them: nothing says which, and nobody asks it now.
    let again: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut st =
            tx.prepare_cached("SELECT change_id, body FROM _ts_repush WHERE space = ?1 ORDER BY device_seq")?;
        st.query_map([s], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
    };
    // The turns kept run on without a gap, as the server takes one gap after a restore: one below changes it took since,
    // whose turns go with them below, isn't kept either. If it has such a change, the log read again says so.
    let passed: Option<i64> = tx.row(
        "SELECT max(device_seq) FROM _ts_acked a WHERE space = ?1 \
         AND NOT EXISTS (SELECT 1 FROM _ts_repush r WHERE r.change_id = a.change_id)",
        [s],
        |r| r.get(0),
    )?;
    let passed = passed.and_then(|p| u64::try_from(p).ok()).unwrap_or(0);
    let mut refused = 0u32;
    for (id, body) in again.into_iter().chain(pending) {
        let cs: ChangeSet = dec(&body)?;
        if cs.device_seq.0 < passed {
            tx.exec("DELETE FROM _ts_outbox WHERE change_id = ?1", [&id])?;
            tx.exec("DELETE FROM _ts_repush WHERE change_id = ?1", [&id])?;
        }
        if is_discarded(&cs) {
            continue;
        }
        tx.exec(
            "INSERT OR REPLACE INTO _ts_couldnt_sync (change_id, space, code, message, body) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, s, ErrorKind::Forbidden.code(), LEFT_MESSAGE, body],
        )?;
        tx.exec(
            "UPDATE _ts_outbox SET body = ?2, turn = CASE WHEN sent IS NULL THEN 1 ELSE 0 END WHERE change_id = ?1",
            params![id, enc(&emptied(&cs))?],
        )?;
        tx.exec(
            "UPDATE _ts_repush SET body = ?2, turn = 0, seq = NULL, gone = 0 WHERE change_id = ?1",
            params![id, enc(&emptied(&cs))?],
        )?;
        refused = refused.saturating_add(1);
    }
    let mut tags = drop_visible(tx, schema, space)?;
    for t in [
        "_ts_base",
        "_ts_series",
        "_ts_series_deleted",
        "_ts_local_field",
        "_ts_history",
        "_ts_applied",
        "_ts_quarantine",
        "_ts_listed",
        "_ts_held",
        "_ts_rule_pos",
        "_ts_own",
        "_ts_boot",
        "_ts_boot_seen",
        "_ts_resnap",
        "_ts_franking",
        "_ts_author",
        "_ts_pin",
        "_ts_evicted",
        "_ts_bucketed",
        "_ts_owed",
        "_ts_stash",
        "_ts_acked",
        "_ts_restored",
        "_ts_unknown",
        "_ts_unknown_state",
        "_ts_unknown_snap",
    ] {
        tx.exec(&format!("DELETE FROM {t} WHERE space = ?1"), [s])?;
    }
    tx.exec("UPDATE _ts_space SET applied_seq = 0, own_seq = 0, cursor = NULL WHERE space = ?1", [s])?;
    // Dropped again before the app dismissed it: the first time and the counts stay.
    tx.exec(
        "INSERT INTO _ts_left (space, kind, left_ms, couldnt_sync) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (space) DO UPDATE SET couldnt_sync = couldnt_sync + excluded.couldnt_sync, \
         kind = CASE WHEN kind = '' THEN excluded.kind ELSE kind END",
        params![s, kind, i64::try_from(now_ms).unwrap_or(i64::MAX), refused],
    )?;
    tags.left.insert(space);
    // Its pending changes moved from the outbox to "Couldn't sync".
    tags.outbox |= refused > 0;
    Ok(tags)
}

/// Whether `space` has a change waiting that isn't only a kept turn.
pub(crate) fn pending_in(tx: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    let mut st = tx.prepare_cached("SELECT body FROM _ts_outbox WHERE space = ?1")?;
    let bodies = st.query_map([space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
    for b in bodies {
        if !is_discarded(&dec::<ChangeSet>(&b?)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the server, which answered that it had `change` already, has the change itself and not the empty copy that
/// keeps its turn: an earlier push of the copy may have got there with its answer lost.
pub(crate) fn had_itself(conn: &Connection, change: ChangeId) -> Result<bool, StoreError> {
    let turn: Option<i64> = conn
        .row(
            "SELECT turn FROM _ts_outbox WHERE change_id = ?1 UNION ALL SELECT turn FROM _ts_repush WHERE change_id = ?1",
            [change.as_bytes()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(turn.is_some_and(|t| t <= 1))
}

/// The server has `change` after all: it was on its way when its space was dropped (the answer was lost), and the server
/// said it had it already, or the log brought it. It isn't one that couldn't sync, so it comes off that list and off
/// its space's count, and goes again whole after a server restore, where the empty copy would.
pub(crate) fn synced_after_all(conn: &Connection, change: ChangeId, space: SpaceId) -> Result<(), StoreError> {
    let body: Option<Vec<u8>> = conn
        .row(
            "DELETE FROM _ts_couldnt_sync WHERE change_id = ?1 AND code = ?2 AND message = ?3 RETURNING body",
            params![change.as_bytes(), ErrorKind::Forbidden.code(), LEFT_MESSAGE],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(body) = body {
        conn.exec("UPDATE _ts_left SET couldnt_sync = max(couldnt_sync - 1, 0) WHERE space = ?1", [space.as_bytes()])?;
        // Only where the copy of its turn is kept: a turn kept below ones let go of with the space would leave a second
        // gap in the sequence after a restore, and the server takes one.
        conn.exec("UPDATE _ts_acked SET body = ?2 WHERE change_id = ?1", params![change.as_bytes(), body])?;
    }
    Ok(())
}
