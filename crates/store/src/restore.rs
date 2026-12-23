//! Restore safety (design §6.5): a server restored from a backup (or to a point in time) has lost the changes it
//! accepted after that point, and its database has a new `backend_epoch`. A device keeps its own accepted change
//! sets for [`ACKED_RETAIN_MS`] (at most [`ACKED_RETAIN_BYTES`] of them) and, when it sees a new epoch, reads every
//! space again from the start and pushes them again ahead of its outbox. The server takes back what it lost and
//! answers `duplicate` for the rest; past what the device kept, the server lets its sequence go on past the gap.

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, Seq, SpaceId};
use teisync_merge::ChangeSet;

use crate::codec::enc;
use crate::sql::Cached;
use crate::store::{meta, set_meta};
use crate::{Store, StoreError};

/// How long a device keeps a change set the server accepted, to push it again after a server restore: 14 days.
pub const ACKED_RETAIN_MS: u64 = 14 * 86_400_000;

/// How many bytes of accepted change sets a device keeps at most, newest first: 32 MiB. Checked once an hour.
pub const ACKED_RETAIN_BYTES: u64 = 32 << 20;

/// The meta key of the last server database id this device synced with.
const EPOCH: &str = "backend_epoch";

/// The meta key of when the kept change sets were last trimmed to [`ACKED_RETAIN_BYTES`].
const TRIMMED: &str = "acked_trimmed_ms";

/// How often the kept change sets are trimmed to [`ACKED_RETAIN_BYTES`].
const TRIM_EVERY_MS: u64 = 3_600_000;

impl Store {
    /// Notes the server database id (`backend_epoch`) from a handshake. Returns `true` when it differs from the last
    /// one seen: the server was restored. Every space is then read again from the start (bucket positions and
    /// snapshots in progress are forgotten; what the device holds stays and merges with what comes), and the
    /// change sets this device had pushed in the last [`ACKED_RETAIN_MS`] are queued to go again before the outbox.
    /// The first id seen, or an all-zero one (a server that sends none), is only noted.
    pub fn note_backend_epoch(&mut self, epoch: [u8; 16]) -> Result<bool, StoreError> {
        if epoch == [0; 16] {
            return Ok(false);
        }
        let since = i64::try_from(self.now_ms().saturating_sub(ACKED_RETAIN_MS)).unwrap_or(i64::MAX);
        let tx = self.conn.transaction()?;
        let known = meta(&tx, EPOCH)?;
        if known.as_deref() == Some(epoch.as_slice()) {
            return Ok(false);
        }
        set_meta(&tx, EPOCH, &epoch)?;
        let restored = known.is_some();
        if restored {
            tx.exec("UPDATE _ts_space SET applied_seq = 0", [])?;
            for t in ["_ts_rule_pos", "_ts_boot", "_ts_boot_seen"] {
                tx.exec(&format!("DELETE FROM {t}"), [])?;
            }
            tx.exec(
                "INSERT OR IGNORE INTO _ts_repush (change_id, space, device_seq, body) \
                 SELECT change_id, space, device_seq, body FROM _ts_acked WHERE acked_ms >= ?1",
                [since],
            )?;
        }
        tx.commit()?;
        Ok(restored)
    }

    /// Change sets queued to go again after a server restore, in all spaces.
    pub fn repush_count(&self) -> Result<u64, StoreError> {
        let n: i64 = self.conn.row("SELECT count(*) FROM _ts_repush", [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

/// Keeps an own change set the server accepted, for [`ACKED_RETAIN_MS`]; drops those kept longer.
pub(crate) fn keep_acked(conn: &Connection, space: SpaceId, cs: &ChangeSet, now_ms: u64) -> Result<(), StoreError> {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    conn.exec(
        "INSERT OR IGNORE INTO _ts_acked (change_id, space, device_seq, body, acked_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            cs.change_id.as_bytes(),
            space.as_bytes(),
            i64::try_from(cs.device_seq.0).unwrap_or(i64::MAX),
            enc(cs)?,
            now
        ],
    )?;
    let cutoff = now.saturating_sub(i64::try_from(ACKED_RETAIN_MS).unwrap_or(i64::MAX));
    conn.exec("DELETE FROM _ts_acked WHERE acked_ms < ?1", [cutoff])?;
    let trimmed =
        meta(conn, TRIMMED)?.and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok()).map_or(0, u64::from_be_bytes);
    if now_ms.saturating_sub(trimmed) >= TRIM_EVERY_MS {
        // The newest first, up to the byte budget; the older ones go.
        conn.exec(
            "DELETE FROM _ts_acked WHERE acked_ms <= (SELECT acked_ms FROM (SELECT acked_ms, \
             sum(length(body)) OVER (ORDER BY acked_ms DESC, change_id) AS total FROM _ts_acked) \
             WHERE total > ?1 ORDER BY acked_ms DESC LIMIT 1)",
            [i64::try_from(ACKED_RETAIN_BYTES).unwrap_or(i64::MAX)],
        )?;
        set_meta(conn, TRIMMED, &now_ms.to_be_bytes())?;
    }
    Ok(())
}

/// A change queued to go again: the server took it (`Some(seq)`) or refused it (`None`). Returns whether it was
/// one. Its effects are already in the device's confirmed state, so nothing else changes; a refusal is listed in
/// "Couldn't sync" with its code.
pub(crate) fn repushed(
    conn: &Connection,
    change: ChangeId,
    outcome: Result<Seq, (&str, &str)>,
) -> Result<bool, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .row("SELECT space, body FROM _ts_repush WHERE change_id = ?1", [change.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((space, body)) = row else { return Ok(false) };
    conn.exec("DELETE FROM _ts_repush WHERE change_id = ?1", [change.as_bytes()])?;
    match outcome {
        Ok(seq) => {
            conn.exec(
                "INSERT OR IGNORE INTO _ts_applied (change_id, space, seq) VALUES (?1, ?2, ?3)",
                params![change.as_bytes(), space, i64::try_from(seq.0).unwrap_or(i64::MAX)],
            )?;
        }
        Err((code, message)) => {
            conn.exec(
                "INSERT OR REPLACE INTO _ts_couldnt_sync (change_id, space, code, message, body) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![change.as_bytes(), space, code, message, body],
            )?;
        }
    }
    Ok(true)
}
