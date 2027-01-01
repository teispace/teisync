//! Restore safety (design §6.5): a server restored from a backup (or to a point in time) has lost the changes it
//! accepted after that point, and its database has a new `backend_epoch`. A device keeps its own accepted change
//! sets for [`ACKED_RETAIN_MS`] (at most [`ACKED_RETAIN_BYTES`] of them) and, when it sees a new epoch, reads every
//! space again from the start and pushes them again ahead of its outbox. The server takes back what it lost and
//! answers `duplicate` for the rest; past what the device kept, the server lets its sequence go on past the gap.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, Seq, SpaceId, Stamp};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::{Schema, SyncMode};

use crate::codec::{dec, enc};
use crate::rules::sync_of;
use crate::sql::Cached;
use crate::store::{
    CountedIn, apply_base, mark_applied, meta, outbox_get, pending_of, rebuild, rebuild_records, set_meta,
};
use crate::{ChangeTags, Store, StoreError, asof};

/// How long a device keeps a change set the server accepted, to push it again after a server restore: 14 days.
pub const ACKED_RETAIN_MS: u64 = 14 * 86_400_000;

/// How many bytes of accepted change sets a device keeps at most, newest first: 32 MiB. Checked once an hour.
pub const ACKED_RETAIN_BYTES: u64 = 32 << 20;

/// The meta key of the last server database id this device synced with.
const EPOCH: &str = "backend_epoch";

/// The meta key set while the keyring has yet to read private spaces' key logs again after a restore.
const KEYS_DUE: &str = "keys_restore_due";

/// The meta key of when the kept change sets were last trimmed to [`ACKED_RETAIN_BYTES`].
const TRIMMED: &str = "acked_trimmed_ms";

/// How often the kept change sets are trimmed to [`ACKED_RETAIN_BYTES`].
const TRIM_EVERY_MS: u64 = 3_600_000;

impl Store {
    /// Notes the server database id (`backend_epoch`) from a handshake. Returns `true` when it differs from the last
    /// one seen: the server was restored. Every space is then read again from the start (bucket positions and
    /// snapshots in progress are forgotten; what the device holds stays and merges with what comes), and the
    /// change sets this device had pushed in the last [`ACKED_RETAIN_MS`] are queued to go again before the outbox.
    /// A space whose read comes as a snapshot (the restored server's log starts above it) forgets which changes it
    /// applied when the snapshot starts, so what other devices push again is applied once more onto the snapshot;
    /// its own queued changes stay on top until the server takes them.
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
            crate::recent::let_go_unread(&tx, &self.schema, asof::log(&tx)?)?;
            asof::next_log(&tx)?;
            tx.exec("UPDATE _ts_space SET applied_seq = 0, own_seq = 0, sent_seq = 0", [])?;
            // The keyring reads private spaces' key logs again ([`Store::key_restore_due`]), even after a crash now.
            set_meta(&tx, KEYS_DUE, &[1])?;
            // Spaces read from their log, which may come as a snapshot (not those that sync by rules: they read
            // buckets).
            let spaces: Vec<Vec<u8>> = {
                let mut st = tx.prepare("SELECT space FROM _ts_space")?;
                let rows = st.query_map([], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            for s in spaces {
                let space = SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
                if sync_of(&tx, &self.schema, space)? != Some(SyncMode::Rules) {
                    tx.exec("INSERT OR IGNORE INTO _ts_restored (space) VALUES (?1)", [s])?;
                }
            }
            // A bucket no server makes: each subscription is read again from the start with a reset, which lets go
            // of what its old positions held and the restored server no longer selects.
            tx.exec("UPDATE _ts_rule_pos SET bucket = zeroblob(16)", [])?;
            // The seqs of changes skipped for records evicted by age (load by recency) are of the old log, which
            // may run past the restored one: a fetch is judged against what the device skips from the new log on.
            tx.exec("UPDATE _ts_evicted SET seq = 0", [])?;
            // Private spaces: the restored log may lack changes the server owed for its old records: it owes each
            // again once the log read again brings it. What was kept for them stays: this device applied it, as it
            // keeps what it applied to the records it holds.
            crate::recent::doubt_owed(&tx)?;
            // The heads the old server listed too: a log may end earlier now, and a space the new list leaves out keeps
            // its head, past which nothing would come.
            for t in ["_ts_boot", "_ts_boot_seen", "_ts_head"] {
                tx.exec(&format!("DELETE FROM {t}"), [])?;
            }
            // Changes held for a key or certificate are the old log's, at its seqs: opened later, one would move the
            // applied seq of the log read again past changes it hasn't brought yet, which the device then never
            // applies (#423). The log read again brings each the restored server has once more, at its seq there.
            tx.exec("DELETE FROM _ts_quarantine", [])?;
            // One pushed again since the last restore without its answer may be past there in this server's log too:
            // nothing says where.
            tx.exec("UPDATE _ts_repush SET seq = CASE WHEN sent IS NULL THEN seq END, gone = 0, sent = NULL", [])?;
            tx.exec(
                "INSERT OR IGNORE INTO _ts_repush (change_id, space, device_seq, body, seq) \
                 SELECT change_id, space, device_seq, body, \
                 (SELECT a.seq FROM _ts_applied a WHERE a.change_id = _ts_acked.change_id) \
                 FROM _ts_acked WHERE acked_ms >= ?1",
                [since],
            )?;
            // Pushed before the restore with no answer back: the old server may have taken them (#445).
            tx.exec("UPDATE _ts_outbox SET sent = 2, known = NULL WHERE sent IS NOT NULL", [])?;
            // `first_wins` claims rank by the old log's seqs, which the restored server may give to other changes:
            // they go pending until the log read again gives them their seqs anew (design §4.2).
            crate::claims::unsequence(&tx, &self.schema)?;
        }
        tx.commit()?;
        Ok(restored)
    }

    /// The server database id (`backend_epoch`) last noted, if any. A request answered by one server and taken after
    /// a handshake with another (restored) one compares it before and after.
    pub fn backend_epoch(&self) -> Result<Option<Vec<u8>>, StoreError> {
        meta(&self.conn, EPOCH)
    }

    /// Whether the keyring still has to read private spaces' key logs again after a server restore (set with the
    /// new epoch, so a crash in between doesn't skip it; [`Store::key_restore_done`] clears it).
    pub fn key_restore_due(&self) -> Result<bool, StoreError> {
        Ok(meta(&self.conn, KEYS_DUE)?.is_some())
    }

    /// The keyring read private spaces' key logs again after the restore.
    pub fn key_restore_done(&mut self) -> Result<(), StoreError> {
        self.conn.exec("DELETE FROM _ts_meta WHERE k = ?1", [KEYS_DUE])?;
        Ok(())
    }

    /// Whether `change` goes again after a server restore: the server took it before the restore (it is queued to
    /// go again), or may have (it was pushed before the restore and no answer came back).
    pub fn pushed_again(&self, change: ChangeId) -> Result<bool, StoreError> {
        Ok(self.conn.row(
            "SELECT EXISTS (SELECT 1 FROM _ts_repush WHERE change_id = ?1) \
             OR EXISTS (SELECT 1 FROM _ts_outbox WHERE change_id = ?1 AND sent = 2)",
            [change.as_bytes()],
            |r| r.get(0),
        )?)
    }

    /// The server answered `changes` as not taken (refused for now, or not reached in its push): the old server didn't
    /// take them on this push, so they don't count as going again after a restore unless they went before one. A record
    /// the server sent since the push doesn't hold them either: they show on top of it again.
    pub fn not_taken(&mut self, changes: &[ChangeId]) -> Result<(), StoreError> {
        if changes.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        let mut left_out: BTreeMap<SpaceId, asof::Records> = BTreeMap::new();
        for c in changes {
            let pushed = match outbox_get(&tx, *c)? {
                Some(p) => Some(p),
                None => queued(&tx, *c)?,
            };
            if let Some((space, cs)) = pushed {
                left_out.entry(space).or_default().extend(asof::maybe_holding(&tx, space, *c, &cs.ops)?);
            }
            tx.exec(
                "UPDATE _ts_outbox SET sent = NULL, known = NULL WHERE change_id = ?1 AND sent = 1",
                [c.as_bytes()],
            )?;
            tx.exec("UPDATE _ts_repush SET sent = NULL WHERE change_id = ?1", [c.as_bytes()])?;
        }
        let mut tags = ChangeTags::default();
        for (space, recs) in left_out.into_iter().filter(|(_, recs)| !recs.is_empty()) {
            tags.merge(rebuild_records(&tx, &self.schema, space, &pending_of(&tx, space)?, recs)?);
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(())
    }

    /// The engine pushed `changes`: once a server restore is noticed, those still in the outbox with no answer back
    /// go again as changes the old server may have taken ([`Store::pushed_again`]).
    pub fn pushed(&mut self, changes: &[ChangeId]) -> Result<(), StoreError> {
        let mut unsent = self.conn.prepare_cached(
            "SELECT space FROM _ts_outbox WHERE change_id = ?1 AND sent IS NULL \
             UNION ALL SELECT space FROM _ts_repush WHERE change_id = ?1 AND sent IS NULL",
        )?;
        let mut known: BTreeMap<Vec<u8>, i64> = BTreeMap::new();
        for c in changes {
            let Some(space) = unsent.query_row([c.as_bytes()], |r| r.get::<_, Vec<u8>>(0)).optional()? else {
                continue;
            };
            let at = match known.get(&space) {
                Some(at) => *at,
                None => *known.entry(space.clone()).or_insert(asof::furthest(&self.conn, &space)?),
            };
            for sql in [
                "UPDATE _ts_outbox SET sent = 1, known = ?2 WHERE change_id = ?1 AND sent IS NULL",
                "UPDATE _ts_repush SET sent = ?2 WHERE change_id = ?1 AND sent IS NULL",
            ] {
                self.conn.exec(sql, params![c.as_bytes(), at])?;
            }
        }
        for c in changes {
            for sql in [
                "UPDATE _ts_outbox SET turn = turn + 1 WHERE change_id = ?1 AND turn IS NOT NULL",
                "UPDATE _ts_repush SET turn = turn + 1 WHERE change_id = ?1 AND turn IS NOT NULL",
            ] {
                self.conn.exec(sql, [c.as_bytes()])?;
            }
        }
        Ok(())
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

/// A change queued to go again after a restore, as it was pushed (with the ops of restricted collections).
pub(crate) fn queued(conn: &Connection, change: ChangeId) -> Result<Option<(SpaceId, ChangeSet)>, StoreError> {
    let body: Option<Vec<u8>> =
        conn.row("SELECT body FROM _ts_repush WHERE change_id = ?1", [change.as_bytes()], |r| r.get(0)).optional()?;
    body.map(|b| dec::<ChangeSet>(&b).map(|cs| (cs.space_id, cs))).transpose()
}

/// The changes of `space` queued to go again after a restore that are in the confirmed state, but last met in a log
/// before `log`, oldest first: a record the server sent from that log or a later one may lack them.
pub(crate) fn queued_before(conn: &Connection, space: SpaceId, log: i64) -> Result<Vec<ChangeSet>, StoreError> {
    let mut st = conn.prepare_cached(
        "SELECT r.body FROM _ts_repush r JOIN _ts_applied a ON a.change_id = r.change_id \
         WHERE r.space = ?1 AND a.log < ?2 ORDER BY r.device_seq",
    )?;
    let rows = st.query_map(params![space.as_bytes(), log], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|b| dec(&b?)).collect()
}

/// Whether changes of `space` are queued to go again after a restore.
pub(crate) fn any_queued(conn: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    Ok(conn.row("SELECT EXISTS (SELECT 1 FROM _ts_repush WHERE space = ?1)", [space.as_bytes()], |r| r.get(0))?)
}

/// Runs for each change of a log, however many are queued: it reads only those of its seq (`_ts_repush_seq`).
pub(crate) const ANOTHER_THERE: &str =
    "UPDATE _ts_repush SET gone = 1 WHERE space = ?1 AND seq = ?2 AND change_id <> ?3 AND gone = 0 RETURNING body";

/// The restored log has `change` at `seq`. One queued to go again that had that seq in the log before isn't in the part
/// of it the backup had, then: a record the server sent doesn't hold it ([`asof::Places`]). Its ops go into `lacking`,
/// whose records are to be rebuilt.
pub(crate) fn another_there(
    conn: &Connection,
    space: SpaceId,
    seq: Seq,
    change: ChangeId,
    lacking: &mut Vec<Op>,
) -> Result<(), StoreError> {
    let at = i64::try_from(seq.0).unwrap_or(i64::MAX);
    let mut st = conn.prepare_cached(ANOTHER_THERE)?;
    let bodies = st.query_map(params![space.as_bytes(), at, change.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
    for body in bodies {
        lacking.extend(dec::<ChangeSet>(&body?)?.ops);
    }
    Ok(())
}

/// A change queued to go again after a restore, taken off the queue: its space, the change set, and whether its
/// effects are in the confirmed state (it is marked applied, with the last log it was met in: no snapshot replaced
/// that state since; a record that came back without it lacks it, see [`asof`]).
fn take(conn: &Connection, change: ChangeId) -> Result<Option<(SpaceId, ChangeSet, Option<i64>)>, StoreError> {
    let body: Option<Vec<u8>> =
        conn.row("SELECT body FROM _ts_repush WHERE change_id = ?1", [change.as_bytes()], |r| r.get(0)).optional()?;
    let Some(body) = body else { return Ok(None) };
    conn.exec("DELETE FROM _ts_repush WHERE change_id = ?1", [change.as_bytes()])?;
    let cs: ChangeSet = dec(&body)?;
    let applied: Option<i64> =
        conn.row("SELECT log FROM _ts_applied WHERE change_id = ?1", [change.as_bytes()], |r| r.get(0)).optional()?;
    Ok(Some((cs.space_id, cs, applied)))
}

/// The server took a change queued to go again at `seq`, with `ops` when it re-ran a mutation and wrote its own.
/// Its effects go into the confirmed state unless they are there already; the server's own ops go there either
/// way, on top (with the change's id and stamp, so a counter it already counted doesn't count again). Nothing
/// happens for a change that isn't queued.
///
/// During a snapshot read the answer to a push comes before any page the server read after taking it (one
/// connection, in order): a page read before it lacks the change and this adds it; one read after overwrites the
/// record with the server's state, which has it.
///
/// When its effects go into the confirmed state here, its history entry is redone from that state (one entry per
/// change, as for any change the server confirms); when they were there already, the entry stays as it is.
pub(crate) fn repush_taken(
    conn: &Connection,
    schema: &Schema,
    change: ChangeId,
    seq: Seq,
    ops: Option<Vec<Op>>,
    now_ms: u64,
) -> Result<ChangeTags, StoreError> {
    let Some((space, cs, applied)) = take(conn, change)? else { return Ok(ChangeTags::default()) };
    // An empty copy of a change refused before: the server took its turn, and there is nothing to apply (the log
    // brings the empty change like another device's). Dropping the space let go of what was kept of it (design §8b): its
    // turn goes again after another restore, or it would be a gap there.
    if crate::store::is_discarded(&cs) && ops.is_none() {
        keep_acked(conn, space, &cs, now_ms)?;
        return Ok(ChangeTags::default());
    }
    let mut tags = ChangeTags::default();
    let mut touched = cs.ops.clone();
    let apply = match (ops, applied) {
        (Some(ops), _) => ops,
        (None, Some(met)) => {
            tags.merge(asof::apply_lacking(conn, schema, space, seq, &cs, met, now_ms)?);
            Vec::new()
        }
        (None, None) => cs.ops,
    };
    let (stamp, mut counted) = (Stamp::new(cs.hlc, cs.device_id), CountedIn::new());
    let mut before = applied.is_none().then(|| crate::history::Before::confirmed(true));
    let claims = crate::claims::Watch::before(conn, schema, space, &apply)?;
    let cut = crate::rules::Cut::before(conn, schema, space, seq, &apply)?;
    let all: Vec<&Op> = apply.iter().collect();
    for (idx, op) in apply.iter().enumerate() {
        // A record this device let go of for its age (load by recency): a fetch brings it back with the change.
        if crate::recent::skip(conn, schema, space, op, (seq, stamp), &mut tags)? {
            continue;
        }
        // The server sent the record since it took this.
        if asof::holds(conn, schema, space, op, seq)? {
            continue;
        }
        if let Some(b) = before.as_mut() {
            b.note(conn, schema, space, op)?;
        }
        apply_base(
            conn,
            schema,
            space,
            op,
            (seq, stamp),
            (change, crate::unknown::Place::In(&all, idx)),
            &mut counted,
        )?;
    }
    if let Some(b) = before {
        b.record(conn, schema, space, change, stamp, now_ms)?;
    }
    let cs = ChangeSet { ops: apply.clone(), ..cs };
    claims.after(conn, space, &cs, (true, false), now_ms, &mut tags)?;
    let again = crate::applied::again(schema, touched.iter().chain(&apply));
    mark_applied(conn, space, change, seq, false, again)?;
    touched.extend(apply);
    tags.merge(cut.after(conn, schema, space)?);
    tags.merge(rebuild(conn, schema, space, &touched)?);
    Ok(tags)
}

/// The server already had a change queued to go again, at `seq`: it leaves the queue, and the confirmed state stays as it is
/// (it holds the change, or will once the snapshot or the log brings it).
pub(crate) fn repush_held(
    conn: &Connection,
    schema: &Schema,
    change: ChangeId,
    seq: Seq,
) -> Result<ChangeTags, StoreError> {
    let Some((space, cs, _)) = take(conn, change)? else { return Ok(ChangeTags::default()) };
    // Where another restore looks for it. Not the log it is met in: that is the one the confirmed state has it from.
    conn.exec("UPDATE _ts_applied SET seq = ?2 WHERE change_id = ?1", params![change.as_bytes(), seq.0 as i64])?;
    rebuild(conn, schema, space, &cs.ops)
}

/// The server refused a change queued to go again: it is listed in "Couldn't sync" with the code. When a snapshot
/// replaced the confirmed state since, its effects leave with it (the device shows what the server has), and so does
/// its history entry; otherwise they stay in the confirmed state, where the server accepted them once, with the
/// entry.
pub(crate) fn repush_refused(
    conn: &Connection,
    schema: &Schema,
    change: ChangeId,
    (code, message): (&str, &str),
    now_ms: u64,
) -> Result<ChangeTags, StoreError> {
    let Some((space, cs, applied)) = take(conn, change)? else { return Ok(ChangeTags::default()) };
    // An empty copy of a change refused before only takes its turn again: "Couldn't sync" keeps the change as the
    // first refusal listed it, and there is nothing to undo.
    if crate::store::is_discarded(&cs) {
        keep_acked(conn, space, &cs, now_ms)?;
        return Ok(ChangeTags::default());
    }
    conn.exec(
        "INSERT OR REPLACE INTO _ts_couldnt_sync (change_id, space, code, message, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![change.as_bytes(), space.as_bytes(), code, message, enc(&cs)?],
    )?;
    // Its effects stay in the confirmed state, where the server accepted it once: the whole change stays kept, so
    // another restore (from before this one) takes it back too.
    // A record that came back without it showed it until now.
    if applied.is_some() {
        return rebuild(conn, schema, space, &cs.ops);
    }
    // Undone now, it goes again after another restore only to take its turn.
    conn.exec(
        "UPDATE _ts_acked SET body = ?2 WHERE change_id = ?1",
        params![change.as_bytes(), enc(&crate::store::emptied(&cs))?],
    )?;
    crate::history::forget_change(conn, change)?;
    rebuild(conn, schema, space, &cs.ops)
}
