//! Taking a space's bootstrap snapshot (design §6.5): the server dropped the log below where this device was, and
//! sends the space's records instead, a page at a time.
//!
//! Each page's records become the confirmed base, with the outbox applied on top, so what the device wrote and
//! hasn't had confirmed stays visible and is pushed again. The last page drops the records the device holds that
//! no page named (the server forgot them: emptied Trash) unless the outbox still changes them, and moves the
//! space's applied seq to the snapshot's, from where the device pulls the log. A page that doesn't follow on from
//! the last one taken (lost, or from an older snapshot) is not taken; the device starts over.
//!
//! kv collections that keep only their latest entries come as the change each key keeps. They merge like pulled
//! changes (last writer wins, so one already applied changes nothing) without moving the applied seq, and the last
//! page drops the entries of those collections that no page named (the key's change lapsed and left the log),
//! unless the outbox still writes them.

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{CollectionId, FieldTag, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op, Record};

use crate::rules::{Key, drop_unless_pending};
use crate::sql::Cached;
use crate::store::{advance_seq, apply_one, pending_of, rebuild, rebuild_records, save_clock};
use crate::{ChangeTags, Quarantined, Store, StoreError, recent};

/// What taking a snapshot page did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnapshotTook {
    /// Taken; ask for the next page.
    More,
    /// Taken, and it was the last: pull the log after the snapshot's seq.
    Done,
    /// Not taken: it doesn't follow on from what this device has taken. Start over.
    Stale,
}

impl Store {
    /// Takes one page of `space`'s bootstrap snapshot at `upto`. `after` and `next` are the page's opaque start and
    /// end positions; `start` says it begins the snapshot. In a space due one for a lifted visibility restriction
    /// ([`Store::due_snapshots`]) the last page drops nothing: the log is there, so the snapshot only adds.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_snapshot(
        &mut self,
        space: SpaceId,
        upto: Seq,
        start: bool,
        after: &[u8],
        next: &[u8],
        records: &[Record],
        more: bool,
    ) -> Result<SnapshotTook, StoreError> {
        self.apply_snapshot_page(space, upto, start, after, next, records, &[], &[], more)
    }

    /// [`Store::apply_snapshot`] for a page that also carries the change each key of a kv collection that keeps only
    /// its latest entries keeps (`kv`, opened, with their seqs). They merge like pulled changes without moving the
    /// applied seq. `held` are such changes this device couldn't open: they wait in quarantine at seq 0, so opening
    /// them later doesn't move the applied seq either (the snapshot's last page sets it), and while any waits the last
    /// page drops no kv entry, since the key a held change writes is sealed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_snapshot_page(
        &mut self,
        space: SpaceId,
        upto: Seq,
        start: bool,
        after: &[u8],
        next: &[u8],
        records: &[Record],
        kv: &[(Seq, ChangeSet)],
        held: &[Quarantined],
        more: bool,
    ) -> Result<SnapshotTook, StoreError> {
        let s = space.as_bytes().as_slice();
        let tx = self.conn.transaction()?;
        if start {
            // Read again after a server restore (design §6.5): the snapshot replaces the confirmed state, so what
            // other devices push again of what the server lost must apply once more on top of it; the changes this
            // device has queued to go again are applied when the server takes them. Once the restored log was read
            // from, what this device met in it since stays applied; a private space's records don't come this way.
            // (A counter's change from before devices kept which log they met it in stays too: `asof` tells.)
            tx.exec(
                "DELETE FROM _ts_applied WHERE space = ?1 AND (EXISTS (SELECT 1 FROM _ts_restored WHERE space = ?1) \
                 OR (?2 AND log < ?3 AND (log > 0 OR again = 1)))",
                params![s, !recent::may_be_private(&tx, space)?, crate::asof::log(&tx)?],
            )?;
            tx.exec("DELETE FROM _ts_boot_seen WHERE space = ?1", [s])?;
            tx.exec(
                "INSERT INTO _ts_boot (space, upto, pos) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (space) DO UPDATE SET upto = excluded.upto, pos = excluded.pos",
                params![s, upto.0 as i64, after],
            )?;
        } else {
            let at: Option<(i64, Vec<u8>)> = tx
                .row("SELECT upto, pos FROM _ts_boot WHERE space = ?1", [s], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            if at.is_none_or(|(u, p)| u as u64 != upto.0 || p != after) {
                return Ok(SnapshotTook::Stale);
            }
        }
        let mut keys: Vec<Key> = Vec::with_capacity(records.len());
        let pending = pending_of(&tx, space)?;
        let waiting = recent::waiting(&tx, space)?;
        let cover = crate::unknown::SnapshotCover::of(&tx, space, upto)?;
        {
            let now = self.wall.now_ms();
            let mut seen =
                tx.prepare_cached("INSERT OR IGNORE INTO _ts_boot_seen (space, coll, id) VALUES (?1, ?2, ?3)")?;
            for r in records {
                seen.execute(params![s, r.coll.0, r.id.as_bytes()])?;
                // An old record of a collection that loads by recency is stored as evicted, unless a change to it
                // waits here (design §6.3).
                if let Some(by) = recent::too_old(&tx, &self.schema, space, now, r)?
                    && !waiting.contains(&r.id)
                {
                    let stamps = recent::stamps_of(r, FieldTag(by.0));
                    recent::mark(&tx, space, r.coll, r.id, by, r.is_deleted(), stamps)?;
                    // An answer from before the snapshot lacks what the log after it doesn't bring again.
                    recent::raise(&tx, space, r.coll, r.id, upto)?;
                    continue;
                }
                crate::asof::save(&tx, space, r, Some(upto))?;
                cover.saved(&tx, space, (r.coll, r.id), upto)?;
                keys.push((space, r.coll, r.id));
            }
        }
        let mut tags = rebuild_records(&tx, &self.schema, space, &pending, keys.iter().map(|(_, c, i)| (*c, *i)))?;
        if !kv.is_empty() || !held.is_empty() {
            let wall = self.wall.now_ms();
            let mut seen =
                tx.prepare_cached("INSERT OR IGNORE INTO _ts_boot_seen (space, coll, id) VALUES (?1, ?2, ?3)")?;
            let mut redo = Vec::new();
            for (seq, cs) in kv {
                let _ = self.clock.observe(cs.hlc, wall);
                tags.merge(apply_one(&tx, &self.schema, space, *seq, cs, (false, wall), &mut redo)?);
                tx.exec("DELETE FROM _ts_quarantine WHERE change_id = ?1", [cs.change_id.as_bytes()])?;
                for op in &cs.ops {
                    if let Op::KvPut { coll, key, .. } | Op::KvDel { coll, key } = op {
                        seen.execute(params![s, coll.0, key])?;
                    }
                }
            }
            if !redo.is_empty() {
                tags.merge(rebuild(&tx, &self.schema, space, &redo)?);
            }
            for q in held {
                tx.exec(
                    "INSERT OR REPLACE INTO _ts_quarantine (change_id, space, seq, reason, body) \
                     VALUES (?1, ?2, 0, ?3, ?4)",
                    params![q.change_id.as_bytes(), s, q.reason, q.body],
                )?;
            }
            drop(seen);
            save_clock(&tx, &self.clock)?;
        }
        let took = if more {
            tx.exec("UPDATE _ts_boot SET pos = ?2 WHERE space = ?1", params![s, next])?;
            SnapshotTook::More
        } else {
            // A space due a snapshot for a lifted restriction has its log: the snapshot only adds what the log left
            // out. Nothing goes, so a server still on the restricting schema (whose snapshot leaves the collection
            // out) can't take the records the device kept.
            let due: bool = tx.row("SELECT EXISTS (SELECT 1 FROM _ts_resnap WHERE space = ?1)", [s], |r| r.get(0))?;
            if !due {
                tags.merge(drop_unseen(&tx, &self.schema, space)?);
                tags.merge(drop_unseen_kv(&tx, &self.schema, space)?);
            }
            tx.exec("DELETE FROM _ts_boot_seen WHERE space = ?1", [s])?;
            tx.exec("DELETE FROM _ts_boot WHERE space = ?1", [s])?;
            // Whichever snapshot it was, the space has every record now.
            tx.exec("DELETE FROM _ts_resnap WHERE space = ?1", [s])?;
            tx.exec("DELETE FROM _ts_restored WHERE space = ?1", [s])?;
            advance_seq(&tx, space, upto)?;
            SnapshotTook::Done
        };
        tx.commit()?;
        self.notify(&tags);
        Ok(took)
    }
}

/// Drops the space's confirmed records that no page of the snapshot named, unless the outbox changes them (records
/// of restricted collections aside: snapshots never carry them).
fn drop_unseen(
    conn: &rusqlite::Connection,
    schema: &teisync_schema::Schema,
    space: SpaceId,
) -> Result<ChangeTags, StoreError> {
    let gone: Vec<Key> = {
        let mut st = conn.prepare_cached(
            "SELECT b.coll, b.id FROM _ts_base b WHERE b.space = ?1 AND NOT EXISTS \
             (SELECT 1 FROM _ts_boot_seen s WHERE s.space = b.space AND s.coll = b.coll AND s.id = b.id)",
        )?;
        let rows = st.query_map([space.as_bytes()], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.map(|r| {
            let (coll, id) = r?;
            let id = RecordId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("record id".into()))?;
            Ok((space, teisync_foundation::CollectionId(coll), id))
        })
        .collect::<Result<Vec<Key>, StoreError>>()?
    };
    // A record evicted for its age (load by recency) that the snapshot didn't name is gone from the server too
    // (after a restore to an earlier time, say): its marker goes, unless a change to it waits here. A private
    // space's snapshot names no records (they are sealed in its log), so its markers stay.
    let private = crate::recent::is_private(conn, space)?;
    let waiting = crate::recent::waiting(conn, space)?;
    let evicted: Vec<(u32, Vec<u8>)> = {
        let mut st = conn.prepare_cached(
            "SELECT e.coll, e.id FROM _ts_evicted e WHERE e.space = ?1 AND NOT EXISTS \
             (SELECT 1 FROM _ts_boot_seen s WHERE s.space = e.space AND s.coll = e.coll AND s.id = e.id)",
        )?;
        let rows = st.query_map([space.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    for (coll, id) in evicted {
        let id = RecordId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("evicted record id".into()))?;
        if !private && !waiting.contains(&id) {
            crate::recent::unmark(conn, space, teisync_foundation::CollectionId(coll), id)?;
        }
    }
    // Snapshots never carry a restricted collection (design §6.3.2): its records stay while a subscription holds
    // them.
    let gone = gone.into_iter().filter(|(_, c, _)| !schema.restricted(*c));
    drop_unless_pending(conn, schema, gone)
}

/// Drops the space's entries of kv collections that keep only their latest entries that no page of the snapshot
/// named: their confirmed state goes, and what the outbox still writes of them stays visible. Nothing goes while a
/// kv change from a snapshot waits in quarantine (seq 0): its key is sealed, so it may be one of them.
fn drop_unseen_kv(
    conn: &rusqlite::Connection,
    schema: &teisync_schema::Schema,
    space: SpaceId,
) -> Result<ChangeTags, StoreError> {
    let held: bool = conn.row(
        "SELECT EXISTS (SELECT 1 FROM _ts_quarantine WHERE space = ?1 AND seq = 0)",
        [space.as_bytes()],
        |r| r.get(0),
    )?;
    if held {
        return Ok(ChangeTags::default());
    }
    let gone: Vec<(CollectionId, Vec<u8>)> = {
        let mut st = conn.prepare_cached(
            "SELECT k.coll, k.key FROM _ts_kv k WHERE k.space = ?1 AND k.base IS NOT NULL AND NOT EXISTS \
             (SELECT 1 FROM _ts_boot_seen s WHERE s.space = k.space AND s.coll = k.coll AND s.id = k.key)",
        )?;
        let rows = st.query_map([space.as_bytes()], |r| Ok((CollectionId(r.get::<_, u32>(0)?), r.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    let gone: Vec<Op> = gone
        .into_iter()
        .filter(|(c, _)| schema.by_id(*c).is_some_and(|c| c.latest() && c.sync))
        .map(|(coll, key)| Op::KvDel { coll, key })
        .collect();
    if gone.is_empty() {
        return Ok(ChangeTags::default());
    }
    {
        let mut st =
            conn.prepare_cached("UPDATE _ts_kv SET base = NULL WHERE space = ?1 AND coll = ?2 AND key = ?3")?;
        for op in &gone {
            if let Op::KvDel { coll, key } = op {
                st.execute(params![space.as_bytes(), coll.0, key])?;
            }
        }
    }
    // Each entry again from its (now empty) confirmed state and the outbox: gone unless a local write waits on it.
    rebuild(conn, schema, space, &gone)
}
