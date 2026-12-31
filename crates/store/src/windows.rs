//! Subscriptions and windows (design §6.3, §6.4): ranked lists of records the device keeps as a cache, such as a
//! social feed. They survive restarts, so a feed reads offline with "loaded 2 h ago".
//!
//! A window's records come with their current server state; the device takes it as the record's base (the server
//! is the authority in server spaces) and replays its own pending changes on top, so a like queued offline still
//! shows.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{CollectionId, RecordId, SpaceId, Value};
use teisync_merge::Record;
use teisync_schema::{CollectionKind, sqlite};

use crate::codec::{dec, enc};
use crate::read::Row;
use crate::sql::Cached;
use crate::store::{pending_of, rebuild_records};
use crate::{ChangeTags, Store, StoreError};

/// A subscription and the last window the server sent for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Window {
    /// The subscription.
    pub id: u64,
    /// The stream's name.
    pub stream: String,
    /// Its parameters.
    pub params: BTreeMap<String, Value>,
    /// The space its records are in, once the server answered.
    pub space: Option<SpaceId>,
    /// The list's version (0 before the first answer).
    pub list_version: u64,
    /// When the list was last received (Unix ms; 0 before the first answer).
    pub updated_ms: u64,
    /// Why the server refused the subscription, if it did.
    pub error: Option<String>,
    /// The records, in order, as visible on this device.
    pub rows: Vec<Row>,
    /// A query stream's next page (design §6.4): pass it as the `cursor` parameter of a subscription to the same
    /// stream and parameters. `None`: no more pages, or a stream that isn't paged.
    pub next_cursor: Option<Vec<u8>>,
}

/// A subscription to (re)send.
#[derive(Clone, Debug, PartialEq)]
pub struct Subscription {
    /// Its id.
    pub id: u64,
    /// The stream.
    pub stream: String,
    /// Its parameters.
    pub params: BTreeMap<String, Value>,
    /// Fingerprints of the window records this device holds, so the server sends only what changed.
    pub held: Vec<u64>,
    /// For a sync-rule stream: how far it has read each bucket.
    pub positions: Vec<(SpaceId, teisync_foundation::BucketId, teisync_foundation::BucketPos)>,
}

impl Subscription {
    /// What to tell the server it holds, as `(have, have_filter)`: exact fingerprints for a short list, else a
    /// Bloom filter (about 10 bits a record instead of 64). `exact` forces the list, after a window's checksum
    /// showed the filter was wrong.
    pub fn have(&self, exact: bool) -> (Vec<u64>, Vec<u8>) {
        if exact || self.held.len() <= EXACT_UP_TO {
            (self.held.clone(), Vec::new())
        } else {
            (Vec::new(), teisync_foundation::Bloom::of(&self.held).to_bytes())
        }
    }
}

/// At most this many fingerprints are kept per subscription (a window lists at most 1,000 records).
const MAX_HELD: usize = 2_000;
/// Lists up to this long go as exact fingerprints; longer ones as a Bloom filter.
const EXACT_UP_TO: usize = 16;

type Ids = Vec<(u32, [u8; 16])>;

impl Store {
    /// Subscribes to `stream` with `params`; the same pair returns the same id.
    pub fn subscribe(&mut self, stream: &str, params: &BTreeMap<String, Value>) -> Result<u64, StoreError> {
        let p = enc(params)?;
        self.conn.exec(
            "INSERT INTO _ts_sub (stream, params) VALUES (?1, ?2) ON CONFLICT (stream, params) DO NOTHING",
            params![stream, p],
        )?;
        let id: i64 =
            self.conn
                .row("SELECT id FROM _ts_sub WHERE stream = ?1 AND params = ?2", params![stream, p], |r| r.get(0))?;
        Ok(u64::try_from(id).unwrap_or_default())
    }

    /// Ends a subscription and forgets its list. Its records stay for the window TTL, then go.
    pub fn unsubscribe(&mut self, id: u64) -> Result<(), StoreError> {
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let sub = i64::try_from(id).unwrap_or(-1);
        let tx = self.conn.transaction()?;
        tx.exec("DELETE FROM _ts_sub WHERE id = ?1", params![sub])?;
        // What a sync-rule subscription held stays for the same TTL, as if a window had listed it.
        tx.exec(
            "INSERT INTO _ts_listed (space, coll, id, at_ms) SELECT space, coll, id, ?2 FROM _ts_held WHERE sub = ?1 \
             ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
            params![sub, now],
        )?;
        tx.exec("DELETE FROM _ts_held WHERE sub = ?1", params![sub])?;
        tx.exec("DELETE FROM _ts_rule_pos WHERE sub = ?1", params![sub])?;
        tx.exec("DELETE FROM _ts_rule_sub WHERE sub = ?1", params![sub])?;
        tx.commit()?;
        Ok(())
    }

    /// Sets how long a record stays after the last window that listed it ([`crate::WINDOW_TTL_MS`] by default).
    pub fn set_window_ttl(&mut self, ttl_ms: u64) {
        self.window_ttl_ms = ttl_ms;
    }

    /// Evicts window records nobody needs any more: not in any window for longer than the window TTL, held by no
    /// subscription, in a space this device doesn't sync in full ([`Store::syncs_in_full`]; or of a restricted
    /// collection, design §6.3.2, which the log never carries), and with no local change waiting. A record whose
    /// space syncs in full stays, and only its listing goes. Runs after every window; returns what went, so views
    /// showing one of them refresh.
    pub fn evict_windows(&mut self) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        // An own write acknowledged, or a record last listed (by a window, or held by a subscription since ended),
        // after the time it is now was so before the clock went back: its TTL counts from now, not from a time that
        // may be far ahead.
        let at = i64::try_from(now).unwrap_or(i64::MAX);
        self.conn.exec("UPDATE _ts_own SET at_ms = ?1 WHERE at_ms > ?1", [at])?;
        self.conn.exec("UPDATE _ts_listed SET at_ms = ?1 WHERE at_ms > ?1", [at])?;
        let cutoff = now.saturating_sub(self.window_ttl_ms);
        let own = self.evict_own(cutoff)?;
        let tx = self.conn.transaction()?;
        let expired: Vec<(Vec<u8>, u32, Vec<u8>)> = {
            let mut st = tx.prepare_cached(
                "SELECT l.space, l.coll, l.id FROM _ts_listed l WHERE l.at_ms < ?1 AND NOT EXISTS \
                 (SELECT 1 FROM _ts_held h WHERE h.space = l.space AND h.coll = l.coll AND h.id = l.id) AND NOT EXISTS \
                 (SELECT 1 FROM _ts_pin p WHERE p.space = l.space AND p.coll = l.coll AND p.id = l.id)",
            )?;
            st.query_map(params![i64::try_from(cutoff).unwrap_or(i64::MAX)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        if expired.is_empty() {
            tx.commit()?;
            return Ok(own);
        }
        // Still listed by a window that hasn't refreshed (offline for a week): kept.
        let mut listed = std::collections::BTreeSet::new();
        {
            let mut st = tx.prepare_cached("SELECT space, ids FROM _ts_sub WHERE space IS NOT NULL")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)))?;
            for row in rows {
                let (space, ids) = row?;
                for (coll, id) in ids.map(|b| dec::<Ids>(&b)).transpose()?.unwrap_or_default() {
                    listed.insert((space.clone(), coll, id.to_vec()));
                }
            }
        }
        let mut tags = own;
        let mut full: BTreeMap<SpaceId, bool> = BTreeMap::new();
        let mut pending: BTreeMap<Vec<u8>, BTreeSet<(u32, RecordId)>> = BTreeMap::new();
        for (space_b, coll, id_b) in expired {
            let (Some(space), Some(id)) = (SpaceId::from_slice(&space_b), RecordId::from_slice(&id_b)) else {
                continue;
            };
            if listed.contains(&(space_b.clone(), coll, id_b.clone())) {
                continue;
            }
            if !self.schema.restricted(CollectionId(coll)) {
                let in_full = match full.entry(space) {
                    std::collections::btree_map::Entry::Occupied(e) => *e.get(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        *e.insert(crate::rules::syncs_in_full(&tx, &self.schema, space)?)
                    }
                };
                if in_full {
                    // The log keeps it; the listing has run its course.
                    tx.exec(
                        "DELETE FROM _ts_listed WHERE space = ?1 AND coll = ?2 AND id = ?3",
                        params![space_b, coll, id_b],
                    )?;
                    continue;
                }
            }
            if !pending.contains_key(&space_b) {
                let touched = pending_of(&tx, space)?
                    .iter()
                    .flat_map(|cs| cs.ops.iter())
                    .filter_map(|op| op.record().map(|r| (op.collection().0, r)))
                    .collect();
                pending.insert(space_b.clone(), touched);
            }
            if pending.get(&space_b).is_some_and(|p| p.contains(&(coll, id))) {
                continue;
            }
            if let Some(c) = self.schema.by_id(CollectionId(coll)).filter(|c| c.kind != CollectionKind::Kv) {
                tx.exec(
                    &format!("DELETE FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
                    params![space_b, id_b],
                )?;
            }
            tx.exec("DELETE FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3", params![space_b, coll, id_b])?;
            tx.exec("DELETE FROM _ts_listed WHERE space = ?1 AND coll = ?2 AND id = ?3", params![space_b, coll, id_b])?;
            crate::history::forget_record(&tx, space, CollectionId(coll), id)?;
            tags.record(space, CollectionId(coll), id);
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// Every subscription, to send after connecting.
    pub fn subscriptions(&self) -> Result<Vec<Subscription>, StoreError> {
        type Raw = (i64, String, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
        let raw: Vec<Raw> = {
            let mut st = self.conn.prepare_cached("SELECT id, stream, params, space, ids FROM _ts_sub ORDER BY id")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
                .collect::<Result<_, _>>()?
        };
        let mut base =
            self.conn.prepare_cached("SELECT state FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
        let mut out = Vec::with_capacity(raw.len());
        for (id, stream, params, space, ids) in raw {
            let mut held = Vec::new();
            if let (Some(space), Some(ids)) = (space, ids) {
                for (coll, rec) in dec::<Ids>(&ids)?.into_iter().take(MAX_HELD) {
                    let state: Option<Vec<u8>> =
                        base.query_row(params![space, coll, rec.as_slice()], |r| r.get(0)).optional()?;
                    held.extend(state.map(|b| teisync_foundation::fingerprint(&b)));
                }
            }
            let id = u64::try_from(id).unwrap_or_default();
            out.push(Subscription { id, stream, params: dec(&params)?, held, positions: self.rule_positions(id)? });
        }
        Ok(out)
    }

    /// Takes a window from the server. An older list version than the one held is ignored.
    pub fn apply_window(
        &mut self,
        id: u64,
        space: SpaceId,
        list_version: u64,
        ids: &[(CollectionId, RecordId)],
        records: &[Record],
    ) -> Result<ChangeTags, StoreError> {
        self.apply_window_page(id, space, list_version, ids, records, &[])
    }

    /// [`Store::apply_window`] for a page of a query stream (design §6.4), with the cursor of the next page (empty:
    /// none).
    pub fn apply_window_page(
        &mut self,
        id: u64,
        space: SpaceId,
        list_version: u64,
        ids: &[(CollectionId, RecordId)],
        records: &[Record],
        next_cursor: &[u8],
    ) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let held: Option<i64> = tx
            .row("SELECT list_version FROM _ts_sub WHERE id = ?1", params![i64::try_from(id).unwrap_or(-1)], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(held) = held else { return Ok(ChangeTags::default()) };
        if u64::try_from(held).unwrap_or_default() > list_version {
            return Ok(ChangeTags::default());
        }
        let keys: Vec<_> = records.iter().map(|r| (r.coll, r.id)).collect();
        // A window names no seq its records are as of, so the ops noted for them stay: applied again, they change
        // nothing a state-based merge didn't already hold, as for a log change that arrives after the window. (A
        // counter remembers only its latest changes; see `asof` for what a server restore lost.)
        for r in records {
            crate::asof::save(&tx, space, r, None)?;
        }
        let pending = pending_of(&tx, space)?;
        let tags = rebuild_records(&tx, &self.schema, space, &pending, keys)?;
        let list: Ids = ids.iter().map(|(c, r)| (c.0, *r.as_bytes())).collect();
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO _ts_listed (space, coll, id, at_ms) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
            )?;
            for (c, r) in &list {
                st.execute(params![space.as_bytes(), c, r.as_slice(), i64::try_from(now).unwrap_or(i64::MAX)])?;
            }
        }
        tx.exec(
            "UPDATE _ts_sub SET space = ?2, list_version = ?3, ids = ?4, updated_ms = ?5, error = NULL, \
             next_cursor = ?6 WHERE id = ?1",
            params![
                i64::try_from(id).unwrap_or(-1),
                space.as_bytes(),
                i64::try_from(list_version).unwrap_or(i64::MAX),
                enc(&list)?,
                i64::try_from(now).unwrap_or(i64::MAX),
                (!next_cursor.is_empty()).then_some(next_cursor)
            ],
        )?;
        tx.commit()?;
        self.notify(&tags);
        let evicted = self.evict_windows()?;
        let mut tags = tags;
        tags.merge(evicted);
        Ok(tags)
    }

    /// The checksum of a subscription's window as this device holds it: the sum of the fingerprints of the listed
    /// records' confirmed states ([`teisync_foundation::fingerprint_sum`]). Equal to the server's when the device
    /// holds every listed record in the server's version.
    pub fn window_checksum(&self, id: u64) -> Result<u64, StoreError> {
        type Raw = (Option<Vec<u8>>, Option<Vec<u8>>);
        let raw: Option<Raw> = self
            .conn
            .row("SELECT space, ids FROM _ts_sub WHERE id = ?1", params![i64::try_from(id).unwrap_or(-1)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let Some((Some(space), Some(ids))) = raw else { return Ok(0) };
        let mut base =
            self.conn.prepare_cached("SELECT state FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
        let mut fps = Vec::new();
        for (coll, rec) in dec::<Ids>(&ids)? {
            let state: Option<Vec<u8>> =
                base.query_row(params![space, coll, rec.as_slice()], |r| r.get(0)).optional()?;
            fps.extend(state.map(|b| teisync_foundation::fingerprint(&b)));
        }
        Ok(teisync_foundation::fingerprint_sum(fps))
    }

    /// The server refused a subscription.
    pub fn window_error(&mut self, id: u64, message: &str) -> Result<(), StoreError> {
        self.conn
            .exec("UPDATE _ts_sub SET error = ?2 WHERE id = ?1", params![i64::try_from(id).unwrap_or(-1), message])?;
        Ok(())
    }

    /// A subscription's list with its records as this device shows them (records not on the device are skipped).
    pub fn window(&self, id: u64) -> Result<Option<Window>, StoreError> {
        type Raw = (String, Vec<u8>, Option<Vec<u8>>, i64, Option<Vec<u8>>, i64, Option<String>, Option<Vec<u8>>);
        let raw: Option<Raw> = self
            .conn
            .row(
                "SELECT stream, params, space, list_version, ids, updated_ms, error, next_cursor FROM _ts_sub \
                 WHERE id = ?1",
                params![i64::try_from(id).unwrap_or(-1)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
            )
            .optional()?;
        let Some((stream, params, space, list_version, ids, updated_ms, error, next_cursor)) = raw else {
            return Ok(None);
        };
        let space =
            space.map(|b| SpaceId::from_slice(&b).ok_or_else(|| StoreError::Corrupt("space id".into()))).transpose()?;
        let ids: Ids = ids.map(|b| dec(&b)).transpose()?.unwrap_or_default();
        let mut rows: Vec<Row> = Vec::with_capacity(ids.len());
        if let Some(space) = space {
            for (coll, rec) in ids {
                let Some(name) = self.schema.by_id(CollectionId(coll)).map(|c| c.name.clone()) else { continue };
                // A duplicate reads as the record that stands for it (design §4.3): once, where it first appears.
                if let Some(row) = self.get(space, &name, RecordId::from_bytes(rec))?
                    && !rows.iter().any(|r| r.id == row.id && r.space == row.space)
                {
                    rows.push(row);
                }
            }
        }
        Ok(Some(Window {
            id,
            stream,
            params: dec(&params)?,
            space,
            list_version: u64::try_from(list_version).unwrap_or_default(),
            updated_ms: u64::try_from(updated_ms).unwrap_or_default(),
            error,
            rows,
            next_cursor,
        }))
    }
}
