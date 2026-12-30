//! Load by recency (design §6.3, #175): a table collection declared `load = { instant_within = "30d", by =
//! "last_at" }` keeps on this device only the records whose `by` field (Unix milliseconds) is within the window.
//!
//! - **Eviction.** [`Store::evict_old`] lets go of the older ones: their row, their merge state and the chunks of
//!   their series. `_ts_evicted` remembers each (its `by` value, whether it was in Trash), so the app can list them
//!   ([`Store::evicted`]) and open one ([`Store::fetched`] takes it back from the server). A record stays while it
//!   is pinned, has a change waiting to upload, is held by a subscription or listed by a window (an opened record
//!   counts as listed for the window TTL), or has no `by` value. Only spaces whose log the device reads and whose
//!   server can hand a record back are evicted from: readable and server spaces that sync in full, collections
//!   that aren't restricted (§6.3.2) or `privacy = "private"`; and private spaces, whose server hands back the
//!   sealed changes of the month a record was made in (its UUIDv7 id's), by the months index their headers carry.
//!   There a record goes only once every change this device applied to it carried that index (`_ts_bucketed`).
//!   The device runs it at most hourly as changes arrive.
//! - **Changes to an evicted record** aren't applied: the server already holds them, and a fetch brings the record
//!   back whole. The highest seq skipped is kept, so a fetch whose state is older than a change the device skipped
//!   meanwhile is not taken (the record stays evicted and is fetched again). A change that writes `by` marks the
//!   record due, so one that became recent comes back without being opened ([`Store::due_fetches`]). A write on this
//!   device goes to the outbox as usual and shows once the record is back.
//! - **Private spaces.** [`Store::apply_remote_months`] hears which months each change of a run named as it
//!   applies them; one that didn't keeps the records it touches whole from then on, and for a record already evicted it is
//!   kept (`_ts_stash`) to merge in when the record is back. [`Store::fetched_changes`] takes records back from the
//!   opened changes of their months: each record's merge state and series are made again from them, once they hold
//!   each change this device applied to it (`_ts_owed`, and the one that created it). A change is known by a digest
//!   of its contents ([`Contents`]) wherever one is compared with another.
//! - **A bootstrap snapshot** stores an old record of such a collection as evicted straight away.
//! - **A schema** that drops `load` by recency, or widens its window, makes the records it would keep due. A record is
//!   evicted while it has a marker, whatever the schema says by then: changes to it wait as before until it is back. A
//!   record of a collection the schema no longer has waits until one has it again.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, CollectionId, FieldTag, RecordId, Seq, SpaceId, SpaceMode, Stamp, Value};
use teisync_merge::{ChangeSet, Counted, FieldState, MAX_MONTHS, Op, Record};
use teisync_schema::{Collection, CollectionKind, Privacy, Schema, SyncMode, sqlite};

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{fits, kinds, load_base, meta, pending_of, rebuild_records, save_base, set_meta};
use crate::{ChangeTags, Contents, Opened, Store, StoreError, asof};

/// How often, at most, eviction runs as changes arrive.
pub const EVICT_EVERY_MS: u64 = 60 * 60 * 1000;

/// The `_ts_meta` key of the last eviction's time.
const EVICTED_AT: &str = "evicted_at";

/// The most changes listed as owed for a record (`_ts_owed`, about 60 bytes each: 16 KB). One that more wrote isn't
/// let go of, however large its series are; for one evicted by then the rest are only counted (`_ts_evicted.more`),
/// and it stays once it is back.
const MAX_OWED: usize = 256;

/// `_ts_owed.lost`: a month's answer must hold the change.
const OWED: i64 = 0;
/// `_ts_owed.lost`: the server was restored since, and its log hasn't brought the change again.
const LOST: i64 = 1;
/// `_ts_owed.lost`: and the record came back without it.
const MISSING: i64 = 2;

/// In `_ts_owed`, [`MISSING`]: chunks of the record's series, which nothing counts.
const CHUNKS: [u8; 16] = [0; 16];

/// A record of a space.
type Key = (SpaceId, CollectionId, RecordId);

/// A change kept for an evicted record: its seq (`None` since a server restore, until the log brings it again) and the
/// digest it came with.
type Kept = (Option<Seq>, [u8; 32], ChangeSet);

/// A record a change is to apply to again, and whether whole or only its series' chunks.
type Again = (CollectionId, RecordId, bool);

/// The `_ts_meta` key that says the server was restored from a backup once.
const RESTORED: &str = "server_restored";

/// The `_ts_meta` key of how the collections that load by recency did when the store was last open.
const LOADED: &str = "recent_colls";

impl Store {
    /// Lets go of the records of collections that load by recency whose `by` value is older than the window (see
    /// the module docs), and marks due those a schema now keeps. Returns what went.
    pub fn evict_old(&mut self) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let tags = evict_old(&tx, &self.schema, now, self.window_ttl_ms, None)?;
        set_meta(&tx, EVICTED_AT, &now.to_be_bytes())?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// [`Store::evict_old`] when it last ran [`EVICT_EVERY_MS`] or more ago (or the clock went back since), and
    /// something may go: a collection loads by recency, or records evicted under an older schema may be due.
    pub fn evict_old_if_due(&mut self) -> Result<ChangeTags, StoreError> {
        if !hears(&self.conn, &self.schema)? {
            return Ok(ChangeTags::default());
        }
        let now = self.now_ms();
        let last =
            meta(&self.conn, EVICTED_AT)?.and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok()).map(u64::from_be_bytes);
        if last.is_some_and(|l| l <= now && now - l < EVICT_EVERY_MS) {
            return Ok(ChangeTags::default());
        }
        self.evict_old()
    }

    /// Lets go of those of `touched` (records changes just wrote) that are already past their window: a device
    /// following a space's log from its start evicts as it goes, not an hour later.
    pub(crate) fn evict_touched(&mut self, touched: &ChangeTags) -> Result<ChangeTags, StoreError> {
        if !touched.records.keys().any(|(_, c)| loads(&self.schema, *c)) {
            return Ok(ChangeTags::default());
        }
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let tags = evict_old(&tx, &self.schema, now, self.window_ttl_ms, Some(touched))?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// Whether this device let go of record `id` of `coll` for its age.
    pub fn is_evicted(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<bool, StoreError> {
        let c = self
            .schema
            .collection(coll)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
        is_evicted(&self.conn, space, c.id, id)
    }

    /// The records of `coll` this device let go of for their age, newest `by` first, with their `by` value; records
    /// that were in Trash are left out. At most `limit` (0: all).
    pub fn evicted(&self, space: SpaceId, coll: &str, limit: usize) -> Result<Vec<(RecordId, i64)>, StoreError> {
        let c = self
            .schema
            .collection(coll)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
        let limit = if limit == 0 { i64::MAX } else { i64::try_from(limit).unwrap_or(i64::MAX) };
        let mut st = self.conn.prepare_cached(
            "SELECT id, by_ms FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND deleted = 0 \
             ORDER BY by_ms DESC, id LIMIT ?3",
        )?;
        let rows =
            st.query_map(params![space.as_bytes(), c.id.0, limit], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, by) = row?;
            out.push((RecordId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("evicted record id".into()))?, by));
        }
        Ok(out)
    }

    /// Evicted records due to come back without being opened (a change made them recent, a pin, a schema that keeps
    /// them), at most `limit` in each space, by space. Not those of a collection the schema doesn't have: nothing here
    /// could make them again.
    pub fn due_fetches(&self, limit: usize) -> Result<BTreeMap<SpaceId, Vec<(CollectionId, RecordId)>>, StoreError> {
        let spaces: Vec<Vec<u8>> = {
            let mut st = self.conn.prepare_cached("SELECT DISTINCT space FROM _ts_evicted WHERE due = 1")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        let known = id_list(self.schema.collections.values());
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT coll, id FROM _ts_evicted WHERE due = 1 AND space = ?1 AND coll IN ({known}) \
             ORDER BY coll, id LIMIT ?2"
        ))?;
        let mut out: BTreeMap<SpaceId, Vec<(CollectionId, RecordId)>> = BTreeMap::new();
        for s in spaces {
            let Some(space) = SpaceId::from_slice(&s) else { continue };
            let rows = st.query_map(params![s, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
                Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (c, i) = row?;
                if let Some(i) = RecordId::from_slice(&i) {
                    out.entry(space).or_default().push((CollectionId(c), i));
                }
            }
        }
        Ok(out)
    }

    /// Takes back evicted records the server sent as they were at seq `as_of` (their whole merge state), and the
    /// series chunks of those that own series (`chunks`: chunk ops). `gone` are records the server doesn't have (or
    /// won't show): they are forgotten. A record no longer evicted is left alone (the device follows its log again),
    /// and so is one whose skipped changes go past `as_of`: it stays evicted and due. `opened`: the person opened
    /// them, so they stay for the window TTL even when old. Returns what came back.
    pub fn fetched(
        &mut self,
        space: SpaceId,
        as_of: Seq,
        records: &[Record],
        gone: &[(CollectionId, RecordId)],
        chunks: &[Op],
        opened: bool,
    ) -> Result<ChangeTags, StoreError> {
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let tx = self.conn.transaction()?;
        let (tags, _) = take_back(&tx, &self.schema, space, (as_of, now), records, gone, chunks, opened)?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// [`Store::apply_remote_quarantining`] for private `space`, hearing the months each change's index named, in the
    /// same transaction as the apply: a record may be evicted there only while every change applied to it since its
    /// create named its month, as the server hands back only those. A change that didn't keeps the records it touches
    /// whole from then on; for a record already evicted it is kept to merge in when the record comes back
    /// ([`Store::fetched_changes`]).
    pub fn apply_remote_months(
        &mut self,
        space: SpaceId,
        changes: &[(Seq, Opened)],
        quarantine: &[crate::Quarantined],
    ) -> Result<ChangeTags, StoreError> {
        self.apply_opened(space, changes, quarantine)
    }

    /// Takes back evicted records of private `space` from the opened changes of their months the server sent, as
    /// far as seq `as_of` at least (in log order): each of `wanted` is made again from its ops in them and in the
    /// changes kept for it while it was evicted ([`Store::apply_remote_months`]), with the chunks of its series. As
    /// [`Store::fetched`] for the rest: a record whose skipped changes go past `as_of` stays evicted and due, and
    /// one the changes say nothing of stays evicted. Returns what came back.
    pub fn fetched_changes(
        &mut self,
        space: SpaceId,
        as_of: Seq,
        changes: &[(Seq, Opened)],
        wanted: &[(CollectionId, RecordId)],
        opened: bool,
    ) -> Result<ChangeTags, StoreError> {
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let tx = self.conn.transaction()?;
        let (mut records, mut chunks, mut backs) = (Vec::new(), Vec::new(), BTreeMap::new());
        let contents: Vec<(Seq, Contents<'_>)> = changes.iter().map(|(seq, o)| (*seq, o.contents())).collect();
        // Of changes under one id the log applies the first.
        let mut first: BTreeMap<ChangeId, (Seq, [u8; 32])> = BTreeMap::new();
        for (seq, by) in &contents {
            let this = (*seq, by.digest()?);
            first.entry(by.change().change_id).and_modify(|f| *f = this.min(*f)).or_insert(this);
        }
        for &(coll, id) in wanted {
            // Without its collection's fields its changes don't merge: it waits for a schema that has it.
            if self.schema.by_id(coll).is_none() || !is_evicted(&tx, space, coll, id)? {
                continue;
            }
            let kept = stash_of(&tx, space, coll, id)?;
            let (created, more, skipped): (Option<Vec<u8>>, Option<i64>, i64) = tx.row(
                "SELECT created_by, more, seq FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
                params![space.as_bytes(), coll.0, id.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let created_by = created.as_deref().and_then(|by| by.first_chunk::<16>()).copied();
            // The changes this device knows the record by. One given twice, or kept here too, merges once: the same
            // change by its contents, not only its id. `own`: the record's own changes, which the server keeps all of,
            // unlike a series' chunks.
            let owed = owed(&tx, space, coll, id)?;
            let mut known: BTreeSet<[u8; 16]> = owed.iter().map(|(by, _)| *by).collect();
            known.extend(created_by);
            let listed = known.clone();
            known.extend(kept.iter().map(|(_, digest, _)| short(digest)));
            let mut given: BTreeMap<[u8; 32], (Option<Seq>, &ChangeSet)> =
                kept.iter().map(|(seq, digest, cs)| (*digest, (*seq, cs))).collect();
            let mut own: BTreeSet<[u8; 16]> = given.keys().map(short).collect();
            let mut touching = Vec::new();
            // Those of the answer's changes that the log here has yet to bring.
            let mut ahead = Vec::new();
            let mut settled: BTreeSet<ChangeId> = kept.iter().map(|(_, _, cs)| cs.change_id).collect();
            for (seq, by) in &contents {
                let cs = by.change();
                if cs.ops.iter().any(|op| target(&self.schema, op) == Some((coll, id))) {
                    let digest = by.digest()?;
                    if known.contains(&short(&digest)) {
                        settled.insert(cs.change_id);
                    }
                    touching.push((*seq, digest, cs));
                }
            }
            for (seq, digest, cs) in touching {
                // Another change under the id of one this device knows, or that comes first, isn't the log's.
                let taken = known.contains(&short(&digest))
                    || (!settled.contains(&cs.change_id) && first.get(&cs.change_id).is_some_and(|f| f.1 == digest));
                if !taken {
                    continue;
                }
                // One kept here from before a server restore takes the seq the restored log has it at.
                let at = given.entry(digest).or_insert((None, cs));
                at.0 = at.0.or(Some(seq));
                if writes_record(&self.schema, cs, (coll, id)) {
                    own.insert(short(&digest));
                    if !heard(&tx, space, seq, cs.change_id)? {
                        ahead.push(short(&digest));
                    }
                }
            }
            // In log order, then those with no seq yet.
            let mut all: Vec<(Option<Seq>, &ChangeSet)> = given.into_values().collect();
            all.sort_by_key(|(seq, _)| (seq.is_none(), *seq));
            let mut rec = Record::new(coll, id);
            for (seq, cs) in all {
                merge(&self.schema, &mut rec, cs, seq);
                chunks.extend(series_ops(cs, id));
            }
            // An answer without the change that created it, or another of its changes this device applied, is short:
            // the record stays evicted rather than come back so. One older than a change heard since is asked for
            // again; otherwise a server node didn't index them, and it waits until a change says it is due.
            let whole = rec.created.is_some()
                && created_by.is_none_or(|by| own.contains(&by))
                && owed.iter().all(|(by, lost)| *lost != OWED || own.contains(by));
            // Past the bound the rest are counted as the log brings them: only once it is as far as every change
            // skipped here does their number say that none is missing.
            let behind = more.is_some() && applied_seq(&tx, space)? < skipped;
            let enough = match more {
                Some(n) => n <= others(&tx, &self.schema, (space, coll, id), &contents, &listed)?,
                None => true,
            };
            if !whole || behind || !enough {
                tx.exec(
                    "UPDATE _ts_evicted SET due = (seq > ?4 OR ?5) WHERE space = ?1 AND coll = ?2 AND id = ?3",
                    params![
                        space.as_bytes(),
                        coll.0,
                        id.as_bytes(),
                        i64::try_from(as_of.0).unwrap_or(i64::MAX),
                        behind
                    ],
                )?;
                continue;
            }
            backs.insert((coll, id), Back { stays: !kept.is_empty() || more.is_some(), created, own, ahead });
            records.push(rec);
        }
        let (tags, back) = take_back(&tx, &self.schema, space, (as_of, now), &records, &[], &chunks, opened)?;
        for (coll, id) in back {
            if let Some(back) = backs.remove(&(coll, id)) {
                came_back(&tx, &self.schema, (space, coll, id), &back)?;
            }
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }
}

/// What a private record's answer said of it, as it comes back.
struct Back {
    /// It isn't let go of again: changes kept for it here are merged in, which the server can't hand back, or more
    /// than [`MAX_OWED`] wrote it.
    stays: bool,
    /// The change that created it.
    created: Option<Vec<u8>>,
    /// Its own changes it was made from.
    own: BTreeSet<[u8; 16]>,
    /// Those the log has yet to bring here.
    ahead: Vec<[u8; 16]>,
}

/// Moves what the device knows of an evicted record from its marker back to the record.
fn came_back(conn: &Connection, schema: &Schema, key: Key, back: &Back) -> Result<(), StoreError> {
    let (space, coll, id) = key;
    let p = params![space.as_bytes(), coll.0, id.as_bytes()];
    conn.exec("DELETE FROM _ts_stash WHERE space = ?1 AND coll = ?2 AND id = ?3", p)?;
    asof::note_ahead(conn, key, &back.ahead)?;
    // What a server restore may have lost: the record has it, or takes it when the log brings it again.
    for (by, lost) in owed(conn, space, coll, id)? {
        let now = if back.own.contains(&by) { OWED } else { MISSING };
        if lost != OWED && lost != now {
            set_lost(conn, key, &by, now)?;
        }
    }
    if restored(conn)? && schema.collections.values().any(|c| parent_of(schema, c) == Some(coll)) {
        conn.exec(
            "INSERT INTO _ts_owed (space, coll, id, change, lost) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (space, coll, id, change) DO UPDATE SET lost = excluded.lost",
            params![space.as_bytes(), coll.0, id.as_bytes(), CHUNKS, MISSING],
        )?;
    }
    // The server still owes what it did, unless the record stays ([`Back::stays`]), as it does when its collection
    // doesn't load by recency any more ([`follow_schema`]).
    let loads = loads(schema, coll);
    let ok = loads && !back.stays && owes(conn, key)? <= MAX_OWED;
    if loads {
        conn.exec(
            "INSERT INTO _ts_bucketed (space, coll, id, ok) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (space, coll, id) DO UPDATE SET ok = excluded.ok",
            params![space.as_bytes(), coll.0, id.as_bytes(), ok],
        )?;
    }
    if !ok {
        forget_owed(conn, key)?;
    }
    set_created_by(conn, space, coll, id, back.created.as_deref())?;
    Ok(())
}

/// Merges into a record made again its ops of `cs`, which the log has at `seq` (`None`: not known since a server
/// restore, so its `first_wins` claims stay pending until the log brings it again), as `apply_base` does.
fn merge(schema: &Schema, rec: &mut Record, cs: &ChangeSet, seq: Option<Seq>) {
    let (kind_of, policy) = kinds(schema, rec.coll);
    let stamp = Stamp::new(cs.hlc, cs.device_id);
    let mut counted = Counted::default();
    for op in cs.ops.iter().filter(|op| fits(schema, op)) {
        // Every device skips an op that can't apply in the same way, and those of other records.
        let _ = rec.apply_op(op, stamp, cs.change_id, seq, &kind_of, policy, &mut counted);
    }
}

/// How many changes of an answer write a record that aren't `listed` for it, as far as the log here has come: what
/// `_ts_evicted.more` counted as the log brought them. Not one in quarantine, which it counts once it opens.
fn others(
    conn: &Connection,
    schema: &Schema,
    (space, coll, id): Key,
    changes: &[(Seq, Contents<'_>)],
    listed: &BTreeSet<[u8; 16]>,
) -> Result<i64, StoreError> {
    let mut at = BTreeSet::new();
    for (seq, by) in changes {
        if writes_record(schema, by.change(), (coll, id))
            && !listed.contains(&short(&by.digest()?))
            && heard_at(conn, space, *seq, by.change().change_id)?
        {
            at.insert(*seq);
        }
    }
    Ok(i64::try_from(at.len()).unwrap_or(i64::MAX))
}

/// What [`Store::fetched`] does, in a transaction (the seq the records are as of, and the time now). Returns what
/// changed and the records that came back.
#[allow(clippy::too_many_arguments)]
fn take_back(
    tx: &Connection,
    schema: &Schema,
    space: SpaceId,
    (as_of, now): (Seq, i64),
    records: &[Record],
    gone: &[(CollectionId, RecordId)],
    chunks: &[Op],
    opened: bool,
) -> Result<(ChangeTags, Vec<(CollectionId, RecordId)>), StoreError> {
    let s = space.as_bytes().as_slice();
    let mut back = Vec::with_capacity(records.len());
    let cover = crate::unknown::SnapshotCover::of(tx, space, as_of)?;
    let private = is_private(tx, space)?;
    for r in records {
        let skipped: Option<i64> = tx
            .row(
                "SELECT seq FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
                params![s, r.coll.0, r.id.as_bytes()],
                |row| row.get(0),
            )
            .optional()?;
        match skipped {
            None => continue,
            Some(seq) if seq as u64 > as_of.0 => {
                tx.exec(
                    "UPDATE _ts_evicted SET due = 1 WHERE space = ?1 AND coll = ?2 AND id = ?3",
                    params![s, r.coll.0, r.id.as_bytes()],
                )?;
                continue;
            }
            Some(_) => {}
        }
        unmark(tx, space, r.coll, r.id)?;
        if private {
            save_base(tx, space, r)?;
        } else {
            asof::save(tx, space, r, Some(as_of))?;
        }
        cover.saved(tx, space, (r.coll, r.id), as_of)?;
        if opened {
            tx.exec(
                "INSERT INTO _ts_listed (space, coll, id, at_ms) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (space, coll, id) DO UPDATE SET at_ms = excluded.at_ms",
                params![s, r.coll.0, r.id.as_bytes(), now],
            )?;
        }
        back.push((r.coll, r.id));
    }
    for (c, i) in gone {
        // Lost to a server restore, maybe, and going again: what the log brings past the answer applies to it then.
        if !private && asof::log(tx)? > 1 && is_evicted(tx, space, *c, *i)? {
            asof::save(tx, space, &Record::new(*c, *i), Some(as_of))?;
        }
        unmark(tx, space, *c, *i)?;
    }
    let parents: BTreeSet<RecordId> = back.iter().map(|(_, i)| *i).collect();
    let mut tags = ChangeTags::default();
    for op in chunks {
        let parent = match op {
            Op::DeleteSeries { parent, .. } => Some(*parent),
            _ => op.series_chunk().map(|(k, _)| k.parent),
        };
        if parent.is_some_and(|p| parents.contains(&p)) {
            crate::series::apply(tx, schema, space, op, &mut tags)?;
        }
    }
    let pending = pending_of(tx, space)?;
    tags.merge(rebuild_records(tx, schema, space, &pending, back.iter().copied())?);
    Ok((tags, back))
}

/// The ids of `colls`, as SQL's `IN` lists them.
fn id_list<'a>(colls: impl Iterator<Item = &'a Collection>) -> String {
    colls.map(|c| c.id.0).collect::<BTreeSet<u32>>().iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
}

/// When the store opens with a schema that loads collections by recency otherwise than the one it was last open with:
/// has the next [`Store::evict_old_if_due`] run, and forgets what the server owes for the records of collections that
/// don't load by recency, the evicted ones' aside. Changes to them aren't heard from here on, so if a later schema loads
/// their collection by recency again, they stay whole, as records from before do.
pub(crate) fn follow_schema(conn: &mut Connection, schema: &Schema) -> Result<(), StoreError> {
    let recent = || schema.collections.values().filter(|c| c.load.recent().is_some());
    let mut loaded: Vec<_> = recent().filter_map(|c| c.load.recent().map(|(ms, by)| (c.id.0, ms, by.0))).collect();
    loaded.sort_unstable();
    let loaded = enc(&loaded)?;
    if meta(conn, LOADED)?.as_ref() == Some(&loaded) {
        return Ok(());
    }
    let ids = id_list(recent());
    let tx = conn.transaction()?;
    tx.exec(&format!("DELETE FROM _ts_bucketed WHERE coll NOT IN ({ids})"), [])?;
    tx.exec(
        &format!(
            "DELETE FROM _ts_owed WHERE lost <> {MISSING} AND coll NOT IN ({ids}) AND NOT EXISTS (SELECT 1 FROM _ts_evicted e \
             WHERE e.space = _ts_owed.space AND e.coll = _ts_owed.coll AND e.id = _ts_owed.id)"
        ),
        [],
    )?;
    tx.exec("DELETE FROM _ts_meta WHERE k = ?1", [EVICTED_AT])?;
    set_meta(&tx, LOADED, &loaded)?;
    tx.commit()?;
    Ok(())
}

/// Whether any record is evicted.
fn has_evicted(conn: &Connection) -> Result<bool, StoreError> {
    Ok(conn.row("SELECT EXISTS (SELECT 1 FROM _ts_evicted)", [], |r| r.get(0))?)
}

pub(crate) fn is_evicted(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
) -> Result<bool, StoreError> {
    Ok(conn
        .row(
            "SELECT 1 FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub(crate) fn unmark(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId) -> Result<(), StoreError> {
    conn.exec(
        "DELETE FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes()],
    )?;
    Ok(())
}

/// The record an op of a remote or local change is about, when this device evicted it (a chunk: its series'
/// parent): the op is not applied. Keeps the highest `seq` skipped (0 for a local write), and a write of `by` marks
/// the record due with its new value and names it in `tags`, so whoever fetches due records hears of it.
/// A write of `by`, a delete or a restore counts only when its `stamp` is newer than the one that set what is kept:
/// a change applied again after a server restore (its dedupe row pruned, #385) changes nothing.
pub(crate) fn skip(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    op: &Op,
    (seq, stamp): (Seq, Stamp),
    tags: &mut ChangeTags,
) -> Result<bool, StoreError> {
    let Some((coll, id)) = target(schema, op) else { return Ok(false) };
    let (s, i) = (space.as_bytes().as_slice(), id.as_bytes().as_slice());
    let marker: Option<Marker> = conn
        .row(
            "SELECT by_tag, by_stamp, deleted_stamp FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![s, coll.0, i],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((by, by_stamp, deleted_stamp)) = marker else { return Ok(false) };
    // The field the marker's date is of: a schema that dates by another has every record come back anyway.
    let by = FieldTag(by);
    raise(conn, space, coll, id, seq)?;
    if !fits(schema, op) {
        return Ok(true);
    }
    let newer = |kept: &Option<Vec<u8>>| -> Result<bool, StoreError> {
        Ok(kept.as_deref().map(dec::<Stamp>).transpose()?.is_none_or(|k| stamp > k))
    };
    let st = enc(&stamp)?;
    let written = match op {
        Op::Create { fields, .. } => fields.iter().find(|(t, _)| *t == by).map(|(_, v)| v),
        Op::Set { tag, value, .. } | Op::Reset { tag, value, .. } if *tag == by => Some(value),
        _ => None,
    };
    match op {
        Op::Delete { .. } | Op::Restore { .. } if newer(&deleted_stamp)? => {
            let deleted = matches!(op, Op::Delete { .. });
            conn.exec(
                "UPDATE _ts_evicted SET deleted = ?4, deleted_stamp = ?5 WHERE space = ?1 AND coll = ?2 AND id = ?3",
                params![s, coll.0, i, deleted, st],
            )?;
        }
        _ => {}
    }
    if let Some(Value::I64(v)) = written
        && newer(&by_stamp)?
    {
        conn.exec(
            "UPDATE _ts_evicted SET due = 1, by_ms = ?4, by_stamp = ?5 WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![s, coll.0, i, v, st],
        )?;
        tags.record(space, coll, id);
    }
    Ok(true)
}

/// A change this device skipped for a record it evicted, met again at `seq` (a log read again after a server
/// restore, where the change has a new seq): a fetch is taken only from past it, as when it was skipped.
pub(crate) fn seen_again(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    op: &Op,
    seq: Seq,
) -> Result<(), StoreError> {
    target(schema, op).map_or(Ok(()), |(coll, id)| raise(conn, space, coll, id, seq))
}

/// The record an op is about (a chunk or a series delete: its series' parent), with its collection, whether that loads
/// by recency or not.
pub(crate) fn target(schema: &Schema, op: &Op) -> Option<(CollectionId, RecordId)> {
    let owner = |coll| parent_of(schema, schema.by_id(coll)?);
    match (op, op.series_chunk()) {
        (_, Some((key, _))) => Some((owner(key.coll)?, key.parent)),
        (Op::DeleteSeries { coll, parent }, None) => Some((owner(*coll)?, *parent)),
        _ => Some((op.collection(), op.record()?)),
    }
}

/// The collection whose records own the series `c` holds.
fn parent_of(schema: &Schema, c: &Collection) -> Option<CollectionId> {
    schema.collection(&c.parent.as_ref()?.collection).map(|p| p.id)
}

/// [`target`], when its collection loads by recency.
fn recent_target(schema: &Schema, op: &Op) -> Option<(CollectionId, RecordId)> {
    target(schema, op).filter(|(coll, _)| loads(schema, *coll))
}

/// Whether collection `coll` loads by recency.
fn loads(schema: &Schema, coll: CollectionId) -> bool {
    schema.by_id(coll).is_some_and(|c| c.load.recent().is_some())
}

/// Whether changes about to apply are to be heard ([`note`]): a collection loads by recency, records evicted under an
/// older schema are still away, or one came back without a change a server restore lost.
pub(crate) fn hears(conn: &Connection, schema: &Schema) -> Result<bool, StoreError> {
    Ok(schema.collections.values().any(|c| c.load.recent().is_some())
        || has_evicted(conn)?
        || conn.row("SELECT EXISTS (SELECT 1 FROM _ts_owed WHERE lost = 2)", [], |r| r.get(0))?)
}

/// Whether `ops` touch a record of a collection that loads by recency (a chunk or a series delete: its parent):
/// sealed for a private space, such a change carries a months index (design §7.2).
pub fn touches_recent(schema: &Schema, ops: &[Op]) -> bool {
    ops.iter().any(|op| recent_target(schema, op).is_some())
}

/// The months the records of collections loading by recency that `ops` touch were made in (a chunk or a series
/// delete: its parent's), as a sealed change's months index names them (design §7.2); ids that aren't UUIDv7 add
/// none.
pub fn recent_months(schema: &Schema, ops: &[Op]) -> BTreeSet<u32> {
    ops.iter().filter_map(|op| recent_target(schema, op)).filter_map(|(_, id)| id.created_month()).collect()
}

/// The months index this device's own change `cs` went out with: [`recent_months`], when they are at most
/// [`MAX_MONTHS`].
fn own_months(schema: &Schema, cs: &ChangeSet) -> BTreeSet<u32> {
    let months = recent_months(schema, &cs.ops);
    if months.len() <= MAX_MONTHS { months } else { BTreeSet::new() }
}

/// The mode the last handshake granted `space` with; `None` when it didn't list the space.
fn granted_mode(conn: &Connection, space: SpaceId) -> Result<Option<SpaceMode>, StoreError> {
    let mode: Option<i16> =
        conn.row("SELECT mode FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| r.get(0)).optional()?;
    Ok(mode.and_then(SpaceMode::from_code))
}

/// Whether the last handshake granted `space` as a private space.
pub(crate) fn is_private(conn: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    Ok(granted_mode(conn, space)? == Some(SpaceMode::Private))
}

/// Whether `space` is private or not listed yet (one joined since the last handshake).
pub(crate) fn may_be_private(conn: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    Ok(granted_mode(conn, space)?.is_none_or(|m| m == SpaceMode::Private))
}

/// Whether this device holds a confirmed state of record `id`.
fn has_base(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId) -> Result<bool, StoreError> {
    Ok(conn
        .row(
            "SELECT 1 FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// What names a change among those the server owes for a record: the first 16 bytes of its contents' digest.
pub(crate) fn short(digest: &[u8; 32]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// The changes the server owes for a record of a private space, each with its `lost`: those it can hand back that this
/// device applied, but the one that created the record, which the record or its marker keeps.
fn owed(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
) -> Result<Vec<([u8; 16], i64)>, StoreError> {
    let mut st = conn.prepare_cached("SELECT change, lost FROM _ts_owed WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
    let rows = st.query_map(params![space.as_bytes(), coll.0, id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// How many changes the server owes for a record, counted to just past [`MAX_OWED`].
fn owes(conn: &Connection, (space, coll, id): Key) -> Result<usize, StoreError> {
    let n: i64 = conn.row(
        "SELECT count(*) FROM (SELECT 1 FROM _ts_owed WHERE space = ?1 AND coll = ?2 AND id = ?3 LIMIT ?4)",
        params![space.as_bytes(), coll.0, id.as_bytes(), (MAX_OWED + 2) as i64],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(n).unwrap_or(0))
}

fn set_lost(conn: &Connection, (space, coll, id): Key, by: &[u8; 16], lost: i64) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_owed SET lost = ?5 WHERE space = ?1 AND coll = ?2 AND id = ?3 AND change = ?4",
        params![space.as_bytes(), coll.0, id.as_bytes(), by, lost],
    )?;
    Ok(())
}

/// Forgets that the server owes change `by` for a record.
fn unowe(conn: &Connection, (space, coll, id): Key, by: &[u8; 16]) -> Result<(), StoreError> {
    conn.exec(
        "DELETE FROM _ts_owed WHERE space = ?1 AND coll = ?2 AND id = ?3 AND change = ?4",
        params![space.as_bytes(), coll.0, id.as_bytes(), by],
    )?;
    Ok(())
}

/// Forgets what the server owes for a record that stays from now on, but the changes the record lacks.
fn forget_owed(conn: &Connection, (space, coll, id): Key) -> Result<(), StoreError> {
    conn.exec(
        "DELETE FROM _ts_owed WHERE space = ?1 AND coll = ?2 AND id = ?3 AND lost <> 2",
        params![space.as_bytes(), coll.0, id.as_bytes()],
    )?;
    Ok(())
}

/// After a server restore: no answer need hold what the server owed until the log brings it again, and what is counted
/// or kept with the old log's seqs waits for the new ones. A record that lacks a change still does.
pub(crate) fn doubt_owed(conn: &Connection) -> Result<(), StoreError> {
    set_meta(conn, RESTORED, &[1])?;
    conn.exec("UPDATE _ts_evicted SET more = 0 WHERE more IS NOT NULL", [])?;
    conn.exec("UPDATE _ts_stash SET seq = 0", [])?;
    conn.exec("UPDATE _ts_owed SET lost = ?1 WHERE lost = ?2", [LOST, OWED])?;
    Ok(())
}

/// Keeps a record held here whole from now on: nothing is asked for.
fn keep_whole(conn: &Connection, (space, coll, id): Key) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_bucketed (space, coll, id, ok) VALUES (?1, ?2, ?3, 0) \
         ON CONFLICT (space, coll, id) DO UPDATE SET ok = 0",
        params![space.as_bytes(), coll.0, id.as_bytes()],
    )?;
    forget_owed(conn, (space, coll, id))
}

/// Keeps a change for an evicted record, to merge in when it comes back; one kept already takes the seq it has now.
fn stash(conn: &Connection, (space, coll, id): Key, seq: Seq, by: &Contents<'_>) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_stash (space, coll, id, digest, seq, change) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT (space, coll, id, digest) DO UPDATE SET seq = excluded.seq",
        params![space.as_bytes(), coll.0, id.as_bytes(), by.digest()?, seq.0 as i64, enc(by.change())?],
    )?;
    Ok(())
}

/// Whether record `id` was there before `by` (see [`Store::was_there`]).
pub(crate) fn was_there(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
    by: &Contents<'_>,
    made: bool,
) -> Result<bool, StoreError> {
    for table in ["_ts_evicted", "_ts_base"] {
        let created_by: Option<Option<Vec<u8>>> = conn
            .row(
                &format!("SELECT created_by FROM {table} WHERE space = ?1 AND coll = ?2 AND id = ?3"),
                params![space.as_bytes(), coll.0, id.as_bytes()],
                |r| r.get(0),
            )
            .optional()?;
        match created_by {
            Some(Some(d)) => return Ok(d != by.digest()?),
            Some(None) => return Ok(true),
            None => {}
        }
    }
    Ok(made)
}

/// The records `ops`, about to apply in `space`, create: those with no create here yet. None where only the server
/// judges writes; a private space's changes may come before a handshake lists it.
pub(crate) fn creates(
    conn: &Connection,
    space: SpaceId,
    ops: &[Op],
) -> Result<Vec<(CollectionId, RecordId)>, StoreError> {
    let mut out = Vec::new();
    if !may_be_private(conn, space)? {
        return Ok(out);
    }
    for op in ops {
        if let Op::Create { coll, rec, .. } = op
            && load_base(conn, space, *coll, *rec)?.is_none_or(|b| b.created.is_none())
        {
            out.push((*coll, *rec));
        }
    }
    Ok(out)
}

/// Keeps `by`, just applied, as the change that created `records` ([`creates`]). An evicted one's marker keeps its own.
pub(crate) fn created(
    conn: &Connection,
    space: SpaceId,
    records: &[(CollectionId, RecordId)],
    by: &Contents<'_>,
) -> Result<(), StoreError> {
    if records.is_empty() {
        return Ok(());
    }
    let by = by.digest()?;
    for (coll, id) in records {
        set_created_by(conn, space, *coll, *id, Some(&by))?;
    }
    Ok(())
}

fn set_created_by(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
    by: Option<&[u8]>,
) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_base SET created_by = ?4 WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes(), by],
    )?;
    Ok(())
}

/// Whether this device applied `change` of `space`'s log at `seq` already: by its id (its own is applied when the
/// server takes it, maybe ahead of the log here), or by a seq the log here is past (its id's row may be gone, #385),
/// unless it is held in quarantine: then it is still to come.
fn heard(conn: &Connection, space: SpaceId, seq: Seq, change: ChangeId) -> Result<bool, StoreError> {
    let applied = conn
        .row("SELECT 1 FROM _ts_applied WHERE change_id = ?1", [change.as_bytes()], |_| Ok(()))
        .optional()?
        .is_some();
    Ok(applied || heard_at(conn, space, seq, change)?)
}

/// Whether the log here is past `seq`, where it has `change`, and doesn't hold it in quarantine.
fn heard_at(conn: &Connection, space: SpaceId, seq: Seq, change: ChangeId) -> Result<bool, StoreError> {
    Ok(seq.0 > 0
        && seq.0 as i64 <= applied_seq(conn, space)?
        && conn
            .row("SELECT 1 FROM _ts_quarantine WHERE change_id = ?1", [change.as_bytes()], |_| Ok(()))
            .optional()?
            .is_none())
}

/// Hears, for one change about to apply at `seq`, brought by the log or (`acked`) this device's own as the server took
/// it, the months its index named ([`Store::apply_remote_months`]): the server owes it from then on for each record of
/// those months that it writes (not only its series' chunks: the server drops a deleted series'), while the record may
/// be evicted; at most [`MAX_OWED`] are listed. Returns the records to apply it to again though this device applied it
/// already ([`note_again`]).
pub(crate) fn note(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    (seq, acked): (Seq, bool),
    by: &Contents<'_>,
    months: Option<&BTreeSet<u32>>,
    tags: &mut ChangeTags,
) -> Result<Vec<Again>, StoreError> {
    let cs = by.change();
    let s = space.as_bytes().as_slice();
    // The server hands this change back with a record only when its index names the record's month.
    let indexed = |id: RecordId| id.created_month().is_some_and(|m| months.is_some_and(|ms| ms.contains(&m)));
    if heard(conn, space, seq, cs.change_id)? {
        return note_again(conn, schema, (space, seq, acked), by, &indexed, tags);
    }
    // Each record once per change: whether the change creates it, and whether it writes it (not only its chunks).
    let mut touched: BTreeMap<(CollectionId, RecordId), (bool, bool)> = BTreeMap::new();
    for op in &cs.ops {
        if let Some((coll, id)) = target(schema, op) {
            let t = touched.entry((coll, id)).or_default();
            // A create of a record held already writes over it.
            t.0 |= matches!(op, Op::Create { .. }) && loads(schema, coll) && !has_base(conn, space, coll, id)?;
            t.1 |= op.series_chunk().is_none();
        }
    }
    for ((coll, id), (creates, writes)) in touched {
        let key = (space, coll, id);
        let evicted = is_evicted(conn, space, coll, id)?;
        if !evicted && (!loads(schema, coll) || !indexed(id)) {
            // It applies whole now, though a server restore lost it.
            unowe(conn, key, &short(&by.digest()?))?;
            if loads(schema, coll) {
                keep_whole(conn, key)?;
            }
            continue;
        }
        if !indexed(id) {
            stash(conn, key, seq, by)?;
            continue;
        }
        if !evicted {
            // A record held from before (no row) never was evictable: only its create starts it.
            conn.exec(
                "INSERT OR IGNORE INTO _ts_bucketed (space, coll, id, ok) VALUES (?1, ?2, ?3, ?4)",
                params![s, coll.0, id.as_bytes(), creates],
            )?;
            if !bucketed(conn, space, coll, id)? {
                unowe(conn, key, &short(&by.digest()?))?;
                continue;
            }
        }
        if writes && was_there(conn, space, coll, id, by, false)? {
            if evicted && owes(conn, key)? >= MAX_OWED && lost_of(conn, key, &short(&by.digest()?))?.is_none() {
                past_bound(conn, key, !acked, tags)?;
                continue;
            }
            conn.exec(
                "INSERT INTO _ts_owed (space, coll, id, change) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (space, coll, id, change) DO UPDATE SET lost = 0",
                params![s, coll.0, id.as_bytes(), short(&by.digest()?)],
            )?;
            if !evicted && owes(conn, key)? > MAX_OWED {
                keep_whole(conn, key)?;
            }
        }
    }
    Ok(Vec::new())
}

/// A change past [`MAX_OWED`] of an evicted record, which isn't listed: the record is due, to stay once it is back.
/// Counted (`brought`) as the log brings it, not at this device's own ack, which the log follows.
fn past_bound(
    conn: &Connection,
    (space, coll, id): Key,
    brought: bool,
    tags: &mut ChangeTags,
) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_evicted SET due = 1, more = coalesce(more, 0) + ?4 WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes(), brought],
    )?;
    tags.record(space, coll, id);
    Ok(())
}

/// How many changes past [`MAX_OWED`] an evicted record's marker counts; `None` when none came.
fn more(conn: &Connection, (space, coll, id): Key) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .row(
            "SELECT more FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |r| r.get(0),
        )
        .optional()?
        .flatten())
}

/// [`note`] for a change this device applied already: its own, back from the server, or one of a log read again after a
/// server restore. The server owes it again for the records it is known by, unless its index doesn't name their month
/// (any more): then the device keeps it for an evicted record, and keeps a held one whole. An evicted record's marker
/// follows a change the record last came back without, as [`skip`] has it. Returns the held records that came back
/// without it, which it is to apply to; and those that came back after a restore whose series it has chunks of (one held
/// already changes nothing).
fn note_again(
    conn: &Connection,
    schema: &Schema,
    (space, seq, acked): (SpaceId, Seq, bool),
    by: &Contents<'_>,
    indexed: &dyn Fn(RecordId) -> bool,
    tags: &mut ChangeTags,
) -> Result<Vec<Again>, StoreError> {
    // Brought by the log for the first time since it is read (from its start after a server restore).
    let brought = !acked && seq.0 as i64 > applied_seq(conn, space)?;
    let mut touched: BTreeMap<(CollectionId, RecordId), (bool, bool)> = BTreeMap::new();
    for op in &by.change().ops {
        if let Some(record) = target(schema, op) {
            let t = touched.entry(record).or_default();
            let chunk = op.series_chunk().is_some();
            t.0 |= !chunk;
            t.1 |= chunk;
        }
    }
    let mut again = Vec::new();
    for ((coll, id), (writes, chunks)) in touched {
        let key = (space, coll, id);
        let evicted = is_evicted(conn, space, coll, id)?;
        let lost = if writes || evicted { lost_of(conn, key, &short(&by.digest()?))? } else { None };
        if evicted {
            if lost == Some(MISSING) {
                let stamp = Stamp::new(by.change().hlc, by.change().device_id);
                for op in by.change().ops.iter().filter(|op| target(schema, op) == Some((coll, id))) {
                    skip(conn, schema, space, op, (seq, stamp), tags)?;
                }
            }
            if indexed(id) {
                // Of those past the bound, the log read again brings each once more.
                if lost.is_none()
                    && brought
                    && writes
                    && more(conn, key)?.is_some()
                    && was_there(conn, space, coll, id, by, false)?
                {
                    past_bound(conn, key, true, tags)?;
                }
                if lost.is_some_and(|l| l != OWED) {
                    set_lost(conn, key, &short(&by.digest()?), OWED)?;
                }
            } else if lost.is_some()
                || !was_there(conn, space, coll, id, by, false)?
                || stashed(conn, key, by)?
                || (restored(conn)? && (!writes || more(conn, key)?.is_some()))
            {
                stash(conn, key, seq, by)?;
            }
            continue;
        }
        if lost == Some(MISSING) && has_base(conn, space, coll, id)? {
            again.push((coll, id, true));
        } else if chunks && lost_of(conn, key, &CHUNKS)?.is_some() && has_base(conn, space, coll, id)? {
            again.push((coll, id, false));
        }
        if loads(schema, coll) && !indexed(id) {
            conn.exec(
                "UPDATE _ts_bucketed SET ok = 0 WHERE space = ?1 AND coll = ?2 AND id = ?3",
                params![space.as_bytes(), coll.0, id.as_bytes()],
            )?;
            forget_owed(conn, key)?;
        }
        if lost.is_some() {
            if bucketed(conn, space, coll, id)? {
                set_lost(conn, key, &short(&by.digest()?), OWED)?;
            } else {
                unowe(conn, key, &short(&by.digest()?))?;
            }
        }
    }
    Ok(again)
}

/// Whether the server was ever restored from a backup: an answer may lack chunks this device had, of any record.
fn restored(conn: &Connection) -> Result<bool, StoreError> {
    Ok(meta(conn, RESTORED)?.is_some())
}

/// Whether `by` is kept for evicted record `id`.
fn stashed(conn: &Connection, (space, coll, id): Key, by: &Contents<'_>) -> Result<bool, StoreError> {
    Ok(conn
        .row(
            "SELECT 1 FROM _ts_stash WHERE space = ?1 AND coll = ?2 AND id = ?3 AND digest = ?4",
            params![space.as_bytes(), coll.0, id.as_bytes(), by.digest()?],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The `lost` of change `by` among those the server owes for a record; `None` when it isn't one.
fn lost_of(conn: &Connection, (space, coll, id): Key, by: &[u8; 16]) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .row(
            "SELECT lost FROM _ts_owed WHERE space = ?1 AND coll = ?2 AND id = ?3 AND change = ?4",
            params![space.as_bytes(), coll.0, id.as_bytes(), by],
            |r| r.get(0),
        )
        .optional()?)
}

/// [`note`] for this device's own change `cs`, which the server took at `seq`, when `space` is private.
pub(crate) fn note_own(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    seq: Seq,
    by: &Contents<'_>,
    tags: &mut ChangeTags,
) -> Result<Vec<Again>, StoreError> {
    let cs = by.change();
    if is_private(conn, space)? {
        // It was sealed with the schema of its push, which may be older than this one: only when it was written
        // under this one is the index known (an older schema's change counts as naming no month).
        let months = (cs.schema == schema.version).then(|| own_months(schema, cs));
        return note(conn, schema, space, (seq, true), by, months.as_ref(), tags);
    }
    Ok(Vec::new())
}

/// The changes kept for evicted record `id` of `coll` that carried no months index.
fn stash_of(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId) -> Result<Vec<Kept>, StoreError> {
    let mut st =
        conn.prepare_cached("SELECT seq, digest, change FROM _ts_stash WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
    let rows = st.query_map(params![space.as_bytes(), coll.0, id.as_bytes()], |r| {
        Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get::<_, Vec<u8>>(2)?))
    })?;
    rows.map(|r| {
        let (seq, digest, b) = r?;
        Ok((u64::try_from(seq).ok().filter(|s| *s > 0).map(Seq), digest, dec(&b)?))
    })
    .collect()
}

/// The highest seq of `space`'s log this device applied.
fn applied_seq(conn: &Connection, space: SpaceId) -> Result<i64, StoreError> {
    Ok(conn
        .row("SELECT applied_seq FROM _ts_space WHERE space = ?1", [space.as_bytes()], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

/// Whether `cs` has an op of `record` itself (not only its series' chunks): what the server owes for a record.
fn writes_record(schema: &Schema, cs: &ChangeSet, record: (CollectionId, RecordId)) -> bool {
    cs.ops.iter().any(|op| op.series_chunk().is_none() && target(schema, op) == Some(record))
}

/// The ops of `cs` on the series of `parent`: its chunks and series deletes, in order.
fn series_ops(cs: &ChangeSet, parent: RecordId) -> impl Iterator<Item = Op> + '_ {
    cs.ops
        .iter()
        .filter(move |op| match op {
            Op::DeleteSeries { parent: p, .. } => *p == parent,
            _ => op.series_chunk().is_some_and(|(k, _)| k.parent == parent),
        })
        .cloned()
}

/// Whether every change this device applied to record `id` of private `space` carried a months index: the server
/// can hand all of them back.
fn bucketed(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId) -> Result<bool, StoreError> {
    Ok(conn
        .row(
            "SELECT ok FROM _ts_bucketed WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}

/// Keeps `seq` as the highest skipped for an evicted record, if it is higher.
pub(crate) fn raise(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
    seq: Seq,
) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_evicted SET seq = max(seq, ?4) WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes(), seq.0 as i64],
    )?;
    Ok(())
}

/// Whether records of `c` in `space` may be evicted: `c` loads by recency, and the space is a readable or server
/// space this device syncs in full where `c` isn't restricted or private, or a private space (`Some(true)`: each
/// record then only once it is [`bucketed`]). `None`: not at all.
fn evictable(conn: &Connection, schema: &Schema, c: &Collection, space: SpaceId) -> Result<Option<bool>, StoreError> {
    if c.load.recent().is_none() {
        return Ok(None);
    }
    let grant: Option<(String, i16)> = conn
        .row("SELECT kind, mode FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(grant.and_then(|(kind, mode)| match SpaceMode::from_code(mode) {
        Some(SpaceMode::Private) => Some(true),
        Some(SpaceMode::Readable | SpaceMode::Server)
            if c.privacy != Privacy::Private && !c.restricted() && schema.sync_mode(&kind) == SyncMode::Full =>
        {
            Some(false)
        }
        _ => None,
    }))
}

/// Whether the server sends records of `coll` whole in `space` to a device that let go of them for their age.
pub(crate) fn sent_whole(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    coll: CollectionId,
) -> Result<bool, StoreError> {
    let Some(c) = schema.by_id(coll) else { return Ok(false) };
    Ok(evictable(conn, schema, c, space)? == Some(false))
}

/// The server was restored, before the log `log` it had was read here as far as some answers' `as_of`: which changes of
/// that log the records they brought back hold isn't known, so those records go once more, due back from the restored
/// server. A record a subscription holds stays: its bucket is read again from the start.
pub(crate) fn let_go_unread(conn: &Connection, schema: &Schema, log: i64) -> Result<(), StoreError> {
    let unread: Vec<(Vec<u8>, u32, Vec<u8>)> = {
        let mut st = conn.prepare_cached(
            "SELECT b.space, b.coll, b.id FROM _ts_base b JOIN _ts_space s ON s.space = b.space \
             WHERE b.as_log = ?1 AND b.as_seq > s.applied_seq AND NOT EXISTS \
             (SELECT 1 FROM _ts_held h WHERE h.space = b.space AND h.coll = b.coll AND h.id = b.id)",
        )?;
        st.query_map([log], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
    };
    for (s, coll, i) in unread {
        let (Some(space), Some(id)) = (SpaceId::from_slice(&s), RecordId::from_slice(&i)) else { continue };
        let Some(c) = schema.by_id(CollectionId(coll)) else { continue };
        let (Some((_, by)), Some(rec)) = (c.load.recent(), load_base(conn, space, c.id, id)?) else { continue };
        let Some(Value::I64(at)) = rec.get(by) else { continue };
        if sent_whole(conn, schema, space, c.id)? {
            let_go(conn, schema, c, (space, id), (by, at), rec.is_deleted())?;
            conn.exec(
                "UPDATE _ts_evicted SET due = 1 WHERE space = ?1 AND coll = ?2 AND id = ?3",
                params![s, coll, i],
            )?;
        }
    }
    Ok(())
}

/// Whether `record`, from a bootstrap snapshot of `space`, is old enough to store as evicted rather than whole (and
/// the device doesn't hold it already: the next pass decides then). Returns its `by` field's tag and value then.
pub(crate) fn too_old(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    now_ms: u64,
    record: &Record,
) -> Result<Option<(u32, i64)>, StoreError> {
    let Some(c) = schema.by_id(record.coll) else { return Ok(None) };
    let Some((within, by)) = c.load.recent() else { return Ok(None) };
    let Some(Value::I64(v)) = record.get(by) else { return Ok(None) };
    let cutoff = i64::try_from(now_ms.saturating_sub(within)).unwrap_or(i64::MAX);
    // A private space's records come back only by the changes of their month: a snapshot's never go straight in.
    if v >= cutoff || evictable(conn, schema, c, space)? != Some(false) || pinned(conn, space, c.id, record.id)? {
        return Ok(None);
    }
    let held = conn
        .row(
            &format!("SELECT 1 FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
            params![space.as_bytes(), record.id.as_bytes()],
            |_| Ok(()),
        )
        .optional()?;
    Ok(held.is_none().then_some((by.0, v)))
}

/// The stamps of `record`'s `by` field and of its deletion: what [`skip`] compares a change's stamp with.
pub(crate) fn stamps_of(record: &Record, by: FieldTag) -> (Option<Stamp>, Option<Stamp>) {
    let by = match record.fields.get(&by) {
        Some(FieldState::Register { stamp, .. } | FieldState::Review { stamp, .. }) => Some(*stamp),
        _ => None,
    };
    (by, Some(record.deleted.1))
}

/// Remembers a record as evicted, with its `by` field's tag and value and whether it was in Trash, and the stamps
/// that set them ([`stamps_of`]).
pub(crate) fn mark(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
    (tag, by): (u32, i64),
    deleted: bool,
    (by_stamp, deleted_stamp): (Option<Stamp>, Option<Stamp>),
) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_evicted (space, coll, id, by_tag, by_ms, deleted, seq, due, by_stamp, deleted_stamp) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8) ON CONFLICT (space, coll, id) DO UPDATE SET \
         by_tag = excluded.by_tag, by_ms = excluded.by_ms, deleted = excluded.deleted, by_stamp = excluded.by_stamp, \
         deleted_stamp = excluded.deleted_stamp",
        params![
            space.as_bytes(),
            coll.0,
            id.as_bytes(),
            tag,
            by,
            deleted,
            by_stamp.map(|s| enc(&s)).transpose()?,
            deleted_stamp.map(|s| enc(&s)).transpose()?
        ],
    )?;
    Ok(())
}

fn pinned(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId) -> Result<bool, StoreError> {
    crate::rules::pinned(conn, space.as_bytes(), coll.0, id.as_bytes())
}

/// What [`skip`] compares with in a marker: its `by` field's tag, and the stamps that set its date and its Trash state.
type Marker = (u32, Option<Vec<u8>>, Option<Vec<u8>>);

/// One record a pass may evict: its space, id, `by` value and Trash state.
type Candidate = (Vec<u8>, Vec<u8>, i64, bool);

/// Marks due the evicted records the schema keeps by now.
fn mark_due(conn: &Connection, schema: &Schema, now_ms: u64) -> Result<(), StoreError> {
    let colls: Vec<u32> = {
        let mut st = conn.prepare_cached("SELECT DISTINCT coll FROM _ts_evicted")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for coll in colls {
        // One the schema doesn't have: its records wait until a schema has it again.
        let Some(c) = schema.by_id(CollectionId(coll)) else { continue };
        match c.load.recent() {
            // Dated by another field now: the stored dates say nothing, so each comes back to be dated again.
            Some((within, by)) => {
                let cutoff = i64::try_from(now_ms.saturating_sub(within)).unwrap_or(i64::MAX);
                conn.exec(
                    "UPDATE _ts_evicted SET due = 1 WHERE coll = ?1 AND (by_ms >= ?2 OR by_tag <> ?3) AND due = 0",
                    params![coll, cutoff, by.0],
                )?
            }
            None => conn.exec("UPDATE _ts_evicted SET due = 1 WHERE coll = ?1 AND due = 0", [coll])?,
        };
    }
    Ok(())
}

/// One eviction pass over every record (`only` is `None`), or over the records `only` names.
fn evict_old(
    conn: &Connection,
    schema: &Schema,
    now_ms: u64,
    listed_ttl_ms: u64,
    only: Option<&ChangeTags>,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    if only.is_none() {
        mark_due(conn, schema, now_ms)?;
    }
    let listed_since = i64::try_from(now_ms.saturating_sub(listed_ttl_ms)).unwrap_or(i64::MAX);
    let mut eligible: BTreeMap<(SpaceId, u32), Option<bool>> = BTreeMap::new();
    let mut pending: BTreeMap<SpaceId, BTreeSet<RecordId>> = BTreeMap::new();
    for c in schema.collections.values().filter(|c| c.kind == CollectionKind::Table) {
        let Some((within, by)) = c.load.recent() else { continue };
        let Some(f) = c.field_by_tag(by) else { continue };
        let cutoff = i64::try_from(now_ms.saturating_sub(within)).unwrap_or(i64::MAX);
        let table = sqlite::table_name(c);
        let kept = format!(
            "SELECT t._space, t.id, t.{col}, t._deleted FROM {table} t WHERE t.{col} < ?1 \
             AND NOT EXISTS (SELECT 1 FROM _ts_pin p WHERE p.space = t._space AND p.coll = ?2 AND p.id = t.id) \
             AND NOT EXISTS (SELECT 1 FROM _ts_held h WHERE h.space = t._space AND h.coll = ?2 AND h.id = t.id) \
             AND NOT EXISTS (SELECT 1 FROM _ts_listed l WHERE l.space = t._space AND l.coll = ?2 AND l.id = t.id \
             AND l.at_ms >= ?3)",
            col = sqlite::quote(&f.name)
        );
        let row = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
        let old: Vec<Candidate> = match only {
            None => {
                let mut st = conn.prepare_cached(&kept)?;
                st.query_map(params![cutoff, c.id.0, listed_since], row)?.collect::<Result<_, _>>()?
            }
            Some(touched) => {
                let mut st = conn.prepare_cached(&format!("{kept} AND t._space = ?4 AND t.id = ?5"))?;
                let mut out = Vec::new();
                for ((space, _), ids) in touched.records.iter().filter(|((_, cid), _)| *cid == c.id) {
                    for id in ids {
                        let p = params![cutoff, c.id.0, listed_since, space.as_bytes(), id.as_bytes()];
                        out.extend(st.query_row(p, row).optional()?);
                    }
                }
                out
            }
        };
        for (s, i, by, deleted) in old {
            let (Some(space), Some(id)) = (SpaceId::from_slice(&s), RecordId::from_slice(&i)) else { continue };
            let private = match eligible.get(&(space, c.id.0)) {
                Some(ok) => *ok,
                None => *eligible.entry((space, c.id.0)).or_insert(evictable(conn, schema, c, space)?),
            };
            match private {
                None => continue,
                Some(true) if !bucketed(conn, space, c.id, id)? => continue,
                Some(_) => {}
            }
            let waits = match pending.entry(space) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => e.insert(waiting(conn, space)?),
            };
            if waits.contains(&id) {
                continue;
            }
            let_go(conn, schema, c, (space, id), (f.tag, by), deleted)?;
            tags.record(space, c.id, id);
        }
    }
    Ok(tags)
}

/// Lets go of record `id` of `c`: its row, its merge state and its series' chunks. Its marker stays, with `by`'s field
/// and value and whether it is in Trash.
fn let_go(
    conn: &Connection,
    schema: &Schema,
    c: &Collection,
    (space, id): (SpaceId, RecordId),
    (tag, by): (FieldTag, i64),
    deleted: bool,
) -> Result<(), StoreError> {
    let (s, i) = (space.as_bytes().as_slice(), id.as_bytes().as_slice());
    let stamps = load_base(conn, space, c.id, id)?.map_or((None, None), |r| stamps_of(&r, tag));
    let table = sqlite::table_name(c);
    conn.exec(&format!("DELETE FROM {table} WHERE _space = ?1 AND id = ?2"), params![s, i])?;
    let by_change: Option<Vec<u8>> = conn
        .row("SELECT created_by FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3", params![s, c.id.0, i], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    for t in ["_ts_base", "_ts_ahead"] {
        conn.exec(&format!("DELETE FROM {t} WHERE space = ?1 AND coll = ?2 AND id = ?3"), params![s, c.id.0, i])?;
    }
    for child in schema.collections.values().filter(|s| s.parent.as_ref().is_some_and(|p| p.collection == c.name)) {
        conn.exec("DELETE FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3", params![s, child.id.0, i])?;
    }
    mark(conn, space, c.id, id, (tag.0, by), deleted, stamps)?;
    if !is_private(conn, space)? {
        // An answer on its way since before then may lack what the record had from the log: it is asked for again.
        raise(conn, space, c.id, id, asof::reached(conn, space)?)?;
    }
    carry_bucketing(conn, space, c.id, id, by_change.as_deref())
}

/// Moves a record's bucketing to its eviction marker: evicted says what `_ts_bucketed` said (a change without its
/// month is kept for it from now on), and the marker keeps which change created it (`by`).
fn carry_bucketing(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
    by: Option<&[u8]>,
) -> Result<(), StoreError> {
    let p = params![space.as_bytes(), coll.0, id.as_bytes()];
    conn.exec("DELETE FROM _ts_bucketed WHERE space = ?1 AND coll = ?2 AND id = ?3", p)?;
    conn.exec(
        "UPDATE _ts_evicted SET created_by = ?4 WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes(), by],
    )?;
    Ok(())
}

/// The records of `space` with a change waiting to upload, and the parents of series with a chunk waiting.
pub(crate) fn waiting(conn: &Connection, space: SpaceId) -> Result<BTreeSet<RecordId>, StoreError> {
    let mut out = BTreeSet::new();
    for cs in pending_of(conn, space)? {
        for op in &cs.ops {
            match op.series_chunk() {
                Some((key, _)) => out.insert(key.parent),
                None => op.record().is_some_and(|r| out.insert(r)),
            };
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use teisync_foundation::{DeviceId, DeviceSeq, Hlc, SystemClock};

    use super::*;

    /// A marker from before it kept the change that created its record: every `Create` counts as an update.
    #[test]
    fn a_marker_that_names_no_create_takes_every_create_as_an_update() {
        let schema = Schema::from_toml("version = 1\n[collections.ride]\nid = 1\nfields = {}\n").unwrap();
        let s = Store::open_in_memory(Arc::new(schema), Arc::new(SystemClock)).unwrap();
        let (space, coll, id) = (SpaceId::new_v7(1), CollectionId(1), RecordId::new_v7(1));
        let cs = ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: space,
            device_id: DeviceId::from_bytes([1; 16]),
            device_seq: DeviceSeq(1),
            base_seq: Seq(0),
            hlc: Hlc::new(1, 0),
            schema: 1,
            mutation: None,
            ops: vec![],
        };
        let by = Contents::of(&cs);
        assert!(!s.was_there(space, coll, id, &by, false).unwrap());
        mark(&s.conn, space, coll, id, (1, 1), false, (None, None)).unwrap();
        assert!(s.was_there(space, coll, id, &by, false).unwrap());
        s.conn.exec("UPDATE _ts_evicted SET created_by = ?1", [by.digest().unwrap()]).unwrap();
        assert!(!s.was_there(space, coll, id, &by, false).unwrap());
    }
}
