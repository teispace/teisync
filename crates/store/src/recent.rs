//! Load by recency (design §6.3, #175): a table collection declared `load = { instant_within = "30d", by =
//! "last_at" }` keeps on this device only the records whose `by` field (Unix milliseconds) is within the window.
//!
//! - **Eviction.** [`Store::evict_old`] lets go of the older ones: their row, their merge state and the chunks of
//!   their series. `_ts_evicted` remembers each (its `by` value, whether it was in Trash), so the app can list them
//!   ([`Store::evicted`]) and open one ([`Store::fetched`] takes it back from the server). A record stays while it
//!   is pinned, has a change waiting to upload, is held by a subscription or listed by a window (an opened record
//!   counts as listed for the window TTL), or has no `by` value. Only spaces whose log the device reads and whose
//!   server can hand a record back are evicted from: readable and server spaces that sync in full, collections
//!   that aren't restricted (§6.3.2) or `privacy = "private"`. The device runs it at most hourly as changes arrive.
//! - **Changes to an evicted record** aren't applied: the server already holds them, and a fetch brings the record
//!   back whole. The highest seq skipped is kept, so a fetch whose state is older than a change the device skipped
//!   meanwhile is not taken (the record stays evicted and is fetched again). A change that writes `by` marks the
//!   record due, so one that became recent comes back without being opened ([`Store::due_fetches`]). A write on this
//!   device goes to the outbox as usual and shows once the record is back.
//! - **A bootstrap snapshot** stores an old record of such a collection as evicted straight away.
//! - **A schema** that drops `load` by recency, or widens its window, makes the records it would keep due.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{CollectionId, FieldTag, RecordId, Seq, SpaceId, SpaceMode, Stamp, Value};
use teisync_merge::{FieldState, Op, Record};
use teisync_schema::{Collection, CollectionKind, Privacy, Schema, SyncMode, sqlite};

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{load_base, meta, pending_of, rebuild_records, save_base, set_meta};
use crate::{ChangeTags, Store, StoreError};

/// How often, at most, eviction runs as changes arrive.
pub const EVICT_EVERY_MS: u64 = 60 * 60 * 1000;

/// The `_ts_meta` key of the last eviction's time.
const EVICTED_AT: &str = "evicted_at";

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
        if !self.schema.collections.values().any(|c| c.load.recent().is_some()) && !has_evicted(&self.conn)? {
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
        let recent = |c: &CollectionId| self.schema.by_id(*c).is_some_and(|c| c.load.recent().is_some());
        if !touched.records.keys().any(|(_, c)| recent(c)) {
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
    /// them), at most `limit` in each space, by space.
    pub fn due_fetches(&self, limit: usize) -> Result<BTreeMap<SpaceId, Vec<(CollectionId, RecordId)>>, StoreError> {
        let spaces: Vec<Vec<u8>> = {
            let mut st = self.conn.prepare_cached("SELECT DISTINCT space FROM _ts_evicted WHERE due = 1")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        let mut st = self.conn.prepare_cached(
            "SELECT coll, id FROM _ts_evicted WHERE due = 1 AND space = ?1 ORDER BY coll, id LIMIT ?2",
        )?;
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
        let s = space.as_bytes().as_slice();
        let mut back = Vec::with_capacity(records.len());
        let cover = crate::unknown::SnapshotCover::of(&tx, space, as_of)?;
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
            unmark(&tx, space, r.coll, r.id)?;
            save_base(&tx, space, r)?;
            cover.saved(&tx, space, (r.coll, r.id), as_of)?;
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
            unmark(&tx, space, *c, *i)?;
        }
        let parents: BTreeSet<RecordId> = back.iter().map(|(_, i)| *i).collect();
        let mut tags = ChangeTags::default();
        for op in chunks {
            if op.series_chunk().is_some_and(|(k, _)| parents.contains(&k.parent)) {
                crate::series::apply(&tx, &self.schema, space, op, &mut tags)?;
            }
        }
        let pending = pending_of(&tx, space)?;
        tags.merge(rebuild_records(&tx, &self.schema, space, &pending, back)?);
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }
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
    let Some((coll, id, by)) = evicted_target(conn, schema, space, op)? else { return Ok(false) };
    let (s, i) = (space.as_bytes().as_slice(), id.as_bytes().as_slice());
    raise(conn, space, coll.id, id, seq)?;
    let (by_stamp, deleted_stamp): (Option<Vec<u8>>, Option<Vec<u8>>) = conn.row(
        "SELECT by_stamp, deleted_stamp FROM _ts_evicted WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![s, coll.id.0, i],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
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
                params![s, coll.id.0, i, deleted, st],
            )?;
        }
        _ => {}
    }
    if let Some(Value::I64(v)) = written
        && newer(&by_stamp)?
    {
        conn.exec(
            "UPDATE _ts_evicted SET due = 1, by_ms = ?4, by_stamp = ?5 WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![s, coll.id.0, i, v, st],
        )?;
        tags.record(space, coll.id, id);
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
    if let Some((coll, id, _)) = evicted_target(conn, schema, space, op)? {
        raise(conn, space, coll.id, id, seq)?;
    }
    Ok(())
}

/// The evicted record an op is about (a chunk: its series' parent), with its collection and `by` field's tag.
fn evicted_target<'a>(
    conn: &Connection,
    schema: &'a Schema,
    space: SpaceId,
    op: &Op,
) -> Result<Option<(&'a Collection, RecordId, FieldTag)>, StoreError> {
    let (coll, id) = match op.series_chunk() {
        Some((key, _)) => {
            let parent =
                schema.by_id(key.coll).and_then(|c| c.parent.as_ref()).and_then(|p| schema.collection(&p.collection));
            match parent {
                Some(p) => (p, key.parent),
                None => return Ok(None),
            }
        }
        None => match (schema.by_id(op.collection()), op.record()) {
            (Some(c), Some(id)) => (c, id),
            _ => return Ok(None),
        },
    };
    let Some((_, by)) = coll.load.recent() else { return Ok(None) };
    Ok(is_evicted(conn, space, coll.id, id)?.then_some((coll, id, by)))
}

/// Keeps `seq` as the highest skipped for an evicted record, if it is higher.
fn raise(conn: &Connection, space: SpaceId, coll: CollectionId, id: RecordId, seq: Seq) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_evicted SET seq = max(seq, ?4) WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes(), seq.0 as i64],
    )?;
    Ok(())
}

/// Whether records of `c` in `space` may be evicted: `c` loads by recency, isn't restricted or private, and the
/// space is a readable or server space this device syncs in full.
fn evictable(conn: &Connection, schema: &Schema, c: &Collection, space: SpaceId) -> Result<bool, StoreError> {
    if c.load.recent().is_none() || c.privacy == Privacy::Private || c.restricted() {
        return Ok(false);
    }
    let grant: Option<(String, i16)> = conn
        .row("SELECT kind, mode FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(grant.is_some_and(|(kind, mode)| {
        matches!(SpaceMode::from_code(mode), Some(SpaceMode::Readable | SpaceMode::Server))
            && schema.sync_mode(&kind) == SyncMode::Full
    }))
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
    if v >= cutoff || !evictable(conn, schema, c, space)? || pinned(conn, space, c.id, record.id)? {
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

/// One record a pass may evict: its space, id, `by` value and Trash state.
type Candidate = (Vec<u8>, Vec<u8>, i64, bool);

/// One eviction pass over every record (`only` is `None`), or over the records `only` names.
fn evict_old(
    conn: &Connection,
    schema: &Schema,
    now_ms: u64,
    listed_ttl_ms: u64,
    only: Option<&ChangeTags>,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    // A schema that keeps what this device let go of: those come back.
    let colls: Vec<u32> = if only.is_some() {
        Vec::new()
    } else {
        let mut st = conn.prepare_cached("SELECT DISTINCT coll FROM _ts_evicted")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for coll in colls {
        match schema.by_id(CollectionId(coll)).and_then(|c| c.load.recent()) {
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
    let listed_since = i64::try_from(now_ms.saturating_sub(listed_ttl_ms)).unwrap_or(i64::MAX);
    let mut eligible: BTreeMap<(SpaceId, u32), bool> = BTreeMap::new();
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
        let children: Vec<u32> = schema
            .collections
            .values()
            .filter(|s| s.parent.as_ref().is_some_and(|p| p.collection == c.name))
            .map(|s| s.id.0)
            .collect();
        for (s, i, by, deleted) in old {
            let (Some(space), Some(id)) = (SpaceId::from_slice(&s), RecordId::from_slice(&i)) else { continue };
            let ok = match eligible.get(&(space, c.id.0)) {
                Some(ok) => *ok,
                None => *eligible.entry((space, c.id.0)).or_insert(evictable(conn, schema, c, space)?),
            };
            if !ok {
                continue;
            }
            let waits = match pending.entry(space) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => e.insert(waiting(conn, space)?),
            };
            if waits.contains(&id) {
                continue;
            }
            let stamps = load_base(conn, space, c.id, id)?.map_or((None, None), |r| stamps_of(&r, f.tag));
            conn.exec(&format!("DELETE FROM {table} WHERE _space = ?1 AND id = ?2"), params![s, i])?;
            conn.exec("DELETE FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3", params![s, c.id.0, i])?;
            for child in &children {
                conn.exec(
                    "DELETE FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3",
                    params![s, child, i],
                )?;
            }
            mark(conn, space, c.id, id, (f.tag.0, by), deleted, stamps)?;
            tags.record(space, c.id, id);
        }
    }
    Ok(tags)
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
