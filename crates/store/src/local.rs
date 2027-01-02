//! Local-only data (design §8b): spaces that live only on this device, and `sync = false` collections. Writes to
//! them apply like any other and never enter the outbox, so no server ever sees them.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, CollectionId, FieldTag, RecordId, SpaceId};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_schema::{CollectionKind, Schema, sqlite};

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{flush_visible, load_visible};
use crate::{ChangeTags, Store, StoreError};

/// A space that lives only on this device.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LocalSpace {
    /// Its id.
    pub space: SpaceId,
    /// What the app calls it (`guest`, `drafts`).
    pub kind: String,
    /// When it was made, in milliseconds since the Unix epoch.
    pub created_ms: u64,
}

/// Which records [`Store::copy_to_local`] copies.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CopyFilter {
    /// The records and kv entries every pending change touches ("keep a copy" of what didn't sync).
    Pending,
    /// The records and kv entries these pending changes touch.
    Changes(Vec<ChangeId>),
    /// Every record and kv entry of a space.
    Space(SpaceId),
}

/// Deletes every record of `space` from the collection tables, and its kv entries, and says what went. The merge
/// state, series chunks and bookkeeping are the caller's to delete.
pub(crate) fn drop_visible(tx: &Connection, schema: &Schema, space: SpaceId) -> Result<ChangeTags, StoreError> {
    let s = space.as_bytes().as_slice();
    let mut tags = ChangeTags::default();
    for c in schema.collections.values() {
        if c.kind == CollectionKind::Kv {
            if tx.exec("DELETE FROM _ts_kv WHERE space = ?1 AND coll = ?2", params![s, c.id.0])? > 0 {
                tags.kv.insert((space, c.id));
            }
            continue;
        }
        if c.log_only() {
            continue; // series: no table, its chunks are in `_ts_series`
        }
        let ids: Vec<Vec<u8>> = {
            let mut st = tx.prepare(&format!("SELECT id FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
            st.query_map([s], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        tx.exec(&format!("DELETE FROM {} WHERE _space = ?1", sqlite::table_name(c)), [s])?;
        for id in ids.iter().filter_map(|b| RecordId::from_slice(b)) {
            tags.record(space, c.id, id);
        }
    }
    // A kv collection the schema no longer has.
    tx.exec("DELETE FROM _ts_kv WHERE space = ?1", [s])?;
    // A move back here would start from nothing.
    tx.exec("DELETE FROM _ts_brought WHERE space = ?1", [s])?;
    Ok(tags)
}

/// Whether `space` lives only on this device.
pub(crate) fn is_local_space(conn: &Connection, space: SpaceId) -> Result<bool, StoreError> {
    Ok(conn.row("SELECT 1 FROM _ts_local_space WHERE space = ?1", [space.as_bytes()], |_| Ok(())).optional()?.is_some())
}

/// What of an op syncs: `None` when nothing (a `sync = false` collection, a `local = true` field); a create
/// without its local fields. Collections and fields this schema doesn't know sync (a newer schema's data passes
/// through).
pub(crate) fn synced(schema: &Schema, op: Op) -> Option<Op> {
    let Some(c) = schema.by_id(op.collection()) else { return Some(op) };
    let local = |t: FieldTag| c.field_by_tag(t).is_some_and(|f| f.local);
    match op {
        _ if !c.sync => None,
        Op::Create { coll, rec, fields } => {
            Some(Op::Create { coll, rec, fields: fields.into_iter().filter(|(t, _)| !local(*t)).collect() })
        }
        op if op.tag().is_some_and(local) => None,
        op => Some(op),
    }
}

/// Keeps the merge state of the local fields `ops` wrote, as they now stand in the visible records, so a rebuild
/// from the confirmed base (which never has them) puts them back.
pub(crate) fn save_local_fields(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    ops: &[Op],
) -> Result<(), StoreError> {
    let mut touched: BTreeSet<(CollectionId, RecordId, FieldTag)> = BTreeSet::new();
    for op in ops {
        let (Some(c), Some(id)) = (schema.by_id(op.collection()), op.record()) else { continue };
        let tags: Vec<FieldTag> = match op {
            Op::Create { fields, .. } => fields.iter().map(|(t, _)| *t).collect(),
            _ => op.tag().into_iter().collect(),
        };
        touched.extend(tags.into_iter().filter(|t| c.field_by_tag(*t).is_some_and(|f| f.local)).map(|t| (c.id, id, t)));
    }
    for (coll, id, tag) in touched {
        let Some(rec) = load_visible(conn, schema, space, coll, id)? else { continue };
        let Some(state) = rec.fields.get(&tag) else { continue };
        conn.exec(
            "INSERT OR REPLACE INTO _ts_local_field (space, coll, id, tag, state) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![space.as_bytes(), coll.0, id.as_bytes(), tag.0, enc(state)?],
        )?;
    }
    Ok(())
}

/// Puts a record's local fields back after it was rebuilt from the confirmed base.
pub(crate) fn overlay_local_fields(conn: &Connection, space: SpaceId, rec: &mut Record) -> Result<(), StoreError> {
    let mut st =
        conn.prepare_cached("SELECT tag, state FROM _ts_local_field WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
    let rows = st.query_map(params![space.as_bytes(), rec.coll.0, rec.id.as_bytes()], |r| {
        Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    for row in rows {
        let (tag, state) = row?;
        rec.fields.insert(FieldTag(tag), dec(&state)?);
    }
    Ok(())
}

/// A record or a kv entry, by space and collection.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Item {
    Record(SpaceId, CollectionId, RecordId),
    Key(SpaceId, CollectionId, Vec<u8>),
}

impl Store {
    /// Erases what this device holds for the account, as [`Store::wipe`] does, but keeps its local spaces: their
    /// records, kv entries, series, history and pins. Everything else goes, with `secure_delete` on: the synced
    /// spaces' records (`sync = false` collections in them too), the outbox, "Couldn't sync", cursors, grants,
    /// sealed key material and the device id. The search indexes are dropped (the next open builds them again from
    /// what is left), the database is vacuumed and the write-ahead log truncated, so neither file keeps the erased
    /// content. Nothing is uploaded first.
    ///
    /// The file stays, with a new device id: a store opened on it next (for another account, or none) finds the
    /// local spaces. This store goes on with a fresh in-memory database, as after [`Store::wipe`], so a late call
    /// writes nothing to the file; drop it. An in-memory store keeps nothing.
    pub fn wipe_keeping_local(&mut self) -> Result<(), StoreError> {
        let on_disk = self.conn.path().is_some_and(|p| !p.is_empty());
        self.conn.pragma_update(None, "secure_delete", true)?;
        let tx = self.conn.transaction()?;
        crate::fts::drop_all(&tx)?;
        let tables: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_' ORDER BY name",
            )?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        for t in &tables {
            let q = sqlite::quote(t);
            // A table keyed by space (`space`, or `_space` in a collection table) keeps the local spaces' rows
            // (records, kv entries, series, history, pins); any other table is emptied.
            let column: Option<String> = tx
                .row(
                    // `_space` first: a collection table's own field may be called `space`.
                    "SELECT name FROM pragma_table_info(?1) WHERE name IN ('space', '_space') \
                     ORDER BY name = '_space' DESC",
                    [t],
                    |r| r.get(0),
                )
                .optional()?;
            match (t.as_str(), column) {
                ("_ts_local_space", _) => {}
                // The clock goes on, so the local spaces' later writes stamp after their earlier ones.
                ("_ts_meta", _) => {
                    tx.exec("DELETE FROM _ts_meta WHERE k <> 'hlc'", [])?;
                }
                // Undone changes whose undo is still in the history kept (as history pruning keeps them).
                ("_ts_undone", _) => {
                    tx.exec(
                        "DELETE FROM _ts_undone WHERE NOT EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = \
                         _ts_undone.change_id) OR NOT EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = \
                         _ts_undone.undo)",
                        [],
                    )?;
                }
                (_, Some(c)) => {
                    let c = sqlite::quote(&c);
                    tx.exec(
                        &format!(
                            "DELETE FROM {q} WHERE NOT EXISTS (SELECT 1 FROM _ts_local_space l WHERE l.space = {q}.{c})"
                        ),
                        [],
                    )?;
                }
                (_, None) => {
                    tx.exec(&format!("DELETE FROM {q}"), [])?;
                }
            }
        }
        crate::store::set_meta(&tx, "device_id", teisync_foundation::DeviceId::new_random().as_bytes())?;
        tx.commit()?;
        if on_disk {
            // Rewrites the file without the freed pages, then empties the log. A reader on another connection keeps
            // the log from emptying (it would keep the erased content): busy, wipe again once it's gone.
            self.conn.execute_batch("VACUUM")?;
            let busy: i64 = self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if busy != 0 {
                return Err(StoreError::Db(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    Some("another connection reads the database: the log keeps erased content".into()),
                )));
            }
        }
        self.retire()
    }

    /// Makes a space that lives only on this device: guest data before sign-in, drafts that must never leave.
    /// Everything written to it stays here; [`Store::copy_to_local`] copies synced data into it.
    pub fn create_local_space(&mut self, kind: &str) -> Result<SpaceId, StoreError> {
        let now = self.now_ms();
        let space = SpaceId::new_v7(now);
        self.conn.exec(
            "INSERT INTO _ts_local_space (space, kind, created_ms) VALUES (?1, ?2, ?3)",
            params![space.as_bytes(), kind, i64::try_from(now).unwrap_or(i64::MAX)],
        )?;
        Ok(space)
    }

    /// The local spaces, oldest first.
    pub fn local_spaces(&self) -> Result<Vec<LocalSpace>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT space, kind, created_ms FROM _ts_local_space ORDER BY space")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        rows.map(|r| {
            let (space, kind, created) = r?;
            let space = SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
            Ok(LocalSpace { space, kind, created_ms: u64::try_from(created).unwrap_or(0) })
        })
        .collect()
    }

    /// Whether `space` lives only on this device.
    pub fn is_local_space(&self, space: SpaceId) -> Result<bool, StoreError> {
        is_local_space(&self.conn, space)
    }

    /// Deletes a local space and everything in it. Fails with [`StoreError::Invalid`] for a space that syncs.
    pub fn delete_local_space(&mut self, space: SpaceId) -> Result<ChangeTags, StoreError> {
        let tx = self.conn.transaction()?;
        if !is_local_space(&tx, space)? {
            return Err(StoreError::Invalid("not a local space".into()));
        }
        let s = space.as_bytes().as_slice();
        let tags = drop_visible(&tx, &self.schema, space)?;
        for t in [
            "_ts_base",
            "_ts_series",
            "_ts_series_deleted",
            "_ts_local_field",
            "_ts_pin",
            "_ts_history",
            "_ts_local_space",
        ] {
            tx.exec(&format!("DELETE FROM {t} WHERE space = ?1"), [s])?;
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// Copies records and kv entries into the local space `target`, with their merge state (every field keeps its
    /// stamp), so the person keeps them on this device after sign-out or a discard. A record already in `target`
    /// with the same id is replaced by the copy. Series points are not copied. Returns how many records and entries
    /// were copied. Fails with [`StoreError::Invalid`] unless `target` is a local space.
    pub fn copy_to_local(&mut self, target: SpaceId, filter: &CopyFilter) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        if !is_local_space(&tx, target)? {
            return Err(StoreError::Invalid("copies go to a local space".into()));
        }
        let items = match filter {
            CopyFilter::Pending => pending_items(&tx, None)?,
            CopyFilter::Changes(ids) => pending_items(&tx, Some(ids))?,
            CopyFilter::Space(space) => space_items(&tx, &self.schema, *space)?,
        };
        let mut tags = ChangeTags::default();
        let mut copied = 0;
        for item in items {
            match item {
                Item::Record(space, coll, id) if space != target => {
                    let Some(rec) = load_visible(&tx, &self.schema, space, coll, id)? else { continue };
                    if rec == Record::new(coll, id) {
                        continue;
                    }
                    flush_visible(&tx, &self.schema, target, &rec)?;
                    tags.record(target, coll, id);
                    copied += 1;
                }
                Item::Key(space, coll, key) if space != target => {
                    let n = tx.exec(
                        "INSERT OR REPLACE INTO _ts_kv (space, coll, key, entry, base) \
                         SELECT ?1, coll, key, entry, NULL FROM _ts_kv WHERE space = ?2 AND coll = ?3 AND key = ?4",
                        params![target.as_bytes(), space.as_bytes(), coll.0, key],
                    )?;
                    if n > 0 {
                        tags.kv.insert((target, coll));
                        copied += 1;
                    }
                }
                _ => {}
            }
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(copied)
    }
}

/// The records and kv entries the pending changes (all, or `only` these) touch. Series chunks are skipped.
fn pending_items(conn: &Connection, only: Option<&[ChangeId]>) -> Result<BTreeSet<Item>, StoreError> {
    let only: Option<BTreeSet<ChangeId>> = only.map(|ids| ids.iter().copied().collect());
    let mut st = conn.prepare_cached("SELECT body FROM _ts_outbox ORDER BY n")?;
    let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = BTreeSet::new();
    for b in rows {
        let cs: ChangeSet = dec(&b?)?;
        if only.as_ref().is_some_and(|o| !o.contains(&cs.change_id)) {
            continue;
        }
        for op in &cs.ops {
            match op {
                Op::KvPut { coll, key, .. } | Op::KvDel { coll, key } => {
                    out.insert(Item::Key(cs.space_id, *coll, key.clone()));
                }
                _ if op.series_chunk().is_some() => {}
                _ => {
                    if let Some(id) = op.record() {
                        out.insert(Item::Record(cs.space_id, op.collection(), id));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Every record and kv entry of `space` this device holds.
fn space_items(conn: &Connection, schema: &Schema, space: SpaceId) -> Result<BTreeSet<Item>, StoreError> {
    let s = space.as_bytes().as_slice();
    let mut out = BTreeSet::new();
    for c in schema.collections.values() {
        if c.kind == CollectionKind::Kv {
            let mut st = conn.prepare_cached("SELECT key FROM _ts_kv WHERE space = ?1 AND coll = ?2")?;
            for k in st.query_map(params![s, c.id.0], |r| r.get::<_, Vec<u8>>(0))? {
                out.insert(Item::Key(space, c.id, k?));
            }
        } else if !c.log_only() {
            let mut st = conn.prepare(&format!("SELECT id FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
            for id in st.query_map([s], |r| r.get::<_, Vec<u8>>(0))? {
                if let Some(id) = RecordId::from_slice(&id?) {
                    out.insert(Item::Record(space, c.id, id));
                }
            }
        }
    }
    Ok(out)
}
