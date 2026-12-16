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

/// Tables keyed by `space` that hold a local space's data (besides the collection tables, keyed by `_space`).
const LOCAL_DATA: [&str; 5] = ["_ts_kv", "_ts_series", "_ts_series_deleted", "_ts_local_field", "_ts_history"];

impl Store {
    /// Signs out but keeps this device's local spaces (a copy kept at sign-out, guest data): everything else is
    /// erased as [`Store::wipe`] erases it, with `secure_delete` on and the write-ahead log truncated: the account's
    /// records, outbox, cursors, sealed keys and the device id. The store goes on with the same file, a new device
    /// id and only the local spaces. Returns the file values the local spaces still refer to, so their bytes can
    /// stay too.
    pub fn wipe_keeping_local(&mut self) -> Result<Vec<teisync_foundation::Value>, StoreError> {
        let mut files = Vec::new();
        for l in self.local_spaces()? {
            files.extend(self.export_space(l.space)?.blobs().into_iter().cloned());
        }
        self.conn.pragma_update(None, "secure_delete", true)?;
        let tx = self.conn.transaction()?;
        let tables: Vec<String> = {
            let mut st =
                tx.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_'")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        let typed: BTreeSet<String> =
            self.schema.collections.values().filter(|c| !c.log_only()).map(sqlite::table_name).collect();
        let local = "(SELECT space FROM _ts_local_space)";
        for t in &tables {
            let q = sqlite::quote(t);
            if t == "_ts_local_space" {
                // The local spaces themselves stay.
            } else if typed.contains(t) {
                tx.exec(&format!("DELETE FROM {q} WHERE _space NOT IN {local}"), [])?;
            } else if LOCAL_DATA.contains(&t.as_str()) {
                tx.exec(&format!("DELETE FROM {q} WHERE space NOT IN {local}"), [])?;
            } else {
                tx.exec(&format!("DELETE FROM {q}"), [])?;
            }
        }
        self.device = teisync_foundation::DeviceId::new_random();
        crate::store::set_meta(&tx, "device_id", self.device.as_bytes())?;
        tx.commit()?;
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(files)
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
        let mut tags = ChangeTags::default();
        for c in self.schema.collections.values() {
            if c.kind == CollectionKind::Kv {
                if tx.exec("DELETE FROM _ts_kv WHERE space = ?1 AND coll = ?2", params![s, c.id.0])? > 0 {
                    tags.kv.insert((space, c.id));
                }
                continue;
            }
            if c.log_only() {
                continue; // series: no table, its chunks go with `_ts_series` below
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
        for t in [
            "_ts_kv",
            "_ts_base",
            "_ts_series",
            "_ts_series_deleted",
            "_ts_local_field",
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
