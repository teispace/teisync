//! Record history, undo and Trash on the device (design §8b, #172): what the server can't keep for private spaces,
//! and what a device shows without asking it.
//!
//! In a table collection with `history_days`, every change that alters a record, this device's or another's, leaves
//! an entry in `_ts_history`: the change, its device and stamp, and each field it altered from what to what. A local
//! write's entry is what it did to the visible state; a change from the server's log (which the server keeps for its
//! own history window) is diffed against the confirmed state, in the server's order, and so is one of this device's
//! changes once the server confirms it (see [`Before`]). Entries older than `history_days` are not listed, and leave
//! the table when the record changes again and when the store opens; a record keeps at most [`HISTORY_PER_RECORD`]
//! of them. A refused or discarded change leaves the history.
//!
//! [`Store::undo`] writes the inverse of a change as a new change with a new stamp: ordinary ops, so it syncs,
//! converges and goes through the server's rules like any write, and the change log is never rewritten. A register
//! or map key goes back only while it still holds the change's write (by its stamp), a merge group whole or not at
//! all, a set element only while it is as the change left it, and a counter gets the opposite add; so an undo never
//! overwrites a later edit. What it leaves alone is reported in [`Undone::skipped`].
//!
//! [`Store::trash`] lists deleted records that can still be restored: a collection with `retention_days` expires its
//! Trash that many days after the delete, by the delete's stamp, as the server does in readable and server spaces
//! (design §6.5). The device applies the same rule in every space, private and local ones too, so
//! [`Writer::restore`](crate::Writer::restore) refuses an expired record ([`StoreError::Expired`]) instead of
//! writing a change the server would refuse.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, Hlc, RecordId, SpaceId, Stamp, Value};
use teisync_merge::{FieldState, MergeKind, Op, Record, SetElement};
use teisync_schema::{Collection, CollectionKind, HISTORY_PER_RECORD, Schema};

use crate::authors::{Author, Authors};
use crate::codec::{dec, enc};
use crate::read::Row;
use crate::sql::Cached;
use crate::store::{load_base, load_visible};
use crate::{Store, StoreError};

const DAY_MS: u64 = 86_400_000;

/// One change to a record, as [`Store::history`] lists it.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct HistoryEntry {
    /// The change: pass it to [`Store::undo`].
    pub change_id: ChangeId,
    /// The device that wrote it.
    pub device: DeviceId,
    /// The account behind that device, when this device knows it (design §14.1, G1).
    pub author: Option<Author>,
    /// Its stamp: when, by the writer's clock.
    pub hlc: Hlc,
    /// The change created the record.
    pub created: bool,
    /// `Some(true)` when the change deleted the record (to Trash), `Some(false)` when it restored it.
    pub deleted: Option<bool>,
    /// The fields it altered, in tag order.
    pub fields: Vec<FieldChange>,
}

/// One field a change altered.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct FieldChange {
    /// The field's name.
    pub field: String,
    /// Its value before (`Null` when it had none).
    pub before: Value,
    /// Its value after.
    pub after: Value,
}

/// What [`Store::undo`] did.
#[derive(Clone, PartialEq, Debug, Default)]
#[non_exhaustive]
pub struct Undone {
    /// Whether anything was put back.
    pub undone: bool,
    /// The change that undoes it; `None` when nothing was put back, or in a local space (nothing there syncs).
    pub change: Option<ChangeId>,
    /// The space it was written to (the undone change's).
    pub space: Option<SpaceId>,
    /// What was left alone.
    pub skipped: Vec<UndoSkip>,
}

/// A record or field an undo left alone.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct UndoSkip {
    /// The collection.
    pub collection: String,
    /// The record.
    pub id: RecordId,
    /// The field; `None` for the record itself (its create, delete or restore).
    pub field: Option<String>,
    /// Why.
    pub reason: SkipReason,
}

/// Why an undo left a record or field alone.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SkipReason {
    /// It changed again since (for a set or map field: at least one element or key did; the others went back).
    ChangedSince,
    /// Its merge kind can't go back by a write (`max`, `min`, `immutable`), or the field is retired.
    CantGoBack,
    /// The record is in Trash now, so its fields stay as they are; restore it first.
    InTrash,
    /// The record left Trash for good (`retention_days`), so it can't be restored.
    Expired,
}

impl SkipReason {
    /// A stable name: `changed_since`, `cant_go_back`, `in_trash` or `expired`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChangedSince => "changed_since",
            Self::CantGoBack => "cant_go_back",
            Self::InTrash => "in_trash",
            Self::Expired => "expired",
        }
    }
}

/// A deleted record that can still be restored, as [`Store::trash`] lists it.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct TrashItem {
    /// Its collection.
    pub collection: String,
    /// The record, with the values it had.
    pub row: Row,
    /// When it was deleted, by the deleting device's clock (ms since the Unix epoch).
    pub deleted_ms: u64,
    /// When it leaves Trash for good (its collection's `retention_days` after the delete); `None` when the
    /// collection keeps Trash until it is emptied.
    pub expires_ms: Option<u64>,
}

/// The stored diff of one change to one record.
#[derive(serde::Serialize, serde::Deserialize)]
struct Diff {
    created: bool,
    deleted: Option<bool>,
    fields: Vec<(FieldTag, Value, Value)>,
}

/// Joins `diff`, what ops of `change` applied later did to a record (design §4.3), to the entry the change already
/// has. The record is noted as it is now, after the changes since this one: a field a later change also wrote would
/// show that change's value as before (or after), so it's left out; the entry keeps what it said of its fields.
fn add_to_entry(
    conn: &Connection,
    (space, coll, id): (SpaceId, CollectionId, RecordId),
    (change, stamp): (ChangeId, Stamp),
    diff: &mut Diff,
) -> Result<(), StoreError> {
    let s = space.as_bytes().as_slice();
    let later: Vec<Vec<u8>> = {
        let mut st = conn.prepare_cached(
            "SELECT diff FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 \
             AND (hlc > ?4 OR (hlc = ?4 AND change_id > ?5))",
        )?;
        let at = i64::try_from(stamp.hlc.as_u64()).unwrap_or(i64::MAX);
        st.query_map(params![s, coll.0, id.as_bytes(), at, change.as_bytes()], |r| r.get(0))?
            .collect::<Result<_, _>>()?
    };
    let mut since: Vec<FieldTag> = Vec::new();
    for d in later {
        since.extend(dec::<Diff>(&d)?.fields.into_iter().map(|(t, ..)| t));
    }
    diff.fields.retain(|(t, ..)| !since.contains(t));
    let had: Option<Vec<u8>> = conn
        .row(
            "SELECT diff FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 AND change_id = ?4",
            params![s, coll.0, id.as_bytes(), change.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(had) = had {
        let had: Diff = dec(&had)?;
        diff.created |= had.created;
        diff.deleted = diff.deleted.or(had.deleted);
        for (tag, was, now) in had.fields {
            diff.fields.retain(|(t, ..)| *t != tag);
            diff.fields.push((tag, was, now));
        }
        diff.fields.sort_by_key(|(t, ..)| *t);
    }
    Ok(())
}

/// When a deleted record leaves Trash for good under `c`'s `retention_days`; `None` when it never does.
pub(crate) fn expires_ms(c: &Collection, rec: &Record) -> Option<u64> {
    (c.expires_trash() && rec.is_deleted())
        .then(|| rec.deleted.1.hlc.ms().saturating_add(u64::from(c.retention_days).saturating_mul(DAY_MS)))
}

/// Whether `rec` is in Trash past its collection's `retention_days` at `now_ms`: it can't be restored.
pub(crate) fn expired(c: &Collection, rec: &Record, now_ms: u64) -> bool {
    expires_ms(c, rec).is_some_and(|at| at <= now_ms)
}

/// The stamp before which `c`'s history is out of its window at `now_ms`.
fn cutoff(c: &Collection, now_ms: u64) -> i64 {
    let ms = now_ms.saturating_sub(u64::from(c.history_days).saturating_mul(DAY_MS));
    i64::try_from(Hlc::new(ms, 0).as_u64()).unwrap_or(i64::MAX)
}

/// Records touched by a change, as they were before it, in the collections that keep history.
///
/// A local write notes the visible state, so the entry shows at once (and in local spaces, where nothing is
/// confirmed). A change from the server notes the confirmed state instead ([`Before::confirmed`]): history follows
/// the server's order, so what a pending change hides or a refused one shows never gets in, and the entry of one of
/// this device's changes is redone from what the server confirmed (its re-run mutation's ops included).
#[derive(Debug, Default)]
pub(crate) struct Before {
    /// Notes and diffs the confirmed state.
    confirmed: bool,
    /// Replaces the entries written with the change on this device.
    replaces: bool,
    /// Adds to the change's entries already here: ops of it applied later (an earlier build couldn't).
    adds: bool,
    recs: BTreeMap<(CollectionId, RecordId), Option<Record>>,
}

impl Before {
    /// For a change the server delivered or confirmed; `own` when this device wrote it.
    pub(crate) fn confirmed(own: bool) -> Self {
        Self { confirmed: true, replaces: own, adds: false, recs: BTreeMap::new() }
    }

    /// For ops of a confirmed change that apply later than the rest of it (design §4.3: an earlier build couldn't):
    /// what they change goes into the change's entries, which keep what the change did before.
    pub(crate) fn replayed() -> Self {
        Self { confirmed: true, replaces: false, adds: true, recs: BTreeMap::new() }
    }

    fn load(
        &self,
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        coll: CollectionId,
        id: RecordId,
    ) -> Result<Option<Record>, StoreError> {
        if self.confirmed { load_base(conn, space, coll, id) } else { load_visible(conn, schema, space, coll, id) }
    }

    /// Notes the record `op` is about to change, the first time the change touches it.
    pub(crate) fn note(
        &mut self,
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        op: &Op,
    ) -> Result<(), StoreError> {
        let (Some(c), Some(id)) = (schema.by_id(op.collection()), op.record()) else { return Ok(()) };
        if c.history_days == 0 || c.kind != CollectionKind::Table || self.recs.contains_key(&(c.id, id)) {
            return Ok(());
        }
        let rec = self.load(conn, schema, space, c.id, id)?;
        self.recs.insert((c.id, id), rec);
        Ok(())
    }

    /// Writes an entry for each noted record the change altered, then prunes those records' history.
    pub(crate) fn record(
        self,
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        change: ChangeId,
        stamp: Stamp,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        // What the server never sees stays as written here: whole records of `sync = false` collections, and
        // `local = true` fields.
        let mut kept: BTreeMap<(CollectionId, RecordId), Diff> = BTreeMap::new();
        if self.replaces {
            let rows: Vec<(u32, Vec<u8>, Vec<u8>)> = {
                let mut st = conn.prepare_cached("SELECT coll, id, diff FROM _ts_history WHERE change_id = ?1")?;
                st.query_map([change.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?
            };
            for (coll, id, diff) in rows {
                let (Some(c), Some(id)) = (schema.by_id(CollectionId(coll)), RecordId::from_slice(&id)) else {
                    continue;
                };
                let mut diff: Diff = dec(&diff)?;
                if c.sync {
                    diff = Diff {
                        created: false,
                        deleted: None,
                        fields: diff
                            .fields
                            .into_iter()
                            .filter(|(t, ..)| c.field_by_tag(*t).is_some_and(|f| f.local))
                            .collect(),
                    };
                }
                kept.insert((c.id, id), diff);
            }
            forget_change(conn, change)?;
        }
        let s = space.as_bytes().as_slice();
        let keys: std::collections::BTreeSet<(CollectionId, RecordId)> =
            self.recs.keys().chain(kept.keys()).copied().collect();
        for (coll, id) in keys {
            let Some(c) = schema.by_id(coll) else { continue };
            let mut diff = match self.recs.get(&(coll, id)) {
                Some(before) => {
                    let after = self.load(conn, schema, space, coll, id)?;
                    diff_of(c, before.as_ref(), after.as_ref())
                }
                None => Diff { created: false, deleted: None, fields: Vec::new() },
            };
            if let Some(k) = kept.remove(&(coll, id)) {
                diff.created |= k.created;
                diff.deleted = diff.deleted.or(k.deleted);
                let have: Vec<FieldTag> = diff.fields.iter().map(|(t, ..)| *t).collect();
                diff.fields.extend(k.fields.into_iter().filter(|(t, ..)| !have.contains(t)));
                diff.fields.sort_by_key(|(t, ..)| *t);
            }
            if self.adds && !(diff.fields.is_empty() && !diff.created && diff.deleted.is_none()) {
                add_to_entry(conn, (space, coll, id), (change, stamp), &mut diff)?;
            }
            if !diff.created && diff.deleted.is_none() && diff.fields.is_empty() {
                continue;
            }
            conn.exec(
                "INSERT OR REPLACE INTO _ts_history (space, coll, id, change_id, hlc, device, diff) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    s,
                    coll.0,
                    id.as_bytes(),
                    change.as_bytes(),
                    i64::try_from(stamp.hlc.as_u64()).unwrap_or(i64::MAX),
                    stamp.device.as_bytes(),
                    enc(&diff)?
                ],
            )?;
            // Out of the window, and past the newest HISTORY_PER_RECORD.
            conn.exec(
                "DELETE FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 AND (hlc < ?4 OR change_id IN \
                 (SELECT change_id FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 \
                 ORDER BY hlc DESC, change_id DESC LIMIT -1 OFFSET ?5))",
                params![s, coll.0, id.as_bytes(), cutoff(c, now_ms), HISTORY_PER_RECORD],
            )?;
        }
        Ok(())
    }
}

/// What a change did to a record: from `before` to `after`.
fn diff_of(c: &Collection, before: Option<&Record>, after: Option<&Record>) -> Diff {
    let was_deleted = before.is_some_and(Record::is_deleted);
    let is_deleted = after.is_some_and(Record::is_deleted);
    let fields = c
        .live_fields()
        .into_iter()
        .filter_map(|f| {
            let b = before.and_then(|r| r.get(f.tag)).unwrap_or(Value::Null);
            let a = after.and_then(|r| r.get(f.tag)).unwrap_or(Value::Null);
            (a != b).then_some((f.tag, b, a))
        })
        .collect();
    Diff {
        created: before.is_none_or(|r| r.created.is_none()) && after.is_some_and(|r| r.created.is_some()),
        deleted: (was_deleted != is_deleted).then_some(is_deleted),
        fields,
    }
}

/// Drops the history entries a change left: it was refused or discarded, so it never happened.
pub(crate) fn forget_change(conn: &Connection, change: ChangeId) -> Result<(), StoreError> {
    conn.exec("DELETE FROM _ts_history WHERE change_id = ?1", [change.as_bytes()])?;
    Ok(())
}

/// Drops a record's history: the device let go of the record.
pub(crate) fn forget_record(
    conn: &Connection,
    space: SpaceId,
    coll: CollectionId,
    id: RecordId,
) -> Result<(), StoreError> {
    conn.exec(
        "DELETE FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), coll.0, id.as_bytes()],
    )?;
    Ok(())
}

/// Drops history out of its window, and that of collections that keep none (any more), when the store opens.
pub(crate) fn prune(conn: &Connection, schema: &Schema, now_ms: u64) -> Result<(), StoreError> {
    let keep: Vec<&Collection> =
        schema.collections.values().filter(|c| c.history_days > 0 && c.kind == CollectionKind::Table).collect();
    let ids = keep.iter().map(|c| c.id.0.to_string()).collect::<Vec<_>>().join(", ");
    conn.exec(&format!("DELETE FROM _ts_history WHERE coll NOT IN ({ids})"), [])?;
    for c in keep {
        conn.exec("DELETE FROM _ts_history WHERE coll = ?1 AND hlc < ?2", params![c.id.0, cutoff(c, now_ms)])?;
    }
    conn.exec(
        "DELETE FROM _ts_undone WHERE NOT EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = _ts_undone.change_id) \
         OR NOT EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = _ts_undone.undo)",
        [],
    )?;
    Ok(())
}

/// Whether this device undid `change` with a change still in history (not refused or discarded), and didn't undo
/// that undo since.
fn undone(conn: &Connection, change: ChangeId) -> Result<bool, StoreError> {
    Ok(conn.row(
        "SELECT EXISTS (SELECT 1 FROM _ts_undone u WHERE u.change_id = ?1 \
         AND EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = u.undo) \
         AND NOT EXISTS (SELECT 1 FROM _ts_undone r WHERE r.change_id = u.undo \
         AND EXISTS (SELECT 1 FROM _ts_history h WHERE h.change_id = r.undo)))",
        [change.as_bytes()],
        |r| r.get(0),
    )?)
}

/// Whether `id` of `c` has series chunks that its delete would take for good (`on_delete = "cascade"`).
fn has_series(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    c: &Collection,
    id: RecordId,
) -> Result<bool, StoreError> {
    for child in c.cascades(schema) {
        let any: bool = conn.row(
            "SELECT EXISTS (SELECT 1 FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3)",
            params![space.as_bytes(), child.id.0, id.as_bytes()],
            |r| r.get(0),
        )?;
        if any {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Store {
    fn history_coll(&self, coll: &str) -> Result<&Collection, StoreError> {
        self.schema
            .collection(coll)
            .filter(|c| c.kind == CollectionKind::Table)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })
    }

    /// Calls `each` with every file reference the history of `space` holds (each change's values before and after),
    /// so a file an undo or restore can put back is kept with the space.
    pub fn history_file_refs(
        &self,
        space: SpaceId,
        each: &mut dyn FnMut(&teisync_foundation::BlobRefBytes),
    ) -> Result<(), StoreError> {
        let mut st = self.conn.prepare_cached("SELECT diff FROM _ts_history WHERE space = ?1")?;
        for diff in st.query_map([space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))? {
            let diff: Diff = dec(&diff?)?;
            for (_, before, after) in &diff.fields {
                for v in [before, after] {
                    if let Value::Blob(b) = v {
                        each(b);
                    }
                }
            }
        }
        Ok(())
    }

    /// A record's history, newest first: each change that altered it within its collection's `history_days`, this
    /// device's and others', with who wrote it and each field from what to what, as this device saw it. Empty when
    /// the collection keeps none. [`StoreError::Unknown`] for a name that isn't a table collection.
    pub fn history(&self, space: SpaceId, coll: &str, rec: RecordId) -> Result<Vec<HistoryEntry>, StoreError> {
        let c = self.history_coll(coll)?;
        if c.history_days == 0 {
            return Ok(Vec::new());
        }
        let rows: Vec<EntryRow> = {
            let mut st = self.conn.prepare_cached(
                "SELECT change_id, hlc, device, diff FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 \
                 AND hlc >= ?4 ORDER BY hlc DESC, change_id DESC",
            )?;
            st.query_map(params![space.as_bytes(), c.id.0, rec.as_bytes(), cutoff(c, self.now_ms())], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<Result<_, _>>()?
        };
        let corrupt = || StoreError::Corrupt("history row".into());
        let mut authors = Authors::new(self)?;
        rows.into_iter()
            .map(|(change, hlc, device, diff)| {
                let diff: Diff = dec(&diff)?;
                let device = DeviceId::from_slice(&device).ok_or_else(corrupt)?;
                Ok(HistoryEntry {
                    change_id: ChangeId::from_slice(&change).ok_or_else(corrupt)?,
                    device,
                    author: authors.of(space, device)?,
                    hlc: Hlc::from_u64(u64::try_from(hlc).map_err(|_| corrupt())?),
                    created: diff.created,
                    deleted: diff.deleted,
                    fields: diff
                        .fields
                        .into_iter()
                        .filter_map(|(tag, before, after)| {
                            let field = c.field_by_tag(tag).filter(|f| !f.retired)?.name.clone();
                            Some(FieldChange { field, before, after })
                        })
                        .collect(),
                })
            })
            .collect()
    }

    /// Undoes `change`, one in a record's history (this device's or another's), with a new change: each field it
    /// altered goes back to its earlier value, a record it created goes to Trash, one it deleted is restored and one
    /// it restored is deleted again. What changed again since is left alone and listed in [`Undone::skipped`], so an
    /// undo never overwrites a later edit: a register (and each field of a merge group, which goes back whole or not
    /// at all) while it still holds this change's write, a map key likewise, a set element while it is as the change
    /// left it, and a record's create or restore while nothing wrote the record since; a counter gets the opposite
    /// add, once (undoing the change again on this device leaves it alone until the undo is undone). A create or
    /// restore isn't undone while the record holds series chunks its delete would take for good. Undoing the undo
    /// redoes the change. Only records of collections with `history_days` are undone.
    /// [`StoreError::Unknown`] when the change isn't in any history (never seen here, refused, or pruned). Take the id
    /// from [`Store::history`]: a write that went again after a refusal has a new one.
    pub fn undo(&mut self, change: ChangeId) -> Result<Undone, StoreError> {
        let rows: Vec<UndoRow> = {
            let mut st = self
                .conn
                .prepare_cached("SELECT space, coll, id, diff, hlc, device FROM _ts_history WHERE change_id = ?1")?;
            st.query_map([change.as_bytes()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?
            .collect::<Result<_, _>>()?
        };
        let corrupt = || StoreError::Corrupt("history row".into());
        let Some(first) = rows.first() else {
            return Err(StoreError::Unknown { what: "change", name: change.to_string() });
        };
        let space = SpaceId::from_slice(&first.0).ok_or_else(corrupt)?;
        let hlc = Hlc::from_u64(u64::try_from(first.4).map_err(|_| corrupt())?);
        let stamp = Stamp::new(hlc, DeviceId::from_slice(&first.5).ok_or_else(corrupt)?);
        let schema = self.schema.clone();
        let now_ms = self.now_ms();
        let mut out = Undone { space: Some(space), ..Undone::default() };
        let mut plan: Vec<(String, RecordId, Inverse)> = Vec::new();
        let counted_back = undone(&self.conn, change)?;
        for (_, coll, id, diff, ..) in &rows {
            let (Some(c), Some(id)) = (schema.by_id(CollectionId(*coll)), RecordId::from_slice(id)) else { continue };
            if c.history_days == 0 {
                continue;
            }
            let diff: Diff = dec(diff)?;
            let now = load_visible(&self.conn, &schema, space, c.id, id)?;
            let seen = Seen { counted_back, series: has_series(&self.conn, &schema, space, c, id)? };
            plan_record(c, id, diff, now.as_ref(), change, stamp, now_ms, seen, &mut plan, &mut out.skipped);
        }
        if plan.is_empty() {
            return Ok(out);
        }
        let (done, id) = self.write(space, |w| {
            let mut done = 0usize;
            // A record that left Trash for good while this ran keeps the rest of its undo too.
            let mut expired_now: Vec<RecordId> = Vec::new();
            for (coll, id, inv) in &plan {
                if expired_now.contains(id) {
                    continue;
                }
                match inv {
                    Inverse::Delete => w.delete(coll, *id)?,
                    Inverse::Restore => match w.restore(coll, *id) {
                        Err(StoreError::Expired { .. }) => {
                            expired_now.push(*id);
                            out.skipped.push(UndoSkip {
                                collection: coll.clone(),
                                id: *id,
                                field: None,
                                reason: SkipReason::Expired,
                            });
                            continue;
                        }
                        r => r?,
                    },
                    Inverse::Field(field, step) => match step {
                        Step::Set(v) => w.set(coll, *id, field, v.clone())?,
                        Step::Add(n) => w.add(coll, *id, field, *n)?,
                        Step::SetAdd(e) => w.set_add(coll, *id, field, e.clone())?,
                        Step::SetRemove(e) => w.set_remove(coll, *id, field, e.clone())?,
                        Step::Put(k, v) => w.put(coll, *id, field, k, v.clone())?,
                        Step::Del(k) => w.del_key(coll, *id, field, k)?,
                        Step::MapAdd(k, n) => w.map_add(coll, *id, field, k, *n)?,
                        Step::MapSetAdd(k, e) => w.map_set_add(coll, *id, field, k, e.clone())?,
                        Step::MapSetRemove(k, e) => w.map_set_remove(coll, *id, field, k, e.clone())?,
                    },
                }
                done += 1;
            }
            if done > 0 {
                w.undoes(change)?;
            }
            Ok(done)
        })?;
        out.undone = done > 0;
        out.change = id;
        Ok(out)
    }

    /// What is in Trash in `space` and can still be restored, most recently deleted first: the deleted records of
    /// every table collection, less those past their collection's `retention_days`. Restore one with
    /// [`Writer::restore`](crate::Writer::restore).
    pub fn trash(&self, space: SpaceId) -> Result<Vec<TrashItem>, StoreError> {
        let now = self.now_ms();
        let mut out = Vec::new();
        for c in self.schema.collections.values().filter(|c| c.kind == CollectionKind::Table) {
            for row in self.list(space, &c.name, true)? {
                let Some(rec) = load_visible(&self.conn, &self.schema, space, c.id, row.id)? else { continue };
                if expired(c, &rec, now) {
                    continue;
                }
                out.push(TrashItem {
                    collection: c.name.clone(),
                    row,
                    deleted_ms: rec.deleted.1.hlc.ms(),
                    expires_ms: expires_ms(c, &rec),
                });
            }
        }
        out.sort_by(|a, b| b.deleted_ms.cmp(&a.deleted_ms).then_with(|| a.row.id.cmp(&b.row.id)));
        Ok(out)
    }
}

/// What an undo found beside the record itself.
#[derive(Clone, Copy)]
struct Seen {
    /// This device undid the change already (its counters were taken back).
    counted_back: bool,
    /// The record holds series chunks its delete would take for good.
    series: bool,
}

/// Plans the undo of `change` (stamped `stamp`) on one record, `diff` being what it did there and `now` the record as
/// it is: the steps go to `plan`, what stays to `skipped`.
#[allow(clippy::too_many_arguments)]
fn plan_record(
    c: &Collection,
    id: RecordId,
    diff: Diff,
    now: Option<&Record>,
    change: ChangeId,
    stamp: Stamp,
    now_ms: u64,
    seen: Seen,
    plan: &mut Vec<(String, RecordId, Inverse)>,
    skipped: &mut Vec<UndoSkip>,
) {
    let skip = |field: Option<&str>, reason| UndoSkip {
        collection: c.name.clone(),
        id,
        field: field.map(str::to_owned),
        reason,
    };
    let gone = now.is_none_or(Record::is_deleted);
    // Something wrote the record after the change, or series were written to it since (its delete would take them
    // for good).
    let written_since = now.is_some_and(|r| r.updated > stamp) || seen.series;
    if diff.created {
        // A create goes to Trash, unless it went or was written since.
        if gone || written_since {
            skipped.push(skip(None, SkipReason::ChangedSince));
        } else {
            plan.push((c.name.clone(), id, Inverse::Delete));
        }
        return;
    }
    let mut restoring = false;
    match diff.deleted {
        Some(true) => match now {
            Some(r) if r.is_deleted() && expired(c, r, now_ms) => {
                skipped.push(skip(None, SkipReason::Expired));
            }
            // Restored while the delete is still this change's: one deleted again since stays deleted.
            Some(r) if r.is_deleted() && r.deleted.1 == stamp => {
                plan.push((c.name.clone(), id, Inverse::Restore));
                restoring = true;
            }
            _ => skipped.push(skip(None, SkipReason::ChangedSince)),
        },
        Some(false) if gone || written_since => skipped.push(skip(None, SkipReason::ChangedSince)),
        Some(false) => plan.push((c.name.clone(), id, Inverse::Delete)),
        None => {}
    }
    if diff.fields.is_empty() {
        return;
    }
    if gone && !restoring {
        skipped.push(skip(None, SkipReason::InTrash));
        return;
    }
    let state = |tag: FieldTag| now.and_then(|r| r.fields.get(&tag));
    // A merge group goes back whole: only while every field of it still holds this change's write.
    let group_moved = |tag: FieldTag| {
        let group = c.merge_group(tag);
        !group.is_empty() && group.iter().any(|t| register_stamp(state(*t)) != Some(stamp))
    };
    for (tag, before, after) in diff.fields {
        let Some(f) = c.field_by_tag(tag) else { continue };
        if f.retired || matches!(f.merge, MergeKind::Max | MergeKind::Min | MergeKind::Immutable) {
            skipped.push(skip(Some(&f.name), SkipReason::CantGoBack));
            continue;
        }
        if group_moved(tag) {
            skipped.push(skip(Some(&f.name), SkipReason::ChangedSince));
            continue;
        }
        if matches!(f.merge, MergeKind::Counter | MergeKind::MapCounter) && seen.counted_back {
            skipped.push(skip(Some(&f.name), SkipReason::ChangedSince));
            continue;
        }
        let steps = field_back(f.merge, &before, &after, state(tag), change, stamp);
        if steps.partial {
            skipped.push(skip(Some(&f.name), SkipReason::ChangedSince));
        }
        plan.extend(steps.ops.into_iter().map(|s| (c.name.clone(), id, Inverse::Field(f.name.clone(), s))));
    }
}

/// A history row as `history` reads it: change, stamp, device, diff.
type EntryRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>);

/// A history row as `undo` reads it: space, collection, record, diff, stamp, device.
type UndoRow = (Vec<u8>, u32, Vec<u8>, Vec<u8>, i64, Vec<u8>);

/// One step of an undo.
enum Inverse {
    Delete,
    Restore,
    Field(String, Step),
}

/// One op that takes a field back.
enum Step {
    Set(Value),
    Add(i64),
    SetAdd(Value),
    SetRemove(Value),
    Put(String, Value),
    Del(String),
    MapAdd(String, i64),
    MapSetAdd(String, Value),
    MapSetRemove(String, Value),
}

/// The ops that take a field from `after` back to `before`, given what it holds now.
struct Back {
    ops: Vec<Step>,
    /// Some of it changed since and stays.
    partial: bool,
}

/// The stamp of a register's (or a `review` field's) current write.
fn register_stamp(state: Option<&FieldState>) -> Option<Stamp> {
    match state? {
        FieldState::Register { stamp, .. } | FieldState::Review { stamp, .. } => Some(*stamp),
        _ => None,
    }
}

/// What takes a field back from `after` to `before`, given its state now: a counter by the opposite add; a set by
/// element, each while it is as the change left it (an element the change added, while no one else added it since);
/// a map by key and a register while they still hold the write of `change`, stamped `stamp`. A `map<counter>` and a
/// `map<set>` go back key by key, each as a counter or a set.
fn field_back(
    kind: MergeKind,
    before: &Value,
    after: &Value,
    state: Option<&FieldState>,
    change: ChangeId,
    stamp: Stamp,
) -> Back {
    let mut back = Back { ops: Vec::new(), partial: false };
    match kind {
        MergeKind::Counter => {
            let n = |v: &Value| if let Value::I64(n) = v { *n } else { 0 };
            let delta = n(before).saturating_sub(n(after));
            if delta != 0 {
                back.ops.push(Step::Add(delta));
            }
        }
        MergeKind::Set => {
            let elems = match state {
                Some(FieldState::Set(m)) => Some(m),
                _ => None,
            };
            set_back(before, after, elems, change, &mut back, Step::SetAdd, Step::SetRemove);
        }
        MergeKind::MapCounter => {
            let (b, a) = (entries(before), entries(after));
            let n = |v: Option<&Value>| if let Some(Value::I64(n)) = v { *n } else { 0 };
            for k in b.keys().chain(a.keys()).collect::<std::collections::BTreeSet<_>>() {
                let delta = n(b.get(k)).saturating_sub(n(a.get(k)));
                if delta != 0 {
                    back.ops.push(Step::MapAdd(k.clone(), delta));
                }
            }
        }
        MergeKind::MapSet => {
            let (b, a) = (entries(before), entries(after));
            for k in b.keys().chain(a.keys()).collect::<std::collections::BTreeSet<_>>() {
                let elems = match state {
                    Some(FieldState::MapSet(m)) => m.get(k),
                    _ => None,
                };
                let (bk, ak) = (b.get(k).unwrap_or(&Value::Null), a.get(k).unwrap_or(&Value::Null));
                let (add, remove) = (|e| Step::MapSetAdd(k.clone(), e), |e| Step::MapSetRemove(k.clone(), e));
                set_back(bk, ak, elems, change, &mut back, add, remove);
            }
        }
        MergeKind::Map => {
            let (b, a) = (entries(before), entries(after));
            let keys = match state {
                Some(FieldState::Map(m)) => Some(m),
                _ => None,
            };
            let changed: std::collections::BTreeSet<&String> =
                b.keys().chain(a.keys()).filter(|k| b.get(*k) != a.get(*k)).collect();
            for k in changed {
                if keys.and_then(|m| m.get(k)).map(|(s, _)| *s) != Some(stamp) {
                    back.partial = true;
                    continue;
                }
                back.ops.push(match b.get(k) {
                    Some(v) => Step::Put(k.clone(), v.clone()),
                    None => Step::Del(k.clone()),
                });
            }
        }
        _ => {
            if register_stamp(state) == Some(stamp) {
                back.ops.push(Step::Set(before.clone()));
            } else {
                back.partial = true;
            }
        }
    }
    back
}

/// A map value's entries (none for anything else).
fn entries(v: &Value) -> BTreeMap<String, Value> {
    if let Value::Map(m) = v { m.clone() } else { BTreeMap::new() }
}

/// What takes a set's elements from `after` back to `before` (a `set`, or one key of a `map<set>`), given its elements
/// now: an element the change added goes while that add is the only one; one it removed comes back while no one added
/// it again.
fn set_back(
    before: &Value,
    after: &Value,
    elems: Option<&BTreeMap<Vec<u8>, SetElement>>,
    change: ChangeId,
    back: &mut Back,
    add: impl Fn(Value) -> Step,
    remove: impl Fn(Value) -> Step,
) {
    let items = |v: &Value| if let Value::List(l) = v { l.clone() } else { Vec::new() };
    let (b, a) = (items(before), items(after));
    let elem = |e: &Value| elems.and_then(|m| m.get(&e.canonical())).filter(|el| !el.adds.is_empty());
    for e in a.iter().filter(|e| !b.contains(e)) {
        match elem(e) {
            Some(el) if el.adds.iter().all(|c| *c == change) => back.ops.push(remove(e.clone())),
            _ => back.partial = true,
        }
    }
    for e in b.iter().filter(|e| !a.contains(e)) {
        if elem(e).is_some() {
            back.partial = true;
        } else {
            back.ops.push(add(e.clone()));
        }
    }
}
