//! Record history, undo and Trash on the device (design §8b, #172): what the server can't keep for private spaces,
//! and what a device shows without asking it.
//!
//! In a table collection with `history_days`, every change that alters a record, this device's or another's, leaves
//! an entry in `_ts_history`: the change, its device and stamp, and each field it altered from what to what, as this
//! device saw it when the change applied. That covers what this device wrote and every change it applied from the
//! server's log, which the server keeps for its own history window. Entries older than `history_days` are not
//! listed, and leave the table when the record changes again and when the store opens; a record keeps at most
//! [`HISTORY_PER_RECORD`] of them. A refused or discarded change leaves the history with its effect.
//!
//! [`Store::undo`] writes the inverse of a change as a new change with a new stamp: ordinary ops, so it syncs,
//! converges and goes through the server's rules like any write, and the change log is never rewritten. A register
//! goes back only while it still holds what the change wrote, a set element or map key only while it is as the
//! change left it, and a counter gets the opposite add; so an undo never overwrites a later edit. What it leaves
//! alone is reported in [`Undone::skipped`].
//!
//! [`Store::trash`] lists deleted records that can still be restored: a collection with `retention_days` expires its
//! Trash that many days after the delete, by the delete's stamp, as the server does in readable and server spaces
//! (design §6.5). The device applies the same rule in every space, private and local ones too, so
//! [`Writer::restore`](crate::Writer::restore) refuses an expired record ([`StoreError::Expired`]) instead of
//! writing a change the server would refuse.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, Hlc, RecordId, SpaceId, Stamp, Value};
use teisync_merge::{MergeKind, Op, Record};
use teisync_schema::{Collection, CollectionKind, HISTORY_PER_RECORD, Schema};

use crate::authors::{Author, Authors};
use crate::codec::{dec, enc};
use crate::read::Row;
use crate::sql::Cached;
use crate::store::load_visible;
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
#[derive(Debug, Default)]
pub(crate) struct Before(BTreeMap<(CollectionId, RecordId), Option<Record>>);

impl Before {
    /// Notes the record `op` is about to change, the first time the change touches it.
    pub(crate) fn note(
        &mut self,
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        op: &Op,
    ) -> Result<(), StoreError> {
        let (Some(c), Some(id)) = (schema.by_id(op.collection()), op.record()) else { return Ok(()) };
        if c.history_days == 0 || c.kind != CollectionKind::Table || self.0.contains_key(&(c.id, id)) {
            return Ok(());
        }
        let rec = load_visible(conn, schema, space, c.id, id)?;
        self.0.insert((c.id, id), rec);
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
        let s = space.as_bytes().as_slice();
        for ((coll, id), before) in self.0 {
            let Some(c) = schema.by_id(coll) else { continue };
            let after = load_visible(conn, schema, space, coll, id)?;
            let was_deleted = before.as_ref().is_some_and(Record::is_deleted);
            let is_deleted = after.as_ref().is_some_and(Record::is_deleted);
            let fields: Vec<(FieldTag, Value, Value)> = c
                .live_fields()
                .into_iter()
                .filter_map(|f| {
                    let b = before.as_ref().and_then(|r| r.get(f.tag)).unwrap_or(Value::Null);
                    let a = after.as_ref().and_then(|r| r.get(f.tag)).unwrap_or(Value::Null);
                    (a != b).then_some((f.tag, b, a))
                })
                .collect();
            let created = before.as_ref().is_none_or(|r| r.created.is_none())
                && after.as_ref().is_some_and(|r| r.created.is_some());
            let diff = Diff { created, deleted: (was_deleted != is_deleted).then_some(is_deleted), fields };
            if !diff.created && diff.deleted.is_none() && diff.fields.is_empty() {
                continue;
            }
            conn.exec(
                "INSERT OR IGNORE INTO _ts_history (space, coll, id, change_id, hlc, device, diff) \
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
    Ok(())
}

impl Store {
    fn history_coll(&self, coll: &str) -> Result<&Collection, StoreError> {
        self.schema
            .collection(coll)
            .filter(|c| c.kind == CollectionKind::Table)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })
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
    /// undo never overwrites a later edit; undoing the undo redoes the change. Only records of collections with
    /// `history_days` are undone. [`StoreError::Unknown`] when the change isn't in any history (never seen here,
    /// refused, or pruned).
    pub fn undo(&mut self, change: ChangeId) -> Result<Undone, StoreError> {
        let rows: Vec<UndoRow> = {
            let mut st =
                self.conn.prepare_cached("SELECT space, coll, id, diff FROM _ts_history WHERE change_id = ?1")?;
            st.query_map([change.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<_, _>>()?
        };
        let Some(space) = rows.first().and_then(|r| SpaceId::from_slice(&r.0)) else {
            return Err(StoreError::Unknown { what: "change", name: change.to_string() });
        };
        let schema = self.schema.clone();
        let now_ms = self.now_ms();
        let mut out = Undone { space: Some(space), ..Undone::default() };
        let mut plan: Vec<(String, RecordId, Inverse)> = Vec::new();
        for (_, coll, id, diff) in &rows {
            let (Some(c), Some(id)) = (schema.by_id(CollectionId(*coll)), RecordId::from_slice(id)) else { continue };
            if c.history_days == 0 {
                continue;
            }
            let diff: Diff = dec(diff)?;
            let now = load_visible(&self.conn, &schema, space, c.id, id)?;
            let skip = |field: Option<&str>, reason| UndoSkip {
                collection: c.name.clone(),
                id,
                field: field.map(str::to_owned),
                reason,
            };
            let gone = now.as_ref().is_none_or(Record::is_deleted);
            if diff.created || diff.deleted == Some(false) {
                // A create or a restore: back to Trash.
                if !gone {
                    plan.push((c.name.clone(), id, Inverse::Delete));
                }
                continue;
            }
            let mut restoring = false;
            if diff.deleted == Some(true) {
                match &now {
                    Some(r) if r.is_deleted() && expired(c, r, now_ms) => {
                        out.skipped.push(skip(None, SkipReason::Expired));
                    }
                    Some(r) if r.is_deleted() => {
                        plan.push((c.name.clone(), id, Inverse::Restore));
                        restoring = true;
                    }
                    _ => out.skipped.push(skip(None, SkipReason::ChangedSince)),
                }
            }
            if diff.fields.is_empty() {
                continue;
            }
            if gone && !restoring {
                out.skipped.push(skip(None, SkipReason::InTrash));
                continue;
            }
            for (tag, before, after) in diff.fields {
                let Some(f) = c.field_by_tag(tag) else { continue };
                if f.retired || matches!(f.merge, MergeKind::Max | MergeKind::Min | MergeKind::Immutable) {
                    out.skipped.push(skip(Some(&f.name), SkipReason::CantGoBack));
                    continue;
                }
                let current = now.as_ref().and_then(|r| r.get(tag)).unwrap_or(Value::Null);
                let steps = field_back(f.merge, &before, &after, &current);
                if steps.partial {
                    out.skipped.push(skip(Some(&f.name), SkipReason::ChangedSince));
                }
                plan.extend(steps.ops.into_iter().map(|s| (c.name.clone(), id, Inverse::Field(f.name.clone(), s))));
            }
        }
        if plan.is_empty() {
            return Ok(out);
        }
        let ((), id) = self.write(space, |w| {
            for (coll, id, inv) in &plan {
                match inv {
                    Inverse::Delete => w.delete(coll, *id)?,
                    Inverse::Restore => w.restore(coll, *id)?,
                    Inverse::Field(field, step) => match step {
                        Step::Set(v) => w.set(coll, *id, field, v.clone())?,
                        Step::Add(n) => w.add(coll, *id, field, *n)?,
                        Step::SetAdd(e) => w.set_add(coll, *id, field, e.clone())?,
                        Step::SetRemove(e) => w.set_remove(coll, *id, field, e.clone())?,
                        Step::Put(k, v) => w.put(coll, *id, field, k, v.clone())?,
                        Step::Del(k) => w.del_key(coll, *id, field, k)?,
                    },
                }
            }
            Ok(())
        })?;
        out.undone = true;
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

/// A history row as `history` reads it: change, stamp, device, diff.
type EntryRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>);

/// A history row as `undo` reads it: space, collection, record, diff.
type UndoRow = (Vec<u8>, u32, Vec<u8>, Vec<u8>);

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
}

/// The ops that take a field from `after` back to `before`, given what it holds now.
struct Back {
    ops: Vec<Step>,
    /// Some of it changed since and stays.
    partial: bool,
}

/// What takes a field back: a counter by the opposite add, a set by element and a map by key while each is as the
/// change left it, a register while it still holds what the change wrote.
fn field_back(kind: MergeKind, before: &Value, after: &Value, current: &Value) -> Back {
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
            let items = |v: &Value| if let Value::List(l) = v { l.clone() } else { Vec::new() };
            let (b, a, now) = (items(before), items(after), items(current));
            for e in a.iter().filter(|e| !b.contains(e)) {
                if now.contains(e) {
                    back.ops.push(Step::SetRemove(e.clone()));
                } else {
                    back.partial = true;
                }
            }
            for e in b.iter().filter(|e| !a.contains(e)) {
                if now.contains(e) {
                    back.partial = true;
                } else {
                    back.ops.push(Step::SetAdd(e.clone()));
                }
            }
        }
        MergeKind::Map => {
            let entries = |v: &Value| if let Value::Map(m) = v { m.clone() } else { BTreeMap::new() };
            let (b, a, now) = (entries(before), entries(after), entries(current));
            let keys: std::collections::BTreeSet<&String> = b.keys().chain(a.keys()).collect();
            for k in keys {
                let (was, is) = (b.get(k), a.get(k));
                if was == is {
                    continue;
                }
                if now.get(k) != is {
                    back.partial = true;
                    continue;
                }
                back.ops.push(match was {
                    Some(v) => Step::Put(k.clone(), v.clone()),
                    None => Step::Del(k.clone()),
                });
            }
        }
        _ => {
            if current == after {
                back.ops.push(Step::Set(before.clone()));
            } else {
                back.partial = true;
            }
        }
    }
    back
}
