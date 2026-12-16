//! Record history, undo and Trash on the device (design §8b, #172): what the server can't keep for private spaces.
//!
//! In a collection with `history_days`, every change that alters a record, this device's or another's, leaves an
//! entry in `_ts_history`: the change, its device and stamp, and each field it altered from what to what, as this
//! device saw it. Entries go after `history_days`, and past [`HISTORY_PER_RECORD`] for one record.
//!
//! [`Store::undo`] writes the inverse of a change as a new change with a new stamp: fields back to their earlier
//! values, a create deleted, a delete restored. A field changed again since is left alone and reported, so an undo
//! never overwrites a later edit. Undo is ordinary ops, so it syncs and converges like any write.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, Hlc, RecordId, SpaceId, Stamp, Value};
use teisync_merge::{MergeKind, Op, Record};
use teisync_schema::{CollectionKind, Schema};

use crate::codec::{dec, enc};
use crate::read::Row;
use crate::sql::Cached;
use crate::store::load_visible;
use crate::{Store, StoreError};

/// The most history entries kept for one record; older ones go first.
pub const HISTORY_PER_RECORD: u32 = 100;

const DAY_MS: u64 = 86_400_000;

/// One change to a record, as [`Store::history`] lists it.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct HistoryEntry {
    /// The change.
    pub change_id: ChangeId,
    /// The device that wrote it (the app maps devices to people).
    pub device: DeviceId,
    /// Its stamp: when, by the writer's clock.
    pub hlc: Hlc,
    /// The change created the record.
    pub created: bool,
    /// `Some(true)` when the change deleted the record (to Trash), `Some(false)` when it restored it.
    pub deleted: Option<bool>,
    /// The fields it altered.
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
    /// The change that undoes it, if anything was left to undo.
    pub change: Option<ChangeId>,
    /// The space it was written to (the undone change's).
    pub space: Option<SpaceId>,
    /// Fields left alone because they changed again since (or can't go back: `max`, `min`, `immutable`), by
    /// collection, record and field.
    pub skipped: Vec<(String, RecordId, String)>,
}

/// The stored diff of one change to one record.
#[derive(serde::Serialize, serde::Deserialize)]
struct Diff {
    created: bool,
    deleted: Option<bool>,
    fields: Vec<(FieldTag, Value, Value)>,
}

/// Records touched by a change, as they were before it, for the collections that keep history.
#[derive(Debug, Default)]
pub(crate) struct Before(BTreeMap<(CollectionId, RecordId), Option<Record>>);

impl Before {
    /// Notes the record `op` is about to change, the first time it is seen.
    pub(crate) fn note(
        &mut self,
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        op: &Op,
    ) -> Result<(), StoreError> {
        let (Some(c), Some(id)) = (schema.by_id(op.collection()), op.record()) else { return Ok(()) };
        if c.history_days == 0 || self.0.contains_key(&(c.id, id)) {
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
            let diff = Diff {
                created: before.is_none() && after.is_some(),
                deleted: (was_deleted != is_deleted).then_some(is_deleted),
                fields,
            };
            if !diff.created && diff.deleted.is_none() && diff.fields.is_empty() {
                continue;
            }
            let s = space.as_bytes().as_slice();
            conn.exec(
                "INSERT OR IGNORE INTO _ts_history (space, coll, id, change_id, hlc, device, diff) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    s,
                    coll.0,
                    id.as_bytes(),
                    change.as_bytes(),
                    stamp.hlc.as_u64() as i64,
                    stamp.device.as_bytes(),
                    enc(&diff)?
                ],
            )?;
            let cutoff = Hlc::new(now_ms.saturating_sub(u64::from(c.history_days) * DAY_MS), 0).as_u64() as i64;
            conn.exec(
                "DELETE FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 AND (hlc < ?4 OR hlc < \
                 (SELECT hlc FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 ORDER BY hlc DESC \
                 LIMIT 1 OFFSET ?5))",
                params![s, coll.0, id.as_bytes(), cutoff, HISTORY_PER_RECORD - 1],
            )?;
        }
        Ok(())
    }
}

impl Store {
    /// A record's history, newest first: each change that altered it within its collection's `history_days`,
    /// this device's and others'. Empty when the collection keeps none.
    pub fn history(&self, space: SpaceId, coll: &str, rec: RecordId) -> Result<Vec<HistoryEntry>, StoreError> {
        let c = self
            .schema
            .collection(coll)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
        let mut st = self.conn.prepare_cached(
            "SELECT change_id, hlc, device, diff FROM _ts_history WHERE space = ?1 AND coll = ?2 AND id = ?3 \
             ORDER BY hlc DESC",
        )?;
        let rows = st.query_map(params![space.as_bytes(), c.id.0, rec.as_bytes()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?))
        })?;
        let corrupt = || StoreError::Corrupt("history row".into());
        rows.map(|r| {
            let (change, hlc, device, diff) = r?;
            let diff: Diff = dec(&diff)?;
            Ok(HistoryEntry {
                change_id: ChangeId::from_slice(&change).ok_or_else(corrupt)?,
                device: DeviceId::from_slice(&device).ok_or_else(corrupt)?,
                hlc: Hlc::from_u64(hlc as u64),
                created: diff.created,
                deleted: diff.deleted,
                fields: diff
                    .fields
                    .into_iter()
                    .filter_map(|(tag, before, after)| {
                        let field = c.field_by_tag(tag)?.name.clone();
                        Some(FieldChange { field, before, after })
                    })
                    .collect(),
            })
        })
        .collect()
    }

    /// Undoes `change` (one in a record's history: this device's or another's) with a new change: each field it
    /// altered goes back to its earlier value, a record it created is deleted, one it deleted is restored. Fields
    /// changed again since are left alone and listed in [`Undone::skipped`]. [`StoreError::Unknown`] when the
    /// change isn't in any history (never seen, or pruned).
    pub fn undo(&mut self, change: ChangeId) -> Result<Undone, StoreError> {
        let rows: Vec<HistoryRow> = {
            let mut st =
                self.conn.prepare_cached("SELECT space, coll, id, diff FROM _ts_history WHERE change_id = ?1")?;
            st.query_map([change.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<_, _>>()?
        };
        let Some(space) = rows.first().and_then(|r| SpaceId::from_slice(&r.0)) else {
            return Err(StoreError::Unknown { what: "change", name: change.to_string() });
        };
        let schema = self.schema.clone();
        let mut out = Undone::default();
        let mut plan: Vec<(String, RecordId, Inverse)> = Vec::new();
        for (_, coll, id, diff) in &rows {
            let (Some(c), Some(id)) = (schema.by_id(CollectionId(*coll)), RecordId::from_slice(id)) else { continue };
            let diff: Diff = dec(diff)?;
            let now = load_visible(&self.conn, &schema, space, c.id, id)?;
            let gone = now.as_ref().is_none_or(Record::is_deleted);
            if diff.created || diff.deleted == Some(false) {
                if !gone {
                    plan.push((c.name.clone(), id, Inverse::Delete));
                }
                continue;
            }
            if diff.deleted == Some(true) && gone && now.is_some() {
                plan.push((c.name.clone(), id, Inverse::Restore));
            }
            for (tag, before, after) in diff.fields {
                let Some(f) = c.field_by_tag(tag).filter(|f| !f.retired) else { continue };
                let current = now.as_ref().and_then(|r| r.get(tag)).unwrap_or(Value::Null);
                // `max`, `min` and `immutable` fields can't go back by a write.
                let back = !matches!(f.merge, MergeKind::Max | MergeKind::Min | MergeKind::Immutable);
                if current != after || !back {
                    out.skipped.push((c.name.clone(), id, f.name.clone()));
                    continue;
                }
                plan.push((c.name.clone(), id, Inverse::Field(f.name.clone(), f.merge, before, after)));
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
                    Inverse::Field(field, kind, before, after) => {
                        field_back(w, coll, *id, field, *kind, before, after)?;
                    }
                }
            }
            Ok(())
        })?;
        out.change = id;
        out.space = Some(space);
        Ok(out)
    }

    /// What is in Trash in `space`: deleted records of every table collection, by collection. [`Writer::restore`]
    /// brings one back.
    ///
    /// [`Writer::restore`]: crate::Writer::restore
    pub fn trash(&self, space: SpaceId) -> Result<Vec<(String, Row)>, StoreError> {
        let mut out = Vec::new();
        for c in self.schema.collections.values().filter(|c| c.kind == CollectionKind::Table) {
            out.extend(self.list(space, &c.name, true)?.into_iter().map(|r| (c.name.clone(), r)));
        }
        Ok(out)
    }
}

/// A history row as `undo` reads it: space, collection, record, diff.
type HistoryRow = (Vec<u8>, u32, Vec<u8>, Vec<u8>);

/// One step of an undo.
enum Inverse {
    Delete,
    Restore,
    Field(String, MergeKind, Value, Value),
}

/// Writes the ops that take a field from `after` back to `before`.
fn field_back(
    w: &mut crate::Writer<'_>,
    coll: &str,
    id: RecordId,
    field: &str,
    kind: MergeKind,
    before: &Value,
    after: &Value,
) -> Result<(), StoreError> {
    match kind {
        MergeKind::Counter => {
            let n = |v: &Value| if let Value::I64(n) = v { *n } else { 0 };
            w.add(coll, id, field, n(before).saturating_sub(n(after)))
        }
        MergeKind::Set => {
            let items = |v: &Value| if let Value::List(l) = v { l.clone() } else { Vec::new() };
            let (b, a) = (items(before), items(after));
            for e in a.iter().filter(|e| !b.contains(e)) {
                w.set_remove(coll, id, field, e.clone())?;
            }
            for e in b.into_iter().filter(|e| !a.contains(e)) {
                w.set_add(coll, id, field, e)?;
            }
            Ok(())
        }
        MergeKind::Map => {
            let entries = |v: &Value| if let Value::Map(m) = v { m.clone() } else { BTreeMap::new() };
            let (b, a) = (entries(before), entries(after));
            for k in a.keys().filter(|k| !b.contains_key(*k)) {
                w.del_key(coll, id, field, k)?;
            }
            for (k, v) in b.into_iter().filter(|(k, v)| a.get(k) != Some(v)) {
                w.put(coll, id, field, &k, v)?;
            }
            Ok(())
        }
        _ => w.set(coll, id, field, before.clone()),
    }
}
