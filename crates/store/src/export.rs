//! Exporting a space from this device (design §8b, #174): the format is [`teisync_schema::export`].
//!
//! [`Store::export_space`] gives what this device holds of a space, decrypted: the way out for private spaces.
//! [`Store::import_export`] reads an export back into a new local space.

use rusqlite::params;
use teisync_foundation::{Points, RecordId, SpaceId, Value};
use teisync_merge::{KvEntry, Op};
use teisync_schema::export::{Export, ExportedCollection, ExportedEntry, ExportedRecord, ExportedSeries, ITEMS};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::codec::dec;
use crate::store::load_visible;
use crate::{SeriesRange, Store, StoreError};

impl Store {
    /// Exports what this device holds of `space`: live records (local fields included), kv entries and series, as
    /// of now. Deleted records are left out.
    pub fn export_space(&self, space: SpaceId) -> Result<Export, StoreError> {
        let mut export = Export::new(space, self.schema.version, self.wall.now_ms());
        for c in self.schema.collections.values() {
            let out = match c.kind {
                CollectionKind::Kv => self.export_kv(c, space)?,
                CollectionKind::Append if c.parent.is_some() => self.export_series(c, space)?,
                _ => self.export_records(c, space)?,
            };
            if !out.is_empty() {
                export.collections.insert(c.name.clone(), out);
            }
        }
        Ok(export)
    }

    fn export_records(&self, c: &Collection, space: SpaceId) -> Result<ExportedCollection, StoreError> {
        let mut st =
            self.conn.prepare_cached(&format!("SELECT id FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
        let ids: Vec<Vec<u8>> = st.query_map([space.as_bytes()], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut records = Vec::new();
        for id in ids.iter().filter_map(|b| RecordId::from_slice(b)) {
            let Some(r) = load_visible(&self.conn, &self.schema, space, c.id, id)? else { continue };
            records.extend(ExportedRecord::from_record(c, &r));
        }
        let mut out = ExportedCollection::default();
        out.records = records;
        Ok(out)
    }

    fn export_kv(&self, c: &Collection, space: SpaceId) -> Result<ExportedCollection, StoreError> {
        let mut st =
            self.conn.prepare_cached("SELECT key, entry FROM _ts_kv WHERE space = ?1 AND coll = ?2 ORDER BY key")?;
        let rows = st
            .query_map(params![space.as_bytes(), c.id.0], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut entries = Vec::new();
        for row in rows {
            let (key, e) = row?;
            let e: KvEntry = dec(&e)?;
            if let Some(value) = e.value {
                entries.push(ExportedEntry::new(key, value, e.expires_at));
            }
        }
        let mut out = ExportedCollection::default();
        out.entries = entries;
        Ok(out)
    }

    fn export_series(&self, c: &Collection, space: SpaceId) -> Result<ExportedCollection, StoreError> {
        let parents: Vec<RecordId> = {
            let mut st = self.conn.prepare_cached(
                "SELECT DISTINCT parent FROM _ts_series WHERE space = ?1 AND coll = ?2 ORDER BY parent",
            )?;
            let rows = st.query_map(params![space.as_bytes(), c.id.0], |r| r.get::<_, Vec<u8>>(0))?;
            rows.filter_map(|r| r.map(|b| RecordId::from_slice(&b)).transpose()).collect::<Result<_, _>>()?
        };
        let mut series = Vec::new();
        for parent in parents {
            let parts = self.read_series(space, &c.name, parent, SeriesRange::default())?.parts;
            let Some(first) = parts.first() else { continue };
            let columns = first.points.columns();
            series.push(ExportedSeries::new(
                parent,
                columns,
                parts.into_iter().map(|p| p.points.into_values()).collect(),
            ));
        }
        let mut out = ExportedCollection::default();
        out.series = series;
        Ok(out)
    }

    /// Reads an export into a new local space (kind `import`), keeping record ids, and returns the space. Fails
    /// with [`StoreError::Invalid`] for a collection or field this schema doesn't have, or one of the wrong kind.
    pub fn import_export(&mut self, export: &Export) -> Result<SpaceId, StoreError> {
        let schema = self.schema.clone();
        let mut ops = Vec::new();
        let mut chunks = Vec::new();
        for (name, data) in &export.collections {
            let c = schema.collections.get(name).ok_or_else(|| unknown(&format!("collection `{name}`")))?;
            for r in &data.records {
                ops.push(match c.kind {
                    CollectionKind::Append if c.parent.is_none() => {
                        let items = match r.fields.get(ITEMS) {
                            Some(Value::List(items)) => items.clone(),
                            _ => Vec::new(),
                        };
                        Op::Append { coll: c.id, rec: r.id, items, series: None }
                    }
                    CollectionKind::Table => {
                        let fields = r
                            .fields
                            .iter()
                            .map(|(f, v)| {
                                let field = c.fields.get(f).ok_or_else(|| unknown(&format!("field `{name}.{f}`")))?;
                                Ok((field.tag, v.clone()))
                            })
                            .collect::<Result<_, StoreError>>()?;
                        Op::Create { coll: c.id, rec: r.id, fields }
                    }
                    _ => return Err(unknown(&format!("records in `{name}`"))),
                });
            }
            if !data.entries.is_empty() && c.kind != CollectionKind::Kv {
                return Err(unknown(&format!("entries in `{name}`")));
            }
            ops.extend(data.entries.iter().map(|e| Op::KvPut {
                coll: c.id,
                key: e.key.clone(),
                value: e.value.clone(),
                expires_at: e.expires_at,
            }));
            if !data.series.is_empty() && (c.kind != CollectionKind::Append || c.parent.is_none()) {
                return Err(unknown(&format!("series in `{name}`")));
            }
            for s in &data.series {
                for values in &s.chunks {
                    let points = Points::new(s.columns, values.clone())
                        .map_err(|e| StoreError::Invalid(format!("export: series of `{name}`: {e}")))?;
                    chunks.push((name.as_str(), s.parent, points));
                }
            }
        }
        let space = self.create_local_space("import")?;
        self.write(space, |w| ops.into_iter().try_for_each(|op| w.push_op(op)))?;
        for (coll, parent, points) in chunks {
            self.write(space, |w| w.append_series(coll, parent, &points).map(|_| ()))?;
        }
        Ok(space)
    }
}

fn unknown(what: &str) -> StoreError {
    StoreError::Invalid(format!("export: {what} isn't in this schema"))
}
