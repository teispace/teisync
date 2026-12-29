//! A space's data as JSON lines, and back into a local space (the `data.jsonl` of the export format, design §8b).
//!
//! One line per record, append chunk, kv entry and series chunk, collections in id order:
//!
//! ```text
//! {"type":"record","collection":"note","id":"0193…","deleted":false,"fields":{"title":"Hi"},"created_by":"0193…","updated_by":"0193…"}
//! {"type":"record","collection":"note","id":"0194…","deleted":false,"fields":{"title":"Hi"},"redirect_to":"0193…"}
//! {"type":"items","collection":"log","id":"0193…","items":[…]}
//! {"type":"kv","collection":"prefs","key":"theme","value":"dark"}        ("key_bytes":[…] when not UTF-8)
//! {"type":"series","collection":"track","parent":"0193…","seq":1,"points":[[0,277,853],[1000,278,851]]}
//! ```
//!
//! `created_by` and `updated_by` name the accounts that created and last wrote a record (design §14.1, G1), when
//! known: an account id in readable and server spaces, an identity key in hex in private ones. An import ignores
//! them. Field values follow [`teisync_schema::json`] (tagged where the schema gives no type); files go through the caller, which knows where their bytes are.
//! An import writes the lines as new changes of a local space: record ids stay, merge state doesn't (every field
//! is a write of this device), and series chunks are numbered again in the same order. Lines of a type this
//! version doesn't know, and collections or fields the schema doesn't have, are skipped and counted.

use std::io::{BufRead, Write};

use rusqlite::params;
use serde_json::{Map, Value as Json, json};
use teisync_foundation::{BlobRefBytes, FieldTag, Points, RecordId, SpaceId, Value};
use teisync_merge::Record;
pub use teisync_schema::json::{FileIn, FileOut};
use teisync_schema::json::{field_json, json_value, untyped_json};
use teisync_schema::{Collection, CollectionKind, FieldType, Schema, sqlite};

use crate::codec::dec;
use crate::local::is_local_space;
use crate::{Store, StoreError};

/// The longest line an import reads.
const MAX_LINE: u64 = 64 << 20;

/// Lines an import writes per transaction (a series chunk always goes alone).
const BATCH: usize = 256;

/// What an export wrote, or an import read.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ExportCounts {
    /// Records of table collections (those in Trash too).
    pub records: u64,
    /// Chunks of append collections without a parent.
    pub items: u64,
    /// Kv entries.
    pub kv: u64,
    /// Series chunks.
    pub series: u64,
    /// Import only: lines and fields left out (a type, collection or field this version or schema doesn't have).
    pub skipped: u64,
}

fn io(e: std::io::Error) -> StoreError {
    StoreError::File(e)
}

fn line(out: &mut dyn Write, v: &Json) -> Result<(), StoreError> {
    serde_json::to_writer(&mut *out, v).map_err(|e| StoreError::File(e.into()))?;
    out.write_all(b"\n").map_err(io)
}

fn sorted(schema: &teisync_schema::Schema) -> Vec<&Collection> {
    let mut cs: Vec<&Collection> = schema.collections.values().collect();
    cs.sort_by_key(|c| c.id);
    cs
}

impl Store {
    /// Writes every record, append chunk, kv entry and series chunk of `space` this device holds as JSON lines
    /// (records in Trash too; expired kv entries not). `file` writes each file reference. Secret fields
    /// (`class = "c4"`) are left out.
    pub fn export_lines(
        &self,
        space: SpaceId,
        out: &mut dyn Write,
        file: FileOut<'_>,
    ) -> Result<ExportCounts, StoreError> {
        self.lines(space, out, file, teisync_schema::Field::may_export)
    }

    /// Calls `each` with every file reference `space` holds on this device (in records, Trash too, kv entries and
    /// append chunks), whatever its field's class: what must be kept, not what may be shown.
    pub fn file_refs(&self, space: SpaceId, each: &mut dyn FnMut(&BlobRefBytes)) -> Result<(), StoreError> {
        let mut file = |b: &BlobRefBytes| {
            each(b);
            Json::Null
        };
        self.lines(space, &mut std::io::sink(), &mut file, |_| true).map(|_| ())
    }

    /// [`Store::export_lines`] with the fields `carries` lets through.
    fn lines(
        &self,
        space: SpaceId,
        out: &mut dyn Write,
        file: FileOut<'_>,
        carries: fn(&teisync_schema::Field) -> bool,
    ) -> Result<ExportCounts, StoreError> {
        let mut n = ExportCounts::default();
        let s = space.as_bytes().as_slice();
        for c in sorted(&self.schema) {
            match c.kind {
                CollectionKind::Table => {
                    for trash in [false, true] {
                        for row in self.list_rows(space, &c.name, trash, true)? {
                            let fields: Map<String, Json> = teisync_foundation::collect_map(
                                row.fields
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        let f = c.fields.get(k).filter(|f| carries(f))?;
                                        Some((k.clone(), field_json(&f.ty, v, file)))
                                    })
                                    .collect(),
                            );
                            let mut l = json!({
                                "type": "record", "collection": c.name, "id": row.id.to_string(),
                                "deleted": row.deleted, "fields": fields,
                            });
                            // A duplicate keeps the record that stands for it (design §4.3).
                            if let Some(to) = row.redirect_to {
                                l["redirect_to"] = to.to_string().into();
                            }
                            // Who created and last wrote it, when known (design §14.1, G1).
                            if let Some(a) = row.created_by {
                                l["created_by"] = a.to_string().into();
                            }
                            if let Some(a) = row.updated_by {
                                l["updated_by"] = a.to_string().into();
                            }
                            line(out, &l)?;
                            n.records += 1;
                        }
                    }
                }
                CollectionKind::Kv => {
                    for (key, value) in self.kv_entries(space, &c.name)? {
                        let mut v = json!({ "type": "kv", "collection": c.name, "value": untyped_json(&value, file) });
                        match String::from_utf8(key) {
                            Ok(k) => v["key"] = k.into(),
                            Err(e) => v["key_bytes"] = e.into_bytes().into(),
                        }
                        line(out, &v)?;
                        n.kv += 1;
                    }
                }
                CollectionKind::Append if c.parent.is_some() => {
                    let mut st = self.conn.prepare_cached(
                        "SELECT parent, seq, points FROM _ts_series WHERE space = ?1 AND coll = ?2 \
                         ORDER BY parent, seq, id",
                    )?;
                    let mut rows = st.query(params![s, c.id.0])?;
                    while let Some(r) = rows.next()? {
                        let parent = RecordId::from_slice(&r.get::<_, Vec<u8>>(0)?)
                            .ok_or_else(|| StoreError::Corrupt("series parent".into()))?;
                        let points =
                            Points::decode(&r.get::<_, Vec<u8>>(2)?).map_err(|e| StoreError::Corrupt(e.to_string()))?;
                        let rows: Vec<&[i64]> = points.rows().collect();
                        line(
                            out,
                            &json!({
                                "type": "series", "collection": c.name, "parent": parent.to_string(),
                                "seq": r.get::<_, i64>(1)?, "points": rows,
                            }),
                        )?;
                        n.series += 1;
                    }
                }
                CollectionKind::Append => {
                    let mut st = self.conn.prepare(&format!(
                        "SELECT _meta FROM {} WHERE _space = ?1 ORDER BY _created_hlc, id",
                        sqlite::table_name(c)
                    ))?;
                    let mut rows = st.query([s])?;
                    while let Some(r) = rows.next()? {
                        let Some(meta) = r.get::<_, Option<Vec<u8>>>(0)? else { continue };
                        let rec: Record = dec(&meta)?;
                        let items = match rec.get(FieldTag(0)) {
                            Some(Value::List(items)) => items,
                            _ => Vec::new(),
                        };
                        let items: Vec<Json> = items.iter().map(|v| untyped_json(v, file)).collect();
                        line(
                            out,
                            &json!({ "type": "items", "collection": c.name, "id": rec.id.to_string(), "items": items }),
                        )?;
                        n.items += 1;
                    }
                }
            }
        }
        Ok(n)
    }

    /// Writes JSON lines made by [`Store::export_lines`] into the local space `target`, a batch of lines per
    /// transaction; `file` reads each file object back. Fails with [`StoreError::Invalid`] unless `target` is a
    /// local space, or on a line it can't read (what was written before stays: delete the space to undo).
    pub fn import_lines(
        &mut self,
        target: SpaceId,
        input: &mut dyn BufRead,
        file: FileIn<'_>,
    ) -> Result<ExportCounts, StoreError> {
        if !is_local_space(&self.conn, target)? {
            return Err(StoreError::Invalid("imports go to a local space".into()));
        }
        let mut n = ExportCounts::default();
        let mut batch = Vec::new();
        let mut buf = Vec::new();
        let mut at = 0u64;
        loop {
            buf.clear();
            let read = std::io::Read::take(&mut *input, MAX_LINE + 1).read_until(b'\n', &mut buf).map_err(io)?;
            if read == 0 {
                break;
            }
            at += 1;
            if read as u64 > MAX_LINE {
                return Err(StoreError::Invalid(format!("line {at} of the export is too long")));
            }
            if buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let j: Json = serde_json::from_slice(&buf)
                .map_err(|e| StoreError::Invalid(format!("line {at} of the export: {e}")))?;
            let item = self
                .parse_line(&j, file, &mut n)
                .map_err(|e| StoreError::Invalid(format!("line {at} of the export: {e}")))?;
            match item {
                None => n.skipped += 1,
                // A series chunk goes alone, and so does a key of a kv collection that keeps only its latest entries.
                Some(i) if i.alone(&self.schema) => {
                    self.flush(target, &mut batch)?;
                    batch.push(i);
                    self.flush(target, &mut batch)?;
                }
                Some(i) => {
                    batch.push(i);
                    if batch.len() >= BATCH {
                        self.flush(target, &mut batch)?;
                    }
                }
            }
        }
        self.flush(target, &mut batch)?;
        Ok(n)
    }

    /// One line as an item to write; `None` when this schema or version has no place for it.
    fn parse_line(&self, j: &Json, file: FileIn<'_>, n: &mut ExportCounts) -> Result<Option<Item>, String> {
        let coll = |kind: CollectionKind, series: bool| {
            j["collection"]
                .as_str()
                .and_then(|name| self.schema.collection(name))
                .filter(|c| c.kind == kind && c.parent.is_some() == series)
        };
        let id = |key: &str| -> Result<RecordId, String> {
            j[key].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| format!("`{key}` is not an id"))
        };
        Ok(Some(match j["type"].as_str() {
            Some("record") => {
                let Some(c) = coll(CollectionKind::Table, false) else { return Ok(None) };
                let mut fields = Vec::new();
                for (name, v) in j["fields"].as_object().into_iter().flatten() {
                    // An export made before a rename names the field by an alias.
                    let Some(f) = c.field_named(name).filter(|f| !f.retired) else {
                        n.skipped += 1;
                        continue;
                    };
                    fields.push((f.name.clone(), json_value(&f.ty, v, file).map_err(|e| format!("{name}: {e}"))?));
                }
                n.records += 1;
                let redirect_to = match j["redirect_to"].as_str() {
                    Some(t) => Some(t.parse::<RecordId>().map_err(|_| "`redirect_to` is not an id")?),
                    None => None,
                };
                Item::Record { coll: c.name.clone(), id: id("id")?, fields, deleted: j["deleted"] == true, redirect_to }
            }
            Some("items") => {
                let Some(c) = coll(CollectionKind::Append, false) else { return Ok(None) };
                let items = j["items"].as_array().ok_or("`items` is not an array")?;
                let items = items.iter().map(|v| json_value(&FieldType::Any, v, file)).collect::<Result<_, _>>()?;
                n.items += 1;
                Item::Items { coll: c.name.clone(), id: id("id")?, items }
            }
            Some("kv") => {
                let Some(c) = coll(CollectionKind::Kv, false) else { return Ok(None) };
                let key = match (&j["key"], &j["key_bytes"]) {
                    (Json::String(k), _) => k.as_bytes().to_vec(),
                    (_, Json::Array(a)) => a
                        .iter()
                        .map(|x| x.as_u64().and_then(|b| u8::try_from(b).ok()))
                        .collect::<Option<_>>()
                        .ok_or("`key_bytes` is not bytes")?,
                    _ => return Err("a kv line needs `key` or `key_bytes`".into()),
                };
                let value = json_value(&FieldType::Any, &j["value"], file)?;
                n.kv += 1;
                Item::Kv { coll: c.name.clone(), key, value }
            }
            Some("series") => {
                let Some(c) = coll(CollectionKind::Append, true) else { return Ok(None) };
                let rows = j["points"].as_array().ok_or("`points` is not an array")?;
                let columns = rows.first().and_then(Json::as_array).map_or(0, Vec::len);
                let mut values = Vec::with_capacity(rows.len() * columns);
                for r in rows {
                    let r = r.as_array().filter(|r| r.len() == columns).ok_or("points of unequal length")?;
                    for v in r {
                        values.push(v.as_i64().ok_or("a point holds a value that isn't an integer")?);
                    }
                }
                let points = Points::new(columns, values).map_err(|e| e.to_string())?;
                n.series += 1;
                Item::Series { coll: c.name.clone(), parent: id("parent")?, points }
            }
            _ => return Ok(None),
        }))
    }

    fn flush(&mut self, target: SpaceId, batch: &mut Vec<Item>) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(batch);
        self.write(target, |w| {
            for i in items {
                match i {
                    Item::Record { coll, id, fields, deleted, redirect_to } => {
                        w.create_copy(&coll, id, fields.iter().map(|(k, v)| (k.as_str(), v.clone())))?;
                        if deleted {
                            w.delete(&coll, id)?;
                        }
                        // A target that isn't smaller never came from an export: it is left out.
                        if let Some(to) = redirect_to.filter(|to| *to < id) {
                            w.redirect(&coll, id, to)?;
                        }
                    }
                    Item::Items { coll, id, items } => w.append_with_id(&coll, id, items)?,
                    Item::Kv { coll, key, value } => w.kv_put(&coll, &key, value, None)?,
                    Item::Series { coll, parent, points } => {
                        w.append_series(&coll, parent, &points)?;
                    }
                }
            }
            Ok(())
        })?;
        Ok(())
    }
}

/// One line, ready to write.
enum Item {
    Record { coll: String, id: RecordId, fields: Vec<(String, Value)>, deleted: bool, redirect_to: Option<RecordId> },
    Items { coll: String, id: RecordId, items: Vec<Value> },
    Kv { coll: String, key: Vec<u8>, value: Value },
    Series { coll: String, parent: RecordId, points: Points },
}

impl Item {
    /// Whether it is written in a change of its own.
    fn alone(&self, schema: &Schema) -> bool {
        match self {
            Self::Series { .. } => true,
            Self::Kv { coll, .. } => schema.collection(coll).is_some_and(Collection::latest),
            Self::Record { .. } | Self::Items { .. } => false,
        }
    }
}
