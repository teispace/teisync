//! Exporting a space's data (design §8b, #174): what a person can take with them, in a documented format.
//!
//! [`Store::export_space`] gives an [`Export`]: the space's live records, kv entries and series, by collection and
//! field name, as this device sees them. On a device that is decrypted, so this is the way out for private spaces.
//! [`Export::to_json`] writes it as JSON (format `teisync-export`, version 1), and [`ZipWriter`] packs it with the
//! files it references into a zip: `export.json` at the root, each file under `files/`. [`Store::import_export`]
//! reads it back into a new local space.

use std::collections::BTreeMap;
use std::io::{self, Write};

use rusqlite::params;
use teisync_foundation::{FieldTag, Points, RecordId, SpaceId, Value};
use teisync_merge::{KvEntry, Op};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::codec::dec;
use crate::store::load_visible;
use crate::{SeriesRange, Store, StoreError};

/// The `format` of an export.
pub const EXPORT_FORMAT: &str = "teisync-export";

/// The version of the export format this build writes and reads.
pub const EXPORT_VERSION: u32 = 1;

/// The name of the export document inside an export zip.
pub const EXPORT_JSON: &str = "export.json";

/// A space's data, by collection. See the module docs.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Export {
    /// Always [`EXPORT_FORMAT`].
    pub format: String,
    /// The format version: [`EXPORT_VERSION`].
    pub version: u32,
    /// The space exported.
    pub space: SpaceId,
    /// The schema version of the app that exported it.
    pub schema: u32,
    /// When, in Unix milliseconds.
    pub exported_ms: u64,
    /// The data, by collection name. Collections with nothing in the space are left out.
    pub collections: BTreeMap<String, ExportedCollection>,
    /// The files the data refers to, packed alongside in the zip (filled in by the SDK, which reads them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ExportedFile>,
}

/// A file an [`Export`] refers to.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ExportedFile {
    /// Its path in the zip (`files/…`); empty when it couldn't be read (`missing`).
    pub path: String,
    /// The field value that refers to it, as it appears in the records.
    pub value: Value,
    /// Its name, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its media type.
    pub media_type: String,
    /// Its size in bytes.
    pub size: u64,
    /// It couldn't be read (not on this device and couldn't be downloaded): the export lacks its bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
}

impl ExportedFile {
    /// A file packed at `path`.
    pub fn new(path: String, value: Value, name: Option<String>, media_type: String, size: u64) -> Self {
        Self { path, value, name, media_type, size, missing: false }
    }
}

/// One collection's data in an [`Export`].
#[derive(Clone, PartialEq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ExportedCollection {
    /// Records of a table or append collection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<ExportedRecord>,
    /// Entries of a kv collection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ExportedEntry>,
    /// Series of an append collection with a parent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub series: Vec<ExportedSeries>,
}

/// A record: its id and its fields' values by name (an append record's items under `items`).
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ExportedRecord {
    /// The record's id.
    pub id: RecordId,
    /// Each field that has a value.
    pub fields: BTreeMap<String, Value>,
}

/// A kv entry.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ExportedEntry {
    /// The key.
    pub key: Vec<u8>,
    /// The value.
    pub value: Value,
    /// When it expires, in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// One parent's series: its chunks' points, in series order.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ExportedSeries {
    /// The parent record.
    pub parent: RecordId,
    /// Values per point.
    pub columns: usize,
    /// Each chunk's values, row by row.
    pub chunks: Vec<Vec<i64>>,
}

/// The field name an append record's items are exported under.
const ITEMS: &str = "items";

impl Export {
    /// The export as JSON.
    pub fn to_json(&self) -> Result<Vec<u8>, StoreError> {
        serde_json::to_vec_pretty(self).map_err(|e| StoreError::Invalid(format!("export: {e}")))
    }

    /// Reads an export written by [`Export::to_json`]. Fails with [`StoreError::Invalid`] for another format or a
    /// newer version.
    pub fn from_json(json: &[u8]) -> Result<Self, StoreError> {
        let e: Self = serde_json::from_slice(json).map_err(|e| StoreError::Invalid(format!("export: {e}")))?;
        if e.format != EXPORT_FORMAT || e.version > EXPORT_VERSION {
            return Err(StoreError::Invalid(format!("not a {EXPORT_FORMAT} v{EXPORT_VERSION} document")));
        }
        Ok(e)
    }

    /// Every file value (blob reference) the records and entries hold, each once, for packing the files with it.
    pub fn blobs(&self) -> Vec<&Value> {
        fn walk<'v>(v: &'v Value, out: &mut Vec<&'v Value>) {
            match v {
                Value::Blob(_) => out.push(v),
                Value::List(l) => l.iter().for_each(|v| walk(v, out)),
                Value::Map(m) => m.values().for_each(|v| walk(v, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for c in self.collections.values() {
            c.records.iter().flat_map(|r| r.fields.values()).for_each(|v| walk(v, &mut out));
            c.entries.iter().for_each(|e| walk(&e.value, &mut out));
        }
        let mut seen = Vec::new();
        out.retain(|v| {
            let new = !seen.contains(v);
            if new {
                seen.push(*v);
            }
            new
        });
        out
    }
}

impl Store {
    /// Exports what this device holds of `space`: live records (local fields included), kv entries and series, as
    /// of now. Deleted records are left out.
    pub fn export_space(&self, space: SpaceId) -> Result<Export, StoreError> {
        let mut collections = BTreeMap::new();
        for c in self.schema.collections.values() {
            let out = match c.kind {
                CollectionKind::Kv => self.export_kv(c, space)?,
                CollectionKind::Append if c.parent.is_some() => self.export_series(c, space)?,
                _ => self.export_records(c, space)?,
            };
            if out != ExportedCollection::default() {
                collections.insert(c.name.clone(), out);
            }
        }
        Ok(Export {
            format: EXPORT_FORMAT.into(),
            version: EXPORT_VERSION,
            space,
            schema: self.schema.version,
            exported_ms: self.wall.now_ms(),
            collections,
            files: Vec::new(),
        })
    }

    fn export_records(&self, c: &Collection, space: SpaceId) -> Result<ExportedCollection, StoreError> {
        let mut st =
            self.conn.prepare_cached(&format!("SELECT id FROM {} WHERE _space = ?1", sqlite::table_name(c)))?;
        let ids: Vec<Vec<u8>> = st.query_map([space.as_bytes()], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut records = Vec::new();
        for id in ids.iter().filter_map(|b| RecordId::from_slice(b)) {
            let Some(r) = load_visible(&self.conn, &self.schema, space, c.id, id)? else { continue };
            if r.is_deleted() {
                continue;
            }
            let fields = if c.kind == CollectionKind::Append {
                r.get(FieldTag(0)).map(|v| (ITEMS.to_owned(), v)).into_iter().collect()
            } else {
                c.live_fields()
                    .into_iter()
                    .filter_map(|f| r.get(f.tag).filter(|v| *v != Value::Null).map(|v| (f.name.clone(), v)))
                    .collect()
            };
            records.push(ExportedRecord { id, fields });
        }
        Ok(ExportedCollection { records, ..ExportedCollection::default() })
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
                entries.push(ExportedEntry { key, value, expires_at: e.expires_at });
            }
        }
        Ok(ExportedCollection { entries, ..ExportedCollection::default() })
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
            series.push(ExportedSeries {
                parent,
                columns,
                chunks: parts.into_iter().map(|p| p.points.into_values()).collect(),
            });
        }
        Ok(ExportedCollection { series, ..ExportedCollection::default() })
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

/// Writes a zip archive, entries stored as they are (no compression: files are mostly compressed already, and the
/// format stays simple to read anywhere). Up to 4 GiB and 65 535 entries (no Zip64).
#[derive(Debug)]
pub struct ZipWriter<W: Write> {
    out: W,
    offset: u64,
    central: Vec<u8>,
    entries: u16,
}

impl<W: Write> ZipWriter<W> {
    /// Starts an archive.
    pub fn new(out: W) -> Self {
        Self { out, offset: 0, central: Vec::new(), entries: 0 }
    }

    /// Adds the file `name` (a `/`-separated path) with `data`.
    pub fn add(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let too_big = || io::Error::new(io::ErrorKind::InvalidInput, "an export zip holds at most 4 GiB");
        let size = u32::try_from(data.len()).map_err(|_| too_big())?;
        let offset = u32::try_from(self.offset).map_err(|_| too_big())?;
        let name_len = u16::try_from(name.len()).map_err(|_| too_big())?;
        self.entries = self.entries.checked_add(1).ok_or_else(too_big)?;
        let crc = crc32(data);
        // Version 2.0, UTF-8 names, stored, 1980-01-01 00:00.
        let common = |b: &mut Vec<u8>| {
            for v in [20u16, 0x0800, 0, 0, 0x21] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            for v in [crc, size, size] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            b.extend_from_slice(&name_len.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
        };
        let mut local = 0x0403_4b50u32.to_le_bytes().to_vec();
        common(&mut local);
        local.extend_from_slice(name.as_bytes());
        self.central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        common(&mut self.central);
        for v in [0u16, 0, 0] {
            self.central.extend_from_slice(&v.to_le_bytes());
        }
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&offset.to_le_bytes());
        self.central.extend_from_slice(name.as_bytes());
        self.out.write_all(&local)?;
        self.out.write_all(data)?;
        self.offset += (local.len() + data.len()) as u64;
        Ok(())
    }

    /// Writes the central directory and returns the output.
    pub fn finish(mut self) -> io::Result<W> {
        let too_big = || io::Error::new(io::ErrorKind::InvalidInput, "an export zip holds at most 4 GiB");
        let size = u32::try_from(self.central.len()).map_err(|_| too_big())?;
        let offset = u32::try_from(self.offset).map_err(|_| too_big())?;
        let mut end = 0x0605_4b50u32.to_le_bytes().to_vec();
        for v in [0u16, 0, self.entries, self.entries] {
            end.extend_from_slice(&v.to_le_bytes());
        }
        end.extend_from_slice(&size.to_le_bytes());
        end.extend_from_slice(&offset.to_le_bytes());
        end.extend_from_slice(&0u16.to_le_bytes());
        self.out.write_all(&self.central)?;
        self.out.write_all(&end)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Reads the entries of a zip written by [`ZipWriter`] (or any zip of stored entries), by name. Fails with
/// [`StoreError::Invalid`] for a damaged archive or a compressed entry.
pub fn read_zip(zip: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
    let bad = |what: &str| StoreError::Invalid(format!("export zip: {what}"));
    let u16_at = |at: usize| zip.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| zip.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let end = (0..=zip.len().saturating_sub(22))
        .rev()
        .take(65_557)
        .find(|&i| u32_at(i) == Some(0x0605_4b50))
        .ok_or_else(|| bad("no end of central directory"))?;
    let entries = u16_at(end + 10).ok_or_else(|| bad("truncated"))?;
    let mut at = u32_at(end + 16).ok_or_else(|| bad("truncated"))? as usize;
    let mut out = BTreeMap::new();
    for _ in 0..entries {
        if u32_at(at) != Some(0x0201_4b50) {
            return Err(bad("damaged central directory"));
        }
        let field = |o: usize| u16_at(at + o).map(usize::from).ok_or_else(|| bad("truncated"));
        let (method, name_len, extra, comment) = (field(10)?, field(28)?, field(30)?, field(32)?);
        let size = u32_at(at + 20).ok_or_else(|| bad("truncated"))? as usize;
        let local = u32_at(at + 42).ok_or_else(|| bad("truncated"))? as usize;
        let name = zip.get(at + 46..at + 46 + name_len).ok_or_else(|| bad("truncated"))?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| bad("a name isn't UTF-8"))?;
        if method != 0 {
            return Err(bad("compressed entries aren't supported"));
        }
        if u32_at(local) != Some(0x0403_4b50) {
            return Err(bad("damaged entry"));
        }
        let lfield = |o: usize| u16_at(local + o).map(usize::from).ok_or_else(|| bad("truncated"));
        let start = local + 30 + lfield(26)? + lfield(28)?;
        let data = zip.get(start..start + size).ok_or_else(|| bad("truncated"))?;
        if u32_at(at + 16) != Some(crc32(data)) {
            return Err(bad("checksum mismatch"));
        }
        out.insert(name, data.to_vec());
        at += 46 + name_len + extra + comment;
    }
    Ok(out)
}

/// CRC-32 (IEEE), as zip uses.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn a_zip_reads_back() {
        let mut z = ZipWriter::new(Vec::new());
        z.add("export.json", b"{}").unwrap();
        z.add("files/a", &[7; 1000]).unwrap();
        let bytes = z.finish().unwrap();
        let read = read_zip(&bytes).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read["export.json"], b"{}");
        assert_eq!(read["files/a"], vec![7; 1000]);
        let mut damaged = bytes.clone();
        damaged[42] ^= 1;
        assert!(read_zip(&damaged).is_err());
        assert!(read_zip(b"not a zip").is_err());
    }
}
