//! Export and import (design §8b): a space as a zip of JSON and its files, for the person whose data it is, and
//! such a zip back into a local space.
//!
//! The archive holds:
//!
//! - `data.jsonl`: one line per record, append chunk, kv entry and series chunk ([`Store::export_lines`]). A file
//!   field holds `{"file": "files/<blob id>", "media_type", "name", "size", "sha256"}`, never the file's key;
//! - `files/<blob id>`: each file's plain bytes (variants such as thumbnails are left out);
//! - `export.json`: the manifest, written last: `format` (`teisync-export`), `version` (1), `space`, `kind`, `mode`
//!   (`private`, `readable`, `server` or `local`; null when this device has no grant for the space),
//!   `schema_version`, `exported_ms`, `counts`, `files`, and `missing_files` (files it couldn't get).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use serde_json::{Map, Value as Json, json};
use teisync_blobs::{BlobRef, Body, INLINE_MAX};
use teisync_foundation::{BlobRefBytes, SpaceId, SpaceMode, Value};
use teisync_store::{ExportCounts, Store, StoreError};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::http::hex;
use crate::{Client, Error, FileMode};

/// The format's name, in `export.json`.
pub const EXPORT_FORMAT: &str = "teisync-export";

/// The version of the format this build writes and reads.
pub const EXPORT_VERSION: u64 = 1;

/// The largest manifest an import reads.
const MAX_MANIFEST: u64 = 1 << 20;

/// What [`Client::export_space`] wrote.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ExportSummary {
    /// Records, append chunks, kv entries and series chunks.
    pub counts: ExportCounts,
    /// Files written into the archive.
    pub files: u64,
    /// Blob ids (hex) of files it couldn't get (offline, or gone from the server); the data names them all the same.
    pub missing_files: Vec<String>,
}

/// What [`Client::import_space`] read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ImportSummary {
    /// The new local space holding it.
    pub space: SpaceId,
    /// Records, append chunks, kv entries and series chunks, and what was skipped.
    pub counts: ExportCounts,
    /// Files attached in the new space.
    pub files: u64,
    /// File fields left empty: the file wasn't in the archive, or (without files configured) was too large to
    /// keep inline.
    pub missing_files: u64,
}

fn io(e: std::io::Error) -> Error {
    Error::Store(StoreError::File(e))
}

fn bad(e: impl std::fmt::Display) -> Error {
    Error::Store(StoreError::Invalid(format!("the export: {e}")))
}

/// Runs blocking work (the database, the archive) off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, Error> + Send + 'static) -> Result<T, Error> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Error::Store(StoreError::Invalid(e.to_string())))?
}

fn deflated() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated).large_file(true)
}

fn stored() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Stored).large_file(true)
}

/// A sibling of `dest` named after it, for work in progress (`tag` keeps two exports to one path apart).
fn beside(dest: &Path, what: &str, tag: &str) -> PathBuf {
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    dest.with_file_name(format!(".{name}.teisync-{what}-{tag}"))
}

/// Removes an export's work files when it ends, also when the caller drops it halfway (a cancelled call).
struct WorkFiles {
    part: PathBuf,
    lines: PathBuf,
    files: PathBuf,
}

impl Drop for WorkFiles {
    fn drop(&mut self) {
        // The part file is gone once renamed into place.
        let _ = std::fs::remove_file(&self.part);
        let _ = std::fs::remove_file(&self.lines);
        // Files on their way into the archive, and downloads that stopped (kept for resuming by a plain fetch,
        // not here).
        let _ = std::fs::remove_dir_all(&self.files);
    }
}

/// The path of a file object in the archive: `file` names an entry under `files/`, and `sha256` is there (an
/// app's own map with a `file` key isn't taken for one).
fn file_path(o: &Map<String, Json>) -> Option<&str> {
    o.get("sha256")?;
    o.get("file")?.as_str().filter(|p| p.starts_with("files/"))
}

fn mode_name(mode: SpaceMode) -> &'static str {
    match mode {
        SpaceMode::Private => "private",
        SpaceMode::Readable => "readable",
        SpaceMode::Server => "server",
        _ => "unknown",
    }
}

/// The space's kind and mode, as this device knows them.
fn space_meta(store: &Store, space: SpaceId) -> Result<(Json, Json), StoreError> {
    if let Some(l) = store.local_spaces()?.into_iter().find(|l| l.space == space) {
        return Ok((l.kind.into(), "local".into()));
    }
    Ok(match store.grants()?.into_iter().find(|g| g.space == space) {
        Some(g) => (g.kind.into(), mode_name(g.mode).into()),
        None => (Json::Null, Json::Null),
    })
}

/// A file field as the export writes it; remembers the file for the archive.
fn file_json(b: &BlobRefBytes, files: &mut BTreeMap<String, BlobRefBytes>) -> Json {
    let Ok(blob) = BlobRef::from_bytes(b) else { return Json::Null };
    let id = blob.blob_id.to_hex();
    files.entry(id.clone()).or_insert_with(|| b.clone());
    json!({
        "file": format!("files/{id}"),
        "media_type": blob.media_type,
        "name": blob.name,
        "size": blob.size,
        "sha256": hex(&blob.plain_hash),
    })
}

/// The file objects `data.jsonl` names, by path in the archive, with their media type and name.
fn file_objects(reader: impl Read, wanted: &mut BTreeMap<String, (String, Option<String>)>) -> Result<(), Error> {
    fn walk(j: &Json, wanted: &mut BTreeMap<String, (String, Option<String>)>) {
        match j {
            Json::Object(o) => {
                if let Some(path) = file_path(o) {
                    let media = o.get("media_type").and_then(Json::as_str).unwrap_or("application/octet-stream");
                    let name = o.get("name").and_then(Json::as_str).map(str::to_owned);
                    wanted.entry(path.to_owned()).or_insert_with(|| (media.to_owned(), name));
                    return;
                }
                o.values().for_each(|v| walk(v, wanted));
            }
            Json::Array(a) => a.iter().for_each(|v| walk(v, wanted)),
            _ => {}
        }
    }
    let mut lines = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if std::io::Read::take(&mut lines, 64 << 20).read_until(b'\n', &mut buf).map_err(io)? == 0 {
            return Ok(());
        }
        // A line that doesn't parse is reported by the import itself.
        if let Ok(j) = serde_json::from_slice::<Json>(&buf) {
            walk(&j, wanted);
        }
    }
}

impl Client {
    /// Exports `space` to a zip at `dest` (design §8b): every record, append chunk, kv entry and series chunk this
    /// device holds, decrypted, as JSON lines named by the schema, plus each file's bytes and a manifest. Files
    /// this device doesn't have are downloaded; one it can't get is listed in the summary and the manifest rather
    /// than failing the export. `dest` appears only once complete.
    pub async fn export_space(&self, space: SpaceId, dest: &Path) -> Result<ExportSummary, Error> {
        let tag = teisync_foundation::ChangeId::new_random().to_string();
        let work = WorkFiles {
            part: beside(dest, "export", &tag),
            lines: beside(dest, "lines", &tag),
            files: beside(dest, "files", &tag),
        };
        let summary = self.export_to(space, &work).await?;
        std::fs::rename(&work.part, dest).map_err(io)?;
        Ok(summary)
    }

    async fn export_to(&self, space: SpaceId, work: &WorkFiles) -> Result<ExportSummary, Error> {
        let (store, part, lines) = (self.store.clone(), work.part.clone(), work.lines.clone());
        let (mut zip, counts, files, (kind, mode), schema_version) = blocking(move || {
            // Under the store's lock only reading and writing plain lines; compressing them comes after.
            let (counts, files, meta, version) = {
                let st = store.lock().unwrap_or_else(PoisonError::into_inner);
                let mut out = std::io::BufWriter::new(File::create(&lines).map_err(io)?);
                let mut files = BTreeMap::new();
                let counts = st.export_lines(space, &mut out, &mut |b| file_json(b, &mut files))?;
                std::io::Write::flush(&mut out).map_err(io)?;
                (counts, files, space_meta(&st, space)?, st.schema().version)
            };
            let mut zip = ZipWriter::new(File::create(&part).map_err(io)?);
            zip.start_file("data.jsonl", deflated()).map_err(bad)?;
            std::io::copy(&mut File::open(&lines).map_err(io)?, &mut zip).map_err(io)?;
            let _ = std::fs::remove_file(&lines);
            Ok((zip, counts, files, meta, version))
        })
        .await?;
        let mut summary = ExportSummary { counts, ..ExportSummary::default() };
        if !files.is_empty() {
            std::fs::create_dir_all(&work.files).map_err(io)?;
        }
        for (id, value) in files {
            let t = work.files.join(&id);
            if self.file_to(&value, &t).await.is_err() {
                // Offline, or gone from the server: listed, not fatal.
                summary.missing_files.push(id);
                continue;
            }
            zip = blocking(move || {
                zip.start_file(format!("files/{id}"), stored()).map_err(bad)?;
                let copied = File::open(&t).and_then(|mut f| std::io::copy(&mut f, &mut zip));
                let _ = std::fs::remove_file(&t);
                copied.map_err(io)?;
                Ok(zip)
            })
            .await?;
            summary.files += 1;
        }
        let manifest = json!({
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "space": space.to_string(),
            "kind": kind,
            "mode": mode,
            "schema_version": schema_version,
            "exported_ms": self.clock.0.now_ms(),
            "counts": { "records": counts.records, "items": counts.items, "kv": counts.kv, "series": counts.series },
            "files": summary.files,
            "missing_files": summary.missing_files,
        });
        blocking(move || {
            zip.start_file("export.json", deflated()).map_err(bad)?;
            serde_json::to_writer_pretty(&mut zip, &manifest).map_err(bad)?;
            let file = zip.finish().map_err(bad)?;
            file.sync_all().map_err(io)
        })
        .await?;
        Ok(summary)
    }

    /// Writes a file's plain bytes to `dest`: inline ones from the reference, others from this device or the server.
    async fn file_to(&self, value: &BlobRefBytes, dest: &Path) -> Result<(), Error> {
        let blob = BlobRef::from_bytes(value).map_err(bad)?;
        if matches!(blob.body, Body::Inline { .. }) {
            let bytes = teisync_blobs::open_inline(&blob).map_err(bad)?;
            return std::fs::write(dest, bytes).map_err(io);
        }
        self.files()?.fetch_to_path(value, dest).await
    }

    /// Imports a zip made by [`Client::export_space`] (on this device or another, or by a server) into a new local
    /// space of the manifest's kind: records keep their ids, files are attached in the new space and stay on this
    /// device. Lines, collections and fields this schema doesn't have are skipped and counted. On failure the new
    /// space is deleted. [`Client::copy_to_local`] and `space.import` move data on from there.
    pub fn import_space(&self, src: &Path) -> Result<ImportSummary, Error> {
        let mut zip = ZipArchive::new(BufReader::new(File::open(src).map_err(io)?)).map_err(bad)?;
        let mut manifest = Vec::new();
        zip.by_name("export.json").map_err(bad)?.take(MAX_MANIFEST).read_to_end(&mut manifest).map_err(io)?;
        let manifest: Json = serde_json::from_slice(&manifest).map_err(bad)?;
        if manifest["format"] != EXPORT_FORMAT {
            return Err(bad("not a teisync export"));
        }
        if manifest["version"] != EXPORT_VERSION {
            return Err(Error::Store(StoreError::Invalid(format!(
                "the export's format version is {}; this build reads version {EXPORT_VERSION}",
                manifest["version"]
            ))));
        }
        let kind = manifest["kind"].as_str().filter(|k| !k.is_empty()).unwrap_or("import");
        let mut wanted = BTreeMap::new();
        file_objects(zip.by_name("data.jsonl").map_err(bad)?, &mut wanted)?;

        let space = self.create_local_space(kind)?;
        let mut attached = BTreeMap::new();
        let result = self.import_into(space, &mut zip, wanted, &mut attached);
        if result.is_err() {
            if let Some(f) = &self.files {
                for v in attached.values() {
                    if let Value::Blob(b) = v {
                        let _ = f.release(space, b);
                    }
                }
            }
            let _ = self.delete_local_space(space);
        }
        let (counts, missing_files) = result?;
        Ok(ImportSummary { space, counts, files: attached.len() as u64, missing_files })
    }

    fn import_into(
        &self,
        space: SpaceId,
        zip: &mut ZipArchive<BufReader<File>>,
        wanted: BTreeMap<String, (String, Option<String>)>,
        attached: &mut BTreeMap<String, Value>,
    ) -> Result<(ExportCounts, u64), Error> {
        for (path, (media, name)) in wanted {
            let Ok(entry) = zip.by_name(&path) else { continue };
            if let Some(v) = self.attach_entry(space, entry, &media, name)? {
                attached.insert(path, v);
            }
        }
        let mut missing = 0;
        let mut lines = BufReader::new(zip.by_name("data.jsonl").map_err(bad)?);
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let counts = store.import_lines(space, &mut lines, &mut |o: &Map<String, Json>| {
            let path = file_path(o)?;
            Some(Ok(attached.get(path).cloned().unwrap_or_else(|| {
                missing += 1;
                Value::Null
            })))
        })?;
        // Files no line took (a file object in a field that holds no file) go again.
        if let Some(f) = &self.files {
            let held = crate::files::blob_ids(&store, space)?;
            let unused: Vec<[u8; 16]> = attached
                .values()
                .filter_map(|v| match v {
                    Value::Blob(b) => BlobRef::from_bytes(b).ok().map(|r| *r.blob_id.as_bytes()),
                    _ => None,
                })
                .filter(|id| !held.contains(id))
                .collect();
            attached.retain(|_, v| match v {
                Value::Blob(b) => BlobRef::from_bytes(b).is_ok_and(|r| held.contains(r.blob_id.as_bytes())),
                _ => false,
            });
            f.forget_local(&store, space, unused)?;
        }
        Ok((counts, missing))
    }

    /// Attaches one file of the archive in `space`: sealed and staged when files are configured, else inline when
    /// small enough (`None` otherwise).
    fn attach_entry(
        &self,
        space: SpaceId,
        mut entry: impl Read,
        media: &str,
        name: Option<String>,
    ) -> Result<Option<Value>, Error> {
        if let Some(f) = &self.files {
            // Checked as any file attached without a field: one no field takes is left out, as a missing file.
            let (_, policy) = f.field_policy(None)?;
            let policy = crate::files::Policy { policy, field: None };
            return match f.attach_reader(space, entry, FileMode::Sealed, media, name, &policy) {
                Err(Error::File(_)) => Ok(None),
                r => r.map(Some),
            };
        }
        let mut bytes = Vec::new();
        (&mut entry).take(INLINE_MAX as u64 + 1).read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() > INLINE_MAX {
            return Ok(None);
        }
        let blob = teisync_blobs::inline(bytes, media, name).map_err(bad)?;
        Ok(Some(Value::Blob(blob.to_bytes().map_err(bad)?)))
    }
}
