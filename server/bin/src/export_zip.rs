//! A readable or server space as the export format of design §8b (`teisync-export` version 1), the zip a device
//! writes for the same space, so `Client::import_space` reads either:
//!
//! - `data.jsonl`: the lines of [`teisync_server_core::ExportLines`];
//! - `files/<blob id>`: each file's plain bytes. Inline files come from their reference, direct ones from the blob
//!   store as stored, sealed ones from the blob store, opened with the key in their reference. Each is gathered in a
//!   work file on the server's disk (the system's temporary directory) and checked against its reference (size and
//!   SHA-256, every sealed chunk) before its entry starts. Files with no good bytes here (external, objects gone or
//!   damaged) are listed in `missing_files`, as a device lists files it can't get;
//! - `export.json`, last: the manifest, as a device writes it, plus `withheld` (collections marked
//!   `privacy = "private"`, which the server leaves out).
//!
//! The zip is streamed as it is written (entries carry their sizes after their bytes), so the server holds a page of
//! records and one file chunk at a time, never the archive, and the disk holds one file. While `data.jsonl` is
//! written the client gets bytes at least every [`KEEPALIVE`], also while the log is read; gathering one very large
//! file from a slow store can still outlast `[timeouts] connection_idle`. A failure (the database or the object
//! store) cuts the stream short; the archive then has no manifest, and an import refuses it.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use teisync_auth::Authenticator;
use teisync_blobs::{BlobRef, Body as FileBody, ObjectKind, object_key, open_chunk, open_inline, open_manifest};
use teisync_bus::Bus;
use teisync_foundation::{BlobRefBytes, TenantId};
use teisync_storage::{SpaceInfo, SyncStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use zip::ZipWriter;
use zip::write::{SimpleFileOptions, StreamWriter};
use zip::{CompressionMethod, result::ZipError};

use crate::admin::{Admin, Objects};

/// The format's name, in `export.json`.
const EXPORT_FORMAT: &str = "teisync-export";
/// The version of the format written.
const EXPORT_VERSION: u64 = 1;
/// Bytes gathered before they go to the client.
const PIECE: usize = 256 << 10;
/// Pieces waiting for a slow client before the export waits too.
const QUEUE: usize = 4;
/// The longest the export leaves the client without bytes while it writes `data.jsonl`.
const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(15);

/// Why an export stopped.
#[derive(Debug)]
enum Stop {
    /// The client went away.
    Gone,
    /// Something failed; the message holds no values.
    Failed(String),
}

impl From<ZipError> for Stop {
    fn from(e: ZipError) -> Self {
        Self::Failed(format!("the archive: {e}"))
    }
}

impl From<std::io::Error> for Stop {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(format!("export: {e}"))
    }
}

impl From<teisync_server_core::CoreError> for Stop {
    fn from(e: teisync_server_core::CoreError) -> Self {
        Self::Failed(e.to_string())
    }
}

/// The bytes the zip writer has written and the client hasn't been sent yet.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The archive on its way to the client.
struct Sink {
    zip: ZipWriter<StreamWriter<Shared>>,
    buf: Shared,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    /// When bytes last went to the client.
    last: tokio::time::Instant,
}

impl Sink {
    /// Sends what was written once there is at least `min` bytes of it.
    async fn drain(&mut self, min: usize) -> Result<(), Stop> {
        let bytes = {
            let mut b = self.buf.0.lock().unwrap_or_else(PoisonError::into_inner);
            if b.is_empty() || b.len() < min {
                return Ok(());
            }
            std::mem::take(&mut *b)
        };
        self.last = tokio::time::Instant::now();
        self.tx.send(Ok(Bytes::from(bytes))).await.map_err(|_| Stop::Gone)
    }

    /// Flushes the open entry's compressor and sends what it gives, even with nothing new to compress (an empty
    /// block, which readers skip).
    async fn flush_out(&mut self) -> Result<(), Stop> {
        self.zip.flush()?;
        self.drain(0).await
    }

    /// Sends some bytes when none went for [`KEEPALIVE`]: reading a long log writes nothing for a while, and an idle
    /// connection is closed (`[timeouts] connection_idle`).
    async fn keepalive(&mut self) -> Result<(), Stop> {
        if self.last.elapsed() < KEEPALIVE {
            return Ok(());
        }
        self.flush_out().await
    }

    /// Writes `bytes` into the open entry and sends what is due.
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Stop> {
        self.zip.write_all(bytes)?;
        self.drain(PIECE).await
    }
}

fn deflated() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated).large_file(true)
}

fn stored() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Stored).large_file(true)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        use std::fmt::Write;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A file field as the export writes it (as a device does); remembers the file for the archive.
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

/// The response for `?format=zip`: the archive, streamed as it is written. The caller has checked that the space
/// can be exported ([`teisync_server_core::Server::export_lines`]) and audited the export.
pub(crate) fn response<S: SyncStore, A: Authenticator, B: Bus>(
    admin: Arc<Admin<S, A, B>>,
    tenant: TenantId,
    space: SpaceInfo,
) -> Response {
    let (tx, mut rx) = mpsc::channel(QUEUE);
    let name = format!("attachment; filename=\"{}.zip\"", space.id);
    tokio::spawn(async move {
        let id = space.id;
        let buf = Shared::default();
        let mut sink = Sink { zip: ZipWriter::new_stream(buf.clone()), buf, tx, last: tokio::time::Instant::now() };
        match write(&admin, tenant, space, &mut sink).await {
            Ok(()) | Err(Stop::Gone) => {}
            Err(Stop::Failed(e)) => {
                tracing::warn!(space = %id, error = %e, "a space export stopped");
                let _ = sink.tx.send(Err(std::io::Error::other(e))).await;
            }
        }
    });
    let body = Body::from_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    ([(header::CONTENT_TYPE, "application/zip".to_owned()), (header::CONTENT_DISPOSITION, name)], body).into_response()
}

async fn write<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    tenant: TenantId,
    space: SpaceInfo,
    sink: &mut Sink,
) -> Result<(), Stop> {
    let server = &admin.gw.server;
    let schema_version = server.schema().map_or(0, |s| s.version);
    let (kind, mode) = (space.kind.clone(), crate::admin::mode_name(space.mode));
    let id = space.id;
    let mut lines = server.export_lines(tenant, space)?;
    let mut files = BTreeMap::new();
    sink.zip.start_file("data.jsonl", deflated())?;
    loop {
        // Room for one page at a time (design §8.4).
        let mut room = crate::export::room(server.reads()).await?;
        let Some(chunk) = lines.next(&mut |b| file_json(b, &mut files)).await? else { break };
        room.settle(chunk.len());
        sink.write(&chunk).await?;
        drop((chunk, room));
        sink.keepalive().await?;
    }
    let (counts, withheld) = (lines.counts(), lines.withheld().to_vec());
    drop(lines);

    let work = WorkFile(std::env::temp_dir().join(format!(".teisync-export-{:016x}", getrandom::u64().unwrap_or(0))));
    let (mut written, mut missing) = (0u64, Vec::new());
    for (blob_id, value) in files {
        let path = format!("files/{blob_id}");
        let had = match BlobRef::from_bytes(&value) {
            Ok(blob) => file(admin.objects.as_deref(), tenant, &blob, &path, &work.0, sink).await?,
            Err(_) => false,
        };
        if had {
            written += 1;
        } else {
            missing.push(blob_id);
        }
    }
    drop(work);

    let mut manifest = json!({
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "space": id.to_string(),
        "kind": kind,
        "mode": mode,
        "schema_version": schema_version,
        "exported_ms": crate::admin::now_ms(),
        "counts": { "records": counts.records, "items": counts.items, "kv": counts.kv, "series": counts.series },
        "files": written,
        "missing_files": missing,
        "withheld": withheld,
    });
    // Where the tenant's data is meant to live, as the operator labels it (`[[tenants]] residency`).
    if let Some(r) = admin.residency.tenants.get(&tenant) {
        manifest["residency"] = r.clone().into();
    }
    sink.zip.start_file("export.json", deflated())?;
    serde_json::to_writer_pretty(&mut sink.zip, &manifest).map_err(|e| Stop::Failed(e.to_string()))?;
    let zip = std::mem::replace(&mut sink.zip, ZipWriter::new_stream(Shared::default()));
    zip.finish()?;
    sink.drain(0).await
}

/// A work file on the server's disk, removed when the export ends (also when the client goes away).
struct WorkFile(PathBuf);

impl Drop for WorkFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes one file's plain bytes as the entry `path`; `false` when they can't be had here (nothing is written then,
/// and the manifest lists the file). Inline files come from their reference; others are first gathered in `work`
/// and checked, so a damaged file is listed, not half written into the archive.
async fn file(
    objects: Option<&dyn Objects>,
    tenant: TenantId,
    blob: &BlobRef,
    path: &str,
    work: &std::path::Path,
    sink: &mut Sink,
) -> Result<bool, Stop> {
    if let FileBody::Inline { .. } = blob.body {
        let Ok(bytes) = open_inline(blob) else { return Ok(false) };
        sink.zip.start_file(path, stored())?;
        sink.write(bytes).await?;
        return Ok(true);
    }
    let Some(objects) = objects else { return Ok(false) };
    if !gather(objects, tenant, blob, work).await? {
        return Ok(false);
    }
    sink.zip.start_file(path, stored())?;
    let mut f = tokio::fs::File::open(work).await?;
    let mut buf = vec![0u8; PIECE];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            return Ok(true);
        }
        sink.write(&buf[..n]).await?;
    }
}

/// Gathers a file's plain bytes into `work` and checks them against its reference (size and SHA-256; a sealed file's
/// manifest and every chunk too). `false` when they can't be had: an external file, objects gone, or bytes that
/// don't match. An object store failure fails the export (try again later).
async fn gather(objects: &dyn Objects, tenant: TenantId, blob: &BlobRef, work: &std::path::Path) -> Result<bool, Stop> {
    let key = |kind| object_key(tenant, blob.blob_id, kind).map_err(|e| Stop::Failed(e.to_string()));
    let mut out = tokio::fs::File::create(work).await?;
    let (mut hash, mut size) = (Sha256::new(), 0u64);
    match &blob.body {
        FileBody::Direct { .. } => {
            let Some(mut pieces) = objects.get(&key(ObjectKind::Direct)?).await.map_err(Stop::Failed)? else {
                return Ok(false);
            };
            while let Some(piece) = pieces.next().await {
                let piece = piece.map_err(|e| Stop::Failed(e.to_string()))?;
                hash.update(&piece);
                size += piece.len() as u64;
                out.write_all(&piece).await?;
            }
        }
        FileBody::Sealed(s) | FileBody::SealedCdc(s) => {
            let Some(bytes) = whole(objects, &key(ObjectKind::Manifest(s.manifest_addr))?).await? else {
                return Ok(false);
            };
            let Ok(manifest) = open_manifest(blob, &bytes) else { return Ok(false) };
            for (i, c) in manifest.chunks().iter().enumerate() {
                let Some(bytes) = whole(objects, &key(ObjectKind::Chunk(c.addr))?).await? else { return Ok(false) };
                let Ok(plain) = open_chunk(blob, &manifest, i as u64, &bytes) else { return Ok(false) };
                hash.update(&plain);
                size += plain.len() as u64;
                out.write_all(&plain).await?;
            }
        }
        _ => return Ok(false),
    }
    out.flush().await?;
    let hash: [u8; 32] = hash.finalize().into();
    Ok(size == blob.size && hash == blob.plain_hash)
}

/// A whole object (a manifest or a chunk, a few MiB at most), or `None` when it isn't stored.
async fn whole(o: &dyn Objects, key: &str) -> Result<Option<Vec<u8>>, Stop> {
    let Some(mut pieces) = o.get(key).await.map_err(Stop::Failed)? else { return Ok(None) };
    let mut out = Vec::new();
    while let Some(piece) = pieces.next().await {
        out.extend_from_slice(&piece.map_err(|e| Stop::Failed(e.to_string()))?);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[tokio::test]
    async fn a_keepalive_flush_keeps_the_entry_readable() {
        let (tx, mut rx) = mpsc::channel(16);
        let buf = Shared::default();
        let mut sink = Sink { zip: ZipWriter::new_stream(buf.clone()), buf, tx, last: tokio::time::Instant::now() };
        sink.zip.start_file("data.jsonl", deflated()).unwrap();
        sink.write(b"{\"a\":1}\n").await.unwrap();
        // Nothing new to compress, yet each flush sends bytes: an empty block, which readers skip.
        let mut all = Vec::new();
        for _ in 0..3 {
            sink.flush_out().await.unwrap();
            let piece = rx.try_recv().unwrap().unwrap();
            assert!(!piece.is_empty());
            all.extend_from_slice(&piece);
        }
        sink.write(b"{\"b\":2}\n").await.unwrap();
        let zip = std::mem::replace(&mut sink.zip, ZipWriter::new_stream(Shared::default()));
        zip.finish().unwrap();
        sink.drain(0).await.unwrap();
        drop(sink);
        while let Some(piece) = rx.recv().await {
            all.extend_from_slice(&piece.unwrap());
        }
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(all)).unwrap();
        let mut text = String::new();
        archive.by_name("data.jsonl").unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "{\"a\":1}\n{\"b\":2}\n");
    }
}
