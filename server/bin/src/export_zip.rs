//! A readable or server space as the export format of design §8b (`teisync-export` version 1), the zip a device
//! writes for the same space, so `Client::import_space` reads either:
//!
//! - `data.jsonl`: the lines of [`teisync_server_core::ExportLines`];
//! - `files/<blob id>`: each file's plain bytes. Inline files come from their reference, direct ones from the blob
//!   store as stored, sealed ones from the blob store, opened with the key in their reference (every chunk is
//!   checked). Files with no bytes here (external, or objects gone) are listed in `missing_files`;
//! - `export.json`, last: the manifest, as a device writes it, plus `withheld` (collections marked
//!   `privacy = "private"`, which the server leaves out).
//!
//! The zip is streamed as it is written (entries carry their sizes after their bytes), so the server holds a page of
//! records and one file chunk at a time, never the archive. A failure cuts the stream short; the archive then has no
//! manifest, and an import refuses it.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde_json::{Value as Json, json};
use teisync_auth::Authenticator;
use teisync_blobs::{BlobRef, Body as FileBody, ObjectKind, object_key, open_chunk, open_inline, open_manifest};
use teisync_bus::Bus;
use teisync_foundation::{BlobRefBytes, TenantId};
use teisync_storage::{SpaceInfo, SyncStore};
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

/// Why an export stopped.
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
        Self::Failed(format!("the archive: {e}"))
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
        self.tx.send(Ok(Bytes::from(bytes))).await.map_err(|_| Stop::Gone)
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
        let mut sink = Sink { zip: ZipWriter::new_stream(buf.clone()), buf, tx };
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
    while let Some(chunk) = lines.next(&mut |b| file_json(b, &mut files)).await? {
        sink.write(&chunk).await?;
    }
    let (counts, withheld) = (lines.counts(), lines.withheld().to_vec());
    drop(lines);

    let (mut written, mut missing) = (0u64, Vec::new());
    for (blob_id, value) in files {
        let blob = BlobRef::from_bytes(&value).ok();
        let objects = admin.objects.as_deref();
        match blob {
            Some(blob) if file(objects, tenant, &blob, &format!("files/{blob_id}"), sink).await? => written += 1,
            _ => missing.push(blob_id),
        }
    }

    let manifest = json!({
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
    sink.zip.start_file("export.json", deflated())?;
    serde_json::to_writer_pretty(&mut sink.zip, &manifest).map_err(|e| Stop::Failed(e.to_string()))?;
    let zip = std::mem::replace(&mut sink.zip, ZipWriter::new_stream(Shared::default()));
    zip.finish()?;
    sink.drain(0).await
}

/// Writes one file's plain bytes as the entry `path`; `false` when its bytes aren't here (nothing is written then).
async fn file(
    objects: Option<&dyn Objects>,
    tenant: TenantId,
    blob: &BlobRef,
    path: &str,
    sink: &mut Sink,
) -> Result<bool, Stop> {
    let key = |kind| object_key(tenant, blob.blob_id, kind).map_err(|e| Stop::Failed(e.to_string()));
    match (&blob.body, objects) {
        (FileBody::Inline { .. }, _) => {
            let Ok(bytes) = open_inline(blob) else { return Ok(false) };
            sink.zip.start_file(path, stored())?;
            sink.write(bytes).await?;
        }
        (FileBody::Direct { .. }, Some(o)) => {
            let Some(mut pieces) = o.get(&key(ObjectKind::Direct)?).await.map_err(Stop::Failed)? else {
                return Ok(false);
            };
            sink.zip.start_file(path, stored())?;
            while let Some(piece) = pieces.next().await {
                sink.write(&piece.map_err(|e| Stop::Failed(e.to_string()))?).await?;
            }
        }
        (FileBody::Sealed(s) | FileBody::SealedCdc(s), Some(o)) => {
            let Some(bytes) = whole(o, &key(ObjectKind::Manifest(s.manifest_addr))?).await? else {
                return Ok(false);
            };
            // A manifest that doesn't open (damaged, or not this file's) leaves the file out, like a missing one.
            let Ok(manifest) = open_manifest(blob, &bytes) else { return Ok(false) };
            let chunks: Vec<String> =
                manifest.chunks().iter().map(|c| key(ObjectKind::Chunk(c.addr))).collect::<Result<_, _>>()?;
            // Every chunk is there before the entry starts: a streamed entry can't be taken back.
            for k in &chunks {
                if o.head(k).await.map_err(Stop::Failed)?.is_none() {
                    return Ok(false);
                }
            }
            sink.zip.start_file(path, stored())?;
            for (i, k) in chunks.iter().enumerate() {
                let bytes = whole(o, k).await?.ok_or_else(|| Stop::Failed("a file chunk went missing".into()))?;
                let plain = open_chunk(blob, &manifest, i as u64, &bytes)
                    .map_err(|e| Stop::Failed(format!("a file chunk: {e}")))?;
                sink.write(&plain).await?;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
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
