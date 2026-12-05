//! Files (design §9): attach a file to a record now, move its bytes when the network allows.
//!
//! [`Client::attach`] seals or hashes the bytes, stages the objects under the files directory, queues the upload
//! in `_ts_blob` and returns the value to store in a `blob` field. The record syncs at once; a worker uploads the
//! objects through the files API (batch → presigned PUTs → commit) with backoff, and keeps going after restarts.
//! [`Client::fetch`] returns a file's bytes: inline, from this device's staging or cache, or downloaded,
//! checked and cached.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use teisync_blobs::{Addr, BlobRef, Body, SealOptions};
use teisync_foundation::{BlobRefBytes, Clock, SpaceId, Value};
use teisync_store::{FileObject, NewUpload, Store, Upload, staged_name};
use tokio::sync::Notify;

use crate::Error;
use crate::http::hex;

/// How a file is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileMode {
    /// Inside the record (16 KiB or less).
    Inline,
    /// As it is, readable by the server (media the server processes or serves through a CDN).
    Direct,
    /// End-to-end encrypted in 4 MiB chunks (the default for private data).
    Sealed,
}

/// Where the files API is and where files are kept on this device.
#[derive(Clone, Debug)]
pub struct FilesConfig {
    /// The server's base URL (`https://sync.example.com`).
    pub url: String,
    /// A directory for staged uploads and the download cache.
    pub dir: PathBuf,
}

/// Uploads and downloads.
pub(crate) struct Files {
    http: reqwest::Client,
    url: String,
    dir: PathBuf,
    token: Mutex<String>,
    store: Arc<Mutex<Store>>,
    clock: Arc<dyn Clock>,
    pub(crate) wake: Notify,
    on: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files").field("url", &self.url).field("dir", &self.dir).finish_non_exhaustive()
    }
}

/// A failed transfer: worth retrying, or not.
#[derive(Debug)]
enum Fail {
    Retry(String),
    Never(String),
}

fn invalid(e: impl std::fmt::Display) -> Error {
    Error::Store(teisync_store::StoreError::Invalid(e.to_string()))
}

#[derive(Deserialize)]
struct Presigned {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct ObjectOut {
    action: Option<Presigned>,
}

#[derive(Deserialize)]
struct BatchOut {
    objects: Vec<ObjectOut>,
}

impl Files {
    pub(crate) fn new(
        config: FilesConfig,
        token: &str,
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        let http = crate::http::client()?;
        std::fs::create_dir_all(config.dir.join("up")).map_err(invalid)?;
        std::fs::create_dir_all(config.dir.join("cache")).map_err(invalid)?;
        Ok(Self {
            http,
            url: config.url.trim_end_matches('/').to_owned(),
            dir: config.dir,
            token: Mutex::new(token.to_owned()),
            store,
            clock,
            wake: Notify::new(),
            on: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) fn set_token(&self, token: &str) {
        token.clone_into(&mut self.token.lock().unwrap_or_else(PoisonError::into_inner));
        self.wake.notify_one();
    }

    pub(crate) fn set_on(&self, on: bool) {
        self.on.store(on, std::sync::atomic::Ordering::Relaxed);
        self.wake.notify_one();
    }

    fn staging(&self, blob: &[u8; 16]) -> PathBuf {
        self.dir.join("up").join(hex(blob))
    }

    fn cached(&self, blob: &[u8; 16]) -> PathBuf {
        self.dir.join("cache").join(hex(blob))
    }

    /// Stages `bytes` and queues the upload; returns the field value.
    pub(crate) fn attach(
        &self,
        space: SpaceId,
        bytes: &[u8],
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        if mode == FileMode::Inline {
            let blob = teisync_blobs::inline(bytes.to_vec(), media_type, name).map_err(invalid)?;
            return Ok(Value::Blob(blob.to_bytes().map_err(invalid)?));
        }
        self.attach_reader(space, bytes, mode, media_type, name)
    }

    /// Stages the file at `path` without holding it in memory (chunk by chunk) and queues the upload.
    pub(crate) fn attach_path(
        &self,
        space: SpaceId,
        path: &Path,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        if mode == FileMode::Inline {
            return self.attach(space, &std::fs::read(path).map_err(invalid)?, mode, media_type, name);
        }
        let file = std::io::BufReader::new(std::fs::File::open(path).map_err(invalid)?);
        self.attach_reader(space, file, mode, media_type, name)
    }

    /// Stages what `reader` yields, object by object, and queues the upload.
    fn attach_reader<R: Read>(
        &self,
        space: SpaceId,
        reader: R,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        let (blob, objects, dir) = match mode {
            FileMode::Inline => return Err(invalid("inline files are attached from bytes")),
            FileMode::Direct => {
                // Hash while copying into a staging file; its blob id is known only at the end.
                let tmp = self.dir.join("up").join(format!("tmp-{}", hex(&rand_id())));
                std::fs::create_dir_all(&tmp).map_err(invalid)?;
                let staged = tmp.join("d");
                let out = std::fs::File::create(&staged).map_err(invalid)?;
                let tee = Tee { reader, out: std::io::BufWriter::new(out) };
                let blob = teisync_blobs::direct(tee, media_type, name, None);
                let blob = match blob {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&tmp);
                        return Err(invalid(e));
                    }
                };
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                let dir = self.staging(blob.blob_id.as_bytes());
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::rename(&staged, tmp.join(staged_name(&o))).map_err(invalid)?;
                std::fs::rename(&tmp, &dir).map_err(invalid)?;
                (blob, vec![o], dir)
            }
            FileMode::Sealed => {
                let mut opts = SealOptions::new(media_type);
                opts.name = name;
                let mut sealer = teisync_blobs::Sealer::new(reader, opts).map_err(invalid)?;
                let dir = self.staging(sealer.blob_id().as_bytes());
                std::fs::create_dir_all(&dir).map_err(invalid)?;
                let mut objects = Vec::new();
                let staged = (|| -> Result<_, Error> {
                    while let Some(c) = sealer.next_chunk().map_err(invalid)? {
                        let o = FileObject { kind: "c".into(), name: c.addr.to_hex(), size: c.bytes.len() as u64 };
                        std::fs::write(dir.join(staged_name(&o)), &c.bytes).map_err(invalid)?;
                        objects.push(o);
                    }
                    let (blob, manifest) = sealer.finish().map_err(invalid)?;
                    let o = FileObject {
                        kind: "m".into(),
                        name: manifest.addr.to_hex(),
                        size: manifest.bytes.len() as u64,
                    };
                    std::fs::write(dir.join(staged_name(&o)), &manifest.bytes).map_err(invalid)?;
                    objects.push(o);
                    Ok(blob)
                })();
                match staged {
                    Ok(blob) => (blob, objects, dir),
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&dir);
                        return Err(e);
                    }
                }
            }
        };
        let up = NewUpload {
            blob: *blob.blob_id.as_bytes(),
            space,
            size: blob.size,
            objects,
            staged: dir.to_string_lossy().into_owned(),
        };
        self.store.lock().unwrap_or_else(PoisonError::into_inner).queue_upload(&up)?;
        self.wake.notify_one();
        Ok(Value::Blob(blob.to_bytes().map_err(invalid)?))
    }

    /// The worker: uploads what is due whenever woken, and every 30 s while on.
    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            let _ = tokio::time::timeout(Duration::from_secs(30), self.wake.notified()).await;
            if Arc::strong_count(&self) == 1 {
                return;
            }
            if !self.on.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let due = self.store.lock().unwrap_or_else(PoisonError::into_inner).due_uploads(8);
            for u in due.unwrap_or_default() {
                let id = u.new.blob;
                let result = self.upload(&u).await;
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = match result {
                    Ok(()) => {
                        let _ = std::fs::remove_dir_all(&u.new.staged);
                        store.upload_done(id)
                    }
                    Err(Fail::Retry(why)) => {
                        let wait = 5_000u64.saturating_mul(1 << u.attempts.min(10)).min(3_600_000);
                        store.upload_failed(id, &why, Some(self.clock.now_ms() + wait))
                    }
                    Err(Fail::Never(why)) => store.upload_failed(id, &why, None),
                };
            }
        }
    }

    async fn post(&self, path: &str, body: &serde_json::Value) -> Result<reqwest::Response, Fail> {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let r = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(|e| Fail::Retry(e.to_string()))?;
        check(r).await
    }

    async fn upload(&self, u: &Upload) -> Result<(), Fail> {
        let objects = serde_json::to_value(&u.new.objects).map_err(|e| Fail::Never(e.to_string()))?;
        let (space, blob) = (u.new.space.to_string(), hex(&u.new.blob));
        let batch = serde_json::json!({ "operation": "upload", "space": space, "blob": blob, "objects": objects });
        let out: BatchOut =
            self.post("/v1/files/batch", &batch).await?.json().await.map_err(|e| Fail::Retry(e.to_string()))?;
        for (o, out) in u.new.objects.iter().zip(out.objects) {
            let Some(a) = out.action else { continue };
            // Streamed from the staged file with its length (object stores refuse chunked uploads), so a large
            // direct file never sits in memory.
            let file = tokio::fs::File::open(Path::new(&u.new.staged).join(staged_name(o)))
                .await
                .map_err(|e| Fail::Never(format!("staged file: {e}")))?;
            let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(file));
            let method = reqwest::Method::from_bytes(a.method.as_bytes()).map_err(|e| Fail::Never(e.to_string()))?;
            let mut req = self.http.request(method, &a.url).header(reqwest::header::CONTENT_LENGTH, o.size).body(body);
            for (k, v) in &a.headers {
                req = req.header(k, v);
            }
            check(req.send().await.map_err(|e| Fail::Retry(e.to_string()))?).await?;
        }
        let commit = serde_json::json!({ "space": space, "blob": blob, "size": u.new.size, "objects": objects });
        self.post("/v1/files/commit", &commit).await?;
        Ok(())
    }

    /// Downloads objects (in order) through one batch.
    async fn download(&self, blob: &BlobRef, objects: &[FileObject]) -> Result<Vec<Vec<u8>>, Fail> {
        let mut bytes = Vec::with_capacity(objects.len());
        for a in self.download_urls(blob, objects).await? {
            bytes.push(capped(self.get(&a).await?, MAX_OBJECT_BYTES).await?);
        }
        Ok(bytes)
    }

    /// Presigned download actions for `objects`, in order.
    async fn download_urls(&self, blob: &BlobRef, objects: &[FileObject]) -> Result<Vec<Presigned>, Fail> {
        let batch = serde_json::json!({
            "operation": "download",
            "blob": blob.blob_id.to_hex(),
            "objects": serde_json::to_value(objects).map_err(|e| Fail::Never(e.to_string()))?,
        });
        let out: BatchOut =
            self.post("/v1/files/batch", &batch).await?.json().await.map_err(|e| Fail::Retry(e.to_string()))?;
        out.objects
            .into_iter()
            .map(|o| o.action.ok_or_else(|| Fail::Retry("the file isn't stored yet".into())))
            .collect()
    }

    /// One presigned GET, its response checked.
    async fn get(&self, a: &Presigned) -> Result<reqwest::Response, Fail> {
        let mut req = self.http.get(&a.url);
        for (k, v) in &a.headers {
            req = req.header(k, v);
        }
        check(req.send().await.map_err(|e| Fail::Retry(e.to_string()))?).await
    }

    /// Writes a file's bytes to `dest` without holding the file in memory: chunk by chunk, each checked against
    /// its address and the whole against the file's hash. `dest` appears only once complete and checked.
    pub(crate) async fn fetch_to_path(&self, value: &BlobRefBytes, dest: &Path) -> Result<(), Error> {
        use sha2::Digest;
        use tokio::io::AsyncWriteExt;
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let id = *blob.blob_id.as_bytes();
        let net = |f: Fail| match f {
            Fail::Retry(why) | Fail::Never(why) => invalid(format!("couldn't download the file: {why}")),
        };
        if matches!(blob.body, Body::Inline { .. }) {
            let b = teisync_blobs::open_inline(&blob).map_err(invalid)?;
            return tokio::fs::write(dest, b).await.map_err(invalid);
        }
        let tmp = dest.with_file_name(format!(
            ".{}.teisync-{}",
            dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            hex(&rand_id())
        ));
        let result = async {
            let staged = self.staging(&id);
            let cached = self.cached(&id);
            let mut hash = sha2::Sha256::new();
            let mut out = tokio::io::BufWriter::new(tokio::fs::File::create(&tmp).await.map_err(invalid)?);
            let mut size = 0u64;
            match &blob.body {
                Body::Direct { .. } => {
                    let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                    let local = [cached, staged.join(staged_name(&o))];
                    if let Some(p) = local.iter().find(|p| p.exists()) {
                        let mut f = tokio::fs::File::open(p).await.map_err(invalid)?;
                        let mut buf = vec![0; 1 << 16];
                        loop {
                            let n = tokio::io::AsyncReadExt::read(&mut f, &mut buf).await.map_err(invalid)?;
                            if n == 0 {
                                break;
                            }
                            hash.update(&buf[..n]);
                            size += n as u64;
                            out.write_all(&buf[..n]).await.map_err(invalid)?;
                        }
                    } else {
                        let a = self.download_urls(&blob, &[o]).await.map_err(net)?;
                        let mut r = self.get(a.first().ok_or_else(|| invalid("no download"))?).await.map_err(net)?;
                        while let Some(part) = r.chunk().await.map_err(invalid)? {
                            hash.update(&part);
                            size += part.len() as u64;
                            if size > blob.size {
                                return Err(invalid("the download is larger than the file"));
                            }
                            out.write_all(&part).await.map_err(invalid)?;
                        }
                    }
                }
                Body::Sealed(s) | Body::SealedCdc(s) => {
                    let m = FileObject { kind: "m".into(), name: s.manifest_addr.to_hex(), size: 0 };
                    let manifest = match tokio::fs::read(staged.join(staged_name(&m))).await {
                        Ok(b) => b,
                        Err(_) => self.download(&blob, &[m]).await.map_err(net)?.pop().unwrap_or_default(),
                    };
                    let opened = teisync_blobs::open_manifest(&blob, &manifest).map_err(invalid)?;
                    let wanted: Vec<FileObject> = opened
                        .chunks()
                        .iter()
                        .map(|c| FileObject { kind: "c".into(), name: c.addr.to_hex(), size: 0 })
                        .collect();
                    // URLs in batches, so none expires before its turn on a slow link.
                    for (b, group) in wanted.chunks(DOWNLOAD_BATCH).enumerate() {
                        let mut urls: Option<Vec<Presigned>> = None;
                        for (j, o) in group.iter().enumerate() {
                            let i = b * DOWNLOAD_BATCH + j;
                            let bytes = if let Ok(local) = tokio::fs::read(staged.join(staged_name(o))).await {
                                local
                            } else {
                                if urls.is_none() {
                                    urls = Some(self.download_urls(&blob, group).await.map_err(net)?);
                                }
                                let a = urls.as_ref().and_then(|u| u.get(j)).ok_or_else(|| invalid("no download"))?;
                                capped(self.get(a).await.map_err(net)?, MAX_OBJECT_BYTES).await.map_err(net)?
                            };
                            let plain = teisync_blobs::open_chunk(&blob, &opened, i as u64, &bytes).map_err(invalid)?;
                            hash.update(&plain);
                            size += plain.len() as u64;
                            out.write_all(&plain).await.map_err(invalid)?;
                        }
                    }
                }
                _ => return Err(invalid("this file is stored outside teisync")),
            }
            out.flush().await.map_err(invalid)?;
            out.into_inner().sync_all().await.map_err(invalid)?;
            if size != blob.size || <[u8; 32]>::from(hash.finalize()) != blob.plain_hash {
                return Err(invalid("the downloaded file doesn't match its hash"));
            }
            tokio::fs::rename(&tmp, dest).await.map_err(invalid)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        result
    }

    /// A file's bytes.
    pub(crate) async fn fetch(&self, value: &BlobRefBytes) -> Result<Vec<u8>, Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let id = *blob.blob_id.as_bytes();
        if matches!(blob.body, Body::Inline { .. }) {
            return Ok(teisync_blobs::open_inline(&blob).map_err(invalid)?.to_vec());
        }
        if let Ok(b) = tokio::fs::read(self.cached(&id)).await {
            return Ok(b);
        }
        let net = |f: Fail| match f {
            Fail::Retry(why) | Fail::Never(why) => invalid(format!("couldn't download the file: {why}")),
        };
        let staged = self.staging(&id);
        let plain = match &blob.body {
            Body::Direct { .. } => {
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                let b = match tokio::fs::read(staged.join(staged_name(&o))).await {
                    Ok(b) => b,
                    Err(_) => self.download(&blob, &[o]).await.map_err(net)?.pop().unwrap_or_default(),
                };
                teisync_blobs::verify_plain(&blob, &b[..]).map_err(invalid)?;
                b
            }
            Body::Sealed(s) | Body::SealedCdc(s) => {
                let m = FileObject { kind: "m".into(), name: s.manifest_addr.to_hex(), size: 0 };
                let manifest = match tokio::fs::read(staged.join(staged_name(&m))).await {
                    Ok(b) => b,
                    Err(_) => self.download(&blob, &[m]).await.map_err(net)?.pop().unwrap_or_default(),
                };
                let opened = teisync_blobs::open_manifest(&blob, &manifest).map_err(invalid)?;
                let wanted: Vec<FileObject> = opened
                    .chunks()
                    .iter()
                    .map(|c| FileObject { kind: "c".into(), name: c.addr.to_hex(), size: 0 })
                    .collect();
                let mut chunks = Vec::with_capacity(wanted.len());
                let mut missing = Vec::new();
                for (i, o) in wanted.iter().enumerate() {
                    if let Ok(b) = tokio::fs::read(staged.join(staged_name(o))).await {
                        chunks.push(b);
                    } else {
                        chunks.push(Vec::new());
                        missing.push(i);
                    }
                }
                if !missing.is_empty() {
                    let fetch: Vec<FileObject> = missing.iter().map(|i| wanted[*i].clone()).collect();
                    for (i, b) in missing.into_iter().zip(self.download(&blob, &fetch).await.map_err(net)?) {
                        if Addr::of(&b).to_hex() != wanted[i].name {
                            return Err(invalid("a downloaded chunk doesn't match its address"));
                        }
                        chunks[i] = b;
                    }
                }
                teisync_blobs::open_file(&blob, &manifest, &chunks).map_err(invalid)?
            }
            _ => return Err(invalid("this file is stored outside teisync")),
        };
        let _ = tokio::fs::write(self.cached(&id), &plain).await;
        Ok(plain)
    }
}

/// A response's status as a transfer result: 4xx other than 401, 408 and 429 won't get better by retrying.
async fn check(r: reqwest::Response) -> Result<reqwest::Response, Fail> {
    let s = r.status();
    if s.is_success() {
        return Ok(r);
    }
    let why = format!("{s}: {}", r.text().await.unwrap_or_default());
    if s.is_client_error() && !matches!(s.as_u16(), 401 | 408 | 429) {
        Err(Fail::Never(why))
    } else {
        Err(Fail::Retry(why))
    }
}

/// Chunks whose download URLs are asked for at once by [`Files::fetch_to_path`].
const DOWNLOAD_BATCH: usize = 64;

/// The largest chunk or manifest a download reads into memory. The server stores none larger (its
/// `MAX_CHUNK_BYTES`), so a larger answer is wrong and is refused as it arrives rather than buffered.
const MAX_OBJECT_BYTES: usize = 8 << 20;

/// A response body read into memory, refused once it passes `max` bytes.
async fn capped(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, Fail> {
    let too_large = || Fail::Never(format!("the server sent an object over {max} bytes"));
    if r.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_large());
    }
    let mut out = Vec::with_capacity(r.content_length().map_or(0, |n| n as usize));
    while let Some(part) = r.chunk().await.map_err(|e| Fail::Retry(e.to_string()))? {
        if out.len() + part.len() > max {
            return Err(too_large());
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// A reader that copies what it reads into `out`.
struct Tee<R, W> {
    reader: R,
    out: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(buf)?;
        if n == 0 {
            self.out.flush()?;
        } else {
            self.out.write_all(&buf[..n])?;
        }
        Ok(n)
    }
}

/// A name no other attach in this process uses at the same time, for a temporary staging directory.
fn rand_id() -> [u8; 16] {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let mut out = [0; 16];
    out[..8].copy_from_slice(&t.to_le_bytes());
    out[8..].copy_from_slice(&(n ^ u64::from(std::process::id()) << 40).to_le_bytes());
    out
}
