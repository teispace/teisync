//! Files (design §9): attach a file to a record now, move its bytes when the network allows.
//!
//! [`Client::attach`] seals or hashes the bytes, stages the objects under the files directory, queues the upload
//! in `_ts_blob` and returns the value to store in a `blob` field. The record syncs at once; a worker uploads the
//! objects through the files API (batch → presigned PUTs → commit) with backoff, and keeps going after restarts.
//! [`Client::fetch`] returns a file's bytes: inline, from this device's staging or cache, or downloaded,
//! checked and cached.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use teisync_blobs::{Addr, BlobRef, Body, SealOptions};
use teisync_foundation::{BlobRefBytes, Clock, SpaceId, Value};
use teisync_store::{FileObject, NewUpload, Store, Upload, staged_name};
use tokio::sync::Notify;

use crate::Error;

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

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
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

/// A rustls client config with ring and the webpki roots (works the same on every platform).
fn tls() -> rustls::ClientConfig {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_or_else(
        |_| rustls::ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth(),
        |b| b.with_root_certificates(roots.clone()).with_no_client_auth(),
    )
}

impl Files {
    pub(crate) fn new(
        config: FilesConfig,
        token: &str,
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls())
            .user_agent(concat!("teisync/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(invalid)?;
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
        let (blob, objects): (BlobRef, Vec<(FileObject, Vec<u8>)>) = match mode {
            FileMode::Inline => {
                let blob = teisync_blobs::inline(bytes.to_vec(), media_type, name).map_err(invalid)?;
                return Ok(Value::Blob(blob.to_bytes().map_err(invalid)?));
            }
            FileMode::Direct => {
                let blob = teisync_blobs::direct(bytes, media_type, name, None).map_err(invalid)?;
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                (blob, vec![(o, bytes.to_vec())])
            }
            FileMode::Sealed => {
                let mut opts = SealOptions::new(media_type);
                opts.name = name;
                let (blob, chunks, manifest) = teisync_blobs::seal(bytes, opts).map_err(invalid)?;
                let mut objects: Vec<_> = chunks
                    .into_iter()
                    .map(|c| {
                        (FileObject { kind: "c".into(), name: c.addr.to_hex(), size: c.bytes.len() as u64 }, c.bytes)
                    })
                    .collect();
                objects.push((
                    FileObject { kind: "m".into(), name: manifest.addr.to_hex(), size: manifest.bytes.len() as u64 },
                    manifest.bytes,
                ));
                (blob, objects)
            }
        };
        let id = *blob.blob_id.as_bytes();
        let dir = self.staging(&id);
        std::fs::create_dir_all(&dir).map_err(invalid)?;
        for (o, b) in &objects {
            std::fs::write(dir.join(staged_name(o)), b).map_err(invalid)?;
        }
        let up = NewUpload {
            blob: id,
            space,
            size: blob.size,
            objects: objects.into_iter().map(|(o, _)| o).collect(),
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
            let bytes = tokio::fs::read(Path::new(&u.new.staged).join(staged_name(o)))
                .await
                .map_err(|e| Fail::Never(format!("staged file: {e}")))?;
            let method = reqwest::Method::from_bytes(a.method.as_bytes()).map_err(|e| Fail::Never(e.to_string()))?;
            let mut req = self.http.request(method, &a.url).body(bytes);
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
        let batch = serde_json::json!({
            "operation": "download",
            "blob": blob.blob_id.to_hex(),
            "objects": serde_json::to_value(objects).map_err(|e| Fail::Never(e.to_string()))?,
        });
        let out: BatchOut =
            self.post("/v1/files/batch", &batch).await?.json().await.map_err(|e| Fail::Retry(e.to_string()))?;
        let mut bytes = Vec::with_capacity(objects.len());
        for o in out.objects {
            let a = o.action.ok_or_else(|| Fail::Retry("the file isn't stored yet".into()))?;
            let mut req = self.http.get(&a.url);
            for (k, v) in &a.headers {
                req = req.header(k, v);
            }
            let r = check(req.send().await.map_err(|e| Fail::Retry(e.to_string()))?).await?;
            bytes.push(r.bytes().await.map_err(|e| Fail::Retry(e.to_string()))?.to_vec());
        }
        Ok(bytes)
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
