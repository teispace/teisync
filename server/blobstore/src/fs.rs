//! Files in a local directory, served by the server itself through HMAC-signed URLs.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::{BlobStore, BlobStoreError, ObjectStream, Presigned, check_key, now_ms};

/// The route [`fs_routes`] serves; presigned URLs point here.
const ROUTE: &str = "/v1/fs";

/// A directory of objects. URLs are `{base_url}/v1/fs/{key}?m=…&e=…&n=…&s=…`, signed with a server secret.
pub struct FsBlobStore {
    root: PathBuf,
    base_url: String,
    secret: [u8; 32],
}

impl std::fmt::Debug for FsBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsBlobStore")
            .field("root", &self.root)
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct Sig {
    /// Method.
    m: String,
    /// Expiry, Unix ms.
    e: u64,
    /// Most bytes (PUT) or 0.
    n: u64,
    /// Hex HMAC.
    s: String,
}

impl FsBlobStore {
    /// Objects under `root`; URLs start with `base_url` (such as `https://sync.example.com`); `secret` signs them.
    pub fn new(root: impl Into<PathBuf>, base_url: impl Into<String>, secret: [u8; 32]) -> Self {
        Self { root: root.into(), base_url: base_url.into().trim_end_matches('/').to_owned(), secret }
    }

    fn mac(&self, method: &str, key: &str, exp: u64, size: u64) -> Hmac<Sha256> {
        // A 32-byte key always fits HMAC-SHA256.
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret).unwrap_or_else(|_| unreachable!());
        mac.update(format!("teisync/v1/fs\n{method}\n{key}\n{exp}\n{size}").as_bytes());
        mac
    }

    fn sign(&self, method: &'static str, key: &str, size: u64, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        check_key(key)?;
        let exp = now_ms() + ttl.as_millis() as u64;
        let sig = self.mac(method, key, exp, size).finalize().into_bytes().iter().fold(String::new(), |mut out, b| {
            use std::fmt::Write;
            let _ = write!(out, "{b:02x}");
            out
        });
        Ok(Presigned {
            method,
            url: format!("{}{ROUTE}/{key}?m={method}&e={exp}&n={size}&s={sig}", self.base_url),
            headers: Vec::new(),
            expires_at_ms: exp,
        })
    }

    fn verify(&self, method: &str, key: &str, q: &Sig) -> bool {
        let Some(sig) = unhex(&q.s) else { return false };
        q.m == method
            && q.e >= now_ms()
            && check_key(key).is_ok()
            && self.mac(method, key, q.e, q.n).verify_slice(&sig).is_ok()
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn io(e: &std::io::Error) -> BlobStoreError {
    BlobStoreError::Backend(e.to_string())
}

impl BlobStore for FsBlobStore {
    fn presign_put(
        &self,
        key: &str,
        size: u64,
        ttl: Duration,
    ) -> impl Future<Output = Result<Presigned, BlobStoreError>> + Send {
        std::future::ready(self.sign("PUT", key, size, ttl))
    }

    fn presign_get(&self, key: &str, ttl: Duration) -> impl Future<Output = Result<Presigned, BlobStoreError>> + Send {
        std::future::ready(self.sign("GET", key, 0, ttl))
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectStream>, BlobStoreError> {
        check_key(key)?;
        let file = match tokio::fs::File::open(self.path(key)).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(&e)),
        };
        let len = file.metadata().await.map_err(|e| io(&e))?.len();
        Ok(Some(pieces(file, len).map(|r| r.map(bytes::Bytes::from).map_err(|e| io(&e))).boxed()))
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, BlobStoreError> {
        check_key(key)?;
        match tokio::fs::metadata(self.path(key)).await {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&e)),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), BlobStoreError> {
        check_key(key)?;
        match tokio::fs::remove_file(self.path(key)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(&e)),
            _ => Ok(()),
        }
    }

    async fn delete_prefix(&self, prefix: &str) -> Result<u64, BlobStoreError> {
        check_key(prefix)?;
        let dir = self.path(prefix);
        let mut n = 0u64;
        let mut todo = vec![dir.clone()];
        while let Some(d) = todo.pop() {
            let mut entries = match tokio::fs::read_dir(&d).await {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io(&e)),
            };
            while let Some(e) = entries.next_entry().await.map_err(|e| io(&e))? {
                if e.file_type().await.map_err(|e| io(&e))?.is_dir() {
                    todo.push(e.path());
                } else {
                    n += 1;
                }
            }
        }
        match tokio::fs::remove_dir_all(&dir).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(&e)),
            _ => Ok(n),
        }
    }
}

/// `left` bytes of `file` from where it stands, a piece at a time: an object of any size costs one piece of memory,
/// and a slow reader holds no more.
fn pieces(
    file: tokio::fs::File,
    left: u64,
) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static {
    futures_util::stream::unfold((file, left), |(mut file, left)| async move {
        if left == 0 {
            return None;
        }
        let mut buf = vec![0u8; DOWNLOAD_PIECE.min(usize::try_from(left).unwrap_or(DOWNLOAD_PIECE))];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(buf), (file, left - n as u64)))
            }
            Err(e) => Some((Err(e), (file, 0))),
        }
    })
}

/// The routes the store's URLs point at: `GET` and `PUT /v1/fs/{key}`.
pub fn fs_routes(store: Arc<FsBlobStore>) -> Router {
    Router::new().route(&format!("{ROUTE}/{{*key}}"), get(download).put(upload)).with_state(store)
}

async fn download(
    State(st): State<Arc<FsBlobStore>>,
    Path(key): Path<String>,
    Query(q): Query<Sig>,
    headers: HeaderMap,
) -> Response {
    if !st.verify("GET", &key, &q) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut file = match tokio::fs::File::open(st.path(&key)).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Ok(len) = file.metadata().await.map(|m| m.len()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // A resumed download asks for the rest (`Range: bytes=N-` or `N-M`), as from object stores.
    let range = match headers.get(header::RANGE).map(|v| range(v.to_str().unwrap_or(""), len)) {
        None => None,
        Some(Some(r)) => Some(r),
        Some(None) => {
            return (StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{len}"))])
                .into_response();
        }
    };
    let (start, end) = range.unwrap_or((0, len));
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let body = Body::from_stream(pieces(file, end - start));
    let mut res = ([(header::CONTENT_LENGTH, end - start)], body).into_response();
    res.headers_mut().insert(header::ACCEPT_RANGES, header::HeaderValue::from_static("bytes"));
    if range.is_some() {
        *res.status_mut() = StatusCode::PARTIAL_CONTENT;
        if let Ok(v) = header::HeaderValue::from_str(&format!("bytes {start}-{}/{len}", end - 1)) {
            res.headers_mut().insert(header::CONTENT_RANGE, v);
        }
    }
    res
}

/// One byte range of an object of `len` bytes as `[start, end)`, from `bytes=N-`, `bytes=N-M` or `bytes=-N`;
/// `None` when it isn't one the object can satisfy (several ranges aren't supported).
fn range(value: &str, len: u64) -> Option<(u64, u64)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        (len.saturating_sub(n), len)
    } else {
        let start: u64 = a.parse().ok()?;
        let end = if b.is_empty() { len } else { b.parse::<u64>().ok()?.saturating_add(1).min(len) };
        (start, end)
    };
    (start < end).then_some((start, end))
}

/// How much of an object a download reads at a time.
const DOWNLOAD_PIECE: usize = 64 << 10;

async fn upload(
    State(st): State<Arc<FsBlobStore>>,
    Path(key): Path<String>,
    Query(q): Query<Sig>,
    body: Body,
) -> Response {
    if !st.verify("PUT", &key, &q) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match save(&st, &key, q.n, body).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(status) => status.into_response(),
    }
}

/// The address a content-addressed key names: the SHA-256 of a chunk (`…/c/{hex}`) or manifest (`…/m/{hex}`).
fn address(key: &str) -> Option<[u8; 32]> {
    let mut seg = key.rsplit('/');
    let (name, kind) = (seg.next()?, seg.next()?);
    if !matches!(kind, "c" | "m") {
        return None;
    }
    unhex(name)?.try_into().ok()
}

/// Streams the body to a temporary file, then renames it into place, so readers never see half an object. A chunk
/// or manifest must hash to its address, so a device can't store bytes another would fail to open.
async fn save(st: &FsBlobStore, key: &str, max: u64, body: Body) -> Result<(), StatusCode> {
    use sha2::Digest;
    let dest = st.path(key);
    let dir = dest.parent().ok_or(StatusCode::BAD_REQUEST)?;
    tokio::fs::create_dir_all(dir).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tmp = dir.join(format!(".up-{:016x}", rand_u64()));
    let mut file = tokio::fs::File::create(&tmp).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut stream = body.into_data_stream();
    let mut written = 0u64;
    let want = address(key);
    let mut hash = want.map(|_| Sha256::new());
    let result = async {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
            written += chunk.len() as u64;
            if written > max {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            if let Some(h) = &mut hash {
                h.update(&chunk);
            }
            file.write_all(&chunk).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        if let (Some(h), Some(want)) = (hash, want)
            && <[u8; 32]>::from(h.finalize()) != want
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        file.sync_all().await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tokio::fs::rename(&tmp, &dest).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(now_ms())
}
