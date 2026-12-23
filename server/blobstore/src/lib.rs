//! Where file bytes live (design §9). Devices upload and download through short-lived presigned URLs, so bytes
//! never pass through sync nodes.
//!
//! - [`FsBlobStore`]: a directory on the server's disk; its URLs point at [`fs_routes`], which check the signature.
//!   For single-node deployments, development and tests.
//! - `S3BlobStore` (feature `s3`): AWS S3, Cloudflare R2, MinIO and other S3-compatible stores. Uploads go through
//!   S3 POST policies (`content-length-range` and `Content-Type` conditions), or presigned PUTs for stores
//!   without them (R2) and devices that can't send forms, where only the files API's commit check holds the limits.
//!
//! Keys come from `teisync_blobs::object_key` (`{tenant}/b/{blob}/c|m|v|d/…`) and are checked by [`check_key`].

mod fs;
#[cfg(feature = "s3")]
mod s3;

use std::future::Future;
use std::time::Duration;

pub use fs::{FsBlobStore, fs_routes};
#[cfg(feature = "s3")]
pub use s3::{S3BlobStore, S3Upload};
use teisync_foundation::ErrorKind;

/// An object's bytes, a piece at a time ([`BlobStore::get`]).
pub type ObjectStream = futures_util::stream::BoxStream<'static, Result<bytes::Bytes, BlobStoreError>>;

/// A request the device makes itself.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize)]
pub struct Presigned {
    /// `PUT`, `POST` or `GET`.
    pub method: &'static str,
    /// Where.
    pub url: String,
    /// Headers to send with it.
    pub headers: Vec<(String, String)>,
    /// `POST` only: the form fields to send, in this order, as a `multipart/form-data` body whose last part is the
    /// object's bytes, named `file` (an S3 POST policy upload).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, String)>,
    /// When the URL stops working (Unix milliseconds).
    pub expires_at_ms: u64,
}

/// What an upload URL lets a device store: the store refuses more bytes or another `Content-Type`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PutLimits<'a> {
    /// The most bytes.
    pub max_bytes: u64,
    /// The `Content-Type` the upload must carry, when set (the device is told to send it).
    pub content_type: Option<&'a str>,
    /// The device can send a `POST` form ([`Presigned::fields`]); devices that can't get a `PUT`.
    pub form: bool,
}

impl<'a> PutLimits<'a> {
    /// At most `max_bytes`, of any type, for a device that sends forms.
    pub const fn bytes(max_bytes: u64) -> Self {
        Self { max_bytes, content_type: None, form: true }
    }

    /// At most `max_bytes` of `content_type`, for a device that sends forms.
    pub const fn typed(max_bytes: u64, content_type: &'a str) -> Self {
        Self { max_bytes, content_type: Some(content_type), form: true }
    }
}

/// Why a storage call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlobStoreError {
    /// The key isn't one teisync makes.
    #[error("bad object key")]
    BadKey,
    /// The store failed; try again.
    #[error("object storage: {0}")]
    Backend(String),
    /// A `Content-Type` an upload URL can't carry (empty, too long or not printable ASCII).
    #[error("bad content type")]
    BadContentType,
}

impl BlobStoreError {
    /// What the caller can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::BadKey | Self::BadContentType => ErrorKind::Invalid,
            Self::Backend(_) => ErrorKind::Retry,
        }
    }
}

/// Object storage for file bytes.
pub trait BlobStore: Send + Sync + 'static {
    /// A URL to upload to `key` within `limits`: at most that many bytes, of that `Content-Type`. Stores that
    /// can't hold an upload to them refuse nothing here; the files API checks what was stored before it commits.
    fn presign_put(
        &self,
        key: &str,
        limits: PutLimits<'_>,
        ttl: Duration,
    ) -> impl Future<Output = Result<Presigned, BlobStoreError>> + Send;
    /// A URL to download `key`.
    fn presign_get(&self, key: &str, ttl: Duration) -> impl Future<Output = Result<Presigned, BlobStoreError>> + Send;
    /// The object's bytes, streamed a piece at a time, or `None` when it isn't there. For the server's own reads (an
    /// export writes files into its archive); devices download through [`BlobStore::presign_get`].
    fn get(&self, key: &str) -> impl Future<Output = Result<Option<ObjectStream>, BlobStoreError>> + Send;
    /// The object's size, or `None` when it isn't there.
    fn head(&self, key: &str) -> impl Future<Output = Result<Option<u64>, BlobStoreError>> + Send;
    /// Deletes the object (no error when it's already gone).
    fn delete(&self, key: &str) -> impl Future<Output = Result<(), BlobStoreError>> + Send;
    /// Deletes every object under `prefix` (whole `/` segments: `t/b/1` holds `t/b/1/c/…`, not `t/b/10`); returns
    /// how many went.
    fn delete_prefix(&self, prefix: &str) -> impl Future<Output = Result<u64, BlobStoreError>> + Send;
    /// Stores `bytes` at `key`, replacing what was there. For the server's own small objects (the deletion ledger);
    /// file bytes go up through [`BlobStore::presign_put`].
    fn put(&self, key: &str, bytes: Vec<u8>) -> impl Future<Output = Result<(), BlobStoreError>> + Send;
    /// The keys of every object under `prefix` (whole `/` segments, as for [`BlobStore::delete_prefix`]), sorted.
    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, BlobStoreError>> + Send;
}

/// Accepts only keys teisync makes: `/`-separated segments of `a-z 0-9 . _ -`, none empty or starting with `.`.
pub fn check_key(key: &str) -> Result<(), BlobStoreError> {
    let ok = !key.is_empty()
        && key.len() <= 512
        && key.split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        });
    if ok { Ok(()) } else { Err(BlobStoreError::BadKey) }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
