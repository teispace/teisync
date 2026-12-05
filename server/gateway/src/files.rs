//! The files API (design §9): devices ask for presigned URLs, move the bytes themselves, then commit.
//!
//! `POST /v1/files/batch` and `POST /v1/files/commit`, with the same bearer token as sync.
//! - **Upload** needs write access to the space; objects already stored get no URL (chunks are content-addressed,
//!   so a retry or a duplicate costs nothing).
//! - **Commit** checks every object is stored, then records that the space holds the file.
//! - **Download** needs membership of any space that holds the file.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use teisync_auth::{Authenticator, Principal};
use teisync_blobs::{Addr, BlobId, ObjectKind, object_key};
use teisync_blobstore::{BlobStore, Presigned};
use teisync_foundation::{Clock, ErrorKind, SpaceId};
use teisync_server_core::{Limiter, ROLE_ADMIN, ROLE_WRITER};
use teisync_storage::{MemberState, SyncStore};
use teisync_telemetry::metrics;

use crate::rest::{fail, fail_kind, principal, unhex};

/// How long presigned URLs work.
pub const URL_TTL: Duration = Duration::from_secs(15 * 60);
/// The largest chunk or manifest object (a 4 MiB chunk plus encryption overhead, with room).
pub const MAX_CHUNK_BYTES: u64 = 8 << 20;
/// The largest direct object or variant.
pub const MAX_DIRECT_BYTES: u64 = 5 << 30;
/// Objects per request.
pub const MAX_OBJECTS: usize = 1000;

/// The files API's parts.
pub struct Files<S, A, BS> {
    /// Membership and the file registry.
    pub store: Arc<S>,
    /// Checks tokens.
    pub auth: Arc<A>,
    /// Where bytes live.
    pub blobs: Arc<BS>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// Rate limits and quotas (the sync server's: [`teisync_server_core::Server::limiter`]).
    pub limiter: Arc<Limiter>,
}

impl<S, A, BS> std::fmt::Debug for Files<S, A, BS> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files").finish_non_exhaustive()
    }
}

/// One object of a file.
#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ObjectIn {
    /// `c` chunk, `m` manifest, `d` direct bytes, `v` variant.
    pub kind: String,
    /// The chunk or manifest address (64 hex), or the variant name; empty for `d`.
    #[serde(default)]
    pub name: String,
    /// Bytes (uploads).
    #[serde(default)]
    pub size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchIn {
    /// `upload` or `download`.
    operation: String,
    /// The space (uploads).
    #[serde(default)]
    space: String,
    /// The file's id (32 hex).
    blob: String,
    objects: Vec<ObjectIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitIn {
    space: String,
    blob: String,
    /// The file's size, for quotas.
    size: u64,
    objects: Vec<ObjectIn>,
}

#[derive(Serialize)]
struct ObjectOut {
    key: String,
    /// What to do; `null` when the object is already stored (upload).
    action: Option<Presigned>,
}

/// The routes: `POST /v1/files/batch` and `POST /v1/files/commit`.
pub fn files_router<S: SyncStore, A: Authenticator, BS: BlobStore>(files: Arc<Files<S, A, BS>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/files/batch", post(batch::<S, A, BS>))
        .route("/v1/files/commit", post(commit::<S, A, BS>))
        .with_state(files)
}

/// The object's key, and whether its size is allowed.
fn key_of(p: &Principal, blob: BlobId, o: &ObjectIn) -> Result<(String, bool), Response> {
    let bad = || fail(StatusCode::BAD_REQUEST, "bad object");
    let (kind, max) = match o.kind.as_str() {
        "c" => (ObjectKind::Chunk(Addr(unhex(&o.name).ok_or_else(bad)?)), MAX_CHUNK_BYTES),
        "m" => (ObjectKind::Manifest(Addr(unhex(&o.name).ok_or_else(bad)?)), MAX_CHUNK_BYTES),
        "d" => (ObjectKind::Direct, MAX_DIRECT_BYTES),
        "v" => (ObjectKind::Variant(&o.name), MAX_DIRECT_BYTES),
        _ => return Err(bad()),
    };
    let key = object_key(p.tenant, blob, kind).map_err(|_| bad())?;
    Ok((key, o.size <= max))
}

impl<S: SyncStore, A: Authenticator, BS: BlobStore> Files<S, A, BS> {
    async fn can_write(&self, p: &Principal, space: &str) -> Result<SpaceId, Response> {
        let space: SpaceId = space.parse().map_err(|_| fail(StatusCode::BAD_REQUEST, "bad space"))?;
        let m = self
            .store
            .membership(p.tenant, space, p.account)
            .await
            .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "try again"))?;
        if m.is_some_and(|m| m.state == MemberState::Active && matches!(m.role, ROLE_ADMIN | ROLE_WRITER)) {
            Ok(space)
        } else {
            Err(fail(StatusCode::FORBIDDEN, "no write access to this space"))
        }
    }

    /// Whether the tenant may store `bytes` more for `blob` (`Limits::max_tenant_file_bytes`; `507` with kind
    /// `quota` when not). A file the tenant already holds costs nothing more. The check is not atomic with the
    /// commit, so concurrent uploads may overshoot the quota by what they carry.
    async fn within_quota(&self, p: &Principal, blob: BlobId, bytes: u64) -> Result<(), Response> {
        let Some(max) = self.limiter.limits().max_tenant_file_bytes else { return Ok(()) };
        let unavailable = |_| fail(StatusCode::SERVICE_UNAVAILABLE, "try again");
        if !self.store.blob_spaces(p.tenant, *blob.as_bytes()).await.map_err(unavailable)?.is_empty() {
            return Ok(());
        }
        let held = self.store.tenant_blob_bytes(p.tenant).await.map_err(unavailable)?;
        if held.saturating_add(bytes) > max {
            metrics().error(ErrorKind::Quota);
            return Err(fail_kind(StatusCode::INSUFFICIENT_STORAGE, ErrorKind::Quota, "the files quota is used up"));
        }
        Ok(())
    }

    async fn can_read(&self, p: &Principal, blob: BlobId) -> Result<(), Response> {
        let busy = |_| fail(StatusCode::SERVICE_UNAVAILABLE, "try again");
        let holders = self.store.blob_spaces(p.tenant, *blob.as_bytes()).await.map_err(busy)?;
        for s in holders {
            if self
                .store
                .membership(p.tenant, s, p.account)
                .await
                .map_err(busy)?
                .is_some_and(|m| m.state == MemberState::Active)
            {
                return Ok(());
            }
        }
        Err(fail(StatusCode::NOT_FOUND, "no such file"))
    }
}

async fn batch<S: SyncStore, A: Authenticator, BS: BlobStore>(
    State(f): State<Arc<Files<S, A, BS>>>,
    headers: HeaderMap,
    Json(body): Json<BatchIn>,
) -> Response {
    let op = if body.operation == "download" { "download" } else { "upload" };
    let objects = body.objects.len();
    let r = batch_inner(&f, &headers, body).await;
    metrics().file_request(op, r.status().is_success());
    if r.status().is_success() {
        metrics().file_objects(op, objects);
    }
    r
}

async fn batch_inner<S: SyncStore, A: Authenticator, BS: BlobStore>(
    f: &Files<S, A, BS>,
    headers: &HeaderMap,
    body: BatchIn,
) -> Response {
    let p = match principal(&*f.auth, &*f.clock, &f.limiter, headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(blob) = unhex::<16>(&body.blob).map(BlobId::from_bytes) else {
        return fail(StatusCode::BAD_REQUEST, "bad blob");
    };
    if body.objects.is_empty() || body.objects.len() > MAX_OBJECTS {
        return fail(StatusCode::BAD_REQUEST, "1 to 1000 objects per request");
    }
    let upload = match body.operation.as_str() {
        "upload" => true,
        "download" => false,
        _ => return fail(StatusCode::BAD_REQUEST, "operation must be upload or download"),
    };
    let allowed = if upload { f.can_write(&p, &body.space).await.map(|_| ()) } else { f.can_read(&p, blob).await };
    if let Err(r) = allowed {
        return r;
    }
    if upload {
        // Refused before any bytes move; the commit checks again.
        let bytes = body.objects.iter().fold(0u64, |n, o| n.saturating_add(o.size));
        if let Err(r) = f.within_quota(&p, blob, bytes).await {
            return r;
        }
    }
    let mut out = Vec::with_capacity(body.objects.len());
    for o in &body.objects {
        let (key, size_ok) = match key_of(&p, blob, o) {
            Ok(k) => k,
            Err(r) => return r,
        };
        let action = if upload {
            if !size_ok {
                return fail(StatusCode::PAYLOAD_TOO_LARGE, "object too large");
            }
            match f.blobs.head(&key).await {
                Ok(Some(_)) => None,
                Ok(None) => f.blobs.presign_put(&key, o.size, URL_TTL).await.ok(),
                Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
            }
        } else {
            f.blobs.presign_get(&key, URL_TTL).await.ok()
        };
        if action.is_none() && !upload {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "try again");
        }
        out.push(ObjectOut { key, action });
    }
    Json(serde_json::json!({ "objects": out })).into_response()
}

async fn commit<S: SyncStore, A: Authenticator, BS: BlobStore>(
    State(f): State<Arc<Files<S, A, BS>>>,
    headers: HeaderMap,
    Json(body): Json<CommitIn>,
) -> Response {
    let (size, objects) = (body.size, body.objects.len());
    let r = commit_inner(&f, &headers, body).await;
    metrics().file_request("commit", r.status().is_success());
    if r.status().is_success() {
        metrics().file_objects("commit", objects);
        metrics().file_committed(size);
    }
    r
}

async fn commit_inner<S: SyncStore, A: Authenticator, BS: BlobStore>(
    f: &Files<S, A, BS>,
    headers: &HeaderMap,
    body: CommitIn,
) -> Response {
    let p = match principal(&*f.auth, &*f.clock, &f.limiter, headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let space = match f.can_write(&p, &body.space).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(blob) = unhex::<16>(&body.blob).map(BlobId::from_bytes) else {
        return fail(StatusCode::BAD_REQUEST, "bad blob");
    };
    if body.objects.is_empty() || body.objects.len() > MAX_OBJECTS {
        return fail(StatusCode::BAD_REQUEST, "1 to 1000 objects per request");
    }
    if let Err(r) = f.within_quota(&p, blob, body.size).await {
        return r;
    }
    for o in &body.objects {
        let key = match key_of(&p, blob, o) {
            Ok((k, _)) => k,
            Err(r) => return r,
        };
        match f.blobs.head(&key).await {
            Ok(Some(_)) => {}
            Ok(None) => return fail(StatusCode::CONFLICT, "an object isn't uploaded yet"),
            Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
        }
    }
    let now = f.clock.now_ms() as i64;
    match f.store.blob_attach(p.tenant, space, *blob.as_bytes(), body.size, now).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
    }
}
