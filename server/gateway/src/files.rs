//! The files API (design §9): devices ask for presigned URLs, move the bytes themselves, then commit.
//!
//! `POST /v1/files/batch`, `/commit` and `/release`, and `GET /v1/files/usage`, with the same bearer token as sync.
//! - **Upload** needs write access to the space; objects already stored get no URL (chunks are content-addressed,
//!   so a retry or a resumed upload sends only what is missing). It schedules the file for collection after
//!   [`FilePolicy::upload_expiry`], so bytes nobody commits don't stay.
//! - **Commit** checks the quotas and that every object is stored, then records that the space holds the file
//!   (`file.added`).
//! - **Release** says a space no longer needs the file (`file.released`): it stops counting for quotas at once,
//!   stays readable through [`FilePolicy::release_grace`], and then goes (`file.removed`; the objects are deleted
//!   when no space holds it). Committing it again before then takes it back.
//! - **Download** needs membership of any space that holds the file.
//! - **Usage** tells a device how many file bytes its account and a space hold, and their quotas.
//!
//! Quotas (`[limits]`): bytes per tenant (each file once), per space, and per account (the account that committed
//! the file pays; the app's backend may set an account its own quota). Released files don't count.
//!
//! **Upload policies.** A request may name the blob field the file is for (`field`, `collection.field`) and its
//! media type (`media_type`). The field's `max_bytes` and `types` (design §9) then bound it: an upload request
//! past them is refused before any URL is made, the URLs carry the size and `Content-Type` for the store to
//! enforce (an S3 POST policy for devices that send forms, `forms`; the `fs` store's signed PUT), and the commit
//! checks the declared size and type and the bytes actually stored. A request that names no field, or one this
//! schema has no live blob field for (retired, or from an older app), gets the loosest policy among the schema's
//! blob fields, so leaving it out gets past no field's limits. `types` bind the type a device declares; a direct
//! file declared with none is stored as `application/octet-stream` under a typed policy. Objects that no field
//! could take are deleted at the refused commit; others stay for their own commit (another device's upload of the
//! same file) or the upload expiry.
//!
//! **Retention.** A field's `retain` (design §9) gives the hold a commit makes an expiry: past it the file can't be
//! read through that space (`410`, kind `not_found`; `404` once collected), garbage collection forgets the hold
//! (`file.removed`) and, once no space holds the file, deletes its objects (not before the upload expiry the
//! upload request set, so objects another device is still uploading stay). A download answers the file's `expires_at_ms` (the latest
//! expiry among the holds the caller reads it through; absent when one has none), so devices drop their copies
//! then.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use teisync_auth::{Authenticator, Principal};
use teisync_blobs::{Addr, BlobId, ObjectKind, blob_prefix, object_key};
use teisync_blobstore::{BlobStore, Presigned, PutLimits};
use teisync_foundation::{Clock, ErrorKind, SpaceId};
use teisync_schema::{FilePolicy as FieldPolicy, FileRefusal};
use teisync_server_core::{Actor, Events, FileEvent, Limiter, MAX_SHARE_FILES, ROLE_ADMIN, ROLE_WRITER, SpaceRef};
use teisync_storage::{
    BlobGcDue, BlobHolder, MemberState, NewOutboxEvent, ShareFileAttach, SpaceStatus, StoreError, SyncStore,
};
use teisync_telemetry::metrics;

use crate::rest::{Allow, fail, fail_kind, principal_for, unhex};

/// How long presigned URLs work, by default.
pub const URL_TTL: Duration = Duration::from_secs(15 * 60);
/// The largest chunk or manifest object (a 4 MiB chunk plus encryption overhead, with room).
pub const MAX_CHUNK_BYTES: u64 = 8 << 20;
/// The largest direct object or variant.
pub const MAX_DIRECT_BYTES: u64 = 5 << 30;
/// Objects per request.
pub const MAX_OBJECTS: usize = 1000;

/// How files live and go (`[file_policy]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilePolicy {
    /// How long presigned URLs work.
    pub url_ttl: Duration,
    /// From a release to the deletion: time to undo, and for devices that still show the file.
    pub release_grace: Duration,
    /// How long uploaded objects may wait for their commit before they go.
    pub upload_expiry: Duration,
    /// Files one garbage-collection round looks at, at most.
    pub gc_batch: u32,
    /// How long a node holds a file it collects; another node retries it after that.
    pub gc_lease: Duration,
}

impl Default for FilePolicy {
    fn default() -> Self {
        Self {
            url_ttl: URL_TTL,
            release_grace: Duration::from_secs(30 * 86_400),
            upload_expiry: Duration::from_secs(86_400),
            gc_batch: 100,
            gc_lease: Duration::from_secs(600),
        }
    }
}

/// What a garbage-collection round did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Files looked at.
    pub looked: u64,
    /// Holds forgotten: released past their grace period, or past their retention.
    pub purged: u64,
    /// Files whose objects were deleted (no space held them).
    pub deleted: u64,
    /// Files left for a later round after an error.
    pub failed: u64,
}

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
    /// Events for the app's backend (the sync server's: [`teisync_server_core::Server::events`]).
    pub events: Arc<Events>,
    /// URL lifetimes and garbage collection.
    pub policy: FilePolicy,
    /// The app's schema (the sync server's): which roles write a space of each kind (`write_roles`); without one,
    /// admins and writers.
    pub schema: Option<Arc<teisync_schema::Schema>>,
}

impl<S, A, BS> std::fmt::Debug for Files<S, A, BS> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files").finish_non_exhaustive()
    }
}

/// One object of a file.
#[derive(Deserialize, Serialize, Clone, Debug, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = FileObject)]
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

/// A request for the URLs of a file's objects.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = FileBatch)]
struct BatchIn {
    /// `upload` or `download`.
    operation: String,
    /// The space (uploads).
    #[serde(default)]
    space: String,
    /// The file's id (32 hex).
    blob: String,
    /// 1 to 1000 objects.
    objects: Vec<ObjectIn>,
    /// The blob field the file is for (`collection.field`, uploads): its upload policy applies.
    #[serde(default)]
    field: Option<String>,
    /// The file's media type (uploads): checked against the field's `types`, and a direct object's `Content-Type`.
    #[serde(default)]
    media_type: Option<String>,
    /// The device sends `POST` forms (S3 POST policies); without it, it gets `PUT` URLs.
    #[serde(default)]
    forms: bool,
    /// Uploads: the file is a copy for this share link of the space (its id: 16 bytes, hex; #173), which the commit
    /// names too. The field's size limit then bounds the file the copy is of: the copy may be larger by its seal.
    #[serde(default)]
    share: Option<String>,
}

/// A commit of an uploaded file to a space.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = FileCommit)]
struct CommitIn {
    /// The space that holds the file.
    space: String,
    /// The file's id (32 hex).
    blob: String,
    /// The file's size, for quotas.
    size: u64,
    /// Every object of the file (1 to 1000); each must be stored.
    objects: Vec<ObjectIn>,
    /// As in the upload request.
    #[serde(default)]
    field: Option<String>,
    /// As in the upload request.
    #[serde(default)]
    media_type: Option<String>,
    /// A share link of the space (its id: 16 bytes, hex) this file is a copy for (#173): the space holds it for the
    /// link alone, until the link lapses (or the field's retention ends, if sooner), and only that link serves it.
    /// The copy is one direct object (`d`) with an id no space holds; only the space's admins commit one.
    #[serde(default)]
    share: Option<String>,
}

/// A space letting go of a file.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = FileRelease)]
struct ReleaseIn {
    /// The space that no longer needs the file.
    space: String,
    /// The file's id (32 hex).
    blob: String,
}

/// The query of a usage read.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct UsageIn {
    /// A space to report too (hex or uuid, as elsewhere).
    space: Option<String>,
}

/// An object's key, and what to do to move its bytes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = FileObjectUrl)]
struct ObjectOut {
    /// The object's key in the store.
    key: String,
    /// What to do; `null` when the object is already stored (upload).
    #[schema(value_type = Option<PresignedRequest>)]
    action: Option<Presigned>,
}

/// A request the device makes itself, to the object store (`teisync_blobstore::Presigned`).
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `Presigned` is what is serialised
struct PresignedRequest {
    /// `PUT`, `POST` or `GET`.
    method: String,
    /// Where.
    url: String,
    /// Headers to send with it, as `[name, value]` pairs.
    headers: Vec<Vec<String>>,
    /// `POST` only (`forms`): the form fields to send, in this order, as `[name, value]` pairs of a
    /// `multipart/form-data` body whose last part is the object's bytes, named `file` (an S3 POST policy upload).
    fields: Option<Vec<Vec<String>>>,
    /// When the URL stops working (Unix milliseconds).
    expires_at_ms: u64,
}

/// The routes: `POST /v1/files/batch`, `/commit` and `/release`, and `GET /v1/files/usage`.
pub fn files_router<S: SyncStore, A: Authenticator, BS: BlobStore>(files: Arc<Files<S, A, BS>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/files/batch", post(batch::<S, A, BS>))
        .route("/v1/files/commit", post(commit::<S, A, BS>))
        .route("/v1/files/release", post(release::<S, A, BS>))
        .route("/v1/files/usage", axum::routing::get(usage::<S, A, BS>))
        .with_state(files)
}

fn unavailable(_: StoreError) -> Response {
    fail(StatusCode::SERVICE_UNAVAILABLE, "try again")
}

fn over_quota(what: &str) -> Response {
    metrics().error(ErrorKind::Quota);
    fail_kind(StatusCode::INSUFFICIENT_STORAGE, ErrorKind::Quota, &format!("the {what} files quota is used up"))
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The object's key, and the most bytes an object of its kind may hold.
fn key_of(p: &Principal, blob: BlobId, o: &ObjectIn) -> Result<(String, u64), Response> {
    let bad = || fail(StatusCode::BAD_REQUEST, "bad object");
    let (kind, max) = match o.kind.as_str() {
        "c" => (ObjectKind::Chunk(Addr(unhex(&o.name).ok_or_else(bad)?)), MAX_CHUNK_BYTES),
        "m" => (ObjectKind::Manifest(Addr(unhex(&o.name).ok_or_else(bad)?)), MAX_CHUNK_BYTES),
        "d" => (ObjectKind::Direct, MAX_DIRECT_BYTES),
        "v" => (ObjectKind::Variant(&o.name), MAX_DIRECT_BYTES),
        _ => return Err(bad()),
    };
    let key = object_key(p.tenant, blob, kind).map_err(|_| bad())?;
    Ok((key, max))
}

/// The most bytes a sealed file of `max` plaintext bytes stores in its chunks and manifest: sealing adds a header
/// per chunk, a tag per 64 KiB segment and the manifest, far within this slack. (A direct file stores its size.)
const fn stored_bound(max: u64) -> u64 {
    max.saturating_add(max / 256).saturating_add(64 << 10)
}

/// The `Content-Type` an object's upload must carry: a direct file's media type, when the device names it (else
/// `application/octet-stream` under a policy with types, none otherwise), and `application/octet-stream` for
/// sealed objects.
fn object_type<'a>(o: &ObjectIn, media_type: Option<&'a str>, typed: bool) -> Option<&'a str> {
    const BYTES: &str = "application/octet-stream";
    match o.kind.as_str() {
        "d" => media_type.or(typed.then_some(BYTES)),
        "c" | "m" => Some(BYTES),
        _ => None,
    }
}

/// The policy a share link's copy is checked against (#173): the field's, with its size limit grown by what the
/// copy's seal adds, so a file the field takes can always be shared.
fn for_copy(policy: FieldPolicy, copy: bool) -> FieldPolicy {
    if !copy {
        return policy;
    }
    FieldPolicy { max_bytes: policy.max_bytes.map(teisync_crypto::share_proof::file_copy_len), ..policy }
}

fn too_large(msg: &str) -> Response {
    metrics().error(ErrorKind::TooLarge);
    fail_kind(StatusCode::PAYLOAD_TOO_LARGE, ErrorKind::TooLarge, msg)
}

fn refused(r: &FileRefusal) -> Response {
    match r {
        FileRefusal::TooLarge { .. } => too_large(&r.to_string()),
        _ => fail_kind(StatusCode::UNSUPPORTED_MEDIA_TYPE, ErrorKind::Invalid, &r.to_string()),
    }
}

impl<S: SyncStore, A: Authenticator, BS: BlobStore> Files<S, A, BS> {
    /// The upload policy of `field` (`collection.field`, by name or alias), or the loosest one when the request
    /// names none or a field this schema has no live blob field for (an upload queued before a field was retired
    /// must not fail for good); open without a schema. `400` for a media type that isn't one.
    fn upload_policy(&self, field: Option<&str>, media_type: Option<&str>) -> Result<FieldPolicy, Response> {
        if media_type.is_some_and(|t| !teisync_schema::files::valid_media_type(t)) {
            return Err(fail(StatusCode::BAD_REQUEST, "bad media type"));
        }
        let Some(schema) = &self.schema else { return Ok(FieldPolicy::default()) };
        let found = field.and_then(|f| f.split_once('.')).and_then(|(c, f)| schema.blob_field(c, f));
        Ok(found.map_or_else(|| schema.loosest_file_policy(), teisync_schema::Field::file_policy))
    }

    /// Whether objects of these sizes fit no field of the schema: they can never be committed.
    fn fits_no_field(&self, direct: u64, sealed: u64) -> bool {
        let loosest = self.schema.as_ref().map(|s| s.loosest_file_policy()).unwrap_or_default();
        loosest.max_bytes.is_some_and(|max| direct > max || sealed > stored_bound(max))
    }

    /// The space `p` adds files to. One that takes no writes now answers 503: its status can change back, so the
    /// device keeps the file and tries again.
    async fn can_add(&self, p: &Principal, space: &str) -> Result<SpaceId, Response> {
        let space = self.can_write(p, space).await?;
        match self.store.space(p.tenant, space).await.map_err(unavailable)? {
            Some(i) if i.status == SpaceStatus::Active => Ok(space),
            _ => Err(fail_kind(StatusCode::SERVICE_UNAVAILABLE, ErrorKind::Retry, "the space takes no writes now")),
        }
    }

    async fn can_write(&self, p: &Principal, space: &str) -> Result<SpaceId, Response> {
        let space: SpaceId = space.parse().map_err(|_| fail(StatusCode::BAD_REQUEST, "bad space"))?;
        let m = self
            .store
            .membership(p.tenant, space, p.account)
            .await
            .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "try again"))?;
        let Some(m) = m.filter(|m| m.state == MemberState::Active) else {
            return Err(fail(StatusCode::FORBIDDEN, "no write access to this space"));
        };
        // The roles that write the space's kind (design §14.1 Rules), as for its changes.
        let writes = match &self.schema {
            Some(schema) => {
                let info = self.store.space(p.tenant, space).await.map_err(unavailable)?;
                info.is_some_and(|i| schema.write_roles(&i.kind).contains(&m.role))
            }
            None => matches!(m.role, ROLE_ADMIN | ROLE_WRITER),
        };
        if writes { Ok(space) } else { Err(fail(StatusCode::FORBIDDEN, "no write access to this space")) }
    }

    /// The account's file quota: its own, set by the app's backend, or the server's default.
    async fn account_quota(&self, p: &Principal) -> Result<Option<u64>, Response> {
        let own = self.store.account_file_quota(p.tenant, p.account).await.map_err(unavailable)?;
        Ok(own.or(self.limiter.limits().max_account_file_bytes))
    }

    /// Whether `space` may take `bytes` more for `blob` (`507` with kind `quota` when not): the tenant's, the
    /// space's and the account's file quotas, each skipped when the file already counts there. Released holds
    /// don't count. The check is not atomic with the commit, so concurrent uploads may overshoot a quota by what
    /// they carry.
    async fn within_quota(&self, p: &Principal, space: SpaceId, blob: BlobId, bytes: u64) -> Result<(), Response> {
        let l = self.limiter.limits();
        let account_max = self.account_quota(p).await?;
        if l.max_tenant_file_bytes.is_none() && l.max_space_file_bytes.is_none() && account_max.is_none() {
            return Ok(());
        }
        let holders = self.store.blob_holders(p.tenant, *blob.as_bytes()).await.map_err(unavailable)?;
        let live: Vec<&BlobHolder> = holders.iter().filter(|h| h.released_ms.is_none()).collect();
        let fits = |held: u64, max: u64| held.saturating_add(bytes) <= max;
        if let Some(max) = l.max_tenant_file_bytes
            && live.is_empty()
            && !fits(self.store.tenant_blob_bytes(p.tenant).await.map_err(unavailable)?, max)
        {
            return Err(over_quota("tenant's"));
        }
        if let Some(max) = l.max_space_file_bytes
            && !live.iter().any(|h| h.space == space)
            && !fits(self.store.space_blob_bytes(p.tenant, space).await.map_err(unavailable)?, max)
        {
            return Err(over_quota("space's"));
        }
        if let Some(max) = account_max
            && !live.iter().any(|h| h.account == Some(p.account))
            && !fits(self.store.account_blob_bytes(p.tenant, p.account).await.map_err(unavailable)?, max)
        {
            return Err(over_quota("account's"));
        }
        Ok(())
    }

    /// Events about `blob` in `space`, when some feed is registered (reading the space only then).
    async fn file_events(
        &self,
        kind: FileEvent,
        tenant: teisync_foundation::TenantId,
        space: SpaceId,
        actor: Actor,
        blob: &[u8; 16],
        size: u64,
    ) -> Result<Vec<NewOutboxEvent>, Response> {
        if self.events.is_empty() {
            return Ok(Vec::new());
        }
        let Some(info) = self.store.space(tenant, space).await.map_err(unavailable)? else {
            return Ok(Vec::new());
        };
        self.events
            .file(kind, tenant, &SpaceRef::from(&info), actor, blob, size, self.clock.now_ms())
            .map_err(|e| fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), &e.to_string()))
    }

    /// Deletes the objects of a file no field could take, unless a space holds it (it came in under its own
    /// policy). Only stored bytes decide, never what a request declares, so no writer can delete another device's
    /// upload by committing it under a stricter field.
    async fn drop_unfit(&self, p: &Principal, blob: BlobId) {
        if let Ok(h) = self.store.blob_holders(p.tenant, *blob.as_bytes()).await
            && h.is_empty()
            && let Err(e) = self.blobs.delete_prefix(&blob_prefix(p.tenant, blob)).await
        {
            // The upload expiry collects them later.
            tracing::warn!(error = %e, "an oversized file's objects weren't deleted");
        }
    }

    /// Whether `p` may download `blob`: a member of a space that holds it, its retention not passed. Returns the
    /// file's expiry for `p`: the latest among those holds, `None` when one of them keeps it (`410` when every
    /// hold `p` reads it through has expired).
    async fn can_read(&self, p: &Principal, blob: BlobId) -> Result<Option<i64>, Response> {
        let busy = |_| fail(StatusCode::SERVICE_UNAVAILABLE, "try again");
        let holders = self.store.blob_holders(p.tenant, *blob.as_bytes()).await.map_err(busy)?;
        let now = self.clock.now_ms() as i64;
        let (mut readable, mut expired, mut latest) = (false, false, Some(i64::MIN));
        // A share link's copy is read only through its link.
        for h in holders.into_iter().filter(|h| h.share_link.is_none()) {
            let member = self
                .store
                .membership(p.tenant, h.space, p.account)
                .await
                .map_err(busy)?
                .is_some_and(|m| m.state == MemberState::Active);
            if !member {
                continue;
            }
            match h.expires_ms {
                Some(at) if at <= now => expired = true,
                Some(at) => {
                    readable = true;
                    latest = latest.map(|l| l.max(at));
                }
                None => {
                    readable = true;
                    latest = None;
                }
            }
        }
        if readable {
            Ok(latest)
        } else if expired {
            Err(fail_kind(StatusCode::GONE, ErrorKind::NotFound, "the file expired"))
        } else {
            Err(fail(StatusCode::NOT_FOUND, "no such file"))
        }
    }
}

/// Gets URLs to upload or download a file's objects.
///
/// `POST /v1/files/batch`: devices ask for presigned URLs and move the bytes themselves (design §9). An upload needs
/// write access to the space; objects already stored get no URL (chunks are content-addressed, so a retry or a
/// resumed upload sends only what is missing). It schedules the file for collection, so bytes nobody commits don't
/// stay. A download needs membership of any space that holds the file. Read-only credentials may download, support
/// access may do both. 503 (`kind: retry`) when the space takes no writes now.
#[utoipa::path(
    post,
    path = "/v1/files/batch",
    operation_id = "fileUrls",
    tag = "files",
    request_body = BatchIn,
    responses(
        (status = 200, description = "A URL per object", body = FileUrls),
        (status = 403, description = "No write access to the space, or a read-only credential uploading", body = crate::openapi::Error),
        (status = 404, description = "No such file (download)", body = crate::openapi::Error),
        (status = 410, description = "The file's retention ended (`kind: not_found`, download)", body = crate::openapi::Error),
        (
            status = 413, description = "An object, or the file, is larger than the field allows (JSON), or the body is over the server's limit (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
        (
            status = 415, description = "The file's media type isn't one the field takes (JSON), or the body isn't `application/json` (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
        (status = 507, description = "A files quota (`kind: quota`) is used up", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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
    // Downloads only read: a read-only credential may make them. Support access works on the account's files.
    let allow = Allow { read_only: true, support: true };
    let p = match principal_for(&*f.auth, &*f.store, &*f.clock, &f.limiter, headers, allow).await {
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
    if upload && p.read_only {
        return fail(StatusCode::FORBIDDEN, "this credential is read-only");
    }
    let mut policy = FieldPolicy::default();
    // A download's file expiry (retention), for the device to drop its copies then.
    let mut expires = None;
    if upload {
        let space = match f.can_add(&p, &body.space).await {
            Ok(s) => s,
            Err(r) => return r,
        };
        policy = match f.upload_policy(body.field.as_deref(), body.media_type.as_deref()) {
            Ok(p) => for_copy(p, body.share.is_some()),
            Err(r) => return r,
        };
        if let Some(t) = body.media_type.as_deref()
            && !policy.takes_type(t)
        {
            return refused(&FileRefusal::Type { media_type: t.to_owned(), allowed: policy.types.join(", ") });
        }
        // Refused before any bytes move; the commit checks again.
        let bytes = body.objects.iter().fold(0u64, |n, o| n.saturating_add(o.size));
        let sealed = body.objects.iter().filter(|o| matches!(o.kind.as_str(), "c" | "m"));
        let sealed = sealed.fold(0u64, |n, o| n.saturating_add(o.size));
        if policy.max_bytes.is_some_and(|max| sealed > stored_bound(max)) {
            return too_large("the file is larger than the field allows");
        }
        if let Err(r) = f.within_quota(&p, space, blob, bytes).await {
            return r;
        }
        // Objects stored now and never committed go after the expiry; a commit in time keeps them.
        let due = (f.clock.now_ms() as i64).saturating_add(ms(f.policy.upload_expiry));
        if let Err(e) = f.store.blob_gc_schedule(p.tenant, *blob.as_bytes(), due).await {
            return unavailable(e);
        }
    } else {
        match f.can_read(&p, blob).await {
            Ok(e) => expires = e,
            Err(r) => return r,
        }
    }
    let ttl = f.policy.url_ttl;
    let mut out = Vec::with_capacity(body.objects.len());
    for o in &body.objects {
        let (key, mut max) = match key_of(&p, blob, o) {
            Ok(k) => k,
            Err(r) => return r,
        };
        let action = if upload {
            if o.kind == "d" {
                max = max.min(policy.max_bytes.unwrap_or(u64::MAX));
            }
            if o.size > max {
                return too_large("object too large");
            }
            let content_type = object_type(o, body.media_type.as_deref(), !policy.types.is_empty());
            let limits = PutLimits { max_bytes: o.size, content_type, form: body.forms };
            match f.blobs.head(&key).await {
                Ok(Some(_)) => None,
                Ok(None) => f.blobs.presign_put(&key, limits, ttl).await.ok(),
                Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
            }
        } else {
            f.blobs.presign_get(&key, ttl).await.ok()
        };
        if action.is_none() && !upload {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "try again");
        }
        out.push(ObjectOut { key, action });
    }
    let mut answer = serde_json::json!({ "objects": out });
    if let Some(at) = expires {
        answer["expires_at_ms"] = at.into();
    }
    Json(answer).into_response()
}

/// The URLs of a file's objects.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `batch_inner` writes it with `json!`
struct FileUrls {
    /// In the order asked.
    objects: Vec<ObjectOut>,
    /// Downloads: when the file stops being readable by its field's retention (Unix milliseconds), the latest
    /// among the holds the caller reads it through; absent when one of them keeps it. Devices drop copies then.
    expires_at_ms: Option<u64>,
}

/// The device's request as an event's actor.
const fn actor(p: &Principal) -> Actor {
    Actor { source: "device", account: Some(p.account), device: p.device, cause: None }
}

/// Commits an uploaded file to a space.
///
/// `POST /v1/files/commit`: checks the quotas and that every object is stored, then records that the space holds
/// the file (`file.added`). The account that commits it pays for it. Support access may commit. With `share`, the
/// file is a share link's copy (#173): the space holds it for that link alone until the link lapses, and only the
/// link serves it (no event); only the space's admins commit one.
#[utoipa::path(
    post,
    path = "/v1/files/commit",
    operation_id = "commitFile",
    tag = "files",
    request_body = CommitIn,
    responses(
        (status = 204, description = "Committed"),
        (status = 400, description = "A share link's copy that isn't one direct object", body = crate::openapi::Error),
        (status = 403, description = "No write access to the space; for a share link's copy, not an admin of the space, or (`kind: quota`) the link holds 100 files", body = crate::openapi::Error),
        (status = 404, description = "No such share link in the space (`share`)", body = crate::openapi::Error),
        (status = 409, description = "An object isn't uploaded yet, or a share link's copy has an id held already", body = crate::openapi::Error),
        (
            status = 413, description = "The file is larger than the field allows (JSON), or the body is over the server's limit (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
        (
            status = 415, description = "The file's media type isn't one the field takes (JSON), or the body isn't `application/json` (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
        (status = 507, description = "A files quota (`kind: quota`) is used up", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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
    let allow = Allow { read_only: false, support: true };
    let p = match principal_for(&*f.auth, &*f.store, &*f.clock, &f.limiter, headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let space = match f.can_add(&p, &body.space).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(blob) = unhex::<16>(&body.blob).map(BlobId::from_bytes) else {
        return fail(StatusCode::BAD_REQUEST, "bad blob");
    };
    if body.objects.is_empty() || body.objects.len() > MAX_OBJECTS {
        return fail(StatusCode::BAD_REQUEST, "1 to 1000 objects per request");
    }
    let link = match body.share.as_deref().map(|l| copy_for(f, &p, space, l, *blob.as_bytes(), &body.objects)) {
        Some(check) => match check.await {
            Ok(l) => Some(l),
            Err(r) => return r,
        },
        None => None,
    };
    let policy = match f.upload_policy(body.field.as_deref(), body.media_type.as_deref()) {
        Ok(p) => for_copy(p, link.is_some()),
        Err(r) => return r,
    };
    // A declared type must be one the field takes; none declared stores a direct file as bytes (`object_type`).
    let undeclared = FieldPolicy { types: Vec::new(), ..policy.clone() };
    let check = match body.media_type.as_deref() {
        Some(t) => policy.check(body.size, t),
        None => undeclared.check(body.size, ""),
    };
    if let Err(r) = check {
        return refused(&r);
    }
    if let Err(r) = f.within_quota(&p, space, blob, body.size).await {
        return r;
    }
    let (mut direct, mut sealed) = (0u64, 0u64);
    for o in &body.objects {
        let key = match key_of(&p, blob, o) {
            Ok((k, _)) => k,
            Err(r) => return r,
        };
        match f.blobs.head(&key).await {
            Ok(Some(n)) if o.kind == "d" => direct = direct.saturating_add(n),
            Ok(Some(n)) if o.kind != "v" => sealed = sealed.saturating_add(n),
            Ok(Some(_)) => {}
            Ok(None) => return fail(StatusCode::CONFLICT, "an object isn't uploaded yet"),
            Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
        }
    }
    // What the store holds, whatever the device declared: the limit for stores that can't hold an upload to it.
    if policy.max_bytes.is_some_and(|max| direct > max || sealed > stored_bound(max)) {
        if f.fits_no_field(direct, sealed) {
            f.drop_unfit(&p, blob).await;
        }
        return too_large("the stored file is larger than the field allows");
    }
    let id = *blob.as_bytes();
    let now = f.clock.now_ms() as i64;
    let expires = policy.retain_ms.map(|r| now.saturating_add(i64::try_from(r).unwrap_or(i64::MAX)));
    if let Some(link) = link {
        return match f.store.share_file_attach(p.tenant, space, link, id, body.size, p.account, now, expires).await {
            Ok(ShareFileAttach::Attached) => StatusCode::NO_CONTENT.into_response(),
            Ok(ShareFileAttach::NoLink) => fail(StatusCode::NOT_FOUND, "no such share link in this space"),
            Ok(_) => fail(StatusCode::CONFLICT, "that file id is held already"),
            Err(e) => unavailable(e),
        };
    }
    // A share link's copy is the link's alone: never committed to a space as its own file.
    match f.store.blob_holders(p.tenant, id).await {
        Ok(h) if h.iter().any(|h| h.share_link.is_some()) => {
            return fail(StatusCode::CONFLICT, "that file id is held already");
        }
        Ok(_) => {}
        Err(e) => return unavailable(e),
    }
    let events = match f.file_events(FileEvent::Added, p.tenant, space, actor(&p), &id, body.size).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    match f.store.blob_attach(p.tenant, space, id, body.size, p.account, now, expires, events).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => unavailable(e),
    }
}

/// Checks a commit of a share link's file copy (#173) before anything else: `link` is an id, the copy one direct
/// object, the caller an admin of the space (who handle its links), and the link holds fewer than
/// [`MAX_SHARE_FILES`] copies. The link's id. Copies raise no file events: they aren't the app's files.
async fn copy_for<S: SyncStore, A: Authenticator, BS: BlobStore>(
    f: &Files<S, A, BS>,
    p: &Principal,
    space: SpaceId,
    link: &str,
    blob: [u8; 16],
    objects: &[ObjectIn],
) -> Result<[u8; 16], Response> {
    let link = unhex::<16>(link).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "share must be 16 bytes of hex"))?;
    if !matches!(objects, [o] if o.kind == "d") {
        return Err(fail(StatusCode::BAD_REQUEST, "a share link's file copy is one direct object"));
    }
    match f.store.membership(p.tenant, space, p.account).await {
        Ok(Some(m)) if m.state == MemberState::Active && m.role == ROLE_ADMIN => {}
        Ok(_) => return Err(fail(StatusCode::FORBIDDEN, "only the space's admins add files to its share links")),
        Err(e) => return Err(unavailable(e)),
    }
    let held = f.store.share_files(p.tenant, link, f.clock.now_ms() as i64).await.map_err(unavailable)?;
    if held.len() >= MAX_SHARE_FILES && !held.iter().any(|(b, _)| *b == blob) {
        let why = format!("a share link holds at most {MAX_SHARE_FILES} files");
        return Err(fail_kind(StatusCode::FORBIDDEN, ErrorKind::Quota, &why));
    }
    Ok(link)
}

/// Releases a file from a space.
///
/// `POST /v1/files/release`: says a space no longer needs the file (`file.released`): it stops counting for quotas
/// at once, stays readable through the release grace period, and then goes (`file.removed`; the objects are
/// deleted when no space holds it). Committing it again before then takes it back. Idempotent: releasing a file the
/// space doesn't hold answers the same. Support access may release.
#[utoipa::path(
    post,
    path = "/v1/files/release",
    operation_id = "releaseFile",
    tag = "files",
    request_body = ReleaseIn,
    responses(
        (status = 204, description = "Released (or not held)"),
        (status = 403, description = "No write access to the space", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn release<S: SyncStore, A: Authenticator, BS: BlobStore>(
    State(f): State<Arc<Files<S, A, BS>>>,
    headers: HeaderMap,
    Json(body): Json<ReleaseIn>,
) -> Response {
    let r = release_inner(&f, &headers, body).await;
    metrics().file_request("release", r.status().is_success());
    r
}

/// Idempotent: releasing a file the space doesn't hold (or already released) answers the same.
async fn release_inner<S: SyncStore, A: Authenticator, BS: BlobStore>(
    f: &Files<S, A, BS>,
    headers: &HeaderMap,
    body: ReleaseIn,
) -> Response {
    let allow = Allow { read_only: false, support: true };
    let p = match principal_for(&*f.auth, &*f.store, &*f.clock, &f.limiter, headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let space = match f.can_write(&p, &body.space).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(id) = unhex::<16>(&body.blob) else {
        return fail(StatusCode::BAD_REQUEST, "bad blob");
    };
    let held = match f.store.blob_holders(p.tenant, id).await {
        // A share link's copy goes with its link, never by a release.
        Ok(h) => h.into_iter().find(|h| h.space == space && h.released_ms.is_none() && h.share_link.is_none()),
        Err(e) => return unavailable(e),
    };
    let Some(held) = held else { return StatusCode::NO_CONTENT.into_response() };
    let events = match f.file_events(FileEvent::Released, p.tenant, space, actor(&p), &id, held.size).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let now = f.clock.now_ms() as i64;
    let due = now.saturating_add(ms(f.policy.release_grace));
    match f.store.blob_release(p.tenant, space, id, now, due, events).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => unavailable(e),
    }
}

/// Reads the file bytes the account (and a space) hold, and their quotas.
///
/// `GET /v1/files/usage`: how many file bytes the account holds and its quota (its own, set by the app's backend, or
/// the server's default), and with `space` the same for that space (the caller must be an active member). Released
/// files don't count. Read-only credentials and support access may read.
#[utoipa::path(
    get,
    path = "/v1/files/usage",
    operation_id = "fileUsage",
    tag = "files",
    params(UsageIn),
    responses(
        (status = 200, description = "The bytes and quotas", body = FileUsage),
        (status = 404, description = "No such space, or the caller isn't an active member", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn usage<S: SyncStore, A: Authenticator, BS: BlobStore>(
    State(f): State<Arc<Files<S, A, BS>>>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<UsageIn>,
) -> Response {
    let allow = Allow { read_only: true, support: true };
    let p = match principal_for(&*f.auth, &*f.store, &*f.clock, &f.limiter, &headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let quota = match f.account_quota(&p).await {
        Ok(q) => q,
        Err(r) => return r,
    };
    let bytes = match f.store.account_blob_bytes(p.tenant, p.account).await {
        Ok(b) => b,
        Err(e) => return unavailable(e),
    };
    let mut out = serde_json::json!({ "account": { "bytes": bytes, "quota": quota } });
    if let Some(space) = q.space {
        let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space") };
        match f.store.membership(p.tenant, space, p.account).await {
            Ok(Some(m)) if m.state == MemberState::Active => {}
            Ok(_) => return fail(StatusCode::NOT_FOUND, "no such space"),
            Err(e) => return unavailable(e),
        }
        match f.store.space_blob_bytes(p.tenant, space).await {
            Ok(b) => {
                out["space"] = serde_json::json!({ "bytes": b, "quota": f.limiter.limits().max_space_file_bytes });
            }
            Err(e) => return unavailable(e),
        }
    }
    Json(out).into_response()
}

/// File bytes held, and their quotas.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `usage` writes it with `json!`
struct FileUsage {
    /// The account's.
    account: FileBytes,
    /// The space's, when the query names one.
    space: Option<FileBytes>,
}

/// File bytes held somewhere, and the quota there.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `usage` writes it with `json!`
struct FileBytes {
    /// Bytes held (released files don't count).
    bytes: u64,
    /// The quota in bytes; `null` for none.
    quota: Option<u64>,
}

impl<S: SyncStore, A: Authenticator, BS: BlobStore> Files<S, A, BS> {
    /// One garbage-collection round: leases up to [`FilePolicy::gc_batch`] files that are due, forgets holds
    /// released longer than the grace period ago (`file.removed`), and deletes the objects of files no space
    /// holds any more. A file that fails stays leased and is retried after [`FilePolicy::gc_lease`]; deleting
    /// objects is idempotent, so two nodes doing the same file do no harm.
    pub async fn collect_garbage(&self) -> Result<GcReport, StoreError> {
        let now = self.clock.now_ms() as i64;
        let due = self.store.blob_gc_lease(now, ms(self.policy.gc_lease), self.policy.gc_batch).await?;
        let mut report = GcReport { looked: due.len() as u64, ..GcReport::default() };
        for d in due {
            match self.collect_one(d, now).await {
                Ok((purged, deleted)) => {
                    report.purged += purged;
                    report.deleted += u64::from(deleted);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a file wasn't collected; it is retried later");
                    report.failed += 1;
                }
            }
        }
        metrics().file_gc("purged", report.purged);
        metrics().file_gc("deleted", report.deleted);
        metrics().file_gc("failed", report.failed);
        Ok(report)
    }

    /// Collects one leased file: how many holds it forgot, and whether the objects went.
    async fn collect_one(&self, d: BlobGcDue, now: i64) -> Result<(u64, bool), String> {
        let grace = ms(self.policy.release_grace);
        let cutoff = now.saturating_sub(grace);
        let holders = self.store.blob_holders(d.tenant, d.blob).await.map_err(|e| e.to_string())?;
        let (mut purged, mut left, mut next) = (0u64, 0usize, None::<i64>);
        for h in holders {
            // A hold whose retention ended goes, released or not. A share link's copy raised no event when it
            // came, so it raises none when it goes.
            if h.expires_ms.is_some_and(|at| at <= now) {
                let events = if h.share_link.is_some() {
                    Vec::new()
                } else {
                    self.file_events(FileEvent::Removed, d.tenant, h.space, Actor::system(), &d.blob, h.size)
                        .await
                        .map_err(|_| "events unavailable".to_owned())?
                };
                if self.store.blob_expire(d.tenant, h.space, d.blob, now, events).await.map_err(|e| e.to_string())? {
                    purged += 1;
                } else {
                    left += 1;
                }
                continue;
            }
            if let Some(at) = h.expires_ms {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
            match h.released_ms {
                Some(at) if at <= cutoff => {
                    let events = self
                        .file_events(FileEvent::Removed, d.tenant, h.space, Actor::system(), &d.blob, h.size)
                        .await
                        .map_err(|_| "events unavailable".to_owned())?;
                    if self
                        .store
                        .blob_purge(d.tenant, h.space, d.blob, cutoff, events)
                        .await
                        .map_err(|e| e.to_string())?
                    {
                        purged += 1;
                    } else {
                        left += 1;
                    }
                }
                Some(at) => {
                    left += 1;
                    let due = at.saturating_add(grace);
                    next = Some(next.map_or(due, |n| n.min(due)));
                }
                None => left += 1,
            }
        }
        if left == 0 {
            let prefix = blob_prefix(d.tenant, BlobId::from_bytes(d.blob));
            self.blobs.delete_prefix(&prefix).await.map_err(|e| e.to_string())?;
        }
        match next {
            // Some holds are still within their grace period or retention: look again when the first one ends.
            Some(due) if left > 0 => self.store.blob_gc_schedule(d.tenant, d.blob, due).await,
            _ => self.store.blob_gc_done(d.tenant, d.blob, d.leased_until_ms).await,
        }
        .map_err(|e| e.to_string())?;
        Ok((purged, left == 0))
    }

    /// Runs garbage collection every `every` (spread by up to a tenth, so nodes don't line up) until the
    /// returned future is dropped. A full round goes on at once with the next batch.
    pub async fn run_gc(self: Arc<Self>, every: Duration) {
        loop {
            let spread = every.as_millis() as u64 / 10;
            let jitter = if spread == 0 { 0 } else { u64::from(rand_u32()) % spread };
            tokio::time::sleep(every + Duration::from_millis(jitter)).await;
            loop {
                match self.collect_garbage().await {
                    Ok(r) if r.looked >= u64::from(self.policy.gc_batch) => {}
                    Ok(_) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "file garbage collection");
                        break;
                    }
                }
            }
        }
    }
}

fn rand_u32() -> u32 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(std::time::Instant::now()) as u32
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(batch, commit, release, usage))]
pub(crate) struct Doc;
