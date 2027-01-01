//! The admin API (`/v1/admin`, bearer token): create, list, export and delete spaces, set and list members, write as
//! the server, read records (`crate::admin_records`), append to and read series, publish windows, empty Trash, and
//! read the audit log. Accounts are named by the issuer's subject, so an admin doesn't need to know derived account
//! ids.
//!
//! Every change made here, and every export, is recorded in the audit log (`GET /v1/admin/audit`) with the HTTP
//! request's id.

use std::collections::HashMap;
use std::sync::Arc;

use std::future::Future;
use std::pin::Pin;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde::{Deserialize, Serialize};
use teisync_auth::{Authenticator, account_id};
use teisync_blobs::{BlobId, blob_prefix};
use teisync_blobstore::{BlobStore, ObjectStream};
use teisync_bus::Bus;
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, Hlc, Points, RecordId, SeriesKey, SpaceId, SpaceStatus, TenantId,
};
use teisync_gateway::{Gateway, RequestId, answer, reads_full};
use teisync_schema::CollectionKind;
use teisync_server_core::events::status_name;
use teisync_server_core::{Actor, CoreError, PAGE_ROOM, ReadBy, ReadRoom, SeriesRange, account_key, ops_from_json};
use teisync_storage::{
    AuditEntry, Member, MemberState, NewSpace, ParentUpdate, RecordKey, SpaceInfo, SpaceMode, SpaceUpdate, StoreError,
    SyncStore,
};

pub(crate) struct Admin<S, A, B> {
    pub store: Arc<S>,
    /// Writes as the server and publishes to connected devices.
    pub gw: Arc<Gateway<S, A, B>>,
    /// The token for every tenant (`None`: only tenants' own tokens work).
    pub token: Option<String>,
    /// Tokens that act for one tenant only (`[[admin.tenant]]`).
    pub tenant_tokens: Vec<(TenantId, String)>,
    /// Each tenant's residency label (`[[tenants]] residency`), and the region this server runs in (`region`).
    pub residency: Residency,
    /// Each tenant's issuers, to turn subjects into accounts.
    pub issuers: HashMap<TenantId, Vec<Issuer>>,
    /// File bytes, deleted with their space (`None`: no files API).
    pub objects: Option<Arc<dyn Objects>>,
}

/// Where the tenants' data is meant to live: labels the operator sets. They don't move data (see
/// `docs/operations.md`, "Data residency").
#[derive(Clone, Debug, Default)]
pub(crate) struct Residency {
    /// The region this server runs in, when the operator named one.
    pub region: Option<String>,
    /// Each labelled tenant's residency.
    pub tenants: HashMap<TenantId, String>,
}

/// A trusted issuer, as the admin API names accounts by it.
#[derive(Clone, Debug)]
pub(crate) struct Issuer {
    /// `iss`.
    pub name: String,
    /// Its subjects are account ids (`subject_is_account`), not derived from the issuer and subject.
    pub subject_is_account: bool,
}

/// Object storage as the admin API needs it: deleting a file's objects, and reading them for an export.
pub(crate) trait Objects: Send + Sync {
    fn delete_prefix<'a>(&'a self, prefix: &'a str) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;
    /// Stores `bytes` at `key` (the deletion ledger's objects).
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>)
    -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
    /// The keys under `prefix`, sorted.
    fn list<'a>(&'a self, prefix: &'a str) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
    /// The object's bytes, a piece at a time (`None`: not stored).
    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ObjectStream>, String>> + Send + 'a>>;
}

impl<T: BlobStore> Objects for T {
    fn delete_prefix<'a>(&'a self, prefix: &'a str) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move { BlobStore::delete_prefix(self, prefix).await.map_err(|e| e.to_string()) })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { BlobStore::put(self, key, bytes).await.map_err(|e| e.to_string()) })
    }

    fn list<'a>(&'a self, prefix: &'a str) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move { BlobStore::list(self, prefix).await.map_err(|e| e.to_string()) })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ObjectStream>, String>> + Send + 'a>> {
        Box::pin(async move { BlobStore::get(self, key).await.map_err(|e| e.to_string()) })
    }
}

/// The most entries a list page holds, and its default size.
const MAX_PAGE: u32 = 1000;
const DEFAULT_PAGE: u32 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQuery {
    tenant: Option<String>,
    after: Option<String>,
    limit: Option<u32>,
}

impl PageQuery {
    fn limit(&self) -> u32 {
        self.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE)
    }

    fn tenant(&self) -> Result<TenantId, Response> {
        parse("tenant", self.tenant.as_deref().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "tenant is required"))?)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantQuery {
    tenant: String,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ExportQuery {
    /// The tenant (UUID).
    tenant: String,
    /// `jsonl` (the default): the lossless backup of [`crate::export`]; `zip`: the person's readable copy, the
    /// export format of design §8b ([`crate::export_zip`]).
    format: Option<String>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct EraseQuery {
    /// The tenant; without it, every tenant that trusts `issuer` (a tenant's admin token: its own).
    tenant: Option<String>,
    /// The issuer the subject is from; needed without `tenant`, or when the tenant trusts several.
    issuer: Option<String>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct SeriesQuery {
    /// The tenant (UUID).
    tenant: String,
    /// The lowest key (column 0) wanted.
    from: Option<i64>,
    /// The first key not wanted.
    to: Option<i64>,
    /// The most points to return ([`DEFAULT_POINTS`] by default, at most [`MAX_POINTS`]).
    limit: Option<u32>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SeriesAppend)]
pub(crate) struct SeriesIn {
    /// The tenant (UUID).
    tenant: String,
    /// Integers per point (1 to 64).
    columns: usize,
    /// The points, row after row; column 0 is the key and must not go down.
    values: Vec<i64>,
}

/// The most points a series read returns, and its default.
const MAX_POINTS: u32 = 100_000;
const DEFAULT_POINTS: u32 = 10_000;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TrashPurge)]
pub(crate) struct PurgeIn {
    /// The tenant (UUID).
    tenant: String,
    /// Tombstones whose deleting change is older than this many days go.
    older_than_days: u32,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AccountQuotaSet)]
pub(crate) struct QuotaIn {
    /// The tenant (UUID).
    tenant: String,
    /// The account's file quota in bytes; `null` falls back to `[limits] max_account_file_bytes`.
    file_bytes: Option<u64>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = MemberSet)]
pub(crate) struct MemberIn {
    /// The subject (`sub`) the account signs in with.
    subject: String,
    /// The issuer that subject is from; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
    /// 1 admin, 2 writer, 3 reader.
    role: u16,
    /// The same as `"state": "removed"` (kept for callers from before `state`).
    #[serde(default)]
    removed: bool,
    /// `active` (the default), `removed`, `requested` or `banned`.
    #[serde(default)]
    state: Option<String>,
    /// When the membership ends (Unix milliseconds); `null` takes an end off, and leaving it out keeps what there
    /// is. Readable and server spaces only.
    #[serde(default, deserialize_with = "present")]
    #[allow(clippy::option_option)] // left out, null, or a time
    expires_ms: Option<Option<i64>>,
}

/// A field that may be `null`: `Some(None)` then, and `None` only when it is left out.
#[allow(clippy::option_option)] // left out, null, or a time
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::deserialize(d).map(Some)
}

/// A new space.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NewSpace)]
pub(crate) struct SpaceIn {
    /// The tenant (UUID).
    tenant: String,
    /// The space's id (UUID); a new one without it.
    id: Option<String>,
    /// The space's kind, from the app's schema.
    kind: String,
    /// `private`, `readable` or `server`.
    mode: String,
    /// The parent space (UUID); readable and server spaces only.
    parent: Option<String>,
    #[serde(default)]
    members: Vec<MemberIn>,
    /// The account id the space counts toward for account limits; without one, its parent's (if any).
    #[serde(default)]
    account: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = MembersSet)]
pub(crate) struct MembersIn {
    /// The tenant (UUID).
    tenant: String,
    /// The members to add, change or remove, by subject.
    members: Vec<MemberIn>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ServerChanges)]
pub(crate) struct ChangesIn {
    /// The tenant (UUID).
    tenant: String,
    /// Ops in the JSON form of `teisync_server_core::ops_from_json`, applied in order as one change.
    #[schema(value_type = Vec<ServerOp>)]
    ops: serde_json::Value,
}

/// One op as the server writes it, naming collections and fields by the schema. Values follow the field's type:
/// UUID text for ids and references, arrays of numbers for bytes, arrays for lists and sets.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `ops_from_json` reads it
struct ServerOp {
    /// `create`, `set`, `add` (a counter), `set_add`, `reset` (a resettable `max` or `min`), `map_add` (a key of a
    /// `map<counter>`), `map_set_add` (an element to a key of a `map<set>`), `delete`, `restore` or `redirect` (marks
    /// the record a duplicate of `to`, a smaller id in the same collection: reads answer with `to`).
    op: String,
    /// The collection's name.
    collection: String,
    /// The record's id (UUID).
    id: String,
    /// With `create`: the record's first fields, by name.
    #[schema(value_type = Option<Object>)]
    fields: Option<serde_json::Value>,
    /// With `set`, `add`, `set_add`, `reset`, `map_add` and `map_set_add`: the field's name.
    field: Option<String>,
    /// With `map_add` and `map_set_add`: the map's key.
    key: Option<String>,
    /// With `set` and `reset`: the new value; with `set_add` and `map_set_add`: the element to add.
    value: Option<serde_json::Value>,
    /// With `add` and `map_add`: how much to add to the counter (or the key's).
    delta: Option<i64>,
    /// With `reset`: the generation to write at; left out, one past the field's, which starts it over. A `set` of a
    /// resettable field writes at the field's generation.
    generation: Option<u64>,
    /// With `redirect`: the id of the record that stands for this one (UUID, smaller than `id`).
    to: Option<String>,
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    create_space,
    list_spaces,
    delete_space,
    set_status,
    set_parent,
    set_members,
    list_members,
    write_changes,
    export_space,
    notify_space,
    read_series,
    append_series,
    put_window,
    purge_trash,
    erase_account,
    remove_device,
    remove_devices,
    end_sessions,
    set_quota,
    get_quota,
    list_tenants,
    audit_log,
))]
pub(crate) struct Doc;

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces", post(create_space::<S, A, B>).get(list_spaces::<S, A, B>))
        .route("/v1/admin/spaces/{space}", delete(delete_space::<S, A, B>))
        .route("/v1/admin/spaces/{space}/status", put(set_status::<S, A, B>))
        .route("/v1/admin/spaces/{space}/parent", put(set_parent::<S, A, B>))
        .route("/v1/admin/spaces/{space}/members", put(set_members::<S, A, B>).get(list_members::<S, A, B>))
        .route("/v1/admin/spaces/{space}/changes", post(write_changes::<S, A, B>))
        .route("/v1/admin/spaces/{space}/export", get(export_space::<S, A, B>))
        .route("/v1/admin/spaces/{space}/notify", post(notify_space::<S, A, B>))
        .route(
            "/v1/admin/spaces/{space}/series/{collection}/{parent}",
            get(read_series::<S, A, B>).post(append_series::<S, A, B>),
        )
        .route("/v1/admin/windows/{stream}", put(put_window::<S, A, B>))
        .route("/v1/admin/trash/purge", post(purge_trash::<S, A, B>))
        .route("/v1/admin/accounts/{account}", delete(erase_account::<S, A, B>))
        .route("/v1/admin/accounts/{account}/devices/{device}", delete(remove_device::<S, A, B>))
        .route("/v1/admin/accounts/{account}/sessions", delete(end_sessions::<S, A, B>))
        .route("/v1/admin/devices/remove", post(remove_devices::<S, A, B>))
        .route("/v1/admin/accounts/{account}/quota", put(set_quota::<S, A, B>).get(get_quota::<S, A, B>))
        .route("/v1/admin/audit", get(audit_log::<S, A, B>))
        .route("/v1/admin/tenants", get(list_tenants::<S, A, B>))
        .with_state(admin.clone())
        .merge(crate::admin_events::routes(admin.clone()))
        .merge(crate::admin_inspect::routes(admin.clone()))
        .merge(crate::admin_intents::routes(admin.clone()))
        .merge(crate::admin_limits::routes(admin.clone()))
        .merge(crate::admin_feed::routes(admin.clone()))
        .merge(crate::admin_shares::routes(admin.clone()))
        .merge(crate::admin_subjects::routes(admin.clone()))
        .merge(crate::admin_records::routes(admin.clone()))
        .merge(crate::api_keys::routes(admin.clone()))
        .merge(crate::support::routes(admin))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WindowPut)]
pub(crate) struct WindowIn {
    /// The tenant (UUID).
    tenant: String,
    /// The space the window lists records of (UUID).
    space: String,
    /// One account's list, by the subject it signs in with.
    #[serde(default)]
    subject: Option<String>,
    /// The issuer that subject is from; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
    /// Any other key the app subscribes with (a post id for its comments); neither means everyone.
    #[serde(default)]
    key: Option<String>,
    /// The records in order: `{"collection": "post", "id": "<uuid>"}`.
    ids: Vec<WindowIdIn>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WindowRecord)]
pub(crate) struct WindowIdIn {
    /// The record's collection, by name.
    collection: String,
    /// The record's id (UUID).
    id: String,
}

/// Publishes a window.
///
/// The app's backend publishes a window: a ranked feed, a post's comments, one account's list.
#[utoipa::path(
    put,
    path = "/v1/admin/windows/{stream}",
    operation_id = "putWindow",
    tag = "admin-data",
    params(
        ("stream" = String, Path, description = "The window's stream name, as the app subscribes to it"),
    ),
    request_body = WindowIn,
    responses(
        (status = 200, description = "Published", body = WindowPublished),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn put_window<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(stream): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<WindowIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant: TenantId = scope.tenant(&body.tenant)?;
    let space: SpaceId = parse("space", &body.space)?;
    let key = match (&body.subject, &body.key) {
        (Some(_), Some(_)) => return Err(fail(StatusCode::BAD_REQUEST, "give subject or key, not both")),
        (Some(sub), None) => account_key(a.account(tenant, body.issuer.as_deref(), sub)?),
        (None, Some(k)) => k.clone(),
        (None, None) => String::new(),
    };
    let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
    let ids = body
        .ids
        .iter()
        .map(|i| {
            let coll =
                schema.collection(&i.collection).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "unknown collection"))?;
            Ok(RecordKey { coll: coll.id, rec: parse("record", &i.id)? })
        })
        .collect::<Result<Vec<_>, Response>>()?;
    let version = a.gw.publish_window(tenant, &stream, &key, space, &ids).await.map_err(|e| core_fail(&e))?;
    let detail = serde_json::json!({ "space": space.to_string(), "records": ids.len(), "version": version });
    a.audit(rid, Some(tenant), "window.put", stream, detail).await;
    Ok((StatusCode::OK, Json(serde_json::json!({ "version": version }))).into_response())
}

/// A window published.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct WindowPublished {
    /// The window's new version: the time in Unix milliseconds, or one more than before if that is higher. It needs 64
    /// bits.
    version: u64,
}

/// Writes changes into a space as the server.
///
/// The app's backend writes into a readable or server space as the server device; connected devices get the
/// change live.
#[utoipa::path(
    post,
    path = "/v1/admin/spaces/{space}/changes",
    operation_id = "writeChanges",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
    ),
    request_body = ChangesIn,
    responses(
        (status = 201, description = "Written", body = ChangesWritten),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A limit is reached", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn write_changes<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<ChangesIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant: TenantId = scope.tenant(&body.tenant)?;
    let space: SpaceId = parse("space", &space)?;
    let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
    let ops = ops_from_json(schema, &body.ops).map_err(|(_, why)| fail(StatusCode::BAD_REQUEST, why))?;
    let pushed = a.gw.server.write_as_server(tenant, space, ops).await.map_err(|e| core_fail(&e))?;
    let seq = pushed.head.0;
    a.gw.publish(tenant, pushed).await;
    // Never the values: the log says that something was written, and where.
    a.audit(rid, Some(tenant), "changes.write", space, serde_json::json!({ "seq": seq })).await;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "seq": seq }))).into_response())
}

/// Changes written as the server.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct ChangesWritten {
    /// The space's log position after them.
    seq: u64,
}

/// Whether the bearer token `given` is `token`, compared in constant time (but for the length). An empty token is
/// never one.
fn same(given: &str, token: &str) -> bool {
    !token.is_empty()
        && given.len() == token.len()
        && given.bytes().zip(token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

pub(crate) fn fail(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Parses an id given as text (UUID form).
pub(crate) fn parse<T: std::str::FromStr>(what: &str, text: &str) -> Result<T, Response> {
    text.parse().map_err(|_| fail(StatusCode::BAD_REQUEST, format!("{what} is not a valid id")))
}

/// A core refusal: a full event feed or a field key that isn't available (`retry`) is 503 with `Retry-After`; storage
/// errors as [`store_fail`].
pub(crate) fn core_fail(e: &CoreError) -> Response {
    match e {
        CoreError::Store(e) => store_fail(e),
        e if e.kind() == teisync_foundation::ErrorKind::Retry => {
            let mut r = fail(StatusCode::SERVICE_UNAVAILABLE, e.to_string());
            r.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
            r
        }
        e => fail(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub(crate) fn store_fail(e: &StoreError) -> Response {
    let status = match e {
        StoreError::SpaceNotFound => StatusCode::NOT_FOUND,
        StoreError::SpaceExists | StoreError::LimitReached(_) => StatusCode::CONFLICT,
        StoreError::NotWritable(_) | StoreError::Invalid(_) | StoreError::TooLarge(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    fail(status, e.to_string())
}

impl<S: SyncStore, A, B> Admin<S, A, B> {
    /// Whether members of spaces of `kind` may hold `role`: 1-3, and the roles the kind declares in the schema
    /// (design §14.1 Rules).
    pub(crate) fn takes_role(&self, kind: &str, role: u16) -> bool {
        self.gw.server.schema().map_or((1..=3).contains(&role), |s| s.has_role(kind, role))
    }

    fn members(&self, tenant: TenantId, kind: &str, list: &[MemberIn]) -> Result<Vec<Member>, Response> {
        list.iter()
            .map(|m| {
                if !self.takes_role(kind, m.role) {
                    return Err(fail(
                        StatusCode::BAD_REQUEST,
                        "role must be 1 (admin), 2 (writer), 3 (reader) or one the space kind declares",
                    ));
                }
                let account = self.account(tenant, m.issuer.as_deref(), &m.subject)?;
                let state = match (m.removed, m.state.as_deref()) {
                    (true, None | Some("removed")) | (false, Some("removed")) => MemberState::Removed,
                    (false, None | Some("active")) => MemberState::Active,
                    (false, Some("requested")) => MemberState::Requested,
                    (false, Some("banned")) => MemberState::Banned,
                    _ => {
                        return Err(fail(
                            StatusCode::BAD_REQUEST,
                            "state must be active, removed, requested or banned",
                        ));
                    }
                };
                if m.expires_ms.flatten().is_some() && state != MemberState::Active {
                    return Err(fail(StatusCode::BAD_REQUEST, "only an active membership ends"));
                }
                Ok(Member { account, role: m.role, state })
            })
            .collect()
    }

    /// Records an admin action. A failure is logged, not returned: the action already happened.
    pub(crate) async fn audit(
        &self,
        rid: Option<Extension<RequestId>>,
        tenant: Option<TenantId>,
        action: &str,
        target: impl ToString,
        detail: serde_json::Value,
    ) {
        let entry = AuditEntry {
            at_ms: now_ms() as i64,
            tenant,
            action: action.to_owned(),
            target: target.to_string(),
            request_id: rid.map(|Extension(RequestId(id))| id),
            detail: detail.to_string(),
        };
        if let Err(e) = self.store.audit_append(entry).await {
            tracing::error!(action, error = %e, "the audit log missed an admin action");
        }
    }
}

/// What an admin token may act on: every tenant, or one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) enum Scope {
    /// The server's admin token.
    All,
    /// A tenant's own admin token (`[[admin.tenant]]`).
    Tenant(TenantId),
}

impl Scope {
    /// `tenant`, parsed, when this token may act on it; 403 when it is another tenant's.
    pub(crate) fn tenant(self, tenant: &str) -> Result<TenantId, Response> {
        self.check(parse("tenant", tenant)?)
    }

    /// `tenant` when this token may act on it; 403 when it is another tenant's.
    pub(crate) fn check(self, tenant: TenantId) -> Result<TenantId, Response> {
        match self {
            Self::Tenant(own) if own != tenant => {
                Err(fail(StatusCode::FORBIDDEN, "this admin token acts for another tenant"))
            }
            _ => Ok(tenant),
        }
    }

    /// The tenant a route that may leave it out acts on: the one given (checked), else this token's own (`None`
    /// for the server's token: every tenant).
    pub(crate) fn optional(self, tenant: Option<&str>) -> Result<Option<TenantId>, Response> {
        match (tenant, self) {
            (Some(t), _) => self.tenant(t).map(Some),
            (None, Self::Tenant(own)) => Ok(Some(own)),
            (None, Self::All) => Ok(None),
        }
    }

    /// The tenant this token is limited to (`None`: every tenant).
    pub(crate) const fn only(self) -> Option<TenantId> {
        match self {
            Self::All => None,
            Self::Tenant(t) => Some(t),
        }
    }
}

impl<S, A, B> Admin<S, A, B> {
    /// What the request's admin token may act on; 401 without one.
    pub(crate) fn guard(&self, headers: &HeaderMap) -> Result<Scope, Response> {
        let given = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        // Every token is compared (in constant time), so which one matched doesn't show in the timing.
        let mut scope = None;
        if self.token.as_deref().is_some_and(|t| same(given, t)) {
            scope = Some(Scope::All);
        }
        for (tenant, t) in &self.tenant_tokens {
            if same(given, t) && scope.is_none() {
                scope = Some(Scope::Tenant(*tenant));
            }
        }
        scope.ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "admin token required"))
    }

    /// Room for a page this request reads (design §8.4), from the backend's part of the node's; held until the answer is
    /// written.
    pub(crate) async fn read_room(&self) -> Result<ReadRoom, Response> {
        self.gw.server.reads().reserve(ReadBy::Backend, PAGE_ROOM).await.map_err(|full| reads_full(&full))
    }

    /// The issuer a subject is from: the one given (it must be the tenant's), else the tenant's only one.
    fn issuer(&self, tenant: TenantId, given: Option<&str>) -> Result<&Issuer, Response> {
        let list = self.issuers.get(&tenant).ok_or_else(|| fail(StatusCode::NOT_FOUND, "unknown tenant"))?;
        match (given, list.as_slice()) {
            (Some(g), _) => list
                .iter()
                .find(|i| i.name == g)
                .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the tenant doesn't trust that issuer")),
            (None, [only]) => Ok(only),
            (None, _) => Err(fail(StatusCode::BAD_REQUEST, "the tenant trusts several issuers; give issuer")),
        }
    }

    /// The account a subject signs in as, the way the authenticator names it.
    pub(crate) fn account(&self, tenant: TenantId, issuer: Option<&str>, subject: &str) -> Result<AccountId, Response> {
        let i = self.issuer(tenant, issuer)?;
        if i.subject_is_account {
            subject.parse().map_err(|_| fail(StatusCode::BAD_REQUEST, "the issuer's subjects are account ids"))
        } else {
            Ok(account_id(tenant, &i.name, subject))
        }
    }

    /// The ends `list` sets, by account: only for the entries that name `expires_ms`.
    fn expiries(&self, tenant: TenantId, list: &[MemberIn]) -> Result<Vec<(AccountId, Option<i64>)>, Response> {
        list.iter()
            .filter_map(|m| m.expires_ms.map(|at| (m, at)))
            .map(|(m, at)| Ok((self.account(tenant, m.issuer.as_deref(), &m.subject)?, at)))
            .collect()
    }
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    /// Deletes a space and everything in it, then its files; open connections leave it at once. Returns what went.
    pub(crate) async fn remove_space(
        &self,
        tenant: TenantId,
        info: &SpaceInfo,
        actor: Actor,
    ) -> Result<serde_json::Value, Response> {
        let space = info.id;
        // Read before the delete: afterwards nobody knows who was in it.
        let members = self.store.members(tenant, space).await.map_err(|e| store_fail(&e))?;
        let events = self.gw.server.events().space_deleted(tenant, info, actor, now_ms()).map_err(|e| core_fail(&e))?;
        // Before the delete, so that a failure leaves a space to delete again: once it is gone, nobody would ask for its
        // key. After everything else that can refuse, so a delete that is refused doesn't take the space's values.
        self.gw.server.shred_space_key(tenant, info).await.map_err(|e| core_fail(&e))?;
        let orphans = self.store.space_delete(tenant, space, events).await.map_err(|e| store_fail(&e))?;
        let gone: Vec<Member> = members.iter().map(|m| Member { state: MemberState::Removed, ..*m }).collect();
        self.gw.publish_members(tenant, space, &gone).await;
        // Again, for a push that made the space a new key after the first time.
        let key_left = self.gw.server.shred_gone_space(tenant, space).await.is_err();
        if key_left {
            tracing::error!(%tenant, %space, "a deleted space's field key is left: delete the space again");
        }
        // The rows are gone; files that fail to go now are only unreachable bytes, reported for a retry by hand.
        let (mut objects, mut failed) = (0u64, Vec::new());
        if let Some(store) = &self.objects {
            for blob in &orphans {
                let prefix = blob_prefix(tenant, BlobId::from_bytes(*blob));
                match store.delete_prefix(&prefix).await {
                    Ok(n) => objects += n,
                    Err(e) => {
                        // Garbage collection deletes it later.
                        tracing::warn!(prefix, error = %e, "a deleted space's file wasn't removed; collected later");
                        let _ = self.store.blob_gc_schedule(tenant, *blob, now_ms() as i64).await;
                        failed.push(prefix);
                    }
                }
            }
        }
        Ok(serde_json::json!({
            "members": members.len(), "files": orphans.len(), "objects": objects, "files_failed": failed,
            "key_left": key_left,
        }))
    }

    /// Writes membership changes to a space and tells open connections (removed members leave it at once).
    pub(crate) async fn write_members(
        &self,
        tenant: TenantId,
        space: SpaceId,
        members: &[Member],
        actor: Actor,
    ) -> Result<(), CoreError> {
        self.write_members_until(tenant, space, members, Vec::new(), actor).await
    }

    /// [`Admin::write_members`], and when some of the memberships end (`expiries`).
    pub(crate) async fn write_members_until(
        &self,
        tenant: TenantId,
        space: SpaceId,
        members: &[Member],
        expiries: Vec<(AccountId, Option<i64>)>,
        actor: Actor,
    ) -> Result<(), CoreError> {
        // Not a write to the space's data: an archived space's members can still be removed.
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode == SpaceMode::Private && expiries.iter().any(|(_, at)| at.is_some()) {
            return Err(CoreError::Refused(
                teisync_foundation::ErrorKind::Invalid,
                "a private space's members are in its signed log: they don't expire".into(),
            ));
        }
        let space_ref = teisync_server_core::events::SpaceRef::from(&info);
        let events = self.gw.server.events().members(tenant, &space_ref, actor, members, now_ms())?;
        let update = SpaceUpdate { members: members.to_vec(), expiries, events, ..SpaceUpdate::default() };
        self.store.update_space(tenant, space, update).await?;
        self.gw.publish_members(tenant, space, members).await;
        // A private space's members are in its signed log: removing or banning one here ends delivery at once, and
        // asks an admin's device to sign the removal that starts a new epoch without it (#188).
        if info.mode == SpaceMode::Private
            && members.iter().any(|m| matches!(m.state, MemberState::Removed | MemberState::Banned))
            && let Some(posted) = self.gw.server.request_removal(tenant, space).await?
        {
            self.gw.publish_keys(tenant, posted).await;
        }
        Ok(())
    }

    /// Gives `space` the parent `parent` (`None`: none) and tells open connections. Returns the parent it had before, or
    /// `None` when that is the same.
    async fn move_space(
        &self,
        tenant: TenantId,
        space: SpaceId,
        parent: Option<SpaceId>,
    ) -> Result<Option<Option<SpaceId>>, Response> {
        let info = self
            .store
            .space(tenant, space)
            .await
            .and_then(|i| i.ok_or(StoreError::SpaceNotFound))
            .map_err(|e| store_fail(&e))?;
        if info.mode == SpaceMode::Private {
            return Err(fail(StatusCode::BAD_REQUEST, PRIVATE_PARENT));
        }
        // Its members come from the feed alone: a parent would bring others.
        if self.external(&info.kind) {
            return Err(fail(StatusCode::CONFLICT, "this space's members come from the external feed"));
        }
        if info.parent == parent {
            return Ok(None);
        }
        let events = self
            .gw
            .server
            .events()
            .space_parent(tenant, &info, parent, Actor::admin(), now_ms())
            .map_err(|e| core_fail(&e))?;
        let update = SpaceUpdate {
            parent: parent.map_or(ParentUpdate::Detach, ParentUpdate::Attach),
            events,
            ..SpaceUpdate::default()
        };
        // The parent it replaced, not the one read above: another call may have moved the space in between.
        let before = self.store.update_space(tenant, space, update).await.map_err(|e| store_fail(&e))?.parent;
        self.gw.publish_parent(tenant, space, before).await;
        Ok(Some(before))
    }

    /// Erases one tenant's account (see [`erase_account`]). `None` when there was nothing to erase.
    pub(crate) async fn erase(
        &self,
        tenant: TenantId,
        account: AccountId,
        subject: &str,
    ) -> Result<Option<serde_json::Value>, Response> {
        // First, for the same reason: a repeat after a failure must still find the account. It is audited at once: it
        // can't be undone, whatever comes after.
        if self.gw.server.shred_account(tenant, account).await.map_err(|e| core_fail(&e))? {
            let detail = serde_json::json!({ "cause": "account.erase" });
            self.audit(None, Some(tenant), "subject.shred", account, detail).await;
        }
        let (mut deleted, mut left, mut keys_left) = (0u64, 0u64, Vec::new());
        // Asked or banned: never its space to delete, only its row to end.
        for state in [MemberState::Requested, MemberState::Banned] {
            let spaces = self.store.account_spaces_in(tenant, account, state).await.map_err(|e| store_fail(&e))?;
            for (space, member) in spaces {
                let gone = Member { state: MemberState::Removed, ..member };
                self.write_members(tenant, space, &[gone], Actor::erasing(account)).await.map_err(|e| core_fail(&e))?;
                left += 1;
            }
        }
        for state in [MemberState::Active, MemberState::Invited] {
            let spaces = self.store.account_spaces_in(tenant, account, state).await.map_err(|e| store_fail(&e))?;
            for (space, member) in spaces {
                let Some(info) = self.store.space(tenant, space).await.map_err(|e| store_fail(&e))? else { continue };
                // An organisation's space (its members come from outside) is never the account's to take with it.
                if self.external(&info.kind) || self.shared_with_others(tenant, &info, account).await? {
                    let gone = Member { state: MemberState::Removed, ..member };
                    self.write_members(tenant, space, &[gone], Actor::erasing(account))
                        .await
                        .map_err(|e| core_fail(&e))?;
                    left += 1;
                } else {
                    // Its children are shared through it only with this account: those nobody else is in go too.
                    for child in self.store.space_children(tenant, space).await.map_err(|e| store_fail(&e))? {
                        if !self.has_others(tenant, child, account, true).await?
                            && let Some(info) = self.store.space(tenant, child).await.map_err(|e| store_fail(&e))?
                        {
                            let detail = self.remove_space(tenant, &info, Actor::erasing(account)).await?;
                            if detail["key_left"] == true {
                                keys_left.push(child.to_string());
                            }
                            deleted += 1;
                        }
                    }
                    let detail = self.remove_space(tenant, &info, Actor::erasing(account)).await?;
                    if detail["key_left"] == true {
                        keys_left.push(space.to_string());
                    }
                    deleted += 1;
                }
            }
        }
        let events =
            self.gw.server.events().account_erased(tenant, account, subject, now_ms()).map_err(|e| core_fail(&e))?;
        let existed = deleted + left > 0;
        let found = self
            .store
            .account_erase(tenant, account, account_key(account), existed, events)
            .await
            .map_err(|e| store_fail(&e))?;
        if !found {
            return Ok(None);
        }
        self.gw.publish_account_erased(tenant, account).await;
        let mut detail = serde_json::json!({ "spaces_deleted": deleted, "spaces_left": left });
        // Spaces whose field key is left: `DELETE /v1/admin/spaces/{space}` destroys it.
        if !keys_left.is_empty() {
            detail["keys_left"] = keys_left.into();
        }
        Ok(Some(detail))
    }

    /// Whether anyone but `account` is an active or invited member of `space`, or is in it through its parent.
    async fn shared_with_others(
        &self,
        tenant: TenantId,
        info: &SpaceInfo,
        account: AccountId,
    ) -> Result<bool, Response> {
        for space in std::iter::once(info.id).chain(info.parent) {
            if self.has_others(tenant, space, account, space == info.id).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `space` has a member of its own other than `account`: active, or invited when `invited` counts.
    async fn has_others(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
        invited: bool,
    ) -> Result<bool, Response> {
        let mut after = None;
        loop {
            let page = self.store.members_page(tenant, space, after, MAX_PAGE).await.map_err(|e| store_fail(&e))?;
            let counts = |s| s == MemberState::Active || invited && s == MemberState::Invited;
            if page.iter().any(|m| m.account != account && counts(m.state)) {
                return Ok(true);
            }
            match page.last() {
                Some(m) if page.len() == MAX_PAGE as usize => after = Some(m.account),
                _ => return Ok(false),
            }
        }
    }
}

/// Creates a space.
///
/// `POST /v1/admin/spaces`: a space of `kind`, `private`, `readable` or `server`, with its first members (by the
/// subject they sign in with) and, for a readable or server space, a parent. 201 with its id.
#[utoipa::path(
    post,
    path = "/v1/admin/spaces",
    operation_id = "createSpace",
    tag = "admin-spaces",
    request_body = SpaceIn,
    responses(
        (status = 201, description = "Created", body = SpaceCreated),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A space with that id exists, or a limit is reached", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn create_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<SpaceIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let mode = match body.mode.as_str() {
        "private" => SpaceMode::Private,
        "readable" => SpaceMode::Readable,
        "server" => SpaceMode::Server,
        _ => return Err(fail(StatusCode::BAD_REQUEST, "mode must be private, readable or server")),
    };
    let tenant: TenantId = scope.tenant(&body.tenant)?;
    let id = body.id.as_deref().map(|i| parse("id", i)).transpose()?.unwrap_or_else(|| SpaceId::new_v7(now_ms()));
    let parent = body.parent.as_deref().map(|p| parse("parent", p)).transpose()?;
    if body.members.iter().any(|m| m.expires_ms.is_some()) {
        return Err(fail(StatusCode::BAD_REQUEST, "set when memberships end through PUT …/members"));
    }
    let account = body.account.as_deref().map(|x| parse::<AccountId>("account", x)).transpose()?;
    let members = a.members(tenant, &body.kind, &body.members)?;
    if (!members.is_empty() || mode == SpaceMode::Private) && a.external(&body.kind) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "this kind's members come from the external feed, into readable or server spaces",
        ));
    }
    if parent.is_some() && mode == SpaceMode::Private {
        return Err(fail(StatusCode::BAD_REQUEST, PRIVATE_PARENT));
    }
    let detail = serde_json::json!({ "kind": body.kind, "mode": body.mode, "members": members.len() });
    let ns = NewSpace {
        id,
        kind: body.kind,
        mode,
        parent,
        created_ms: now_ms() as i64,
        members: members.clone(),
        // The app's backend isn't held to the account's `spaces` limit.
        account,
        capped: false,
    };
    let events =
        a.gw.server.events().space_created(tenant, &ns, Actor::admin(), now_ms()).map_err(|e| core_fail(&e))?;
    a.store.create_space_with(tenant, ns, events).await.map_err(|e| store_fail(&e))?;
    a.gw.publish_members(tenant, id, &members).await;
    if parent.is_some() {
        a.gw.publish_parent(tenant, id, None).await;
    }
    a.audit(rid, Some(tenant), "space.create", id, detail).await;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id.to_string() }))).into_response())
}

/// A space just made.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `create_space` writes it with `json!`
struct SpaceCreated {
    /// Its id.
    id: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SpaceStatusSet)]
pub(crate) struct StatusIn {
    /// The tenant (UUID).
    tenant: String,
    /// `active`, `read_only`, `frozen`, `archived` or `deleting`.
    status: String,
}

/// Sets a space's status.
///
/// `PUT /v1/admin/spaces/{space}/status`: only an active space takes writes to its data. Members' open connections
/// hear of it at once.
#[utoipa::path(
    put,
    path = "/v1/admin/spaces/{space}/status",
    operation_id = "setSpaceStatus",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
    ),
    request_body = StatusIn,
    responses(
        (status = 204, description = "Set (or already so)"),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn set_status<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<StatusIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let status: SpaceStatus = STATUSES.into_iter().find(|s| status_name(*s) == body.status).ok_or_else(|| {
        fail(StatusCode::BAD_REQUEST, "status must be active, read_only, frozen, archived or deleting")
    })?;
    let (tenant, space): (TenantId, SpaceId) = (scope.tenant(&body.tenant)?, parse("space", &space)?);
    let info = a
        .store
        .space(tenant, space)
        .await
        .and_then(|i| i.ok_or(StoreError::SpaceNotFound))
        .map_err(|e| store_fail(&e))?;
    if info.status == status {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let events =
        a.gw.server
            .events()
            .space_status(tenant, &info, status, Actor::admin(), now_ms())
            .map_err(|e| core_fail(&e))?;
    let update = SpaceUpdate { status: Some(status), events, ..SpaceUpdate::default() };
    a.store.update_space(tenant, space, update).await.map_err(|e| store_fail(&e))?;
    a.gw.publish_space(tenant, space).await;
    let detail = serde_json::json!({ "status": status_name(status), "before": status_name(info.status) });
    a.audit(rid, Some(tenant), "space.status", space, detail).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Why the admin API gives no private space a parent: the server has no key to wrap the space's under the parent's.
const PRIVATE_PARENT: &str = "a private space gets its parent from an admin's device, which wraps its key for it";

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SpaceParentSet)]
pub(crate) struct ParentIn {
    /// The tenant (UUID).
    tenant: String,
    /// The new parent; `null` for none. Left out is an error: it would take everyone in through the parent out.
    #[serde(deserialize_with = "nullable")]
    #[schema(required = true)]
    parent: Option<String>,
}

/// A field that may be `null` but not left out.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

/// Sets or clears a space's parent.
///
/// `PUT /v1/admin/spaces/{space}/parent`: the parent's active members become members of the space, and those of the
/// parent it had before leave it, unless they are in it themselves.
#[utoipa::path(
    put,
    path = "/v1/admin/spaces/{space}/parent",
    operation_id = "setSpaceParent",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
    ),
    request_body = ParentIn,
    responses(
        (status = 204, description = "Set (or already so)"),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The space's members come from the external feed", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn set_parent<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<ParentIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let parent: Option<SpaceId> = body.parent.as_deref().map(|p| parse("parent", p)).transpose()?;
    let (tenant, space): (TenantId, SpaceId) = (scope.tenant(&body.tenant)?, parse("space", &space)?);
    if let Some(before) = a.move_space(tenant, space, parent).await? {
        let name = |p: Option<SpaceId>| p.map(|p| p.to_string());
        let detail = serde_json::json!({ "parent": name(parent), "before": name(before) });
        a.audit(rid, Some(tenant), "space.parent", space, detail).await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Adds, changes or removes members of a space.
#[utoipa::path(
    put,
    path = "/v1/admin/spaces/{space}/members",
    operation_id = "setMembers",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
    ),
    request_body = MembersIn,
    responses(
        (status = 204, description = "Written"),
        (status = 404, description = "No such space, or unknown tenant", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The space's members come from the external feed", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn set_members<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<MembersIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant: TenantId = scope.tenant(&body.tenant)?;
    let space: SpaceId = parse("space", &space)?;
    let info = a.store.space(tenant, space).await.map_err(|e| store_fail(&e))?;
    let kind = info.as_ref().map_or("", |i| i.kind.as_str());
    let (members, expiries) = (a.members(tenant, kind, &body.members)?, a.expiries(tenant, &body.members)?);
    if info.is_some_and(|i| a.external(&i.kind)) {
        return Err(fail(StatusCode::CONFLICT, "this space's members come from the external feed"));
    }
    a.write_members_until(tenant, space, &members, expiries, Actor::admin()).await.map_err(|e| core_fail(&e))?;
    let changed: Vec<_> = members
        .iter()
        .map(|m| serde_json::json!({ "account": m.account.to_string(), "role": m.role, "state": state_name(m.state) }))
        .collect();
    a.audit(rid, Some(tenant), "members.set", space, serde_json::json!({ "members": changed })).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn mode_name(m: SpaceMode) -> &'static str {
    match m {
        SpaceMode::Private => "private",
        SpaceMode::Readable => "readable",
        SpaceMode::Server => "server",
        _ => "other",
    }
}

/// Every status a space can be given.
const STATUSES: [SpaceStatus; 5] =
    [SpaceStatus::Active, SpaceStatus::ReadOnly, SpaceStatus::Frozen, SpaceStatus::Archived, SpaceStatus::Deleting];

pub(crate) const fn state_name(s: MemberState) -> &'static str {
    match s {
        MemberState::Invited => "invited",
        MemberState::Active => "active",
        MemberState::Left => "left",
        MemberState::Removed => "removed",
        MemberState::Requested => "requested",
        MemberState::Banned => "banned",
        _ => "other",
    }
}

pub(crate) fn space_json(tenant: TenantId, s: &SpaceInfo) -> serde_json::Value {
    serde_json::json!({
        "id": s.id.to_string(),
        "tenant": tenant.to_string(),
        "kind": s.kind,
        "mode": mode_name(s.mode),
        "status": status_name(s.status),
        "parent": s.parent.map(|p| p.to_string()),
        "head": s.seq.0,
        "floor": s.floor.0,
        "created_ms": s.created_ms,
        "bytes": s.bytes,
        "account": s.account.map(|a| a.to_string()),
    })
}

pub(crate) fn member_json(m: &Member) -> serde_json::Value {
    serde_json::json!({ "account": m.account.to_string(), "role": m.role, "state": state_name(m.state) })
}

/// Lists a tenant's spaces, a page at a time.
///
/// `GET /v1/admin/spaces?tenant=…&after=…&limit=…`: a tenant's spaces in id order; `next` continues.
#[utoipa::path(
    get,
    path = "/v1/admin/spaces",
    operation_id = "listSpaces",
    tag = "admin-spaces",
    params(
        ("tenant" = String, Query, description = "The tenant (UUID)"),
        ("after" = Option<String>, Query, description = "The last space id of the page before (its `next`)"),
        ("limit" = Option<u32>, Query, description = "The most entries a page holds: 100 by default, at most 1000"),
    ),
    responses(
        (status = 200, description = "A page of spaces, in id order", body = SpacePage),
    ),
    security(("admin" = [])),
)]
async fn list_spaces<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let after = q.after.as_deref().map(|s| parse::<SpaceId>("after", s)).transpose()?;
    let tenant = scope.check(q.tenant()?)?;
    let page = a.store.spaces_page(tenant, after, q.limit()).await.map_err(|e| store_fail(&e))?;
    let next = (page.len() == q.limit() as usize).then(|| page.last().map(|s| s.id.to_string())).flatten();
    let spaces: Vec<_> = page.iter().map(|s| space_json(tenant, s)).collect();
    Ok(Json(serde_json::json!({ "spaces": spaces, "next": next })).into_response())
}

/// A page of spaces.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct SpacePage {
    /// The spaces, in id order.
    spaces: Vec<SpaceOut>,
    /// Pass as `after` for the next page; `null` on the last.
    next: Option<String>,
}

/// A space, as the admin API shows it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
#[schema(as = Space)]
struct SpaceOut {
    /// Its id.
    id: String,
    /// Its tenant.
    tenant: String,
    /// Its kind, from the app's schema.
    kind: String,
    /// `private`, `readable` or `server`.
    mode: String,
    /// `active`, `read_only`, `frozen`, `archived` or `deleting`.
    status: String,
    /// Its parent space, if any.
    parent: Option<String>,
    /// The position of its latest change.
    head: u64,
    /// The position below which its log was compacted.
    floor: u64,
    /// When it was made (Unix milliseconds).
    created_ms: i64,
    /// The bytes its data takes, as counted for limits.
    bytes: u64,
    /// The account it counts toward for account limits, if set.
    account: Option<String>,
}

/// Lists a space's members, a page at a time.
///
/// `GET /v1/admin/spaces/{space}/members?tenant=…&after=…&limit=…`: members in account id order.
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/members",
    operation_id = "listMembers",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("tenant" = String, Query, description = "The tenant (UUID)"),
        ("after" = Option<String>, Query, description = "The last account id of the page before (its `next`)"),
        ("limit" = Option<u32>, Query, description = "The most entries a page holds: 100 by default, at most 1000"),
    ),
    responses(
        (status = 200, description = "A page of members, in account id order", body = MemberPage),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn list_members<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let after = q.after.as_deref().map(|s| parse::<AccountId>("after", s)).transpose()?;
    let (tenant, space) = (scope.check(q.tenant()?)?, parse::<SpaceId>("space", &space)?);
    if a.store.space(tenant, space).await.map_err(|e| store_fail(&e))?.is_none() {
        return Err(fail(StatusCode::NOT_FOUND, "no such space"));
    }
    let ends: HashMap<AccountId, i64> =
        a.store.member_expiries(tenant, space).await.map_err(|e| store_fail(&e))?.into_iter().collect();
    let page = a.store.members_page(tenant, space, after, q.limit()).await.map_err(|e| store_fail(&e))?;
    let next = (page.len() == q.limit() as usize).then(|| page.last().map(|m| m.account.to_string())).flatten();
    let members: Vec<_> = page
        .iter()
        .map(|m| {
            let mut j = member_json(m);
            if let Some(at) = ends.get(&m.account) {
                j["expires_ms"] = (*at).into();
            }
            j
        })
        .collect();
    Ok(Json(serde_json::json!({ "members": members, "next": next })).into_response())
}

/// A page of members.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct MemberPage {
    /// The members, in account id order.
    members: Vec<MemberOut>,
    /// Pass as `after` for the next page; `null` on the last.
    next: Option<String>,
}

/// A space's member.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
#[schema(as = Member)]
struct MemberOut {
    /// The account id.
    account: String,
    /// 1 admin, 2 writer, 3 reader, or a role the schema declares.
    role: u16,
    /// `invited`, `active`, `left`, `removed`, `requested` or `banned`.
    state: String,
    /// When the membership ends (Unix milliseconds); left out when it doesn't.
    expires_ms: Option<i64>,
}

/// Deletes a space and everything in it.
///
/// `DELETE /v1/admin/spaces/{space}?tenant=…`: deletes the space and everything in it, then its files. Open
/// connections leave it at once.
#[utoipa::path(
    delete,
    path = "/v1/admin/spaces/{space}",
    operation_id = "deleteSpace",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("tenant" = String, Query, description = "The tenant (UUID)"),
    ),
    responses(
        (status = 200, description = "Deleted: what went", body = SpaceDeleted),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space with children: their admins detach them first", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn delete_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<TenantQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let (tenant, space) = (scope.tenant(&q.tenant)?, parse::<SpaceId>("space", &space)?);
    let Some(info) = a.store.space(tenant, space).await.map_err(|e| store_fail(&e))? else {
        // A delete that stopped after the space was gone may have left its key.
        a.gw.server.shred_gone_space(tenant, space).await.map_err(|e| core_fail(&e))?;
        return Err(fail(StatusCode::NOT_FOUND, "no such space"));
    };
    // A private space's children name it in their signed logs: their admins take them out first (`detach_space`).
    if info.mode == SpaceMode::Private
        && !a.store.space_children(tenant, space).await.map_err(|e| store_fail(&e))?.is_empty()
    {
        return Err(fail(StatusCode::CONFLICT, "the space has children: their admins detach them first"));
    }
    let detail = a.remove_space(tenant, &info, Actor::admin()).await?;
    a.audit(rid, Some(tenant), "space.delete", space, detail.clone()).await;
    Ok(Json(detail).into_response())
}

/// What a space's deletion took with it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct SpaceDeleted {
    /// Its members, now removed.
    members: u64,
    /// Files only it held.
    files: u64,
    /// Stored objects deleted.
    objects: u64,
    /// Files whose objects weren't deleted (collected later).
    files_failed: Vec<String>,
    /// Its field key is left: delete the space again to destroy it.
    key_left: bool,
}

/// Pushes a notification to a space's members.
///
/// `POST /v1/admin/spaces/{space}/notify?tenant=…`: pushes a notification to members of the space from the app's
/// backend, with the body members send (`teisync_gateway::NotifyIn`); `members` is every active member. 202
/// `{"id", "recipients"}`. Not audited: it is delivery, like events.
#[utoipa::path(
    post,
    path = "/v1/admin/spaces/{space}/notify",
    operation_id = "adminNotifySpace",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("tenant" = String, Query, description = "The tenant (UUID)"),
    ),
    request_body = teisync_gateway::NotifyIn,
    responses(
        (status = 202, description = "Queued", body = teisync_gateway::openapi::NotifyQueued),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
        (status = 403, description = "The notification isn't allowed (a class or recipient the rules refuse)", body = teisync_gateway::openapi::Error),
        (status = 501, description = "The server has no push senders configured", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn notify_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<TenantQuery>,
    headers: HeaderMap,
    Json(body): Json<teisync_gateway::NotifyIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let space = parse::<SpaceId>("space", &space)?;
    let req = body.request(space).map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
    let tenant = scope.tenant(&q.tenant)?;
    let class = req.class.as_str();
    let (id, n) = a.gw.server.notify(tenant, None, req).await.map_err(|e| teisync_gateway::notify_refusal(&e))?;
    if n > 0 {
        teisync_telemetry::metrics().notify_queued("backend", class);
    }
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({ "id": id, "recipients": n }))).into_response())
}

/// Erases an account.
///
/// `DELETE /v1/admin/accounts/{subject}?issuer=…&tenant=…`: erases an account, as the app's backend asks once its
/// own deletion is final. Spaces where nobody else is a member are deleted with everything in them (records, log,
/// key log, files); in shared spaces the account's membership ends and what it wrote stays with the space. Then
/// everything kept about the account itself goes (identity, devices, card, recovery, sessions, links, quota, its
/// windows), its open connections close, and an `account.erased` event is written. 204 when it erased something,
/// 404 when there was nothing (already erased, or never seen); both mean done. Safe to repeat after a failure: it
/// picks up where it stopped.
#[utoipa::path(
    delete,
    path = "/v1/admin/accounts/{account}",
    operation_id = "eraseAccount",
    tag = "admin-accounts",
    params(
        ("account" = String, Path, description = "The subject (`sub`) the account signs in with"),
        EraseQuery,
    ),
    responses(
        (status = 204, description = "Erased"),
        (status = 404, description = "Nothing to erase (already erased, or never seen), or no tenant trusts the issuer: both mean done", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn erase_account<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(subject): Path<String>,
    Query(q): Query<EraseQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let accounts = a.subject_accounts(scope, q.tenant.as_deref(), q.issuer.as_deref(), &subject)?;
    if accounts.is_empty() {
        return Err(fail(StatusCode::NOT_FOUND, "no tenant trusts that issuer"));
    }
    let mut erased = false;
    for (tenant, account) in accounts {
        if let Some(detail) = a.erase(tenant, account, &subject).await? {
            erased = true;
            a.audit(rid.clone(), Some(tenant), "account.erase", account, detail).await;
        }
    }
    if erased {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(fail(StatusCode::NOT_FOUND, "no such account"))
    }
}

/// Signs one of an account's devices out.
///
/// `DELETE /v1/admin/accounts/{subject}/devices/{device}?issuer=…&tenant=…`: signs one device of an account out, as
/// the app's backend decided (the user revoked it, a session limit evicted it). The device's open connections close,
/// its server sessions end and its tokens are refused from then on, even unexpired ones; the account's other
/// devices are untouched. `204` when removed, `404` when the account or device is unknown or already gone.
#[utoipa::path(
    delete,
    path = "/v1/admin/accounts/{account}/devices/{device}",
    operation_id = "removeAccountDevice",
    tag = "admin-accounts",
    params(
        ("account" = String, Path, description = "The subject (`sub`) the account signs in with"),
        ("device" = String, Path, description = "The device id (UUID)"),
        EraseQuery,
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 404, description = "The account or device is unknown or already gone", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn remove_device<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((subject, device)): Path<(String, String)>,
    Query(q): Query<EraseQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let device: teisync_foundation::DeviceId = parse("device", &device)?;
    let accounts = a.subject_accounts(scope, q.tenant.as_deref(), q.issuer.as_deref(), &subject)?;
    if a.remove_device(&accounts, &subject, device, rid.as_ref()).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(fail(StatusCode::NOT_FOUND, "no such active device"))
    }
}

/// Signs an account out everywhere.
///
/// `DELETE /v1/admin/accounts/{subject}/sessions?issuer=…&tenant=…`: ends every server session of the account, on
/// every device (the user asked to sign out everywhere, or the backend suspects a stolen sign-in), and closes the
/// account's open connections. Its devices sign in with their issuer again; access tokens already issued lapse within the access TTL. Answers `{"ended": n}`, the
/// refresh tokens deleted (0 when there were none).
#[utoipa::path(
    delete,
    path = "/v1/admin/accounts/{account}/sessions",
    operation_id = "endAccountSessions",
    tag = "admin-accounts",
    params(
        ("account" = String, Path, description = "The subject (`sub`) the account signs in with"),
        EraseQuery,
    ),
    responses(
        (status = 200, description = "The account's sessions ended", body = SessionsEnded),
    ),
    security(("admin" = [])),
)]
async fn end_sessions<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(subject): Path<String>,
    Query(q): Query<EraseQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let accounts = a.subject_accounts(scope, q.tenant.as_deref(), q.issuer.as_deref(), &subject)?;
    let mut ended = 0u64;
    for (tenant, account) in accounts {
        let n = a.store.session_end_account(tenant, account, false).await.map_err(|e| store_fail(&e))?;
        a.gw.publish_signed_out(tenant, account).await;
        a.audit(rid.clone(), Some(tenant), "sessions.end", account, serde_json::json!({ "ended": n })).await;
        ended = ended.saturating_add(n);
    }
    Ok(Json(serde_json::json!({ "ended": ended })).into_response())
}

/// What `DELETE /v1/admin/accounts/{account}/sessions` answers.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
pub(crate) struct SessionsEnded {
    /// The refresh tokens deleted.
    ended: u64,
}

/// The most devices one `POST /v1/admin/devices/remove` takes.
const MAX_REMOVE_BATCH: usize = 1000;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = DevicesRemove)]
pub(crate) struct RemoveDevicesIn {
    /// The tenant; without it, every tenant that trusts `issuer` (a tenant's admin token: its own).
    tenant: Option<String>,
    /// The issuer the subjects are from.
    issuer: Option<String>,
    /// Report what would be removed, removing nothing.
    #[serde(default)]
    dry_run: bool,
    /// The devices to sign out, at most 1000.
    devices: Vec<RemoveDeviceIn>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = DeviceRemove)]
pub(crate) struct RemoveDeviceIn {
    /// The subject (`sub`) the account signs in with.
    subject: String,
    /// The device id (UUID).
    device: String,
}

/// Signs many devices out at once.
///
/// `POST /v1/admin/devices/remove` `{"issuer", "tenant"?, "dry_run"?, "devices": [{"subject", "device"}, …]}`: signs
/// out up to 1000 devices, each as `DELETE /v1/admin/accounts/{subject}/devices/{device}` does; for a backfill of
/// devices the app's backend already signed out. Answers `{"removed", "gone", "invalid", "results": [{"subject",
/// "device", "result"}]}` in the order given, where `result` is `removed` (`would_remove` in a dry run), `gone`
/// (unknown or already removed) or `invalid` (with an `error`). Safe to repeat: a second run finds every device
/// gone. A storage failure stops the batch with its error; the devices before it are removed, so run it again.
#[utoipa::path(
    post,
    path = "/v1/admin/devices/remove",
    operation_id = "removeDevices",
    tag = "admin-accounts",
    request_body = RemoveDevicesIn,
    responses(
        (status = 200, description = "Each device's result, in the order given", body = DevicesRemoved),
        (status = 404, description = "No tenant trusts the issuer", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn remove_devices<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<RemoveDevicesIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    if body.devices.len() > MAX_REMOVE_BATCH {
        return Err(fail(StatusCode::BAD_REQUEST, format!("at most {MAX_REMOVE_BATCH} devices a call")));
    }
    if a.tenants_of(scope, body.tenant.as_deref(), body.issuer.as_deref())?.is_empty() {
        return Err(fail(StatusCode::NOT_FOUND, "no tenant trusts that issuer"));
    }
    let (mut removed, mut gone, mut invalid) = (0u32, 0u32, 0u32);
    let mut results = Vec::with_capacity(body.devices.len());
    for item in &body.devices {
        let target = parse::<teisync_foundation::DeviceId>("device", &item.device).and_then(|d| {
            Ok((a.subject_accounts(scope, body.tenant.as_deref(), body.issuer.as_deref(), &item.subject)?, d))
        });
        let outcome = match target {
            Err(r) => Err(r),
            Ok((accounts, device)) if body.dry_run => a.device_active(&accounts, device).await,
            Ok((accounts, device)) => a.remove_device(&accounts, &item.subject, device, rid.as_ref()).await,
        };
        let mut row = serde_json::json!({ "subject": item.subject, "device": item.device });
        match outcome {
            Ok(true) => {
                removed += 1;
                row["result"] = (if body.dry_run { "would_remove" } else { "removed" }).into();
            }
            Ok(false) => {
                gone += 1;
                row["result"] = "gone".into();
            }
            // A bad item (an unparsable id, an issuer no tenant trusts) is reported; anything else stops the batch.
            Err(r) if r.status() == StatusCode::BAD_REQUEST || r.status() == StatusCode::NOT_FOUND => {
                invalid += 1;
                row["result"] = "invalid".into();
                row["error"] = error_text(r).await.into();
            }
            Err(r) => return Err(r),
        }
        results.push(row);
    }
    let out = serde_json::json!({ "dry_run": body.dry_run, "removed": removed, "gone": gone, "invalid": invalid,
        "results": results });
    Ok(Json(out).into_response())
}

/// What a batch of device removals did.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct DevicesRemoved {
    /// Whether nothing was removed (a dry run).
    dry_run: bool,
    /// Devices removed (or that would be).
    removed: u32,
    /// Devices unknown or already removed.
    gone: u32,
    /// Items that named no device.
    invalid: u32,
    /// Each item's result, in the order given.
    results: Vec<DeviceRemoval>,
}

/// One device's result in a batch.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct DeviceRemoval {
    /// The subject, as given.
    subject: String,
    /// The device, as given.
    device: String,
    /// `removed`, `would_remove` (in a dry run), `gone` or `invalid`.
    result: String,
    /// Why, when `invalid`.
    error: Option<String>,
}

/// A space as the export format's zip (design §8b).
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `export_space` streams the bytes
#[schema(value_type = String, format = Binary)]
struct ExportZip(Vec<u8>);

/// The message of an error response made by [`fail`].
async fn error_text(r: Response) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.unwrap_or_default();
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    /// The accounts a subject names: in `tenant`, or in every tenant that trusts `issuer` (of those `scope` covers).
    fn subject_accounts(
        &self,
        scope: Scope,
        tenant: Option<&str>,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<Vec<(TenantId, AccountId)>, Response> {
        self.tenants_of(scope, tenant, issuer)?
            .into_iter()
            .map(|t| Ok((t, self.account(t, issuer, subject)?)))
            .collect()
    }

    /// `tenant`, or every tenant that trusts `issuer`; a tenant's own token reaches only its tenant.
    fn tenants_of(&self, scope: Scope, tenant: Option<&str>, issuer: Option<&str>) -> Result<Vec<TenantId>, Response> {
        Ok(match (scope.optional(tenant)?, issuer) {
            (Some(t), _) => vec![t],
            (None, Some(iss)) => {
                self.issuers.iter().filter(|(_, l)| l.iter().any(|i| i.name == iss)).map(|(t, _)| *t).collect()
            }
            (None, None) => return Err(fail(StatusCode::BAD_REQUEST, "give issuer (or tenant)")),
        })
    }

    /// Signs `device` out of whichever of `accounts` has it: revoked, connections closed, audited. Whether one did.
    async fn remove_device(
        &self,
        accounts: &[(TenantId, AccountId)],
        subject: &str,
        device: teisync_foundation::DeviceId,
        rid: Option<&Extension<RequestId>>,
    ) -> Result<bool, Response> {
        let mut removed = false;
        for &(tenant, account) in accounts {
            match self.gw.server.revoke_device_as(tenant, account, device, Actor::admin()).await {
                Ok(true) => {
                    removed = true;
                    self.gw.publish_device_removed(tenant, account, device).await;
                    let detail = serde_json::json!({ "account": account.to_string(), "subject": subject });
                    self.audit(rid.cloned(), Some(tenant), "device_removed", device, detail).await;
                }
                Ok(false) => {}
                Err(e) => return Err(core_fail(&e)),
            }
        }
        Ok(removed)
    }

    /// Whether any of `accounts` has `device` registered and active.
    async fn device_active(
        &self,
        accounts: &[(TenantId, AccountId)],
        device: teisync_foundation::DeviceId,
    ) -> Result<bool, Response> {
        for &(tenant, account) in accounts {
            let d = self.store.device(tenant, account, device).await.map_err(|e| store_fail(&e))?;
            if d.is_some_and(|d| d.revoked_ms.is_none()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Empties a tenant's Trash of old tombstones.
///
/// `POST /v1/admin/trash/purge`: deletes the tenant's tombstones whose deleting change is older than
/// `older_than_days` and still in the log.
#[utoipa::path(
    post,
    path = "/v1/admin/trash/purge",
    operation_id = "purgeTrash",
    tag = "admin-data",
    request_body = PurgeIn,
    responses(
        (status = 200, description = "Purged", body = TrashPurged),
    ),
    security(("admin" = [])),
)]
async fn purge_trash<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<PurgeIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    if body.older_than_days == 0 {
        return Err(fail(StatusCode::BAD_REQUEST, "older_than_days must be at least 1"));
    }
    let tenant = scope.tenant(&body.tenant)?;
    let cutoff = now_ms().saturating_sub(u64::from(body.older_than_days) * 86_400_000);
    let n = a.store.purge_trash(tenant, Hlc::new(cutoff, 0)).await.map_err(|e| store_fail(&e))?;
    let detail = serde_json::json!({ "older_than_days": body.older_than_days, "purged": n });
    a.audit(rid, Some(tenant), "trash.purge", tenant, detail).await;
    Ok(Json(serde_json::json!({ "purged": n })).into_response())
}

/// Tombstones purged.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct TrashPurged {
    /// How many.
    purged: u64,
}

/// Sets an account's file quota.
///
/// `PUT /v1/admin/accounts/{account}/quota`: sets an account's own file quota (the plan the app's backend sold it);
/// `file_bytes: null` falls back to the server's default. Files already stored stay; new commits past it wait.
#[utoipa::path(
    put,
    path = "/v1/admin/accounts/{account}/quota",
    operation_id = "setAccountQuota",
    tag = "admin-accounts",
    params(
        ("account" = String, Path, description = "The account id (UUID)"),
    ),
    request_body = QuotaIn,
    responses(
        (status = 204, description = "Set"),
    ),
    security(("admin" = [])),
)]
async fn set_quota<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<QuotaIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let (tenant, account) = (scope.tenant(&body.tenant)?, parse::<AccountId>("account", &account)?);
    a.store.set_account_file_quota(tenant, account, body.file_bytes).await.map_err(|e| store_fail(&e))?;
    let detail = serde_json::json!({ "file_bytes": body.file_bytes });
    a.audit(rid, Some(tenant), "account.quota", account, detail).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Reads an account's file bytes and quota.
///
/// `GET /v1/admin/accounts/{account}/quota?tenant=…`: the account's file bytes and quota (its own, if set).
#[utoipa::path(
    get,
    path = "/v1/admin/accounts/{account}/quota",
    operation_id = "getAccountQuota",
    tag = "admin-accounts",
    params(
        ("account" = String, Path, description = "The account id (UUID)"),
        ("tenant" = String, Query, description = "The tenant (UUID)"),
    ),
    responses(
        (status = 200, description = "The account's file bytes and quota", body = AccountQuota),
    ),
    security(("admin" = [])),
)]
async fn get_quota<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    Query(q): Query<TenantQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let (tenant, account) = (scope.tenant(&q.tenant)?, parse::<AccountId>("account", &account)?);
    let own = a.store.account_file_quota(tenant, account).await.map_err(|e| store_fail(&e))?;
    let bytes = a.store.account_blob_bytes(tenant, account).await.map_err(|e| store_fail(&e))?;
    Ok(Json(serde_json::json!({ "file_bytes": bytes, "own_quota": own })).into_response())
}

/// An account's file bytes and quota.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct AccountQuota {
    /// The bytes its files take.
    file_bytes: u64,
    /// Its own quota, if set; `null` falls back to the server's default.
    own_quota: Option<u64>,
}

/// Lists the configured tenants and the server's region.
///
/// `GET /v1/admin/tenants`: the configured tenants (a tenant's own token: its own), each with its issuers and its
/// residency label, and the server's region: `{"region", "tenants": [{"id", "residency", "issuers"}]}`.
#[utoipa::path(
    get,
    path = "/v1/admin/tenants",
    operation_id = "listTenants",
    tag = "admin-ops",
    responses(
        (status = 200, description = "The tenants this token reaches, in id order, and the server's region", body = TenantList),
    ),
    security(("admin" = [])),
)]
async fn list_tenants<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let mut ids: Vec<TenantId> = a.issuers.keys().copied().filter(|t| scope.check(*t).is_ok()).collect();
    ids.sort_unstable();
    let tenants: Vec<serde_json::Value> = ids
        .iter()
        .map(|t| {
            let issuers: Vec<&str> =
                a.issuers.get(t).map(|l| l.iter().map(|i| i.name.as_str()).collect()).unwrap_or_default();
            serde_json::json!({ "id": t.to_string(), "residency": a.residency.tenants.get(t), "issuers": issuers })
        })
        .collect();
    Ok(Json(serde_json::json!({ "region": a.residency.region, "tenants": tenants })).into_response())
}

/// The configured tenants, and the server's region.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct TenantList {
    /// The region this server runs in (`region`), if the operator named one.
    region: Option<String>,
    /// The tenants this token reaches, in id order.
    tenants: Vec<TenantEntry>,
}

/// A configured tenant.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct TenantEntry {
    /// Its id (UUID).
    id: String,
    /// Its residency label (`[[tenants]] residency`), if it has one.
    residency: Option<String>,
    /// The issuers of the sign-in tokens it trusts (`iss`).
    issuers: Vec<String>,
}

/// Reads the audit log, a page at a time.
///
/// `GET /v1/admin/audit?tenant=…&after=…&limit=…`: the audit log, oldest first; every tenant's without `tenant`.
#[utoipa::path(
    get,
    path = "/v1/admin/audit",
    operation_id = "readAuditLog",
    tag = "admin-ops",
    params(
        ("tenant" = Option<String>, Query, description = "The tenant (UUID); without it, every tenant's entries (a tenant's admin token: its own)"),
        ("after" = Option<String>, Query, description = "The last entry id of the page before (its `next`)"),
        ("limit" = Option<u32>, Query, description = "The most entries a page holds: 100 by default, at most 1000"),
    ),
    responses(
        (status = 200, description = "A page of entries, oldest first", body = AuditPage),
    ),
    security(("admin" = [])),
)]
async fn audit_log<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant = scope.optional(q.tenant.as_deref())?;
    let after = match q.after.as_deref() {
        Some(s) => s.parse::<u64>().map_err(|_| fail(StatusCode::BAD_REQUEST, "after is an entry id"))?,
        None => 0,
    };
    let page = a.store.audit_page(tenant, after, q.limit()).await.map_err(|e| store_fail(&e))?;
    let next = (page.len() == q.limit() as usize).then(|| page.last().map(|r| r.id.to_string())).flatten();
    let entries: Vec<_> = page
        .iter()
        .map(|r| {
            let detail: serde_json::Value = serde_json::from_str(&r.entry.detail).unwrap_or_default();
            serde_json::json!({
                "id": r.id,
                "at_ms": r.entry.at_ms,
                "tenant": r.entry.tenant.map(|t| t.to_string()),
                "action": r.entry.action,
                "target": r.entry.target,
                "request_id": r.entry.request_id,
                "detail": detail,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "entries": entries, "next": next })).into_response())
}

/// A page of the audit log.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct AuditPage {
    /// The entries, oldest first.
    entries: Vec<AuditOut>,
    /// Pass as `after` for the next page; `null` on the last.
    next: Option<String>,
}

/// An audit log entry.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
#[schema(as = AuditEntry)]
struct AuditOut {
    /// Its id, in order.
    id: u64,
    /// When (Unix milliseconds).
    at_ms: i64,
    /// The tenant, if one.
    tenant: Option<String>,
    /// What was done (`space.create`, `members.set`, …).
    action: String,
    /// What it was done to.
    target: String,
    /// The HTTP request's id.
    request_id: Option<String>,
    /// What else the action records (never a private value).
    #[schema(value_type = Object)]
    detail: serde_json::Value,
}

/// Reads a series' points.
///
/// `GET /v1/admin/spaces/{space}/series/{collection}/{parent}?tenant=…&from=…&to=…&limit=…`: a series' points
/// (design §9b) whose key is in `[from, to)`, chunk by chunk in series order, at most `limit` points (10,000 by
/// default, 100,000 at most). `collection` is the append collection's name in the server's schema, or its id.
/// When `more` is set, `next_from` is where the next page starts. Readable and server spaces only (409 for a
/// private one: its chunks are sealed); a deleted or unknown series reads empty.
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/series/{collection}/{parent}",
    operation_id = "readSeries",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("collection" = String, Path, description = "The append collection, by name or id"),
        ("parent" = String, Path, description = "The record the series belongs to (UUID)"),
        SeriesQuery,
    ),
    responses(
        (status = 200, description = "The points, chunk by chunk", body = SeriesPage),
        (status = 404, description = "No such collection", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space (its chunks are sealed)", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn read_series<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection, parent)): Path<(String, String, String)>,
    Query(q): Query<SeriesQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant = scope.tenant(&q.tenant)?;
    let space = parse::<SpaceId>("space", &space)?;
    let series = a.series_key(&collection, &parent)?;
    let limit = q.limit.unwrap_or(DEFAULT_POINTS).clamp(1, MAX_POINTS) as usize;
    let range = SeriesRange { from: q.from, to: q.to, limit };
    let room = a.read_room().await?;
    let read = a.gw.server.read_series(tenant, space, series, range).await.map_err(|e| series_fail(&e))?;
    let points: usize = read.parts.iter().map(|p| p.points.len()).sum();
    let detail =
        serde_json::json!({ "collection": series.coll.0, "parent": series.parent.to_string(), "points": points });
    a.audit(rid, Some(tenant), "series.read", space, detail).await;
    let next_from = read
        .more
        .then(|| read.parts.last().and_then(|p| p.points.keys().last()).map(|k| k.saturating_add(1)))
        .flatten();
    // Written without a tree of its numbers.
    let parts = read.parts.iter().map(|p| PartJson {
        seq: p.seq,
        id: p.id.to_string(),
        change: p.change.0,
        columns: p.points.columns(),
        values: p.points.values(),
    });
    let page = SeriesJson { parts: parts.collect(), more: read.more, next_from };
    let body = serde_json::to_vec(&page)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "the series couldn't be written"))?;
    drop(page);
    drop(read);
    Ok(answer("application/json", body, room))
}

#[derive(Serialize)]
struct SeriesJson<'a> {
    parts: Vec<PartJson<'a>>,
    more: bool,
    next_from: Option<i64>,
}

#[derive(Serialize)]
struct PartJson<'a> {
    seq: u64,
    id: String,
    change: u64,
    columns: usize,
    values: &'a [i64],
}

/// A page of a series' points.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct SeriesPage {
    /// The chunks, in series order.
    parts: Vec<SeriesPartOut>,
    /// Whether more points follow.
    more: bool,
    /// Where the next page starts (`from`), when `more`.
    next_from: Option<i64>,
}

/// A chunk of a series.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
#[schema(as = SeriesPart)]
struct SeriesPartOut {
    /// The chunk's number.
    seq: u64,
    /// The chunk's record id.
    id: String,
    /// Its log position.
    change: u64,
    /// Integers per point.
    columns: u64,
    /// The points, row after row; column 0 is the key.
    values: Vec<i64>,
}

/// Appends points to a series as the server.
///
/// `POST /v1/admin/spaces/{space}/series/{collection}/{parent}` with `{"tenant", "columns", "values"}`: appends the
/// points (`values` row after row, `columns` per point, at most 65,536 values; column 0 must not go down) to a series
/// as one chunk (design §9b), written as the server the way `changes` writes, so connected devices get it live.
/// `collection` is as for [`read_series`]. Answers 201 with the chunk's number (`seq`), id and log position
/// (`change`). Readable and server spaces only (409 for a private one: its members write its series). Under a schema
/// the parent must be a live record (404 otherwise); a deleted series takes no more chunks (404).
#[utoipa::path(
    post,
    path = "/v1/admin/spaces/{space}/series/{collection}/{parent}",
    operation_id = "appendSeries",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("collection" = String, Path, description = "The append collection, by name or id"),
        ("parent" = String, Path, description = "The record the series belongs to (UUID)"),
    ),
    request_body = SeriesIn,
    responses(
        (status = 201, description = "Appended as one chunk", body = SeriesAppended),
        (status = 404, description = "No such collection, parent or series", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space (its members write its series)", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn append_series<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection, parent)): Path<(String, String, String)>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, Response> {
    // The token first: the body is read only for an admin.
    let scope = a.guard(&headers)?;
    let body: SeriesIn =
        serde_json::from_slice(&body).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("bad body: {e}")))?;
    let tenant = scope.tenant(&body.tenant)?;
    let space = parse::<SpaceId>("space", &space)?;
    let series = a.series_key(&collection, &parent)?;
    let points = Points::new(body.columns, body.values).map_err(|e| fail(StatusCode::BAD_REQUEST, e.to_string()))?;
    let appended = a.gw.server.append_series(tenant, space, series, &points).await.map_err(|e| series_fail(&e))?;
    a.gw.publish(tenant, appended.pushed).await;
    // Never the values: the log says how many points went where.
    let detail = serde_json::json!({
        "collection": series.coll.0,
        "parent": series.parent.to_string(),
        "seq": appended.seq,
        "points": points.len(),
    });
    a.audit(rid, Some(tenant), "series.append", space, detail).await;
    let out = serde_json::json!({ "seq": appended.seq, "id": appended.id.to_string(), "change": appended.change.0 });
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

/// A chunk appended to a series.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct SeriesAppended {
    /// The chunk's number.
    seq: u64,
    /// The chunk's record id.
    id: String,
    /// Its log position.
    change: u64,
}

/// A series refusal: an unknown space or a deleted series is 404, a private space 409 (its chunks are sealed).
fn series_fail(e: &CoreError) -> Response {
    match e.kind() {
        ErrorKind::NotFound => fail(StatusCode::NOT_FOUND, e.to_string()),
        ErrorKind::Forbidden => fail(StatusCode::CONFLICT, e.to_string()),
        _ => core_fail(e),
    }
}

impl<S: SyncStore, A, B> Admin<S, A, B> {
    /// The series a route names: `collection` is an append collection with a parent, by name or id (without a
    /// schema the server can't tell, so an id is taken as given), and `parent` a record id.
    fn series_key(&self, collection: &str, parent: &str) -> Result<SeriesKey, Response> {
        let parent = parse::<RecordId>("parent", parent)?;
        let schema = self.gw.server.schema();
        let coll = match (schema.and_then(|s| s.collection(collection)), collection.parse::<u32>()) {
            (Some(c), _) => Some(c),
            (None, Ok(id)) => schema.and_then(|s| s.by_id(CollectionId(id))),
            (None, Err(_)) => None,
        };
        let coll = match coll {
            Some(c) if c.kind == CollectionKind::Append && c.parent.is_some() => c.id,
            Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "not an append collection with a parent")),
            None => match (schema, collection.parse::<u32>()) {
                (None, Ok(id)) => CollectionId(id),
                _ => return Err(fail(StatusCode::NOT_FOUND, "no such collection")),
            },
        };
        Ok(SeriesKey { coll, parent })
    }
}

/// Exports a space.
///
/// `GET /v1/admin/spaces/{space}/export?tenant=…[&format=jsonl|zip]`: the space as JSON lines (see
/// [`crate::export`]), or with `format=zip` as the export format's zip (see [`crate::export_zip`]; 409 for a
/// private space).
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/export",
    operation_id = "exportSpace",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ExportQuery,
    ),
    responses(
        (status = 200, description = "The space: JSON lines, or the export format's zip with `format=zip`", content(
            (String = "application/x-ndjson"),
            (ExportZip = "application/zip"),
        )),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space as a zip (its data is sealed), or no schema", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn export_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<ExportQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let zip = match q.format.as_deref() {
        None | Some("jsonl") => false,
        Some("zip") => true,
        Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "format must be jsonl or zip")),
    };
    let (tenant, space) = (scope.tenant(&q.tenant)?, parse::<SpaceId>("space", &space)?);
    let info = a
        .store
        .space(tenant, space)
        .await
        .map_err(|e| store_fail(&e))?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such space"))?;
    // A private space is sealed, and without a schema nothing can be named: refused before the audit.
    if zip && let Err(e) = a.gw.server.export_lines(tenant, info.clone()) {
        return Err(fail(StatusCode::CONFLICT, e.to_string()));
    }
    let format = if zip { "zip" } else { "jsonl" };
    let detail = serde_json::json!({ "head": info.seq.0, "mode": mode_name(info.mode), "format": format });
    a.audit(rid, Some(tenant), "space.export", space, detail).await;
    if zip {
        return Ok(crate::export_zip::response(a.clone(), tenant, info));
    }
    let schema = a.gw.server.schema().map(|s| &**s);
    let (collections, latest) = (crate::export::collections(schema), crate::export::latest(schema));
    let residency = a.residency.tenants.get(&tenant).cloned();
    let body = crate::export::body(
        (a.store.clone(), a.gw.server.reads().clone()),
        (tenant, residency),
        info,
        collections,
        latest,
    );
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response())
}
