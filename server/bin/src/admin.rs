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
use serde::Deserialize;
use teisync_auth::{Authenticator, account_id};
use teisync_blobs::{BlobId, blob_prefix};
use teisync_blobstore::{BlobStore, ObjectStream};
use teisync_bus::Bus;
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, Hlc, Points, RecordId, SeriesKey, SpaceId, SpaceStatus, TenantId,
};
use teisync_gateway::{Gateway, RequestId};
use teisync_schema::CollectionKind;
use teisync_server_core::events::status_name;
use teisync_server_core::{Actor, CoreError, SeriesRange, account_key, ops_from_json};
use teisync_storage::{
    AuditEntry, Member, MemberState, NewSpace, ParentUpdate, RecordKey, SpaceInfo, SpaceMode, SpaceUpdate, StoreError,
    SyncStore,
};

pub(crate) struct Admin<S, A, B> {
    pub store: Arc<S>,
    /// Writes as the server and publishes to connected devices.
    pub gw: Arc<Gateway<S, A, B>>,
    pub token: String,
    /// Each tenant's issuers, to turn subjects into accounts.
    pub issuers: HashMap<TenantId, Vec<Issuer>>,
    /// File bytes, deleted with their space (`None`: no files API).
    pub objects: Option<Arc<dyn Objects>>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExportQuery {
    tenant: String,
    /// `jsonl` (the default): the lossless backup of [`crate::export`]; `zip`: the person's readable copy, the
    /// export format of design §8b ([`crate::export_zip`]).
    format: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EraseQuery {
    /// The tenant; without it, every tenant that trusts `issuer`.
    tenant: Option<String>,
    /// The issuer the subject is from; needed without `tenant`, or when the tenant trusts several.
    issuer: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeriesQuery {
    tenant: String,
    /// The lowest key (column 0) wanted.
    from: Option<i64>,
    /// The first key not wanted.
    to: Option<i64>,
    /// The most points to return ([`DEFAULT_POINTS`] by default, at most [`MAX_POINTS`]).
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeriesIn {
    tenant: String,
    /// Integers per point (1 to 64).
    columns: usize,
    /// The points, row after row; column 0 is the key and must not go down.
    values: Vec<i64>,
}

/// The most points a series read returns, and its default.
const MAX_POINTS: u32 = 100_000;
const DEFAULT_POINTS: u32 = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PurgeIn {
    tenant: String,
    /// Tombstones whose deleting change is older than this many days go.
    older_than_days: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuotaIn {
    tenant: String,
    /// The account's file quota in bytes; `null` falls back to `[limits] max_account_file_bytes`.
    file_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpaceIn {
    tenant: String,
    id: Option<String>,
    kind: String,
    /// `private`, `readable` or `server`.
    mode: String,
    parent: Option<String>,
    #[serde(default)]
    members: Vec<MemberIn>,
    /// The account id the space counts toward for account limits; without one, its parent's (if any).
    #[serde(default)]
    account: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MembersIn {
    tenant: String,
    members: Vec<MemberIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangesIn {
    tenant: String,
    /// Ops in the JSON form of `teisync_server_core::ops_from_json`.
    ops: serde_json::Value,
}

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
        .route("/v1/admin/devices/remove", post(remove_devices::<S, A, B>))
        .route("/v1/admin/accounts/{account}/quota", put(set_quota::<S, A, B>).get(get_quota::<S, A, B>))
        .route("/v1/admin/audit", get(audit_log::<S, A, B>))
        .with_state(admin.clone())
        .merge(crate::admin_events::routes(admin.clone()))
        .merge(crate::admin_limits::routes(admin.clone()))
        .merge(crate::admin_feed::routes(admin.clone()))
        .merge(crate::admin_shares::routes(admin.clone()))
        .merge(crate::admin_subjects::routes(admin.clone()))
        .merge(crate::admin_records::routes(admin))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowIn {
    tenant: String,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowIdIn {
    collection: String,
    id: String,
}

/// The app's backend publishes a window: a ranked feed, a post's comments, one account's list.
async fn put_window<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(stream): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<WindowIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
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
                let coll = schema
                    .collection(&i.collection)
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "unknown collection"))?;
                Ok(RecordKey { coll: coll.id, rec: parse("record", &i.id)? })
            })
            .collect::<Result<Vec<_>, Response>>()?;
        Ok::<_, Response>((tenant, space, key, ids))
    })();
    let (tenant, space, key, ids) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.gw.publish_window(tenant, &stream, &key, space, &ids).await {
        Ok(version) => {
            let detail = serde_json::json!({ "space": space.to_string(), "records": ids.len(), "version": version });
            a.audit(rid, Some(tenant), "window.put", stream, detail).await;
            (StatusCode::OK, Json(serde_json::json!({ "version": version }))).into_response()
        }
        Err(e) => core_fail(&e),
    }
}

/// The app's backend writes into a readable or server space as the server device; connected devices get the
/// change live.
async fn write_changes<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<ChangesIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let space: SpaceId = parse("space", &space)?;
        let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
        let ops = ops_from_json(schema, &body.ops).map_err(|(_, why)| fail(StatusCode::BAD_REQUEST, why))?;
        Ok::<_, Response>((tenant, space, ops))
    })();
    let (tenant, space, ops) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.gw.server.write_as_server(tenant, space, ops).await {
        Ok(pushed) => {
            let seq = pushed.head.0;
            a.gw.publish(tenant, pushed).await;
            // Never the values: the log says that something was written, and where.
            a.audit(rid, Some(tenant), "changes.write", space, serde_json::json!({ "seq": seq })).await;
            (StatusCode::CREATED, Json(serde_json::json!({ "seq": seq }))).into_response()
        }
        Err(e) => core_fail(&e),
    }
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

impl<S, A, B> Admin<S, A, B> {
    /// Fails unless the request carries the admin token.
    pub(crate) fn guard(&self, headers: &HeaderMap) -> Result<(), Response> {
        if self.allowed(headers) { Ok(()) } else { Err(fail(StatusCode::UNAUTHORIZED, "admin token required")) }
    }

    /// Constant-time comparison of the bearer token.
    fn allowed(&self, headers: &HeaderMap) -> bool {
        let given = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        given.len() == self.token.len()
            && given.bytes().zip(self.token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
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

    fn members(&self, tenant: TenantId, list: &[MemberIn]) -> Result<Vec<Member>, Response> {
        list.iter()
            .map(|m| {
                if !(1..=3).contains(&m.role) {
                    return Err(fail(StatusCode::BAD_REQUEST, "role must be 1 (admin), 2 (writer) or 3 (reader)"));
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
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    /// Deletes a space and everything in it, then its files; open connections leave it at once. Returns what went.
    async fn remove_space(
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
    async fn erase(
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

async fn create_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<SpaceIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let mode = match body.mode.as_str() {
        "private" => SpaceMode::Private,
        "readable" => SpaceMode::Readable,
        "server" => SpaceMode::Server,
        _ => return fail(StatusCode::BAD_REQUEST, "mode must be private, readable or server"),
    };
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let id = body.id.as_deref().map(|i| parse("id", i)).transpose()?.unwrap_or_else(|| SpaceId::new_v7(now_ms()));
        let parent = body.parent.as_deref().map(|p| parse("parent", p)).transpose()?;
        if body.members.iter().any(|m| m.expires_ms.is_some()) {
            return Err(fail(StatusCode::BAD_REQUEST, "set when memberships end through PUT …/members"));
        }
        let account = body.account.as_deref().map(|x| parse::<AccountId>("account", x)).transpose()?;
        Ok::<_, Response>((tenant, id, parent, account, a.members(tenant, &body.members)?))
    })();
    let (tenant, id, parent, account, members) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    if (!members.is_empty() || mode == SpaceMode::Private) && a.external(&body.kind) {
        return fail(
            StatusCode::BAD_REQUEST,
            "this kind's members come from the external feed, into readable or server spaces",
        );
    }
    if parent.is_some() && mode == SpaceMode::Private {
        return fail(StatusCode::BAD_REQUEST, PRIVATE_PARENT);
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
    let events = match a.gw.server.events().space_created(tenant, &ns, Actor::admin(), now_ms()) {
        Ok(e) => e,
        Err(e) => return core_fail(&e),
    };
    match a.store.create_space_with(tenant, ns, events).await {
        Ok(()) => {
            a.gw.publish_members(tenant, id, &members).await;
            if parent.is_some() {
                a.gw.publish_parent(tenant, id, None).await;
            }
            a.audit(rid, Some(tenant), "space.create", id, detail).await;
            (StatusCode::CREATED, Json(serde_json::json!({ "id": id.to_string() }))).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusIn {
    tenant: String,
    /// `active`, `read_only`, `frozen`, `archived` or `deleting`.
    status: String,
}

/// `PUT /v1/admin/spaces/{space}/status`: only an active space takes writes to its data. Members' open connections
/// hear of it at once.
async fn set_status<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<StatusIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let status = STATUSES.into_iter().find(|s| status_name(*s) == body.status).ok_or_else(|| {
            fail(StatusCode::BAD_REQUEST, "status must be active, read_only, frozen, archived or deleting")
        })?;
        Ok::<_, Response>((parse("tenant", &body.tenant)?, parse("space", &space)?, status))
    })();
    let (tenant, space, status): (TenantId, SpaceId, SpaceStatus) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let info = match a.store.space(tenant, space).await {
        Ok(Some(i)) => i,
        Ok(None) => return store_fail(&StoreError::SpaceNotFound),
        Err(e) => return store_fail(&e),
    };
    if info.status == status {
        return StatusCode::NO_CONTENT.into_response();
    }
    let events = match a.gw.server.events().space_status(tenant, &info, status, Actor::admin(), now_ms()) {
        Ok(e) => e,
        Err(e) => return core_fail(&e),
    };
    let update = SpaceUpdate { status: Some(status), events, ..SpaceUpdate::default() };
    if let Err(e) = a.store.update_space(tenant, space, update).await {
        return store_fail(&e);
    }
    a.gw.publish_space(tenant, space).await;
    let detail = serde_json::json!({ "status": status_name(status), "before": status_name(info.status) });
    a.audit(rid, Some(tenant), "space.status", space, detail).await;
    StatusCode::NO_CONTENT.into_response()
}

/// Why the admin API gives no private space a parent: the server has no key to wrap the space's under the parent's.
const PRIVATE_PARENT: &str = "a private space gets its parent from an admin's device, which wraps its key for it";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParentIn {
    tenant: String,
    /// The new parent; `null` for none. Left out is an error: it would take everyone in through the parent out.
    #[serde(deserialize_with = "nullable")]
    parent: Option<String>,
}

/// A field that may be `null` but not left out.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

/// `PUT /v1/admin/spaces/{space}/parent`: the parent's active members become members of the space, and those of the
/// parent it had before leave it, unless they are in it themselves.
async fn set_parent<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<ParentIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let parent = body.parent.as_deref().map(|p| parse("parent", p)).transpose()?;
        Ok::<_, Response>((parse("tenant", &body.tenant)?, parse("space", &space)?, parent))
    })();
    let (tenant, space, parent): (TenantId, SpaceId, Option<SpaceId>) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.move_space(tenant, space, parent).await {
        Ok(Some(before)) => {
            let name = |p: Option<SpaceId>| p.map(|p| p.to_string());
            let detail = serde_json::json!({ "parent": name(parent), "before": name(before) });
            a.audit(rid, Some(tenant), "space.parent", space, detail).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => r,
    }
}

async fn set_members<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<MembersIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let space: SpaceId = parse("space", &space)?;
        Ok::<_, Response>((tenant, space, a.members(tenant, &body.members)?, a.expiries(tenant, &body.members)?))
    })();
    let (tenant, space, members, expiries) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.space(tenant, space).await {
        Ok(Some(i)) if a.external(&i.kind) => {
            return fail(StatusCode::CONFLICT, "this space's members come from the external feed");
        }
        Ok(_) => {}
        Err(e) => return store_fail(&e),
    }
    if let Err(e) = a.write_members_until(tenant, space, &members, expiries, Actor::admin()).await {
        return core_fail(&e);
    }
    let changed: Vec<_> = members
        .iter()
        .map(|m| serde_json::json!({ "account": m.account.to_string(), "role": m.role, "state": state_name(m.state) }))
        .collect();
    a.audit(rid, Some(tenant), "members.set", space, serde_json::json!({ "members": changed })).await;
    StatusCode::NO_CONTENT.into_response()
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

/// `GET /v1/admin/spaces?tenant=…&after=…&limit=…`: a tenant's spaces in id order; `next` continues.
async fn list_spaces<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let after = q.after.as_deref().map(|s| parse::<SpaceId>("after", s)).transpose()?;
        Ok::<_, Response>((q.tenant()?, after))
    })();
    let (tenant, after) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.spaces_page(tenant, after, q.limit()).await {
        Ok(page) => {
            let next = (page.len() == q.limit() as usize).then(|| page.last().map(|s| s.id.to_string())).flatten();
            let spaces: Vec<_> = page.iter().map(|s| space_json(tenant, s)).collect();
            Json(serde_json::json!({ "spaces": spaces, "next": next })).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/spaces/{space}/members?tenant=…&after=…&limit=…`: members in account id order.
async fn list_members<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let after = q.after.as_deref().map(|s| parse::<AccountId>("after", s)).transpose()?;
        Ok::<_, Response>((q.tenant()?, parse::<SpaceId>("space", &space)?, after))
    })();
    let (tenant, space, after) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.space(tenant, space).await {
        Ok(Some(_)) => {}
        Ok(None) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return store_fail(&e),
    }
    let ends: HashMap<AccountId, i64> = match a.store.member_expiries(tenant, space).await {
        Ok(e) => e.into_iter().collect(),
        Err(e) => return store_fail(&e),
    };
    match a.store.members_page(tenant, space, after, q.limit()).await {
        Ok(page) => {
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
            Json(serde_json::json!({ "members": members, "next": next })).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `DELETE /v1/admin/spaces/{space}?tenant=…`: deletes the space and everything in it, then its files. Open
/// connections leave it at once.
async fn delete_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<TenantQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<SpaceId>("space", &space)?))
    })();
    let (tenant, space) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let info = match a.store.space(tenant, space).await {
        Ok(Some(i)) => i,
        Ok(None) => {
            // A delete that stopped after the space was gone may have left its key.
            return match a.gw.server.shred_gone_space(tenant, space).await {
                Ok(()) => fail(StatusCode::NOT_FOUND, "no such space"),
                Err(e) => core_fail(&e),
            };
        }
        Err(e) => return store_fail(&e),
    };
    // A private space's children name it in their signed logs: their admins take them out first (`detach_space`).
    if info.mode == SpaceMode::Private {
        match a.store.space_children(tenant, space).await {
            Ok(c) if !c.is_empty() => {
                return fail(StatusCode::CONFLICT, "the space has children: their admins detach them first");
            }
            Ok(_) => {}
            Err(e) => return store_fail(&e),
        }
    }
    let detail = match a.remove_space(tenant, &info, Actor::admin()).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    a.audit(rid, Some(tenant), "space.delete", space, detail.clone()).await;
    Json(detail).into_response()
}

/// `POST /v1/admin/spaces/{space}/notify?tenant=…`: pushes a notification to members of the space from the app's
/// backend, with the body members send (`teisync_gateway::NotifyIn`); `members` is every active member. 202
/// `{"id", "recipients"}`. Not audited: it is delivery, like events.
async fn notify_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<TenantQuery>,
    headers: HeaderMap,
    Json(body): Json<teisync_gateway::NotifyIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let space = parse::<SpaceId>("space", &space)?;
        let req = body.request(space).map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, req))
    })();
    let (tenant, req) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let class = req.class.as_str();
    match a.gw.server.notify(tenant, None, req).await {
        Ok((id, n)) => {
            if n > 0 {
                teisync_telemetry::metrics().notify_queued("backend", class);
            }
            (StatusCode::ACCEPTED, Json(serde_json::json!({ "id": id, "recipients": n }))).into_response()
        }
        Err(e) => teisync_gateway::notify_refusal(&e),
    }
}

/// `DELETE /v1/admin/accounts/{subject}?issuer=…&tenant=…`: erases an account, as the app's backend asks once its
/// own deletion is final. Spaces where nobody else is a member are deleted with everything in them (records, log,
/// key log, files); in shared spaces the account's membership ends and what it wrote stays with the space. Then
/// everything kept about the account itself goes (identity, devices, card, recovery, sessions, links, quota, its
/// windows), its open connections close, and an `account.erased` event is written. 204 when it erased something,
/// 404 when there was nothing (already erased, or never seen); both mean done. Safe to repeat after a failure: it
/// picks up where it stopped.
async fn erase_account<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(subject): Path<String>,
    Query(q): Query<EraseQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        a.subject_accounts(q.tenant.as_deref(), q.issuer.as_deref(), &subject)
    })();
    let accounts = match parsed {
        Ok(p) if p.is_empty() => return fail(StatusCode::NOT_FOUND, "no tenant trusts that issuer"),
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut erased = false;
    for (tenant, account) in accounts {
        match a.erase(tenant, account, &subject).await {
            Ok(Some(detail)) => {
                erased = true;
                a.audit(rid.clone(), Some(tenant), "account.erase", account, detail).await;
            }
            Ok(None) => {}
            Err(r) => return r,
        }
    }
    if erased { StatusCode::NO_CONTENT.into_response() } else { fail(StatusCode::NOT_FOUND, "no such account") }
}

/// `DELETE /v1/admin/accounts/{subject}/devices/{device}?issuer=…&tenant=…`: signs one device of an account out, as
/// the app's backend decided (the user revoked it, a session limit evicted it). The device's open connections close,
/// its server sessions end and its tokens are refused from then on, even unexpired ones; the account's other
/// devices are untouched. `204` when removed, `404` when the account or device is unknown or already gone.
async fn remove_device<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((subject, device)): Path<(String, String)>,
    Query(q): Query<EraseQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let device: teisync_foundation::DeviceId = parse("device", &device)?;
        Ok((a.subject_accounts(q.tenant.as_deref(), q.issuer.as_deref(), &subject)?, device))
    })();
    let (accounts, device) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.remove_device(&accounts, &subject, device, rid.as_ref()).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such active device"),
        Err(r) => r,
    }
}

/// The most devices one `POST /v1/admin/devices/remove` takes.
const MAX_REMOVE_BATCH: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveDevicesIn {
    /// The tenant; without it, every tenant that trusts `issuer`.
    tenant: Option<String>,
    /// The issuer the subjects are from.
    issuer: Option<String>,
    /// Report what would be removed, removing nothing.
    #[serde(default)]
    dry_run: bool,
    devices: Vec<RemoveDeviceIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveDeviceIn {
    subject: String,
    device: String,
}

/// `POST /v1/admin/devices/remove` `{"issuer", "tenant"?, "dry_run"?, "devices": [{"subject", "device"}, …]}`: signs
/// out up to 1000 devices, each as `DELETE /v1/admin/accounts/{subject}/devices/{device}` does; for a backfill of
/// devices the app's backend already signed out. Answers `{"removed", "gone", "invalid", "results": [{"subject",
/// "device", "result"}]}` in the order given, where `result` is `removed` (`would_remove` in a dry run), `gone`
/// (unknown or already removed) or `invalid` (with an `error`). Safe to repeat: a second run finds every device
/// gone. A storage failure stops the batch with its error; the devices before it are removed, so run it again.
async fn remove_devices<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<RemoveDevicesIn>,
) -> Response {
    if let Err(r) = a.guard(&headers) {
        return r;
    }
    if body.devices.len() > MAX_REMOVE_BATCH {
        return fail(StatusCode::BAD_REQUEST, format!("at most {MAX_REMOVE_BATCH} devices a call"));
    }
    match a.tenants_of(body.tenant.as_deref(), body.issuer.as_deref()) {
        Ok(t) if t.is_empty() => return fail(StatusCode::NOT_FOUND, "no tenant trusts that issuer"),
        Ok(_) => {}
        Err(r) => return r,
    }
    let (mut removed, mut gone, mut invalid) = (0u32, 0u32, 0u32);
    let mut results = Vec::with_capacity(body.devices.len());
    for item in &body.devices {
        let target = parse::<teisync_foundation::DeviceId>("device", &item.device)
            .and_then(|d| Ok((a.subject_accounts(body.tenant.as_deref(), body.issuer.as_deref(), &item.subject)?, d)));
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
            Err(r) => return r,
        }
        results.push(row);
    }
    let out = serde_json::json!({ "dry_run": body.dry_run, "removed": removed, "gone": gone, "invalid": invalid,
        "results": results });
    Json(out).into_response()
}

/// The message of an error response made by [`fail`].
async fn error_text(r: Response) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.unwrap_or_default();
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    /// The accounts a subject names: in `tenant`, or in every tenant that trusts `issuer`.
    fn subject_accounts(
        &self,
        tenant: Option<&str>,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<Vec<(TenantId, AccountId)>, Response> {
        self.tenants_of(tenant, issuer)?.into_iter().map(|t| Ok((t, self.account(t, issuer, subject)?))).collect()
    }

    /// `tenant`, or every tenant that trusts `issuer`.
    fn tenants_of(&self, tenant: Option<&str>, issuer: Option<&str>) -> Result<Vec<TenantId>, Response> {
        Ok(match (tenant, issuer) {
            (Some(t), _) => vec![parse("tenant", t)?],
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

/// `POST /v1/admin/trash/purge`: deletes the tenant's tombstones whose deleting change is older than
/// `older_than_days` and still in the log.
async fn purge_trash<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<PurgeIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        if body.older_than_days == 0 {
            return Err(fail(StatusCode::BAD_REQUEST, "older_than_days must be at least 1"));
        }
        parse::<TenantId>("tenant", &body.tenant)
    })();
    let tenant = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cutoff = now_ms().saturating_sub(u64::from(body.older_than_days) * 86_400_000);
    match a.store.purge_trash(tenant, Hlc::new(cutoff, 0)).await {
        Ok(n) => {
            let detail = serde_json::json!({ "older_than_days": body.older_than_days, "purged": n });
            a.audit(rid, Some(tenant), "trash.purge", tenant, detail).await;
            Json(serde_json::json!({ "purged": n })).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `PUT /v1/admin/accounts/{account}/quota`: sets an account's own file quota (the plan the app's backend sold it);
/// `file_bytes: null` falls back to the server's default. Files already stored stay; new commits past it wait.
async fn set_quota<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<QuotaIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &body.tenant)?, parse::<AccountId>("account", &account)?))
    })();
    let (tenant, account) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.set_account_file_quota(tenant, account, body.file_bytes).await {
        Ok(()) => {
            let detail = serde_json::json!({ "file_bytes": body.file_bytes });
            a.audit(rid, Some(tenant), "account.quota", account, detail).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/accounts/{account}/quota?tenant=…`: the account's file bytes and quota (its own, if set).
async fn get_quota<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    Query(q): Query<TenantQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<AccountId>("account", &account)?))
    })();
    let (tenant, account) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let own = match a.store.account_file_quota(tenant, account).await {
        Ok(q) => q,
        Err(e) => return store_fail(&e),
    };
    match a.store.account_blob_bytes(tenant, account).await {
        Ok(bytes) => Json(serde_json::json!({ "file_bytes": bytes, "own_quota": own })).into_response(),
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/audit?tenant=…&after=…&limit=…`: the audit log, oldest first; every tenant's without `tenant`.
async fn audit_log<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let tenant = q.tenant.as_deref().map(|t| parse::<TenantId>("tenant", t)).transpose()?;
        let after = match q.after.as_deref() {
            Some(s) => s.parse::<u64>().map_err(|_| fail(StatusCode::BAD_REQUEST, "after is an entry id"))?,
            None => 0,
        };
        Ok::<_, Response>((tenant, after))
    })();
    let (tenant, after) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.audit_page(tenant, after, q.limit()).await {
        Ok(page) => {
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
            Json(serde_json::json!({ "entries": entries, "next": next })).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/spaces/{space}/series/{collection}/{parent}?tenant=…&from=…&to=…&limit=…`: a series' points
/// (design §9b) whose key is in `[from, to)`, chunk by chunk in series order, at most `limit` points (10,000 by
/// default, 100,000 at most). `collection` is the append collection's name in the server's schema, or its id.
/// When `more` is set, `next_from` is where the next page starts. Readable and server spaces only (409 for a
/// private one: its chunks are sealed); a deleted or unknown series reads empty.
async fn read_series<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection, parent)): Path<(String, String, String)>,
    Query(q): Query<SeriesQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let tenant = parse::<TenantId>("tenant", &q.tenant)?;
        let space = parse::<SpaceId>("space", &space)?;
        Ok::<_, Response>((tenant, space, a.series_key(&collection, &parent)?))
    })();
    let (tenant, space, series) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let limit = q.limit.unwrap_or(DEFAULT_POINTS).clamp(1, MAX_POINTS) as usize;
    let range = SeriesRange { from: q.from, to: q.to, limit };
    let read = match a.gw.server.read_series(tenant, space, series, range).await {
        Ok(r) => r,
        Err(e) => return series_fail(&e),
    };
    let points: usize = read.parts.iter().map(|p| p.points.len()).sum();
    let detail =
        serde_json::json!({ "collection": series.coll.0, "parent": series.parent.to_string(), "points": points });
    a.audit(rid, Some(tenant), "series.read", space, detail).await;
    let next_from = read
        .more
        .then(|| read.parts.last().and_then(|p| p.points.keys().last()).map(|k| k.saturating_add(1)))
        .flatten();
    let parts: Vec<_> = read
        .parts
        .iter()
        .map(|p| {
            serde_json::json!({
                "seq": p.seq,
                "id": p.id.to_string(),
                "change": p.change.0,
                "columns": p.points.columns(),
                "values": p.points.values(),
            })
        })
        .collect();
    Json(serde_json::json!({ "parts": parts, "more": read.more, "next_from": next_from })).into_response()
}

/// `POST /v1/admin/spaces/{space}/series/{collection}/{parent}` with `{"tenant", "columns", "values"}`: appends the
/// points (`values` row after row, `columns` per point, at most 65,536 values; column 0 must not go down) to a series
/// as one chunk (design §9b), written as the server the way `changes` writes, so connected devices get it live.
/// `collection` is as for [`read_series`]. Answers 201 with the chunk's number (`seq`), id and log position
/// (`change`). Readable and server spaces only (409 for a private one: its members write its series). Under a schema
/// the parent must be a live record (404 otherwise); a deleted series takes no more chunks (404).
async fn append_series<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection, parent)): Path<(String, String, String)>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let parsed = (|| {
        // The token first: the body is read only for an admin.
        a.guard(&headers)?;
        let body: SeriesIn =
            serde_json::from_slice(&body).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("bad body: {e}")))?;
        let tenant = parse::<TenantId>("tenant", &body.tenant)?;
        let space = parse::<SpaceId>("space", &space)?;
        let series = a.series_key(&collection, &parent)?;
        let points =
            Points::new(body.columns, body.values).map_err(|e| fail(StatusCode::BAD_REQUEST, e.to_string()))?;
        Ok::<_, Response>((tenant, space, series, points))
    })();
    let (tenant, space, series, points) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let appended = match a.gw.server.append_series(tenant, space, series, &points).await {
        Ok(w) => w,
        Err(e) => return series_fail(&e),
    };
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
    (StatusCode::CREATED, Json(out)).into_response()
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

/// `GET /v1/admin/spaces/{space}/export?tenant=…[&format=jsonl|zip]`: the space as JSON lines (see
/// [`crate::export`]), or with `format=zip` as the export format's zip (see [`crate::export_zip`]; 409 for a
/// private space).
async fn export_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<ExportQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let zip = match q.format.as_deref() {
            None | Some("jsonl") => false,
            Some("zip") => true,
            Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "format must be jsonl or zip")),
        };
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<SpaceId>("space", &space)?, zip))
    })();
    let (tenant, space, zip) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let info = match a.store.space(tenant, space).await {
        Ok(Some(i)) => i,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return store_fail(&e),
    };
    // A private space is sealed, and without a schema nothing can be named: refused before the audit.
    if zip && let Err(e) = a.gw.server.export_lines(tenant, info.clone()) {
        return fail(StatusCode::CONFLICT, e.to_string());
    }
    let format = if zip { "zip" } else { "jsonl" };
    let detail = serde_json::json!({ "head": info.seq.0, "mode": mode_name(info.mode), "format": format });
    a.audit(rid, Some(tenant), "space.export", space, detail).await;
    if zip {
        return crate::export_zip::response(a.clone(), tenant, info);
    }
    let schema = a.gw.server.schema().map(|s| &**s);
    let (collections, latest) = (crate::export::collections(schema), crate::export::latest(schema));
    let body = crate::export::body(a.store.clone(), tenant, info, collections, latest);
    ([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response()
}
