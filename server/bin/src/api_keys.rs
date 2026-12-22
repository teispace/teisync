//! API keys for server devices (#191): long-lived bearer credentials a backend process signs in with, on sync and
//! over HTTP, as one device of one account.
//!
//! A key is `tsk_<key id>_<secret>` (see [`teisync_auth::new_api_key`]); the server stores the key id and a hash of
//! the secret, never the key. The key is shown once, when it is made or rotated. [`ServerAuth`] tells keys (and
//! support access, `crate::support`) from JWTs by their prefix and looks them up; everything else goes to the
//! issuers' authenticator.
//!
//! The admin API (`/v1/admin/api-keys`, admin token):
//! - `POST /v1/admin/api-keys` `{"tenant", "subject", "issuer"?, "device"?, "name", "read_only"?, "expires_ms"?}`:
//!   a key for the account the subject names, bound to `device` (a new random one when left out). `201` with
//!   `key`, shown this once.
//! - `GET /v1/admin/api-keys?tenant=…[&subject=…&issuer=…]`: the keys, newest first, without secrets.
//! - `POST /v1/admin/api-keys/{id}/rotate?tenant=…` `{"grace_secs"?}`: a new key with the same scope; the old one
//!   ends after `grace_secs` (0 by default, at most 7 days). `201` with the new `key`.
//! - `DELETE /v1/admin/api-keys/{id}?tenant=…`: ends the key now. `204`; `404` when the tenant has no such key.
//!
//! Revoking or rotating has the device's open connections sign in again at once, on every node, so a revoked key
//! loses them and a rotated one's connections learn when it ends. Every change goes to the audit log
//! (`api_key.create`, `api_key.rotate`, `api_key.revoke`), naming the key by its id only.

use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use serde::Deserialize;
use teisync_auth::{
    API_KEY_PREFIX, AuthError, Authenticator, Credential, OpaqueKind, Principal, TenantAuthenticator, hashes_match,
    new_api_key, parse_api_key,
};
use teisync_bus::Bus;
use teisync_foundation::{DeviceId, TenantId};
use teisync_gateway::RequestId;
use teisync_storage::{ApiKeyRow, SyncStore};
use teisync_telemetry::metrics;

use crate::admin::{Admin, fail, parse, store_fail};

/// A sync connection signed in with a key signs in again at least this often (closing with `retry`, so the device
/// reconnects on its own): a backstop for a revocation whose signal was lost.
const RENEW_MS: u64 = 60 * 60 * 1000;
/// The furthest a key's connection is told it expires, for a key that doesn't.
const FAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;
/// The longest a rotated key keeps working beside its successor.
const MAX_GRACE_SECS: u64 = 7 * 24 * 60 * 60;
/// The most keys one list returns.
const LIST_LIMIT: u32 = 1000;
/// The longest key name, in bytes.
const MAX_NAME: usize = 255;

/// The server's authenticator: API keys by their prefix, every other token by the configured issuers (and the
/// server's own sessions).
pub(crate) struct ServerAuth<S> {
    pub jwt: Arc<TenantAuthenticator>,
    pub store: Arc<S>,
    /// The configured tenants: a key of a tenant the server no longer serves is refused, as its tokens are.
    pub tenants: HashSet<TenantId>,
}

/// The issuers' authenticator (alone, for the session exchange) and the server's, which takes API keys besides.
pub(crate) fn authenticators<S>(
    tenants: Vec<teisync_auth::TenantConfig>,
    store: &Arc<S>,
) -> Result<(Arc<TenantAuthenticator>, Arc<ServerAuth<S>>), AuthError> {
    let ids = tenants.iter().map(|t| t.tenant).collect();
    let jwt = Arc::new(TenantAuthenticator::new(tenants)?);
    Ok((jwt.clone(), Arc::new(ServerAuth { jwt, store: store.clone(), tenants: ids })))
}

impl<S: SyncStore> Authenticator for ServerAuth<S> {
    async fn authenticate(&self, token: &str, now_ms: u64) -> Result<Principal, AuthError> {
        if token.starts_with(API_KEY_PREFIX) {
            let (result, label) = self.api_key(token, now_ms).await;
            metrics().api_key_auth(label);
            return result;
        }
        if token.starts_with(OpaqueKind::SupportAccess.prefix()) {
            let (result, label) = self.support(token, now_ms).await;
            crate::support::count(label);
            return result;
        }
        self.jwt.authenticate(token, now_ms).await
    }
}

impl<S: SyncStore> ServerAuth<S> {
    /// The principal of an API key, and the result's label for `teisync_api_key_auth_total`.
    async fn api_key(&self, token: &str, now_ms: u64) -> (Result<Principal, AuthError>, &'static str) {
        let Some((id, hash)) = parse_api_key(token) else { return (Err(AuthError::InvalidApiKey), "unknown") };
        let row = match self.store.api_key(id).await {
            Ok(Some(row)) => row,
            Ok(None) => return (Err(AuthError::InvalidApiKey), "unknown"),
            Err(_) => return (Err(AuthError::KeysUnavailable), "unavailable"),
        };
        if !hashes_match(&row.hash, &hash) {
            return (Err(AuthError::InvalidApiKey), "wrong_secret");
        }
        if !self.tenants.contains(&row.tenant) {
            return (Err(AuthError::InvalidApiKey), "unknown");
        }
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        if !row.live_at(now) {
            return (Err(AuthError::InvalidApiKey), "ended");
        }
        let ends = row.ends_ms().and_then(|t| u64::try_from(t).ok()).unwrap_or(u64::MAX);
        let renew_at = now_ms.saturating_add(RENEW_MS);
        let principal = Principal {
            tenant: row.tenant,
            account: row.account,
            subject: format!("api-key:{}", hex(&row.id)),
            device: Some(row.device),
            expires_at_ms: ends.min(now_ms.saturating_add(FAR_MS)),
            scopes: Vec::new(),
            roles: Vec::new(),
            read_only: row.read_only,
            renew_at_ms: (renew_at < ends).then_some(renew_at),
            credential: Credential::ApiKey,
        };
        (Ok(principal), "ok")
    }
}

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/api-keys", post(create::<S, A, B>).get(list::<S, A, B>))
        .route("/v1/admin/api-keys/{id}", delete(revoke::<S, A, B>))
        .route("/v1/admin/api-keys/{id}/rotate", post(rotate::<S, A, B>))
        .with_state(admin)
}

/// A new API key.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NewApiKey)]
pub(crate) struct CreateIn {
    /// The tenant (UUID).
    tenant: String,
    /// The account, by the subject it signs in with (a service can have an account of its own).
    subject: String,
    /// The issuer of that subject; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
    /// The device the key signs in as; a new random one when left out.
    #[serde(default)]
    device: Option<String>,
    /// A name for people to tell keys apart (1 to 255 bytes).
    name: String,
    /// The key only reads.
    #[serde(default)]
    read_only: bool,
    /// When the key stops working (Unix milliseconds); never when left out.
    #[serde(default)]
    expires_ms: Option<i64>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ListQuery {
    /// The tenant (UUID).
    tenant: String,
    /// Only the keys of the account that signs in with this subject.
    #[serde(default)]
    subject: Option<String>,
    /// The issuer of that subject; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct TenantQuery {
    /// The tenant (UUID).
    tenant: String,
}

/// How a rotation goes.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ApiKeyRotation)]
pub(crate) struct RotateIn {
    /// How long the old key keeps working beside the new one, in seconds (0 by default, at most 604800: 7 days).
    #[serde(default)]
    grace_secs: u64,
}

/// A key as lists show it: never its secret or hash.
fn shown(k: &ApiKeyRow) -> serde_json::Value {
    serde_json::json!({
        "id": hex(&k.id), "tenant": k.tenant.to_string(), "account": k.account.to_string(),
        "device": k.device.to_string(), "name": k.name, "read_only": k.read_only, "created_ms": k.created_ms,
        "expires_ms": k.expires_ms, "ended_ms": k.ended_ms,
    })
}

/// `201` with the key itself, which is shown only here; not to be cached anywhere.
fn with_secret(k: &ApiKeyRow, key: &str) -> Response {
    let mut body = shown(k);
    body["key"] = serde_json::Value::String(key.to_owned());
    let mut r = (StatusCode::CREATED, Json(body)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A new key for `row`'s scope, stored: the row as stored and the key's text.
async fn issue<S: SyncStore>(store: &S, mut row: ApiKeyRow) -> Result<(ApiKeyRow, String), Response> {
    let key = new_api_key().map_err(|e| fail(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    row.id = key.id;
    row.hash = key.hash;
    store.api_key_create(row.clone()).await.map_err(|e| store_fail(&e))?;
    Ok((row, key.token))
}

/// Makes an API key.
///
/// `POST /v1/admin/api-keys`: a key for the account the subject names, bound to `device` (a new random one when left
/// out). 201 with `key`, shown this once. Audited (`api_key.create`).
#[utoipa::path(
    post,
    path = "/v1/admin/api-keys",
    operation_id = "createApiKey",
    tag = "admin-api-keys",
    request_body = CreateIn,
    responses(
        (status = 201, description = "Made; `key` is shown only here", body = ApiKeyIssued, headers(("Cache-Control" = String, description = "`no-store`: the key is shown only here"))),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn create<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<CreateIn>,
) -> Result<Response, Response> {
    a.guard(&headers)?;
    let tenant = parse::<TenantId>("tenant", &body.tenant)?;
    let account = a.account(tenant, body.issuer.as_deref(), &body.subject)?;
    let device = match body.device.as_deref() {
        Some(d) => parse::<DeviceId>("device", d)?,
        None => DeviceId::new_random(),
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(fail(StatusCode::BAD_REQUEST, "name: 1 to 255 bytes"));
    }
    let now = crate::admin::now_ms() as i64;
    if body.expires_ms.is_some_and(|t| t <= now) {
        return Err(fail(StatusCode::BAD_REQUEST, "expires_ms is in the past"));
    }
    let row = ApiKeyRow {
        id: [0; 16],
        tenant,
        account,
        device,
        name: name.to_owned(),
        hash: [0; 32],
        read_only: body.read_only,
        created_ms: now,
        expires_ms: body.expires_ms,
        ended_ms: None,
    };
    let (row, key) = issue(&*a.store, row).await?;
    let detail = serde_json::json!({
        "account": account.to_string(), "device": device.to_string(), "name": row.name, "read_only": row.read_only,
        "expires_ms": row.expires_ms,
    });
    a.audit(rid, Some(tenant), "api_key.create", hex(&row.id), detail).await;
    Ok(with_secret(&row, &key))
}

/// Lists API keys.
///
/// `GET /v1/admin/api-keys?tenant=…[&subject=…&issuer=…]`: the tenant's keys (or one account's), newest first, at most
/// 1000, without secrets.
#[utoipa::path(
    get,
    path = "/v1/admin/api-keys",
    operation_id = "listApiKeys",
    tag = "admin-api-keys",
    params(ListQuery),
    responses(
        (status = 200, description = "The keys", body = ApiKeysOut),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    a.guard(&headers)?;
    let tenant = parse::<TenantId>("tenant", &q.tenant)?;
    let account = q.subject.as_deref().map(|s| a.account(tenant, q.issuer.as_deref(), s)).transpose()?;
    let keys = a.store.api_keys(tenant, account, LIST_LIMIT).await.map_err(|e| store_fail(&e))?;
    Ok(Json(serde_json::json!({ "keys": keys.iter().map(shown).collect::<Vec<_>>() })).into_response())
}

/// The keys a list shows.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
#[schema(as = ApiKeys)]
struct ApiKeysOut {
    /// Newest first.
    keys: Vec<ApiKeyOut>,
}

/// An API key as lists show it (`shown`): never its secret or hash.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `shown` writes it with `json!`
#[schema(as = ApiKey)]
struct ApiKeyOut {
    /// The key's id (32 hex digits).
    id: String,
    /// The tenant (UUID).
    tenant: String,
    /// The account it signs in as (UUID).
    account: String,
    /// The device it signs in as (UUID).
    device: String,
    /// Its name.
    name: String,
    /// Whether it only reads.
    read_only: bool,
    /// When it was made (Unix milliseconds).
    created_ms: i64,
    /// When it stops working (Unix milliseconds); `null` for never.
    #[schema(required = true)]
    expires_ms: Option<i64>,
    /// When it was revoked, or when it ends after a rotation (Unix milliseconds); `null` while neither.
    #[schema(required = true)]
    ended_ms: Option<i64>,
}

/// A key just made or rotated: as lists show it, and the key itself.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `with_secret` writes it with `json!`
struct ApiKeyIssued {
    /// The key's id (32 hex digits).
    id: String,
    /// The tenant (UUID).
    tenant: String,
    /// The account it signs in as (UUID).
    account: String,
    /// The device it signs in as (UUID).
    device: String,
    /// Its name.
    name: String,
    /// Whether it only reads.
    read_only: bool,
    /// When it was made (Unix milliseconds).
    created_ms: i64,
    /// When it stops working (Unix milliseconds); `null` for never.
    #[schema(required = true)]
    expires_ms: Option<i64>,
    /// `null`: a new key hasn't ended.
    #[schema(required = true)]
    ended_ms: Option<i64>,
    /// The key (`tsk_…`), shown only this once: a bearer credential, on sync and over HTTP.
    key: String,
}

/// A key id from the path (32 hex digits).
pub(crate) fn key_id(text: &str) -> Result<[u8; 16], Response> {
    let bad = || fail(StatusCode::BAD_REQUEST, "id is not an API key id");
    if text.len() != 32 {
        return Err(bad());
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = text.get(i * 2..i * 2 + 2).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or_else(bad)?;
    }
    Ok(id)
}

/// Revokes an API key.
///
/// `DELETE /v1/admin/api-keys/{id}?tenant=…`: ends the key now; the device's open connections sign in again at once
/// (and fail). Audited (`api_key.revoke`).
#[utoipa::path(
    delete,
    path = "/v1/admin/api-keys/{id}",
    operation_id = "revokeApiKey",
    tag = "admin-api-keys",
    params(("id" = String, Path, description = "The key's id (32 hex digits)"), TenantQuery),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "The tenant has no such key", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn revoke<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(id): Path<String>,
    Query(q): Query<TenantQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    a.guard(&headers)?;
    let tenant = parse::<TenantId>("tenant", &q.tenant)?;
    let id = key_id(&id)?;
    let now = crate::admin::now_ms() as i64;
    let Some(row) = a.store.api_key_end(tenant, id, now).await.map_err(|e| store_fail(&e))? else {
        return Err(fail(StatusCode::NOT_FOUND, "no such API key"));
    };
    a.gw.publish_reauthenticate(tenant, row.account, row.device).await;
    a.audit(rid, Some(tenant), "api_key.revoke", hex(&id), serde_json::json!({ "device": row.device.to_string() }))
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Rotates an API key.
///
/// `POST /v1/admin/api-keys/{id}/rotate?tenant=…`: a new key with the same scope; the old one ends after `grace_secs`.
/// The body may be left out. 201 with the new `key`, shown this once. Audited (`api_key.rotate`).
#[utoipa::path(
    post,
    path = "/v1/admin/api-keys/{id}/rotate",
    operation_id = "rotateApiKey",
    tag = "admin-api-keys",
    params(("id" = String, Path, description = "The key's id (32 hex digits)"), TenantQuery),
    request_body = Option<RotateIn>,
    responses(
        (status = 201, description = "The new key; `key` is shown only here", body = ApiKeyIssued, headers(("Cache-Control" = String, description = "`no-store`: the key is shown only here"))),
        (status = 404, description = "The tenant has no such key", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The key has ended: make a new one", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn rotate<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(id): Path<String>,
    Query(q): Query<TenantQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: Option<Json<RotateIn>>,
) -> Result<Response, Response> {
    a.guard(&headers)?;
    let tenant = parse::<TenantId>("tenant", &q.tenant)?;
    let id = key_id(&id)?;
    let grace_secs = body.map(|Json(b)| b.grace_secs).unwrap_or_default();
    if grace_secs > MAX_GRACE_SECS {
        return Err(fail(StatusCode::BAD_REQUEST, "grace_secs: at most 604800 (7 days)"));
    }
    let now = crate::admin::now_ms() as i64;
    let old = match a.store.api_key(id).await.map_err(|e| store_fail(&e))? {
        Some(k) if k.tenant == tenant => k,
        _ => return Err(fail(StatusCode::NOT_FOUND, "no such API key")),
    };
    let key = new_api_key().map_err(|e| fail(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    let new = ApiKeyRow { id: key.id, hash: key.hash, created_ms: now, ended_ms: None, ..old.clone() };
    let ends = now.saturating_add(i64::try_from(grace_secs * 1000).unwrap_or(i64::MAX));
    // One transaction: the successor exists exactly when the old key got its end.
    let rotated = a.store.api_key_rotate(tenant, id, new.clone(), ends, now).await.map_err(|e| store_fail(&e))?;
    if rotated.is_none() {
        return Err(fail(StatusCode::CONFLICT, "the key has ended: make a new one"));
    }
    // Connections on the old key sign in again, and so learn when it ends.
    a.gw.publish_reauthenticate(tenant, old.account, old.device).await;
    let detail = serde_json::json!({ "new": hex(&new.id), "old_ends_ms": ends });
    a.audit(rid, Some(tenant), "api_key.rotate", hex(&id), detail).await;
    Ok(with_secret(&new, &key.token))
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(create, list, revoke, rotate))]
pub(crate) struct Doc;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::AccountId;
    use teisync_storage_sqlite::SqliteStore;

    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    #[tokio::test]
    async fn keys_sign_in_while_they_work_in_a_served_tenant() {
        let path = std::env::temp_dir().join(format!("teisync-api-keys-{}.db", uuid_like()));
        let store = Arc::new(SqliteStore::open(&path).await.unwrap());
        store.migrate().await.unwrap();
        let (served, gone) = (TenantId::new_random(), TenantId::new_random());
        let cfg = |t| {
            let keys = teisync_auth::KeySource::Static(vec![teisync_auth::StaticKey::Hs256DevOnly {
                kid: None,
                secret: vec![7; 32],
            }]);
            teisync_auth::TenantConfig::new(t, "https://auth.test", vec!["x".into()], keys)
        };
        let (_, auth) = authenticators(vec![cfg(served)], &store).unwrap();
        let mut keys = Vec::new();
        for (tenant, ends) in
            [(served, None), (served, Some(NOW as i64 - 1)), (gone, None), (served, Some(NOW as i64 + 60_000))]
        {
            let k = new_api_key().unwrap();
            let row = ApiKeyRow {
                id: k.id,
                tenant,
                account: AccountId::new_random(),
                device: DeviceId::new_random(),
                name: "test".into(),
                hash: k.hash,
                read_only: true,
                created_ms: NOW as i64 - 10,
                expires_ms: None,
                ended_ms: ends,
            };
            store.api_key_create(row.clone()).await.unwrap();
            keys.push((k.token, row));
        }
        let (live, row) = &keys[0];
        let p = auth.authenticate(live, NOW).await.unwrap();
        assert_eq!((p.tenant, p.account, p.device, p.read_only), (row.tenant, row.account, Some(row.device), true));
        assert_eq!(p.renew_at_ms, Some(NOW + RENEW_MS), "never-ending keys sign in again hourly");
        assert_eq!(p.expires_at_ms, NOW + FAR_MS);
        let ending = auth.authenticate(&keys[3].0, NOW).await.unwrap();
        assert_eq!((ending.expires_at_ms, ending.renew_at_ms), (NOW + 60_000, None), "it ends before the renewal");
        assert_eq!(auth.authenticate(&keys[1].0, NOW).await.unwrap_err(), AuthError::InvalidApiKey, "ended");
        assert_eq!(auth.authenticate(&keys[2].0, NOW).await.unwrap_err(), AuthError::InvalidApiKey, "tenant gone");
        // Anything else is the issuers' to judge.
        assert_eq!(auth.authenticate("a.b.c", NOW).await.unwrap_err(), AuthError::Malformed);
        let _ = std::fs::remove_file(&path);
    }

    fn uuid_like() -> String {
        hex(&new_api_key().unwrap().id)
    }
}
