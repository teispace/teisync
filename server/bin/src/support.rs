//! Support access (#191): a support operator acts for a user, read-only by default, only after the user approves on
//! one of their own devices, for a bounded time, visibly and revocably.
//!
//! 1. The app's backend, which authenticates its staff, asks: `POST /v1/admin/support/requests` (admin token) with
//!    `{"tenant", "subject", "issuer"?, "operator", "reason", "read_only"? (true), "ttl_secs"? (3600, at most 86400),
//!    "wait_secs"? (86400, at most 7 days)}`. `201` with `request_token` (`tsr_…`), shown this once, and the
//!    request's `id` and `device`.
//! 2. The user's device lists it (`GET /v1/support/requests`, the gateway) and approves or denies it; only the
//!    person's own token may (not an API key, not support access).
//! 3. The backend exchanges the request token (RFC 8693): `POST /v1/admin/support/token` (under `/v1/admin`, so
//!    the admin rate limit and any proxy rule for the admin API cover it), form-encoded, admin token as client
//!    authentication, `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token=tsr_…`,
//!    `subject_token_type=urn:teisync:params:oauth:token-type:support-request`. The answer (RFC 8693 §2.2.1) holds
//!    `access_token` (`tss_…`), which signs in as the request's `device` of the user's account on sync and over HTTP
//!    until the approved window ends. Exchanging again replaces the earlier access token.
//! 4. The user (or the backend: `DELETE /v1/admin/support/requests/{id}?tenant=…`) revokes it: the token is refused
//!    at once and its connections close.
//!
//! `GET /v1/admin/support/requests?tenant=…[&subject=…]` lists requests for the backend. Requests, exchanges and
//! revocations go to the audit log (`support.request`, `support.exchange`, `support.revoke`); the user's decisions
//! too (`support.approve`, `support.deny`). Secrets are stored only as SHA-256.

use std::sync::Arc;

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use axum::{Json, Router};
use serde::Deserialize;
use teisync_auth::{
    AuthError, Authenticator, Credential, OpaqueKind, Principal, hashes_match, new_opaque, new_opaque_for, parse_opaque,
};
use teisync_bus::Bus;
use teisync_foundation::DeviceId;
use teisync_gateway::{RequestId, support_shown};
use teisync_storage::{SupportChange, SupportRequest, SupportState, SyncStore};
use teisync_telemetry::metrics;

use crate::admin::{Admin, fail, store_fail};
use crate::api_keys::{ServerAuth, hex, key_id};

/// RFC 8693's grant type.
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// The subject token type of a support request token.
pub(crate) const SUPPORT_REQUEST_TYPE: &str = "urn:teisync:params:oauth:token-type:support-request";
/// The issued token type.
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// How long access lasts once approved, unless the request says (seconds), and at most.
const DEFAULT_TTL_SECS: u64 = 60 * 60;
const MAX_TTL_SECS: u64 = 24 * 60 * 60;
/// How long a request waits for the user, unless it says (seconds), and at most.
const DEFAULT_WAIT_SECS: u64 = 24 * 60 * 60;
const MAX_WAIT_SECS: u64 = 7 * 24 * 60 * 60;
/// The longest operator label and reason, in bytes.
const MAX_OPERATOR: usize = 255;
const MAX_REASON: usize = 1024;
/// The most requests one list returns.
const LIST_LIMIT: u32 = 1000;

impl<S: SyncStore> ServerAuth<S> {
    /// The principal of support access (`tss_…`), and the result's label for `teisync_support_auth_total`.
    pub(crate) async fn support(&self, token: &str, now_ms: u64) -> (Result<Principal, AuthError>, &'static str) {
        let Some((id, hash)) = parse_opaque(OpaqueKind::SupportAccess, token) else {
            return (Err(AuthError::InvalidApiKey), "unknown");
        };
        let row = match self.store.support_request(id).await {
            Ok(Some(row)) => row,
            Ok(None) => return (Err(AuthError::InvalidApiKey), "unknown"),
            Err(_) => return (Err(AuthError::KeysUnavailable), "unavailable"),
        };
        if !row.token_hash.is_some_and(|h| hashes_match(&h, &hash)) {
            return (Err(AuthError::InvalidApiKey), "wrong_secret");
        }
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        if !self.tenants.contains(&row.tenant) || !row.active_at(now) {
            return (Err(AuthError::InvalidApiKey), "ended");
        }
        // When it was last used, for the user to see (at most once a minute: a write); a failure here doesn't refuse
        // the sign-in.
        if row.apply(&SupportChange::Used, now).is_some() {
            let _ = self.store.support_update(row.tenant, id, SupportChange::Used, now).await;
        }
        let principal = Principal {
            tenant: row.tenant,
            account: row.account,
            subject: format!("support:{}", hex(&row.id)),
            device: Some(row.device),
            expires_at_ms: row.ends_ms.and_then(|t| u64::try_from(t).ok()).unwrap_or(now_ms),
            scopes: vec![scope(&row).to_owned()],
            roles: Vec::new(),
            read_only: row.read_only,
            renew_at_ms: None,
            credential: Credential::Support { operator: row.operator.clone() },
        };
        (Ok(principal), "ok")
    }
}

/// Counts a support sign-in.
pub(crate) fn count(label: &'static str) {
    metrics().support_auth(label);
}

/// The scope a request grants, in OAuth's words.
fn scope(r: &SupportRequest) -> &'static str {
    if r.read_only { "read" } else { "read write" }
}

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> Router {
    Router::new()
        .route("/v1/admin/support/requests", post(create::<S, A, B>).get(list::<S, A, B>))
        .route("/v1/admin/support/requests/{id}", delete(revoke::<S, A, B>))
        .route("/v1/admin/support/token", post(exchange::<S, A, B>))
        .with_state(admin)
}

/// A request for support access to an account.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NewSupportRequest)]
pub(crate) struct CreateIn {
    /// The tenant (UUID).
    tenant: String,
    /// The account, by the subject it signs in with.
    subject: String,
    /// The issuer of that subject; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
    /// Who acts for the user, as the user will see it (1 to 255 bytes).
    operator: String,
    /// Why, as the user will see it (1 to 1024 bytes).
    reason: String,
    /// Read-only access (the default) or read and write.
    #[serde(default = "yes")]
    #[schema(default = true)]
    read_only: bool,
    /// How long access lasts once approved, in seconds (3600 by default, 60 to 86400).
    #[serde(default)]
    ttl_secs: Option<u64>,
    /// How long the request waits for the user, in seconds (86400 by default, 60 to 604800).
    #[serde(default)]
    wait_secs: Option<u64>,
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ListQuery {
    /// The tenant (UUID).
    tenant: String,
    /// Only the requests for the account that signs in with this subject.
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

/// A text field: trimmed, 1 to `max` bytes.
fn text<'a>(what: &str, value: &'a str, max: usize) -> Result<&'a str, Response> {
    let v = value.trim();
    if v.is_empty() || v.len() > max {
        return Err(fail(StatusCode::BAD_REQUEST, format!("{what}: 1 to {max} bytes")));
    }
    Ok(v)
}

/// Seconds within `1..=max` (`default` when left out), as milliseconds.
fn secs(what: &str, value: Option<u64>, default: u64, max: u64) -> Result<i64, Response> {
    let v = value.unwrap_or(default);
    if !(60..=max).contains(&v) {
        return Err(fail(StatusCode::BAD_REQUEST, format!("{what}: 60 to {max} seconds")));
    }
    Ok(i64::try_from(v * 1000).unwrap_or(i64::MAX))
}

/// Asks for support access to an account.
///
/// `POST /v1/admin/support/requests`: the user sees the request on their devices and approves or denies it. 201 with
/// `request_token` (`tsr_…`), shown this once, which `POST /v1/admin/support/token` exchanges for access once
/// approved. Audited (`support.request`).
#[utoipa::path(
    post,
    path = "/v1/admin/support/requests",
    operation_id = "createSupportRequest",
    tag = "admin-support",
    request_body = CreateIn,
    responses(
        (status = 201, description = "Asked; `request_token` is shown only here", body = SupportRequestCreated, headers(("Cache-Control" = String, description = "`no-store`"))),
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
    let scope = a.guard(&headers)?;
    let tenant = scope.tenant(&body.tenant)?;
    let account = a.account(tenant, body.issuer.as_deref(), &body.subject)?;
    let operator = text("operator", &body.operator, MAX_OPERATOR)?.to_owned();
    let reason = text("reason", &body.reason, MAX_REASON)?.to_owned();
    let ttl_ms = secs("ttl_secs", body.ttl_secs, DEFAULT_TTL_SECS, MAX_TTL_SECS)?;
    let wait_ms = secs("wait_secs", body.wait_secs, DEFAULT_WAIT_SECS, MAX_WAIT_SECS)?;
    let token =
        new_opaque(OpaqueKind::SupportRequest).map_err(|e| fail(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    let now = crate::admin::now_ms() as i64;
    let row = SupportRequest {
        id: token.id,
        tenant,
        account,
        device: DeviceId::new_random(),
        operator,
        reason,
        read_only: body.read_only,
        ttl_ms,
        created_ms: now,
        expires_ms: now.saturating_add(wait_ms),
        state: SupportState::Pending,
        decided_ms: None,
        ends_ms: None,
        request_hash: token.hash,
        token_hash: None,
        used_ms: None,
    };
    a.store.support_create(row.clone()).await.map_err(|e| store_fail(&e))?;
    let detail = serde_json::json!({
        "account": account.to_string(), "operator": row.operator, "read_only": row.read_only, "ttl_ms": ttl_ms,
    });
    a.audit(rid, Some(tenant), "support.request", hex(&row.id), detail).await;
    let mut body = support_shown(&row, now);
    body["request_token"] = serde_json::Value::String(token.token);
    Ok(no_store((StatusCode::CREATED, Json(body)).into_response()))
}

/// Lists support requests.
///
/// `GET /v1/admin/support/requests?tenant=…[&subject=…&issuer=…]`: the tenant's requests (or one account's), at most
/// 1000, without secrets.
#[utoipa::path(
    get,
    path = "/v1/admin/support/requests",
    operation_id = "adminListSupportRequests",
    tag = "admin-support",
    params(ListQuery),
    responses(
        (status = 200, description = "The requests", body = SupportRequestsOut),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant = scope.tenant(&q.tenant)?;
    let account = q.subject.as_deref().map(|s| a.account(tenant, q.issuer.as_deref(), s)).transpose()?;
    let rows = a.store.support_requests(tenant, account, LIST_LIMIT).await.map_err(|e| store_fail(&e))?;
    let now = crate::admin::now_ms() as i64;
    let shown: Vec<_> = rows.iter().map(|r| support_shown(r, now)).collect();
    Ok(Json(serde_json::json!({ "requests": shown })).into_response())
}

/// Support requests as the backend lists them.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
#[schema(as = AdminSupportRequests)]
struct SupportRequestsOut {
    /// The requests.
    requests: Vec<SupportRequestOut>,
}

/// A support request as the user and the backend see it (`teisync_gateway::support_shown`): never a secret.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `teisync_gateway::support_shown` writes it with `json!`
#[schema(as = AdminSupportRequest)]
struct SupportRequestOut {
    /// The request's id (32 hex digits).
    id: String,
    /// The account it is for (UUID).
    account: String,
    /// The device support access signs in as (UUID).
    device: String,
    /// Who acts for the user.
    operator: String,
    /// Why.
    reason: String,
    /// Whether access only reads.
    read_only: bool,
    /// `pending`, `lapsed` (never decided in time), `active`, `ended`, `denied` or `revoked`.
    status: String,
    /// When it was asked (Unix milliseconds).
    created_ms: i64,
    /// When it lapses unless decided (Unix milliseconds).
    expires_ms: i64,
    /// When the user decided (Unix milliseconds); `null` until then.
    #[schema(required = true)]
    decided_ms: Option<i64>,
    /// When approved access ends (Unix milliseconds); `null` unless approved.
    #[schema(required = true)]
    ends_ms: Option<i64>,
    /// When support access last signed in (Unix milliseconds, to the minute); `null` before.
    #[schema(required = true)]
    used_ms: Option<i64>,
}

/// A support request just made, with its request token.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `create` writes it with `json!`
struct SupportRequestCreated {
    /// The request's id (32 hex digits).
    id: String,
    /// The account it is for (UUID).
    account: String,
    /// The device support access signs in as (UUID).
    device: String,
    /// Who acts for the user.
    operator: String,
    /// Why.
    reason: String,
    /// Whether access only reads.
    read_only: bool,
    /// `pending`, `lapsed` (never decided in time), `active`, `ended`, `denied` or `revoked`.
    status: String,
    /// When it was asked (Unix milliseconds).
    created_ms: i64,
    /// When it lapses unless decided (Unix milliseconds).
    expires_ms: i64,
    /// When the user decided (Unix milliseconds); `null` until then.
    #[schema(required = true)]
    decided_ms: Option<i64>,
    /// When approved access ends (Unix milliseconds); `null` unless approved.
    #[schema(required = true)]
    ends_ms: Option<i64>,
    /// When support access last signed in (Unix milliseconds, to the minute); `null` before.
    #[schema(required = true)]
    used_ms: Option<i64>,
    /// The request token (`tsr_…`), shown only this once: `POST /v1/admin/support/token` exchanges it.
    request_token: String,
}

/// Revokes a support request.
///
/// `DELETE /v1/admin/support/requests/{id}?tenant=…`: a pending request can't be approved, and active access is
/// refused at once and its connections close. Audited (`support.revoke`).
#[utoipa::path(
    delete,
    path = "/v1/admin/support/requests/{id}",
    operation_id = "adminRevokeSupportRequest",
    tag = "admin-support",
    params(("id" = String, Path, description = "The request's id (32 hex digits)"), TenantQuery),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No pending or active support request with this id", body = teisync_gateway::openapi::Error),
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
    let scope = a.guard(&headers)?;
    let tenant = scope.tenant(&q.tenant)?;
    let id = key_id(&id)?;
    let now = crate::admin::now_ms() as i64;
    let changed =
        a.store.support_update(tenant, id, SupportChange::Revoke(None), now).await.map_err(|e| store_fail(&e))?;
    let Some(row) = changed else {
        return Err(fail(StatusCode::NOT_FOUND, "no pending or active support request with this id"));
    };
    a.gw.publish_reauthenticate(tenant, row.account, row.device).await;
    a.audit(rid, Some(tenant), "support.revoke", hex(&id), serde_json::json!({ "by": "backend" })).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// RFC 8693 §2.1's request, form-encoded.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = SupportTokenExchange)]
pub(crate) struct ExchangeIn {
    /// `urn:ietf:params:oauth:grant-type:token-exchange`.
    grant_type: Option<String>,
    /// The request token (`tsr_…`).
    subject_token: Option<String>,
    /// `urn:teisync:params:oauth:token-type:support-request`.
    subject_token_type: Option<String>,
    /// `urn:ietf:params:oauth:token-type:access_token` when given.
    requested_token_type: Option<String>,
    /// When given, what the user approved: `read`, or `read write`.
    scope: Option<String>,
    /// Refused: the operator is named when the request is made.
    actor_token: Option<String>,
    /// Refused: the token is for this server only.
    resource: Option<String>,
    /// Refused: the token is for this server only.
    audience: Option<String>,
}

/// An OAuth error (RFC 6749 §5.2), never cached.
fn oauth(status: StatusCode, error: &str, description: &str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    no_store((status, Json(body)).into_response())
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

/// Exchanges an approved support request's token for support access.
///
/// `POST /v1/admin/support/token` (RFC 8693 token exchange, form-encoded; the admin token authenticates the client):
/// the answer's `access_token` (`tss_…`) signs in as the request's `device` of the user's account, on sync and over
/// HTTP, until the approved window ends. Exchanging again replaces the earlier access token. Errors are OAuth errors
/// (RFC 6749 §5.2). Audited (`support.exchange`).
#[utoipa::path(
    post,
    path = "/v1/admin/support/token",
    operation_id = "exchangeSupportToken",
    tag = "admin-support",
    request_body(content = ExchangeIn, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Support access (RFC 8693 §2.2.1)", body = SupportAccessToken, headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "An OAuth error: `unsupported_grant_type`, `invalid_request`, `invalid_target`, `invalid_grant` (not a request token, or not approved, or access ended) or `invalid_scope`; plain text when the form doesn't parse", content(
            (OAuthError = "application/json"),
            (String = "text/plain"),
        )),
        (status = 401, description = "`invalid_client`: the admin token is missing or wrong", body = OAuthError),
    ),
    security(("admin" = [])),
)]
async fn exchange<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Form(body): Form<ExchangeIn>,
) -> Response {
    let Ok(client) = a.guard(&headers) else {
        return oauth(StatusCode::UNAUTHORIZED, "invalid_client", "the admin token authenticates the client");
    };
    let bad = |e, d| oauth(StatusCode::BAD_REQUEST, e, d);
    if body.grant_type.as_deref() != Some(TOKEN_EXCHANGE) {
        return bad("unsupported_grant_type", "only token exchange");
    }
    if body.subject_token_type.as_deref() != Some(SUPPORT_REQUEST_TYPE) {
        return bad("invalid_request", "subject_token_type must be a support request");
    }
    if body.requested_token_type.as_deref().is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
        return bad("invalid_request", "only access tokens are issued");
    }
    if body.actor_token.is_some() {
        return bad("invalid_request", "the operator is named when the request is made, not with an actor token");
    }
    if body.resource.is_some() || body.audience.is_some() {
        return bad("invalid_target", "the token is for this server only");
    }
    let parsed = body.subject_token.as_deref().and_then(|t| parse_opaque(OpaqueKind::SupportRequest, t));
    let Some((id, hash)) = parsed else { return bad("invalid_grant", "not a support request token") };
    // A tenant's own admin token exchanges only its tenant's requests; another's reads as no such request.
    let row = match a.store.support_request(id).await {
        Ok(Some(r)) if hashes_match(&r.request_hash, &hash) && client.check(r.tenant).is_ok() => r,
        Ok(_) => return bad("invalid_grant", "not a support request token"),
        Err(e) => return store_fail(&e),
    };
    let granted = scope(&row);
    if body.scope.as_deref().is_some_and(|s| s.split_whitespace().collect::<Vec<_>>().join(" ") != granted) {
        return bad("invalid_scope", "the scope is what the user approved");
    }
    let Ok(token) = new_opaque_for(OpaqueKind::SupportAccess, id) else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "no randomness");
    };
    let now = crate::admin::now_ms() as i64;
    let issued = match a.store.support_update(row.tenant, id, SupportChange::Issue(token.hash), now).await {
        Ok(Some(r)) => r,
        Ok(None) => return bad("invalid_grant", "the request isn't approved, or its access has ended"),
        Err(e) => return store_fail(&e),
    };
    // A token issued before this one is refused from now on; its connections sign in again and fail.
    a.gw.publish_reauthenticate(issued.tenant, issued.account, issued.device).await;
    let ends = issued.ends_ms.unwrap_or(now);
    let detail = serde_json::json!({ "operator": issued.operator, "ends_ms": ends });
    a.audit(rid, Some(issued.tenant), "support.exchange", hex(&id), detail).await;
    let body = serde_json::json!({
        "access_token": token.token,
        "issued_token_type": ACCESS_TOKEN_TYPE,
        "token_type": "Bearer",
        "expires_in": (ends - now).max(0) / 1000,
        "scope": granted,
        "device": issued.device.to_string(),
    });
    no_store(Json(body).into_response())
}

/// Support access, as RFC 8693 §2.2.1 issues it.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `exchange` writes it with `json!`
struct SupportAccessToken {
    /// The access token (`tss_…`): a bearer credential, on sync and over HTTP.
    access_token: String,
    /// `urn:ietf:params:oauth:token-type:access_token`.
    issued_token_type: String,
    /// `Bearer`.
    token_type: String,
    /// Seconds until the approved window ends.
    expires_in: i64,
    /// `read`, or `read write`.
    scope: String,
    /// The device the token signs in as (UUID).
    device: String,
}

/// An OAuth error (RFC 6749 §5.2).
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `oauth` writes it with `json!`
struct OAuthError {
    /// The error code (`invalid_grant`, …).
    error: String,
    /// What went wrong, for a person.
    error_description: String,
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(create, list, revoke, exchange))]
pub(crate) struct Doc;
