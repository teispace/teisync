//! Server-issued sessions over HTTP ([`teisync_auth::Sessions`]), so an app can sign in with any trusted issuer
//! (Sign in with Apple, Google, any OIDC provider) and needs no auth backend of its own:
//!
//! - `POST /v1/auth/exchange` `{"id_token", "device"?}`: checks the ID token like any sync token, once, and answers
//!   `{"access_token", "expires_in", "refresh_token", "refresh_expires_in"}` (seconds). The access token is what the
//!   device sends to sync and the HTTP APIs; `device` (a UUID) binds it to that device.
//! - `POST /v1/auth/refresh` `{"refresh_token"}`: the same answer with a new refresh token; the old one stops
//!   working. Sending the old token again within [`REFRESH_GRACE`] of that refresh, while the new one is unused,
//!   answers the very same pair: the device lost the first answer. Any other reuse signs that sign-in out
//!   everywhere (someone has a copy).
//! - `POST /v1/auth/logout` `{"refresh_token"}`: ends that sign-in (204, also when it was already gone).
//! - `POST /v1/auth/logout-all`, with the person's own sign-in as `Authorization`: ends every sign-in of the account,
//!   on every device (204). The admin API does the same for an account (`DELETE /v1/admin/accounts/{account}/sessions`).
//!
//! A sign-in lasts at most the configured whole lifetime (`max_family_secs`) from its exchange, however often it is
//! refreshed; then the refresh answers 401 and the device signs in with its issuer again.
//!
//! Removing a device (`DELETE /v1/devices/{id}`) ends every session bound to it, and every session of the account
//! bound to no device (one of them may be the removed device's). A removed registered device can
//! neither refresh nor sign in again bound to its id (403). Its access tokens stop working for sync at once (the
//! handshake checks the device) and lapse within the access TTL elsewhere.
//!
//! A refused token answers 401 (sign in again); a busy server 429 with `Retry-After`, or 503.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use teisync_auth::{Authenticator, RefreshToken, Sessions};
use teisync_foundation::{AccountId, Clock, DeviceId, TenantId};
use teisync_server_core::{Limited, Limiter, Who};
use teisync_storage::{NewSession, SessionRotation, SyncStore};

use crate::rest::{fail, limited, principal};

/// How long after a refresh its old refresh token still answers the same new pair, for a device that lost the
/// answer (a dropped connection, an app killed mid-request). Past it, or once the new token was used, reuse ends
/// the sign-in.
pub const REFRESH_GRACE: Duration = Duration::from_secs(30);

/// What the session routes need.
pub struct SessionApi<S, A> {
    /// Where refresh tokens are kept.
    pub store: Arc<S>,
    /// Checks the ID tokens being exchanged.
    pub auth: Arc<A>,
    /// Signs access tokens and makes refresh tokens.
    pub sessions: Arc<Sessions>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// Rate limits, per tenant and account.
    pub limiter: Arc<Limiter>,
}

/// An ID token to exchange for a server session.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionExchange)]
struct ExchangeIn {
    /// The ID token from one of the tenant's trusted issuers, checked like any sync token (never a session's own
    /// access token).
    id_token: String,
    /// The device (a UUID) to bind the session to; a device the issuer names wins over it.
    #[serde(default)]
    device: Option<String>,
}

/// A session's refresh token.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionRefresh)]
struct RefreshIn {
    /// The refresh token from the last exchange or refresh.
    refresh_token: String,
}

/// A session's tokens.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `answer` writes it with `json!`
struct SessionTokens {
    /// What the device sends to sync and the HTTP APIs as `Authorization: Bearer …`.
    access_token: String,
    /// Always `Bearer`.
    token_type: String,
    /// Seconds until the access token expires.
    expires_in: u64,
    /// What `/v1/auth/refresh` and `/v1/auth/logout` take; keep it secret.
    refresh_token: String,
    /// Seconds until the refresh token expires.
    refresh_expires_in: u64,
}

impl<S, A> std::fmt::Debug for SessionApi<S, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionApi").field("sessions", &self.sessions).finish_non_exhaustive()
    }
}

/// The routes.
pub fn sessions_router<S: SyncStore, A: Authenticator>(api: Arc<SessionApi<S, A>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/auth/exchange", post(exchange::<S, A>))
        .route("/v1/auth/refresh", post(refresh::<S, A>))
        .route("/v1/auth/logout", post(logout::<S, A>))
        .route("/v1/auth/logout-all", post(logout_all::<S, A>))
        .with_state(api)
}

fn signed_out() -> Response {
    fail(StatusCode::UNAUTHORIZED, "sign in again")
}

fn busy() -> Response {
    fail(StatusCode::SERVICE_UNAVAILABLE, "try again later")
}

/// Exchanges an ID token for a server session.
///
/// `POST /v1/auth/exchange`: checks the ID token (in the body, so the route takes no `Authorization`) like any sync
/// token, once, and answers an access token and a refresh token (lifetimes in seconds). The access token is what the
/// device sends to sync and the HTTP APIs; `device` (a UUID) binds it to that device. A removed registered device
/// can't sign in again bound to its id (403). The answer is never cached (`Cache-Control: no-store`).
#[utoipa::path(
    post,
    path = "/v1/auth/exchange",
    operation_id = "exchangeSession",
    tag = "auth",
    request_body = ExchangeIn,
    responses(
        (status = 200, description = "The session's tokens", body = SessionTokens),
        (status = 401, description = "The ID token is refused: sign in again", body = crate::openapi::Error),
        (status = 403, description = "This device was removed", body = crate::openapi::Error),
        (status = 429, description = "Over the HTTP rate limit", body = crate::openapi::Error,
            headers(("Retry-After" = u64, description = "Seconds to wait before trying again"))),
    ),
    security(()),
)]
async fn exchange<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    Json(body): Json<ExchangeIn>,
) -> Response {
    // A session isn't exchanged for another: a stolen access token mustn't become a long-lived refresh token.
    if api.sessions.is_session_token(&body.id_token) {
        return fail(StatusCode::BAD_REQUEST, "exchange an ID token from a sign-in provider");
    }
    let device = match body.device.as_deref().map(str::parse::<DeviceId>) {
        None => None,
        Some(Ok(d)) => Some(d),
        Some(Err(_)) => return fail(StatusCode::BAD_REQUEST, "device must be a UUID"),
    };
    let now = api.clock.now_ms();
    let Ok(p) = api.auth.authenticate(&body.id_token, now).await else { return signed_out() };
    if let Err(r) = api.limiter.check(Limited::Http, None, &Who::signed_in(p.tenant, p.account, p.device)).await {
        return limited(&r);
    }
    // A device the issuer named wins over one the device claims.
    let device = p.device.or(device);
    match removed(&api, p.tenant, p.account, device).await {
        Ok(false) => {}
        Ok(true) => return fail(StatusCode::FORBIDDEN, "this device was removed"),
        Err(r) => return r,
    }
    // The family id carries the sign-in's start, which bounds how long it may be refreshed (#188).
    let Ok(family) = Sessions::new_family(now) else { return busy() };
    issue(&api, p.tenant, p.account, device, now, |r| NewSession {
        hash: r.hash,
        family,
        account: p.account,
        device,
        expires_at_ms: r.expires_at_ms,
    })
    .await
}

/// Refreshes a server session.
///
/// `POST /v1/auth/refresh`: the refresh token is in the body (no `Authorization`). Answers as the exchange does, with
/// a new refresh token; the old one stops working. Sending the old token again within 30 seconds of that refresh,
/// while the new one is unused, answers the very same pair: the device lost the first answer. Any other reuse signs
/// that sign-in out everywhere (someone has a copy), and answers 401, as does a removed device's token.
#[utoipa::path(
    post,
    path = "/v1/auth/refresh",
    operation_id = "refreshSession",
    tag = "auth",
    request_body = RefreshIn,
    responses(
        (status = 200, description = "The session's new tokens", body = SessionTokens),
        (status = 401, description = "The refresh token is refused: sign in again", body = crate::openapi::Error),
        (status = 429, description = "Over the HTTP rate limit", body = crate::openapi::Error,
            headers(("Retry-After" = u64, description = "Seconds to wait before trying again"))),
    ),
    security(()),
)]
async fn refresh<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    Json(body): Json<RefreshIn>,
) -> Response {
    let now = api.clock.now_ms();
    // Only the address's rate applies (judged before routing). The tenant in a refresh token is the caller's word
    // until the store finds the token, so charging it would let made-up tokens spend another tenant's budget; and
    // a rotation that went through isn't refused afterwards, which could cost the device its sign-in.
    let Some((tenant, old, next)) = api.sessions.successor(&body.refresh_token, now) else { return signed_out() };
    let grace = u64::try_from(REFRESH_GRACE.as_millis()).unwrap_or(u64::MAX);
    let (account, device, family, issued, next) =
        match api.store.session_rotate(tenant, old, next.hash, next.expires_at_ms, now, grace).await {
            Ok(SessionRotation::Rotated { account, device, family }) => (account, device, family, now, next),
            Ok(SessionRotation::Repeated { account, device, family, expires_at_ms }) => {
                // The pair the device missed: the same refresh token, and the access token signed at that rotation.
                let at = expires_at_ms.saturating_sub(api.sessions.refresh_ttl_secs().saturating_mul(1000)).min(now);
                (account, device, family, at, RefreshToken { expires_at_ms, ..next })
            }
            Ok(SessionRotation::Reused | SessionRotation::Unknown) => return signed_out(),
            Err(_) => return busy(),
        };
    // Past the sign-in's whole lifetime: it ends here, the new token with it.
    if api.sessions.family_lapsed(&family, now) {
        return match api.store.session_revoke(tenant, next.hash).await {
            Ok(_) => signed_out(),
            Err(_) => busy(),
        };
    }
    // A device removed while this refresh ran (its sessions were deleted before the new token was stored).
    match removed(&api, tenant, account, device).await {
        Ok(false) => {}
        Ok(true) => {
            if let Some(d) = device {
                let _ = api.store.session_end_device(tenant, account, d).await;
            }
            return signed_out();
        }
        Err(r) => return r,
    }
    // An access token from the first answer that has lapsed since is not worth resending.
    let issued =
        if issued.saturating_add(api.sessions.access_ttl_secs().saturating_mul(1000)) > now { issued } else { now };
    answer(&api, tenant, account, device, issued, now, &next)
}

/// Whether `device` was removed from `account` (no device: no).
async fn removed<S: SyncStore, A>(
    api: &SessionApi<S, A>,
    tenant: TenantId,
    account: AccountId,
    device: Option<DeviceId>,
) -> Result<bool, Response> {
    let Some(d) = device else { return Ok(false) };
    match api.store.device(tenant, account, d).await {
        Ok(row) => Ok(row.is_some_and(|r| r.revoked_ms.is_some())),
        Err(_) => Err(busy()),
    }
}

/// Ends a server session.
///
/// `POST /v1/auth/logout`: ends the sign-in the refresh token (in the body, no `Authorization`) belongs to; 204, also
/// when it was already gone.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    operation_id = "logoutSession",
    tag = "auth",
    request_body = RefreshIn,
    responses(
        (status = 204, description = "Signed out (or already gone)"),
        (status = 429, description = "Over the HTTP rate limit", body = crate::openapi::Error,
            headers(("Retry-After" = u64, description = "Seconds to wait before trying again"))),
    ),
    security(()),
)]
async fn logout<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    Json(body): Json<RefreshIn>,
) -> Response {
    // Only the address's rate (judged before routing): the token's tenant is the caller's word, and charging it
    // would let anyone spend another tenant's budget with made-up tokens.
    let Some((tenant, token)) = Sessions::parse_refresh(&body.refresh_token) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    match api.store.session_revoke(tenant, token).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => busy(),
    }
}

/// Signs an account out everywhere.
///
/// `POST /v1/auth/logout-all`, with the person's own sign-in (an ID token or a session's access token) as
/// `Authorization`: ends every sign-in of the account on every device, the caller's included (204). Access tokens
/// already issued lapse within the access TTL. An API key or support access can't (403).
#[utoipa::path(
    post,
    path = "/v1/auth/logout-all",
    operation_id = "logoutAllSessions",
    tag = "auth",
    responses(
        (status = 204, description = "Every sign-in of the account ended"),
        (status = 401, description = "Sign-in required", body = crate::openapi::Error),
        (status = 403, description = "Not the person's own sign-in", body = crate::openapi::Error),
        (status = 429, description = "Over the HTTP rate limit", body = crate::openapi::Error,
            headers(("Retry-After" = u64, description = "Seconds to wait before trying again"))),
    ),
    security(("device" = [])),
)]
async fn logout_all<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let p = match principal(&*api.auth, &*api.store, &*api.clock, &api.limiter, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if p.credential != teisync_auth::Credential::Token {
        return fail(StatusCode::FORBIDDEN, "only the person's own sign-in signs the account out everywhere");
    }
    match api.store.session_end_account(p.tenant, p.account, false).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => busy(),
    }
}

/// Stores a new refresh token (made by `row` from it) and answers with it and an access token.
async fn issue<S: SyncStore, A: Authenticator>(
    api: &SessionApi<S, A>,
    tenant: TenantId,
    account: AccountId,
    device: Option<DeviceId>,
    now: u64,
    row: impl FnOnce(&teisync_auth::RefreshToken) -> NewSession,
) -> Response {
    let Ok(next) = api.sessions.refresh(tenant, now) else { return busy() };
    if api.store.session_create(tenant, row(&next), now).await.is_err() {
        return busy();
    }
    answer(api, tenant, account, device, now, now, &next)
}

/// The tokens as JSON: an access token signed as of `issued` (an earlier rotation's, for a retry), lifetimes counted
/// from `now`.
fn answer<S, A>(
    api: &SessionApi<S, A>,
    tenant: TenantId,
    account: AccountId,
    device: Option<DeviceId>,
    issued: u64,
    now: u64,
    refresh: &RefreshToken,
) -> Response {
    let Ok(access) = api.sessions.access(tenant, account, device, issued) else { return busy() };
    let secs = |at: u64| at.saturating_sub(now).div_ceil(1000);
    let mut res = Json(serde_json::json!({
        "access_token": access.token,
        "token_type": "Bearer",
        "expires_in": secs(access.expires_at_ms),
        "refresh_token": refresh.token,
        "refresh_expires_in": secs(refresh.expires_at_ms),
    }))
    .into_response();
    // Tokens must never sit in a cache (RFC 6749 §5.1).
    res.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    res
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(exchange, refresh, logout, logout_all))]
pub(crate) struct Doc;
