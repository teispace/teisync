//! Server-issued sessions over HTTP ([`teisync_auth::Sessions`]), so an app can sign in with any trusted issuer
//! (Sign in with Apple, Google, any OIDC provider) and needs no auth backend of its own:
//!
//! - `POST /v1/auth/exchange` `{"id_token", "device"?}`: checks the ID token like any sync token, once, and answers
//!   `{"access_token", "expires_in", "refresh_token", "refresh_expires_in"}` (seconds). The access token is what the
//!   device sends to sync and the HTTP APIs; `device` (a UUID) binds it to that device.
//! - `POST /v1/auth/refresh` `{"refresh_token"}`: the same answer with a new refresh token; the old one stops
//!   working. Sending a used refresh token again signs that sign-in out everywhere (someone has a copy).
//! - `POST /v1/auth/logout` `{"refresh_token"}`: ends that sign-in (204, also when it was already gone).
//!
//! A refused token answers 401 (sign in again); a busy server 429 with `Retry-After`, or 503.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use teisync_auth::{Authenticator, Sessions};
use teisync_foundation::{AccountId, Clock, DeviceId, TenantId};
use teisync_server_core::{Limited, Limiter};
use teisync_storage::{NewSession, SessionRotation, SyncStore};

use crate::rest::{fail, limited};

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeIn {
    id_token: String,
    #[serde(default)]
    device: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshIn {
    refresh_token: String,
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
        .with_state(api)
}

fn signed_out() -> Response {
    fail(StatusCode::UNAUTHORIZED, "sign in again")
}

fn busy() -> Response {
    fail(StatusCode::SERVICE_UNAVAILABLE, "try again later")
}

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
    if let Err(r) = api.limiter.check(Limited::Http, None, p.tenant, Some(p.account)) {
        return limited(&r);
    }
    // A device the issuer named wins over one the device claims.
    let device = p.device.or(device);
    let mut family = [0u8; 16];
    if getrandom::fill(&mut family).is_err() {
        return busy();
    }
    issue(&api, p.tenant, p.account, device, now, |r| NewSession {
        hash: r.hash,
        family,
        account: p.account,
        device,
        expires_at_ms: r.expires_at_ms,
    })
    .await
}

async fn refresh<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    Json(body): Json<RefreshIn>,
) -> Response {
    let Some((tenant, old)) = Sessions::parse_refresh(&body.refresh_token) else { return signed_out() };
    if let Err(r) = api.limiter.check(Limited::Http, None, tenant, None) {
        return limited(&r);
    }
    let now = api.clock.now_ms();
    let Ok(next) = api.sessions.refresh(tenant, now) else { return busy() };
    match api.store.session_rotate(tenant, old, next.hash, next.expires_at_ms, now).await {
        Ok(SessionRotation::Rotated { account, device }) => answer(&api, tenant, account, device, now, &next),
        Ok(SessionRotation::Reused | SessionRotation::Unknown) => signed_out(),
        Err(_) => busy(),
    }
}

async fn logout<S: SyncStore, A: Authenticator>(
    State(api): State<Arc<SessionApi<S, A>>>,
    Json(body): Json<RefreshIn>,
) -> Response {
    let Some((tenant, token)) = Sessions::parse_refresh(&body.refresh_token) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    if let Err(r) = api.limiter.check(Limited::Http, None, tenant, None) {
        return limited(&r);
    }
    match api.store.session_revoke(tenant, token).await {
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
    answer(api, tenant, account, device, now, &next)
}

fn answer<S, A>(
    api: &SessionApi<S, A>,
    tenant: TenantId,
    account: AccountId,
    device: Option<DeviceId>,
    now: u64,
    refresh: &teisync_auth::RefreshToken,
) -> Response {
    let Ok(access) = api.sessions.access(tenant, account, device, now) else { return busy() };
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
