//! Device keys over HTTP (design §7.2), with the same bearer token as sync:
//!
//! - `POST /v1/devices` `{"cert": "<hex of the postcard DeviceCert>", "card": "<hex of the AccountCard>"}`:
//!   registers this device's signing key, and publishes the account's card (its box key, signed by the same
//!   identity) when given (204). Do it once after sign-in, before pushing to or joining private spaces.
//! - `GET /v1/devices`: the account's devices, oldest first: `{"devices": [{"device", "cert": "<hex>",
//!   "created_ms", "revoked_ms"}]}`. The account checks each certificate itself (they are signed by its
//!   identity); a device that revokes another hands the account's new box key to the active ones.
//! - `DELETE /v1/devices/{device}`: removes one of the account's devices (a lost phone): its key stops working,
//!   its server-issued sessions end (refresh tokens bound to it stop working), its open connections close, and it
//!   can't connect again (204, or 404 when there was neither an active registration nor a session to end).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{DeviceId, ErrorKind};
use teisync_server_core::CoreError;
use teisync_storage::SyncStore;

use crate::Gateway;
use crate::rest::{fail, hex, person, principal, principal_read, unhex_vec};

/// A device's registration.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = DeviceRegistration)]
struct CertIn {
    /// Hex of the postcard `DeviceCert`: this device's signing key, certified by the account's identity.
    cert: String,
    /// Hex of the account's `AccountCard` (its box key, signed by the same identity), to publish it too.
    #[serde(default)]
    card: Option<String>,
}

/// The routes, on the gateway's state.
pub fn devices_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/devices", post(register::<S, A, B>).get(list::<S, A, B>))
        .route("/v1/devices/{device}", delete(remove::<S, A, B>))
        .route("/v1/auth/logout-all", post(logout_all::<S, A, B>))
        .with_state(gw)
}

/// Signs an account out everywhere.
///
/// `POST /v1/auth/logout-all`, with the person's own sign-in (an ID token or a session's access token) as
/// `Authorization`: ends every server sign-in of the account on every device, the caller's included, and closes the
/// account's open connections (204; #188). Its devices sign in with their issuer again; access tokens already issued
/// lapse within the access TTL. An API key or support access can't (403).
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
async fn logout_all<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if p.credential != teisync_auth::Credential::Token {
        return fail(StatusCode::FORBIDDEN, "only the person's own sign-in signs the account out everywhere");
    }
    match gw.server.store().session_end_account(p.tenant, p.account, false).await {
        Ok(_) => {
            gw.publish_signed_out(p.tenant, p.account).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
    }
}

pub(crate) fn refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Forbidden, why) => fail(StatusCode::FORBIDDEN, why),
        CoreError::Refused(_, why) => fail(StatusCode::BAD_REQUEST, why),
        _ => fail(StatusCode::SERVICE_UNAVAILABLE, "try again later"),
    }
}

/// Registers this device's signing key.
///
/// `POST /v1/devices`: registers this device's signing key, and publishes the account's card (its box key, signed
/// by the same identity) when given (204). Do it once after sign-in, before pushing to or joining private spaces.
#[utoipa::path(
    post,
    path = "/v1/devices",
    operation_id = "registerDevice",
    tag = "devices",
    request_body = CertIn,
    responses(
        (status = 204, description = "Registered"),
        (status = 403, description = "The certificate or card is refused", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn register<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<CertIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(cert) = unhex_vec(&body.cert) else { return fail(StatusCode::BAD_REQUEST, "cert must be hex") };
    let card = match body.card.as_deref().map(unhex_vec) {
        Some(None) => return fail(StatusCode::BAD_REQUEST, "card must be hex"),
        Some(Some(c)) => Some(c),
        None => None,
    };
    if let Err(e) = gw.server.register_device(p.tenant, p.account, p.device, &cert).await {
        return refusal(&e);
    }
    if let Some(card) = card
        && let Err(e) = gw.server.register_card(p.tenant, p.account, &card).await
    {
        return refusal(&e);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Lists the account's devices.
///
/// `GET /v1/devices`: the account's devices, oldest first. The account checks each certificate itself (they are
/// signed by its identity); a device that revokes another hands the account's new box key to the active ones. A
/// read-only credential may call it.
#[utoipa::path(
    get,
    path = "/v1/devices",
    operation_id = "listDevices",
    tag = "devices",
    responses((status = 200, description = "The account's devices", body = DeviceList)),
    security(("device" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal_read(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.devices(p.tenant, p.account).await {
        Ok(list) => {
            let devices: Vec<_> = list
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "device": d.device.to_string(),
                        "cert": hex(&d.cert),
                        "created_ms": d.created_ms,
                        "revoked_ms": d.revoked_ms,
                    })
                })
                .collect();
            Json(serde_json::json!({ "devices": devices })).into_response()
        }
        Err(e) => refusal(&e),
    }
}

/// The account's devices.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct DeviceList {
    /// Oldest first.
    devices: Vec<DeviceEntry>,
}

/// One of the account's devices.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct DeviceEntry {
    /// The device id (UUID).
    device: String,
    /// Hex of its postcard `DeviceCert`.
    cert: String,
    /// When it was registered (Unix milliseconds).
    created_ms: i64,
    /// When it was removed (Unix milliseconds), or `null` while it is active.
    revoked_ms: Option<i64>,
}

/// Removes one of the account's devices.
///
/// `DELETE /v1/devices/{device}`: removes one of the account's devices (a lost phone): its key stops working, its
/// server-issued sessions end (refresh tokens bound to it stop working), its open connections close, and it can't
/// connect again (204, or 404 when there was neither an active registration nor a session to end).
#[utoipa::path(
    delete,
    path = "/v1/devices/{device}",
    operation_id = "removeDevice",
    tag = "devices",
    params(("device" = String, Path, description = "The device id (UUID)")),
    responses(
        (status = 204, description = "Removed"),
        (status = 403, description = "Refused", body = crate::openapi::Error),
        (status = 404, description = "No such active device", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn remove<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(device): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(device) = device.parse::<DeviceId>() else { return fail(StatusCode::BAD_REQUEST, "bad device") };
    match gw.server.revoke_device(p.tenant, p.account, device).await {
        Ok(true) => {
            gw.publish_device_removed(p.tenant, p.account, device).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such active device"),
        Err(e) => refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(register, list, remove, logout_all))]
pub(crate) struct Doc;
