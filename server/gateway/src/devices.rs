//! Device keys over HTTP (design §7.2), with the same bearer token as sync:
//!
//! - `POST /v1/devices` `{"cert": "<hex of the postcard DeviceCert>"}`: registers this device's signing key
//!   (204). Do it once after sign-in, before pushing to private spaces.
//! - `DELETE /v1/devices/{device}`: removes one of the account's devices (a lost phone); its key stops working at
//!   its next handshake (204, or 404 when it wasn't active).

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
use crate::rest::{fail, principal, unhex_vec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertIn {
    cert: String,
}

/// The routes, on the gateway's state.
pub fn devices_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/devices", post(register::<S, A, B>))
        .route("/v1/devices/{device}", delete(remove::<S, A, B>))
        .with_state(gw)
}

fn refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Forbidden, why) => fail(StatusCode::FORBIDDEN, why),
        CoreError::Refused(_, why) => fail(StatusCode::BAD_REQUEST, why),
        _ => fail(StatusCode::SERVICE_UNAVAILABLE, "try again later"),
    }
}

async fn register<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<CertIn>,
) -> Response {
    let p = match principal(&*gw.auth, &*gw.clock, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(cert) = unhex_vec(&body.cert) else { return fail(StatusCode::BAD_REQUEST, "cert must be hex") };
    match gw.server.register_device(p.tenant, p.account, p.device, &cert).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => refusal(&e),
    }
}

async fn remove<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(device): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &*gw.clock, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(device) = device.parse::<DeviceId>() else { return fail(StatusCode::BAD_REQUEST, "bad device") };
    match gw.server.revoke_device(p.tenant, p.account, device).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such active device"),
        Err(e) => refusal(&e),
    }
}
