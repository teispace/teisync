//! Scheduled notifications over HTTP (design §14.2 B6, dead-man alerts), with the same bearer token as sync; see
//! [`teisync_server_core::scheduled`].
//!
//! - `PUT /v1/scheduled/{name}` `{"space", "to", "class", "collapse_key"?, "sealed", "disclosed"?, "fire_at_ms" |
//!   "silence_ms"}`: arms or re-arms one of the account's timers (200 `{"name", "due_ms"}`). The notification is
//!   the body of `POST /v1/spaces/{space}/notify`, checked the same way, plus when it fires: at `fire_at_ms` (Unix
//!   milliseconds, at most 30 days ahead), or after `silence_ms` (5 s to 7 days) without an extend. Limited per
//!   account (`limits.notify`); at most 16 per account (409 past it). 501 when the server sends no notifications.
//! - `POST /v1/scheduled/{name}/extend` `{"fire_at_ms"?}` (or no body): the heartbeat. A silence timer is due
//!   `silence_ms` from now, or at `fire_at_ms` when given (200 `{"due_ms"}`). 404 once it fired or was cancelled.
//! - `DELETE /v1/scheduled/{name}`: cancels it (204, or 404 when it isn't armed).
//! - `GET /v1/scheduled`: the account's armed timers, without what they send: `{"scheduled": [{"name", "space",
//!   "due_ms", "silence_ms", "created_ms"}]}` (`silence_ms` is null for a set time).
//!
//! Names are per account (1 to 64 letters, digits, `-`, `_`, `.`), so any of the account's devices extends or
//! cancels a timer another one armed. The sealed payload is never logged or returned.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use teisync_auth::{Authenticator, Principal};
use teisync_bus::Bus;
use teisync_foundation::{ErrorKind, SpaceId};
use teisync_server_core::{CoreError, Limited, NotifyClass, ScheduleRequest, When};
use teisync_storage::SyncStore;

use crate::Gateway;
use crate::push::{NotifyIn, ToIn, notify_refusal};
use crate::rest::{fail, fail_kind, limited, principal};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleIn {
    space: String,
    to: ToIn,
    class: NotifyClass,
    #[serde(default)]
    collapse_key: Option<String>,
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    disclosed: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    fire_at_ms: Option<u64>,
    #[serde(default)]
    silence_ms: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtendIn {
    #[serde(default)]
    fire_at_ms: Option<u64>,
}

/// The routes, on the gateway's state.
pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/scheduled", axum::routing::get(list::<S, A, B>))
        .route("/v1/scheduled/{name}", axum::routing::put(arm::<S, A, B>).delete(cancel::<S, A, B>))
        .route("/v1/scheduled/{name}/extend", axum::routing::post(extend::<S, A, B>))
        .with_state(gw)
}

/// The HTTP answer to a refused request.
fn refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Conflict, why) => fail_kind(StatusCode::CONFLICT, ErrorKind::Conflict, why),
        CoreError::Refused(ErrorKind::Retry, why) => fail_kind(StatusCode::SERVICE_UNAVAILABLE, ErrorKind::Retry, why),
        e => notify_refusal(e),
    }
}

async fn who<S: SyncStore, A: Authenticator, B: Bus>(
    gw: &Gateway<S, A, B>,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), headers).await
}

async fn arm<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ScheduleIn>,
) -> Response {
    let p = match who(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = body.space.parse::<SpaceId>() else {
        return fail(StatusCode::BAD_REQUEST, "space is not a valid id");
    };
    let when = match (body.fire_at_ms, body.silence_ms) {
        (Some(at), None) => When::At(at),
        (None, Some(silence)) => When::Silence(silence),
        _ => return fail(StatusCode::BAD_REQUEST, "give fire_at_ms or silence_ms"),
    };
    let notify = NotifyIn {
        to: body.to,
        class: body.class,
        collapse_key: body.collapse_key,
        sealed: body.sealed,
        disclosed: body.disclosed,
    };
    let notify = match notify.request(space) {
        Ok(r) => r,
        Err(why) => return fail(StatusCode::BAD_REQUEST, why),
    };
    if let Err(r) = gw.server.limiter().check(Limited::Notify, None, p.tenant, Some(p.account)) {
        return limited(&r);
    }
    let req = ScheduleRequest { name: name.clone(), when, notify };
    match gw.server.schedule_notify(p.tenant, p.account, req).await {
        Ok(due) => Json(serde_json::json!({ "name": name, "due_ms": due })).into_response(),
        Err(e) => refusal(&e),
    }
}

async fn extend<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match who(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: ExtendIn = if body.iter().all(u8::is_ascii_whitespace) {
        ExtendIn::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "the body is {} or {\"fire_at_ms\": <ms>}"),
        }
    };
    match gw.server.extend_scheduled(p.tenant, p.account, &name, body.fire_at_ms).await {
        Ok(due) => Json(serde_json::json!({ "due_ms": due })).into_response(),
        Err(e) => refusal(&e),
    }
}

async fn cancel<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match who(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.cancel_scheduled(p.tenant, p.account, &name).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such scheduled notification"),
        Err(e) => refusal(&e),
    }
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match who(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.scheduled(p.tenant, p.account).await {
        Ok(all) => {
            let scheduled: Vec<_> = all
                .iter()
                .map(|s| {
                    serde_json::json!({ "name": s.name, "space": s.space.to_string(), "due_ms": s.due_ms,
                        "silence_ms": s.silence_ms, "created_ms": s.created_ms })
                })
                .collect();
            Json(serde_json::json!({ "scheduled": scheduled })).into_response()
        }
        Err(e) => refusal(&e),
    }
}
