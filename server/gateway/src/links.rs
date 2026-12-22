//! Linking a new device from a trusted one over HTTP (design §7.4), with the account's bearer token on both
//! devices. The server relays and checks; it never sees a key. Ids, keys and nonces are hex.
//!
//! - `POST /v1/links` `{"id", "public", "commitment"}`: the new device opens a request (201 `{"expires_ms"}`; 403
//!   `quota` past three open; 404 when the account has no device yet).
//! - `GET /v1/links`: the account's open requests, oldest first: `{"links": [{"id", "public", "created_ms",
//!   "expires_ms", "challenged"}]}`.
//! - `GET /v1/links/{id}`: one request with the steps taken: `challenge`, `reveal`, `answer` (each `null` until set).
//! - `PUT /v1/links/{id}/challenge` `{"nonce"}`: the trusted device's nonce (204; 409 when one was set).
//! - `PUT /v1/links/{id}/reveal` `{"nonce"}`: the new device's nonce, checked against its commitment (204; 400 and
//!   the request ends when it doesn't match).
//! - `PUT /v1/links/{id}/answer` `{"answer"}`: the trusted device's answer, checked against the account's identity
//!   and the request's transcript (204; 403 when it isn't the account's).
//! - `DELETE /v1/links/{id}`: ends a request (204).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::ErrorKind;
use teisync_server_core::CoreError;
use teisync_storage::{DeviceLink, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, principal, unhex, unhex_vec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenIn {
    id: String,
    public: String,
    commitment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceIn {
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerIn {
    answer: String,
}

/// The routes, on the gateway's state.
pub fn links_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/links", get(list::<S, A, B>).post(open::<S, A, B>))
        .route("/v1/links/{id}", get(one::<S, A, B>).delete(cancel::<S, A, B>))
        .route("/v1/links/{id}/challenge", put(challenge::<S, A, B>))
        .route("/v1/links/{id}/reveal", put(reveal::<S, A, B>))
        .route("/v1/links/{id}/answer", put(answer::<S, A, B>))
        .with_state(gw)
}

fn links_refusal(e: &CoreError) -> Response {
    let status = match e {
        CoreError::Refused(ErrorKind::NotFound, _) => StatusCode::NOT_FOUND,
        CoreError::Refused(ErrorKind::Conflict, _) => StatusCode::CONFLICT,
        CoreError::Refused(ErrorKind::TooLarge, _) => StatusCode::PAYLOAD_TOO_LARGE,
        CoreError::Refused(ErrorKind::Quota | ErrorKind::Forbidden, _) => StatusCode::FORBIDDEN,
        e => return refusal(e),
    };
    match e {
        CoreError::Refused(kind, why) => fail_kind(status, *kind, why),
        e => refusal(e),
    }
}

fn link_json(l: &DeviceLink) -> serde_json::Value {
    serde_json::json!({
        "id": hex(&l.id),
        "public": hex(&l.public),
        "commitment": hex(&l.commitment),
        "created_ms": l.created_ms,
        "expires_ms": l.expires_ms,
        "challenge": l.challenge.map(|c| hex(&c)),
        "reveal": l.reveal.map(|r| hex(&r)),
        "answer": l.answer.as_deref().map(hex),
    })
}

fn link_id(id: &str) -> Result<[u8; 16], Response> {
    unhex::<16>(id).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "a link id is 16 bytes of hex"))
}

fn nonce(s: &str) -> Result<[u8; 32], Response> {
    unhex::<32>(s).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "a nonce is 32 bytes of hex"))
}

macro_rules! principal_or_return {
    ($gw:expr, $headers:expr) => {
        match principal(&*$gw.auth, &**$gw.server.store(), &*$gw.clock, $gw.server.limiter(), &$headers).await {
            Ok(p) => p,
            Err(r) => return r,
        }
    };
}

async fn open<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<OpenIn>,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let id = match link_id(&body.id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (Some(public), Some(commit)) = (unhex::<32>(&body.public), unhex::<32>(&body.commitment)) else {
        return fail(StatusCode::BAD_REQUEST, "public and commitment are 32 bytes of hex");
    };
    match gw.server.link_open(p.tenant, p.account, id, public, commit).await {
        Ok(l) => (StatusCode::CREATED, Json(serde_json::json!({ "expires_ms": l.expires_ms }))).into_response(),
        Err(e) => links_refusal(&e),
    }
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = principal_or_return!(gw, headers);
    match gw.server.links(p.tenant, p.account).await {
        Ok(links) => {
            let links: Vec<_> = links
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "id": hex(&l.id),
                        "public": hex(&l.public),
                        "created_ms": l.created_ms,
                        "expires_ms": l.expires_ms,
                        "challenged": l.challenge.is_some(),
                    })
                })
                .collect();
            Json(serde_json::json!({ "links": links })).into_response()
        }
        Err(e) => links_refusal(&e),
    }
}

async fn one<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let id = match link_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match gw.server.link(p.tenant, p.account, id).await {
        Ok(l) => Json(link_json(&l)).into_response(),
        Err(e) => links_refusal(&e),
    }
}

async fn challenge<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NonceIn>,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let (id, n) = match (link_id(&id), nonce(&body.nonce)) {
        (Ok(id), Ok(n)) => (id, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match gw.server.link_challenge(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

async fn reveal<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NonceIn>,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let (id, n) = match (link_id(&id), nonce(&body.nonce)) {
        (Ok(id), Ok(n)) => (id, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match gw.server.link_reveal(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

async fn answer<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AnswerIn>,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let id = match link_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(answer) = unhex_vec(&body.answer) else { return fail(StatusCode::BAD_REQUEST, "answer must be hex") };
    match gw.server.link_answer(p.tenant, p.account, id, &answer).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

async fn cancel<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = principal_or_return!(gw, headers);
    let id = match link_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match gw.server.link_cancel(p.tenant, p.account, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
