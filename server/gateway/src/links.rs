//! Linking a new device from a trusted one over HTTP (design §7.4), with the account's bearer token on both
//! devices. The server relays and checks; it never sees a key. Ids, keys and nonces are hex.
//!
//! - `POST /v1/links` `{"id", "public", "pq", "commitment"}`: the new device opens a request, `pq` its ML-KEM-768
//!   key (optional: a device made before #129 sends none and gets a classic answer) (201 `{"expires_ms"}`; 403
//!   `quota` past three open; 404 when the account has no device yet).
//! - `GET /v1/links`: the account's open requests, oldest first: `{"links": [{"id", "public", "pq", "created_ms",
//!   "expires_ms", "challenged"}]}` (`pq` `null` when the new device sent none).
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
use crate::rest::{fail, fail_kind, hex, person, unhex, unhex_vec};

/// A new device's request to be linked.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = LinkOpen)]
struct OpenIn {
    /// The request's id: 16 bytes of hex, chosen by the new device.
    id: String,
    /// The new device's public key: 32 bytes of hex.
    public: String,
    /// The new device's ML-KEM-768 public key (1184 bytes of hex), for a hybrid answer (#129); absent from a
    /// device made before, which gets a classic one.
    #[serde(default)]
    pq: Option<String>,
    /// The commitment to the new device's nonce: 32 bytes of hex.
    commitment: String,
}

/// A link step's nonce.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = LinkNonce)]
struct NonceIn {
    /// 32 bytes of hex.
    nonce: String,
}

/// The trusted device's answer to a link request.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = LinkAnswer)]
struct AnswerIn {
    /// Hex of the answer, checked against the account's identity and the request's transcript.
    answer: String,
}

/// A link request just opened.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `open` writes it with `json!`
struct LinkOpened {
    /// When the request lapses (Unix milliseconds).
    expires_ms: i64,
}

/// The account's open link requests.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct LinkList {
    /// Oldest first.
    links: Vec<LinkSummary>,
}

/// An open link request, as listed.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct LinkSummary {
    /// 16 bytes of hex.
    id: String,
    /// The new device's public key: 32 bytes of hex.
    public: String,
    /// The new device's ML-KEM-768 public key (1184 bytes of hex), `null` when it sent none.
    pq: Option<String>,
    /// When it was opened (Unix milliseconds).
    created_ms: i64,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// Whether a trusted device set its challenge.
    challenged: bool,
}

/// A link request with the steps taken.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `link_json` writes it with `json!`
struct Link {
    /// 16 bytes of hex.
    id: String,
    /// The new device's public key: 32 bytes of hex.
    public: String,
    /// The new device's ML-KEM-768 public key (1184 bytes of hex), `null` when it sent none.
    pq: Option<String>,
    /// The commitment to the new device's nonce: 32 bytes of hex.
    commitment: String,
    /// When it was opened (Unix milliseconds).
    created_ms: i64,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// The trusted device's nonce (32 bytes of hex), `null` until set.
    challenge: Option<String>,
    /// The new device's nonce (32 bytes of hex), `null` until set.
    reveal: Option<String>,
    /// The trusted device's answer (hex), `null` until set.
    answer: Option<String>,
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
        "pq": l.pq.as_deref().map(hex),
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

macro_rules! person_or_return {
    ($gw:expr, $headers:expr) => {
        match person(&*$gw.auth, &**$gw.server.store(), &*$gw.clock, $gw.server.limiter(), &$headers).await {
            Ok(p) => p,
            Err(r) => return r,
        }
    };
}

/// Opens a request to link this new device.
///
/// `POST /v1/links`: the new device opens a request (201; 403 `quota` past three open; 404 when the account has no
/// device yet). The server relays and checks; it never sees a key.
#[utoipa::path(
    post,
    path = "/v1/links",
    operation_id = "openLink",
    tag = "links",
    request_body = OpenIn,
    responses(
        (status = 201, description = "Opened", body = LinkOpened),
        (status = 403, description = "Past three open requests (`quota`), or refused", body = crate::openapi::Error),
        (status = 404, description = "The account has no device yet", body = crate::openapi::Error),
        (status = 409, description = "A request with that id exists", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn open<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<OpenIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
    let id = match link_id(&body.id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (Some(public), Some(commit)) = (unhex::<32>(&body.public), unhex::<32>(&body.commitment)) else {
        return fail(StatusCode::BAD_REQUEST, "public and commitment are 32 bytes of hex");
    };
    let Ok(pq) = body.pq.as_deref().map(|h| unhex_vec(h).ok_or(())).transpose() else {
        return fail(StatusCode::BAD_REQUEST, "pq must be hex");
    };
    match gw.server.link_open(p.tenant, p.account, id, public, pq, commit).await {
        Ok(l) => (StatusCode::CREATED, Json(serde_json::json!({ "expires_ms": l.expires_ms }))).into_response(),
        Err(e) => links_refusal(&e),
    }
}

/// Lists the account's open link requests.
///
/// `GET /v1/links`: the account's open requests, oldest first.
#[utoipa::path(
    get,
    path = "/v1/links",
    operation_id = "listLinks",
    tag = "links",
    responses((status = 200, description = "The open requests", body = LinkList)),
    security(("device" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    match gw.server.links(p.tenant, p.account).await {
        Ok(links) => {
            let links: Vec<_> = links
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "id": hex(&l.id),
                        "public": hex(&l.public),
                        "pq": l.pq.as_deref().map(hex),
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

/// Reads one link request.
///
/// `GET /v1/links/{id}`: one request with the steps taken: `challenge`, `reveal`, `answer` (each `null` until set).
#[utoipa::path(
    get,
    path = "/v1/links/{id}",
    operation_id = "getLink",
    tag = "links",
    params(("id" = String, Path, description = "The request's id: 16 bytes of hex")),
    responses(
        (status = 200, description = "The request", body = Link),
        (status = 404, description = "No such open request", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn one<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    let id = match link_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match gw.server.link(p.tenant, p.account, id).await {
        Ok(l) => Json(link_json(&l)).into_response(),
        Err(e) => links_refusal(&e),
    }
}

/// Sets a link request's challenge.
///
/// `PUT /v1/links/{id}/challenge`: the trusted device's nonce (204; 409 when one was set).
#[utoipa::path(
    put,
    path = "/v1/links/{id}/challenge",
    operation_id = "challengeLink",
    tag = "links",
    params(("id" = String, Path, description = "The request's id: 16 bytes of hex")),
    request_body = NonceIn,
    responses(
        (status = 204, description = "Set"),
        (status = 404, description = "No such open request", body = crate::openapi::Error),
        (status = 409, description = "A challenge was set already", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn challenge<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NonceIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
    let (id, n) = match (link_id(&id), nonce(&body.nonce)) {
        (Ok(id), Ok(n)) => (id, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match gw.server.link_challenge(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

/// Reveals the new device's nonce.
///
/// `PUT /v1/links/{id}/reveal`: the new device's nonce, checked against its commitment (204; 400 and the request
/// ends when it doesn't match).
#[utoipa::path(
    put,
    path = "/v1/links/{id}/reveal",
    operation_id = "revealLink",
    tag = "links",
    params(("id" = String, Path, description = "The request's id: 16 bytes of hex")),
    request_body = NonceIn,
    responses(
        (status = 204, description = "Revealed"),
        (status = 404, description = "No such open request", body = crate::openapi::Error),
        (status = 409, description = "Out of order, or revealed already", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn reveal<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NonceIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
    let (id, n) = match (link_id(&id), nonce(&body.nonce)) {
        (Ok(id), Ok(n)) => (id, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match gw.server.link_reveal(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => links_refusal(&e),
    }
}

/// Answers a link request.
///
/// `PUT /v1/links/{id}/answer`: the trusted device's answer, checked against the account's identity and the
/// request's transcript (204; 403 when it isn't the account's).
#[utoipa::path(
    put,
    path = "/v1/links/{id}/answer",
    operation_id = "answerLink",
    tag = "links",
    params(("id" = String, Path, description = "The request's id: 16 bytes of hex")),
    request_body = AnswerIn,
    responses(
        (status = 204, description = "Answered"),
        (status = 403, description = "The answer isn't the account's", body = crate::openapi::Error),
        (status = 404, description = "No such open request", body = crate::openapi::Error),
        (status = 409, description = "Out of order, or answered already", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn answer<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AnswerIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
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

/// Ends a link request.
///
/// `DELETE /v1/links/{id}`: ends a request (204).
#[utoipa::path(
    delete,
    path = "/v1/links/{id}",
    operation_id = "cancelLink",
    tag = "links",
    params(("id" = String, Path, description = "The request's id: 16 bytes of hex")),
    responses(
        (status = 204, description = "Ended"),
        (status = 404, description = "No such open request", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn cancel<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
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
#[openapi(paths(open, list, one, challenge, reveal, answer, cancel))]
pub(crate) struct Doc;
