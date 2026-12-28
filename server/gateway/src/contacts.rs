//! Recovery contacts over HTTP (design §7.4), with the account's bearer token. The server keeps the signed contact
//! set and relays each ask between the account's new device (the owner) and one contact; it never sees a share.
//! Ids, keys and nonces are hex.
//!
//! - `PUT /v1/recovery/contacts` `{"contacts"}`: keeps the caller's contact set, signed by its identity (204).
//! - `GET /v1/recovery/contacts`: the caller's contact set, `{"contacts"}` (404 when none).
//! - `DELETE /v1/recovery/contacts`: forgets it (204; 404 when none).
//! - `POST /v1/recovery/asks` `{"id", "contact", "public", "pq", "commitment"}`: the owner's new device asks the
//!   contact whose identity is `contact` for its share, `pq` its ML-KEM-768 key (optional: a device made before #129
//!   sends none and gets a classic answer) (201 `{"expires_ms"}`; 403 `quota` past eight open).
//! - `GET /v1/recovery/asks`: the open asks the caller is the owner or the contact of, oldest first: `{"asks":
//!   [{"id", "side", "owner", "contact", "created_ms", "expires_ms", "challenged", "answered"}]}` (`side`: `owner`
//!   or `contact`, the caller's).
//! - `GET /v1/recovery/asks/{id}`: one ask with the steps taken (`challenge`, `reveal`, `answer`, each `null` until
//!   set); for the contact also the owner's contact set (`contacts`), to open its share.
//! - `PUT /v1/recovery/asks/{id}/challenge` `{"nonce"}`: the contact's nonce (204; 409 when one was set).
//! - `PUT /v1/recovery/asks/{id}/reveal` `{"nonce"}`: the owner's nonce, checked against its commitment (204; 400 and
//!   the ask ends when it doesn't match).
//! - `PUT /v1/recovery/asks/{id}/answer` `{"answer"}`: the contact's answer, checked against its identity and the
//!   ask's transcript (204; 403 when it isn't the contact's).
//! - `DELETE /v1/recovery/asks/{id}`: ends an ask, from either side (204).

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
use teisync_server_core::{AskSide, CoreError};
use teisync_storage::{ContactAsk, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, person, unhex, unhex_vec};

/// The caller's recovery contact set.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryContactsSet)]
struct SetIn {
    /// Hex of the contact set, signed by the account's identity.
    contacts: String,
}

/// An owner's new device asking a contact for its share.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryAskOpen)]
struct AskIn {
    /// The ask's id: 16 bytes of hex, chosen by the new device.
    id: String,
    /// The contact's identity: 32 bytes of hex.
    contact: String,
    /// The new device's public key: 32 bytes of hex.
    public: String,
    /// The new device's ML-KEM-768 public key (1184 bytes of hex), for a hybrid answer (#129); absent from a
    /// device made before, which gets a classic one.
    #[serde(default)]
    pq: Option<String>,
    /// The commitment to the new device's nonce: 32 bytes of hex.
    commitment: String,
}

/// A recovery ask step's nonce.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryAskNonce)]
struct NonceIn {
    /// 32 bytes of hex.
    nonce: String,
}

/// The contact's answer to a recovery ask.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryAskAnswer)]
struct AnswerIn {
    /// Hex of the answer, checked against the contact's identity and the ask's transcript.
    answer: String,
}

/// The caller's recovery contact set.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `get_set` writes it with `json!`
struct RecoveryContacts {
    /// Hex of the signed contact set.
    contacts: String,
}

/// A recovery ask just opened.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `open` writes it with `json!`
struct RecoveryAskOpened {
    /// When the ask lapses (Unix milliseconds).
    expires_ms: i64,
}

/// The open recovery asks the caller is in.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct RecoveryAskList {
    /// Oldest first.
    asks: Vec<RecoveryAskSummary>,
}

/// An open recovery ask, as listed.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct RecoveryAskSummary {
    /// 16 bytes of hex.
    id: String,
    /// The caller's side: `owner` or `contact`.
    side: String,
    /// The owner's account id (UUID).
    owner: String,
    /// The contact's account id (UUID).
    contact: String,
    /// When it was opened (Unix milliseconds).
    created_ms: i64,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// Whether the contact set its challenge.
    challenged: bool,
    /// Whether the contact answered.
    answered: bool,
}

/// A recovery ask with the steps taken.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `ask_json` and `one` write it with `json!`
struct RecoveryAsk {
    /// 16 bytes of hex.
    id: String,
    /// The owner's account id (UUID).
    owner: String,
    /// The contact's account id (UUID).
    contact: String,
    /// The owner's new device's public key: 32 bytes of hex.
    public: String,
    /// The owner's new device's ML-KEM-768 public key (1184 bytes of hex), `null` when it sent none.
    pq: Option<String>,
    /// The commitment to the owner's nonce: 32 bytes of hex.
    commitment: String,
    /// When it was opened (Unix milliseconds).
    created_ms: i64,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// The contact's nonce (32 bytes of hex), `null` until set.
    challenge: Option<String>,
    /// The owner's nonce (32 bytes of hex), `null` until set.
    reveal: Option<String>,
    /// The contact's answer (hex), `null` until set.
    answer: Option<String>,
    /// For the contact only: hex of the owner's signed contact set, to open its share.
    #[schema(required = false)]
    contacts: Option<String>,
}

/// The routes, on the gateway's state.
pub fn contacts_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/recovery/contacts", get(get_set::<S, A, B>).put(put_set::<S, A, B>).delete(delete_set::<S, A, B>))
        .route("/v1/recovery/asks", get(list::<S, A, B>).post(open::<S, A, B>))
        .route("/v1/recovery/asks/{id}", get(one::<S, A, B>).delete(cancel::<S, A, B>))
        .route("/v1/recovery/asks/{id}/challenge", put(challenge::<S, A, B>))
        .route("/v1/recovery/asks/{id}/reveal", put(reveal::<S, A, B>))
        .route("/v1/recovery/asks/{id}/answer", put(answer::<S, A, B>))
        .with_state(gw)
}

fn contacts_refusal(e: &CoreError) -> Response {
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

fn ask_id(id: &str) -> Result<[u8; 16], Response> {
    unhex::<16>(id).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "an ask id is 16 bytes of hex"))
}

fn nonce(s: &str) -> Result<[u8; 32], Response> {
    unhex::<32>(s).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "a nonce is 32 bytes of hex"))
}

fn ask_json(a: &ContactAsk) -> serde_json::Value {
    let l = &a.link;
    serde_json::json!({
        "id": hex(&l.id),
        "owner": a.owner.to_string(),
        "contact": a.contact.to_string(),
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

macro_rules! person_or_return {
    ($gw:expr, $headers:expr) => {
        match person(&*$gw.auth, &**$gw.server.store(), &*$gw.clock, $gw.server.limiter(), &$headers).await {
            Ok(p) => p,
            Err(r) => return r,
        }
    };
}

macro_rules! or_return {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return r,
        }
    };
}

/// Keeps the caller's recovery contact set.
///
/// `PUT /v1/recovery/contacts`: keeps the caller's contact set, signed by its identity (204).
#[utoipa::path(
    put,
    path = "/v1/recovery/contacts",
    operation_id = "setRecoveryContacts",
    tag = "recovery",
    request_body = SetIn,
    responses(
        (status = 204, description = "Kept"),
        (status = 403, description = "The set isn't signed by the account's identity", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_set<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<SetIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
    let Some(set) = unhex_vec(&body.contacts) else { return fail(StatusCode::BAD_REQUEST, "contacts must be hex") };
    match gw.server.set_recovery_contacts(p.tenant, p.account, &set).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// Reads the caller's recovery contact set.
///
/// `GET /v1/recovery/contacts`: the caller's contact set (404 when none).
#[utoipa::path(
    get,
    path = "/v1/recovery/contacts",
    operation_id = "getRecoveryContacts",
    tag = "recovery",
    responses(
        (status = 200, description = "The set", body = RecoveryContacts),
        (status = 404, description = "The account keeps no recovery contacts", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn get_set<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    match gw.server.recovery_contacts(p.tenant, p.account).await {
        Ok(Some(set)) => Json(serde_json::json!({ "contacts": hex(&set) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "the account keeps no recovery contacts"),
        Err(e) => contacts_refusal(&e),
    }
}

/// Forgets the caller's recovery contact set.
///
/// `DELETE /v1/recovery/contacts`: forgets it (204; 404 when none).
#[utoipa::path(
    delete,
    path = "/v1/recovery/contacts",
    operation_id = "deleteRecoveryContacts",
    tag = "recovery",
    responses(
        (status = 204, description = "Forgotten"),
        (status = 404, description = "The account keeps no recovery contacts", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn delete_set<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    match gw.server.delete_recovery_contacts(p.tenant, p.account).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "the account keeps no recovery contacts"),
        Err(e) => contacts_refusal(&e),
    }
}

/// Asks a recovery contact for its share.
///
/// `POST /v1/recovery/asks`: the owner's new device asks the contact whose identity is `contact` for its share
/// (201; 403 `quota` past eight open). The server relays; it never sees a share.
#[utoipa::path(
    post,
    path = "/v1/recovery/asks",
    operation_id = "openRecoveryAsk",
    tag = "recovery",
    request_body = AskIn,
    responses(
        (status = 201, description = "Opened", body = RecoveryAskOpened),
        (status = 403, description = "Past eight open asks (`quota`), or refused", body = crate::openapi::Error),
        (status = 404, description = "No such contact, or the account keeps no contacts", body = crate::openapi::Error),
        (status = 409, description = "An ask with that id exists", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn open<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<AskIn>,
) -> Response {
    let p = person_or_return!(gw, headers);
    let id = or_return!(ask_id(&body.id));
    let (Some(contact), Some(public), Some(commit)) =
        (unhex::<32>(&body.contact), unhex::<32>(&body.public), unhex::<32>(&body.commitment))
    else {
        return fail(StatusCode::BAD_REQUEST, "contact, public and commitment are 32 bytes of hex");
    };
    let Ok(pq) = body.pq.as_deref().map(|h| unhex_vec(h).ok_or(())).transpose() else {
        return fail(StatusCode::BAD_REQUEST, "pq must be hex");
    };
    match gw.server.ask_open(p.tenant, p.account, contact, id, public, pq, commit).await {
        Ok(a) => (StatusCode::CREATED, Json(serde_json::json!({ "expires_ms": a.link.expires_ms }))).into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// Lists the open recovery asks the caller is in.
///
/// `GET /v1/recovery/asks`: the open asks the caller is the owner or the contact of, oldest first (`side`: `owner`
/// or `contact`, the caller's).
#[utoipa::path(
    get,
    path = "/v1/recovery/asks",
    operation_id = "listRecoveryAsks",
    tag = "recovery",
    responses(
        (status = 200, description = "The open asks", body = RecoveryAskList),
    ),
    security(("device" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    match gw.server.asks(p.tenant, p.account).await {
        Ok(asks) => {
            let asks: Vec<_> = asks
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "id": hex(&a.link.id),
                        "side": if a.owner == p.account { "owner" } else { "contact" },
                        "owner": a.owner.to_string(),
                        "contact": a.contact.to_string(),
                        "created_ms": a.link.created_ms,
                        "expires_ms": a.link.expires_ms,
                        "challenged": a.link.challenge.is_some(),
                        "answered": a.link.answer.is_some(),
                    })
                })
                .collect();
            Json(serde_json::json!({ "asks": asks })).into_response()
        }
        Err(e) => contacts_refusal(&e),
    }
}

/// Reads one recovery ask.
///
/// `GET /v1/recovery/asks/{id}`: one ask with the steps taken (`challenge`, `reveal`, `answer`, each `null` until
/// set); for the contact also the owner's contact set (`contacts`), to open its share.
#[utoipa::path(
    get,
    path = "/v1/recovery/asks/{id}",
    operation_id = "getRecoveryAsk",
    tag = "recovery",
    params(("id" = String, Path, description = "The ask's id: 16 bytes of hex")),
    responses(
        (status = 200, description = "The ask", body = RecoveryAsk),
        (status = 404, description = "No such open ask, or the owner keeps no contacts any more", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn one<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    let id = or_return!(ask_id(&id));
    let (ask, side) = match gw.server.ask(p.tenant, p.account, id).await {
        Ok(v) => v,
        Err(e) => return contacts_refusal(&e),
    };
    let mut out = ask_json(&ask);
    if side == AskSide::Contact {
        // The contact opens its share from the owner's set.
        match gw.server.recovery_contacts(p.tenant, ask.owner).await {
            Ok(Some(set)) => out["contacts"] = serde_json::Value::String(hex(&set)),
            Ok(None) => return fail(StatusCode::NOT_FOUND, "the account keeps no recovery contacts any more"),
            Err(e) => return contacts_refusal(&e),
        }
    }
    Json(out).into_response()
}

/// Sets a recovery ask's challenge.
///
/// `PUT /v1/recovery/asks/{id}/challenge`: the contact's nonce (204; 409 when one was set).
#[utoipa::path(
    put,
    path = "/v1/recovery/asks/{id}/challenge",
    operation_id = "challengeRecoveryAsk",
    tag = "recovery",
    params(("id" = String, Path, description = "The ask's id: 16 bytes of hex")),
    request_body = NonceIn,
    responses(
        (status = 204, description = "Set"),
        (status = 403, description = "Only the contact sets it", body = crate::openapi::Error),
        (status = 404, description = "No such open ask", body = crate::openapi::Error),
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
    let (id, n) = (or_return!(ask_id(&id)), or_return!(nonce(&body.nonce)));
    match gw.server.ask_challenge(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// Reveals the owner's nonce.
///
/// `PUT /v1/recovery/asks/{id}/reveal`: the owner's nonce, checked against its commitment (204; 400 and the ask
/// ends when it doesn't match).
#[utoipa::path(
    put,
    path = "/v1/recovery/asks/{id}/reveal",
    operation_id = "revealRecoveryAsk",
    tag = "recovery",
    params(("id" = String, Path, description = "The ask's id: 16 bytes of hex")),
    request_body = NonceIn,
    responses(
        (status = 204, description = "Revealed"),
        (status = 403, description = "Only the owner reveals", body = crate::openapi::Error),
        (status = 404, description = "No such open ask", body = crate::openapi::Error),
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
    let (id, n) = (or_return!(ask_id(&id)), or_return!(nonce(&body.nonce)));
    match gw.server.ask_reveal(p.tenant, p.account, id, n).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// Answers a recovery ask.
///
/// `PUT /v1/recovery/asks/{id}/answer`: the contact's answer, checked against its identity and the ask's transcript
/// (204; 403 when it isn't the contact's).
#[utoipa::path(
    put,
    path = "/v1/recovery/asks/{id}/answer",
    operation_id = "answerRecoveryAsk",
    tag = "recovery",
    params(("id" = String, Path, description = "The ask's id: 16 bytes of hex")),
    request_body = AnswerIn,
    responses(
        (status = 204, description = "Answered"),
        (status = 403, description = "The answer isn't the contact's", body = crate::openapi::Error),
        (status = 404, description = "No such open ask", body = crate::openapi::Error),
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
    let id = or_return!(ask_id(&id));
    let Some(answer) = unhex_vec(&body.answer) else { return fail(StatusCode::BAD_REQUEST, "answer must be hex") };
    match gw.server.ask_answer(p.tenant, p.account, id, &answer).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// Ends a recovery ask.
///
/// `DELETE /v1/recovery/asks/{id}`: ends an ask, from either side (204).
#[utoipa::path(
    delete,
    path = "/v1/recovery/asks/{id}",
    operation_id = "cancelRecoveryAsk",
    tag = "recovery",
    params(("id" = String, Path, description = "The ask's id: 16 bytes of hex")),
    responses(
        (status = 204, description = "Ended"),
        (status = 404, description = "No such open ask", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn cancel<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = person_or_return!(gw, headers);
    let id = or_return!(ask_id(&id));
    match gw.server.ask_cancel(p.tenant, p.account, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => contacts_refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(put_set, get_set, delete_set, open, list, one, challenge, reveal, answer, cancel))]
pub(crate) struct Doc;
