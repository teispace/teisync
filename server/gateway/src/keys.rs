//! Private spaces' keys over HTTP (design §7.3), with the same bearer token as sync. The server stores and relays
//! key events; connected members get them on their sync connection.
//!
//! - `POST /v1/spaces` `{"id": "<uuid>", "kind": "<kind>"}`: creates a private space with the caller as its only
//!   member and admin (201; 200 when the caller already made it; 409 when the id is taken).
//! - `POST /v1/spaces/{space}/keys` `{"events": ["<hex of a postcard KeyPayload>", …]}`: appends key events in one
//!   transaction: membership entries, device certificates, wrapped epoch keys (200 `{"seqs": [..]}`; 409 when
//!   another admin changed the membership first: pull the space's keys and build the change again). Leaving
//!   (`Leave`, signed by the leaver), handing over a role (`SetRole`, by an admin) and the rotation that follows a
//!   leave (`Rotate` and its wrapped keys, by any remaining member) go here too; the log's rules decide who may.
//! - `POST /v1/spaces/{space}/delete` `{"entry": "<hex of a postcard KeyPayload>"}`: deletes a private space on an
//!   admin's signed `Delete` entry (the log's next one). The entry goes to every member's connections, then the
//!   space and everything in it are erased and its files left to garbage collection (200 `{"members": n}`; 403
//!   when the signer isn't an admin; 409 when the log moved on, or the space was deleted with another entry).
//!   Repeating the same entry after a failure finishes the erase.
//! - `GET /v1/accounts/{account}/card`: an account's card, `{"card": "<hex>"}` (404 when it has none). Members
//!   use it to add the account to a space.
//! - `PUT /v1/account/box` `{"card": "<hex>", "box": "<hex>"}`: moves the caller's account to a random box key
//!   after it revoked a device (design §7.3): the new card and the `AccountBox` that seals the key to each device
//!   the account keeps (204; 409 when the account already has a newer one).
//! - `GET /v1/account/box`: the caller's account box, `{"box": "<hex>"}` (404 while the account has none). A
//!   device takes its grant from it.
//! - `PUT /v1/account/identity` `{"change": "<hex of a postcard IdentityChange>", "card": "<hex>", "device":
//!   "<id>"}`: moves the caller's account to a new identity ("lock everything", design §7.3). The change must start
//!   at the pinned identity and the card be the new identity's; `device` (the caller's, as its token names it) and
//!   the devices the change hands the new root key to stay, every other device is removed and its connections
//!   closed, and every recovery envelope goes (200 `{"revoked": ["<id>", …]}`; 403 when the change starts at
//!   another identity).
//! - `GET /v1/account/identity`: the caller's newest identity change, `{"change": "<hex>"}` (404 when it has
//!   none, or when the newest is a fresh start). A device the account kept opens its new root key from it.
//! - `PUT /v1/account/reset` `{"card": "<hex>"}`: starts the caller's account fresh ("start fresh", design §7.3)
//!   on its sign-in alone, when every device and the recovery code are lost: the account is re-pinned to the
//!   card's identity, every device removed and its connections closed, every recovery envelope deleted, and each
//!   private space the account is in gets a reset notice (200 `{"revoked": ["<id>", …]}`; 404 when the account has
//!   no keys yet; 409 when the card is the current identity). Only the identity provider's step-up guards it.
//! - `GET /v1/account/keys`: whether the caller's account has keys yet, `{"keys": true|false}`: true once a
//!   device of the account registered its card. A new phone asks it before it holds any key, to offer "recover or
//!   link" or "create a key"; the answer says nothing else about the account.
//! - `PUT /v1/recovery/{method}` `{"envelope": "<hex>"}`: stores the caller's recovery envelope for a method
//!   (design §7.4): the account root key sealed under a secret the server never sees, signed by the account.
//! - `GET /v1/recovery/{method}`: the caller's envelope, `{"envelope": "<hex>"}` (404 when it has none). A new
//!   device signs in, fetches it and opens it with the secret. Methods starting `passkey-` are refused here.
//! - `PUT /v1/recovery/passkeys/{credential}` `{"wrap": "<hex of a postcard PasskeyWrap>"}`: stores the caller's
//!   passkey wrap for a credential (`credential`: hex of its 32-byte ref, SHA-256 of the WebAuthn credential id).
//!   400 when the wrap names another credential, 403 when another identity signed it, 403 (quota) at 16.
//! - `GET /v1/recovery/passkeys/{credential}`: the wrap, `{"wrap": "<hex>"}` (404 when there is none).
//! - `DELETE /v1/recovery/passkeys/{credential}`: removes it (204; 404 when there was none).
//! - `GET /v1/recovery/passkeys`: `{"passkeys": ["<credential hex>", …]}`, the credentials holding a wrap.
//!
//! The invite-code routes (`/v1/spaces/{space}/invites`, `/v1/invites/{id}/claim`) come with this router; see
//! `invites.rs`.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SpaceId};
use teisync_server_core::{CoreError, MAX_KEY_EVENTS, ROLE_ADMIN};
use teisync_storage::{Member, MemberState, StoreError, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, principal, principal_read, unhex_vec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpaceIn {
    id: String,
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeIn {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrapIn {
    wrap: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoxIn {
    card: String,
    #[serde(rename = "box")]
    account_box: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityIn {
    change: String,
    card: String,
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetIn {
    card: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteIn {
    entry: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysIn {
    events: Vec<String>,
}

/// The routes, on the gateway's state.
pub fn keys_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces", post(create::<S, A, B>))
        .route("/v1/spaces/{space}/keys", post(post_keys::<S, A, B>))
        .route("/v1/spaces/{space}/delete", post(delete::<S, A, B>))
        .route("/v1/accounts/{account}/card", get(card::<S, A, B>))
        .route("/v1/account/box", put(put_box::<S, A, B>).get(get_box::<S, A, B>))
        .route("/v1/account/identity", put(put_identity::<S, A, B>).get(get_identity::<S, A, B>))
        .route("/v1/account/reset", put(put_reset::<S, A, B>))
        .route("/v1/account/keys", get(has_keys::<S, A, B>))
        .route("/v1/recovery/passkeys", get(list_passkeys::<S, A, B>))
        .route(
            "/v1/recovery/passkeys/{credential}",
            put(put_passkey::<S, A, B>).get(get_passkey::<S, A, B>).delete(delete_passkey::<S, A, B>),
        )
        .route("/v1/recovery/{method}", put(put_recovery::<S, A, B>).get(get_recovery::<S, A, B>))
        .with_state(gw.clone())
        .merge(crate::invites::invites_router(gw))
}

fn keys_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Conflict, why) => fail(StatusCode::CONFLICT, why),
        CoreError::Refused(ErrorKind::TooLarge, why) => fail(StatusCode::PAYLOAD_TOO_LARGE, why),
        CoreError::Refused(ErrorKind::Quota, why) => fail_kind(StatusCode::FORBIDDEN, ErrorKind::Quota, why),
        CoreError::Refused(ErrorKind::NotFound, why) => fail(StatusCode::NOT_FOUND, why),
        CoreError::Store(StoreError::SpaceNotFound) => fail(StatusCode::NOT_FOUND, "no such space"),
        e => refusal(e),
    }
}

async fn create<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<SpaceIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = body.id.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    match gw.server.create_private_space(p.tenant, p.account, space, &body.kind).await {
        Ok(true) => {
            // The creator's open connections follow the new space at once.
            let me = Member { account: p.account, role: ROLE_ADMIN, state: MemberState::Active };
            gw.publish_members(p.tenant, space, &[me]).await;
            StatusCode::CREATED.into_response()
        }
        Ok(false) => StatusCode::OK.into_response(),
        Err(e) => {
            if let CoreError::Refused(ErrorKind::Quota, why) = &e
                && why.starts_with("limit_reached")
            {
                teisync_telemetry::metrics().plan_limited("account", "spaces");
            }
            keys_refusal(&e)
        }
    }
}

async fn post_keys<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<KeysIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    if body.events.len() > MAX_KEY_EVENTS {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "too many key events");
    }
    let Some(events) = body.events.iter().map(|e| unhex_vec(e)).collect::<Option<Vec<_>>>() else {
        return fail(StatusCode::BAD_REQUEST, "events must be hex");
    };
    match gw.server.post_keys(p.tenant, p.account, space, events).await {
        Ok(posted) => {
            let seqs: Vec<u64> = posted.seqs.iter().map(|s| s.0).collect();
            gw.publish_keys(p.tenant, posted).await;
            Json(serde_json::json!({ "seqs": seqs })).into_response()
        }
        Err(e) => keys_refusal(&e),
    }
}

async fn delete<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DeleteIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Some(entry) = unhex_vec(&body.entry) else { return fail(StatusCode::BAD_REQUEST, "entry must be hex") };
    match gw.server.delete_private_space(p.tenant, p.account, space, entry).await {
        Ok(erased) => {
            let members = erased.members.len();
            gw.publish_erased(p.tenant, erased).await;
            Json(serde_json::json!({ "members": members })).into_response()
        }
        Err(e) => keys_refusal(&e),
    }
}

async fn card<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(account): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal_read(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(account) = account.parse::<AccountId>() else { return fail(StatusCode::BAD_REQUEST, "bad account id") };
    match gw.server.account_card(p.tenant, account).await {
        Ok(Some(card)) => Json(serde_json::json!({ "card": hex(&card) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "no card for this account"),
        Err(e) => keys_refusal(&e),
    }
}

async fn put_box<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<BoxIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (Some(card), Some(account_box)) = (unhex_vec(&body.card), unhex_vec(&body.account_box)) else {
        return fail(StatusCode::BAD_REQUEST, "card and box must be hex");
    };
    match gw.server.set_account_box(p.tenant, p.account, &card, &account_box).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => keys_refusal(&e),
    }
}

async fn get_box<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.account_box(p.tenant, p.account).await {
        Ok(Some(b)) => Json(serde_json::json!({ "box": hex(&b) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "this account has no account box"),
        Err(e) => keys_refusal(&e),
    }
}

async fn put_identity<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<IdentityIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (Some(change), Some(card)) = (unhex_vec(&body.change), unhex_vec(&body.card)) else {
        return fail(StatusCode::BAD_REQUEST, "change and card must be hex");
    };
    let Ok(device) = body.device.parse::<DeviceId>() else { return fail(StatusCode::BAD_REQUEST, "bad device") };
    if p.device.is_some_and(|d| d != device) {
        return fail(StatusCode::FORBIDDEN, "the device must be the one the token names");
    }
    match gw.server.change_identity(p.tenant, p.account, device, &change, &card).await {
        Ok(revoked) => {
            for d in &revoked {
                gw.publish_device_removed(p.tenant, p.account, *d).await;
            }
            let revoked: Vec<String> = revoked.iter().map(ToString::to_string).collect();
            Json(serde_json::json!({ "revoked": revoked })).into_response()
        }
        Err(e) => keys_refusal(&e),
    }
}

async fn put_reset<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<ResetIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(card) = unhex_vec(&body.card) else { return fail(StatusCode::BAD_REQUEST, "card must be hex") };
    match gw.server.reset_identity(p.tenant, p.account, &card).await {
        Ok(reset) => {
            for d in &reset.revoked {
                gw.publish_device_removed(p.tenant, p.account, *d).await;
            }
            for posted in reset.posted {
                gw.publish_keys(p.tenant, posted).await;
            }
            let revoked: Vec<String> = reset.revoked.iter().map(ToString::to_string).collect();
            Json(serde_json::json!({ "revoked": revoked })).into_response()
        }
        Err(e) => keys_refusal(&e),
    }
}

async fn get_identity<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.identity_change(p.tenant, p.account).await {
        Ok(Some(c)) => Json(serde_json::json!({ "change": hex(&c) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "this account never changed its identity"),
        Err(e) => keys_refusal(&e),
    }
}

async fn has_keys<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.account_card(p.tenant, p.account).await {
        Ok(card) => Json(serde_json::json!({ "keys": card.is_some() })).into_response(),
        Err(e) => keys_refusal(&e),
    }
}

async fn put_recovery<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(method): Path<String>,
    headers: HeaderMap,
    Json(body): Json<EnvelopeIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(envelope) = unhex_vec(&body.envelope) else {
        return fail(StatusCode::BAD_REQUEST, "envelope must be hex");
    };
    match gw.server.set_recovery(p.tenant, p.account, &method, &envelope).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => keys_refusal(&e),
    }
}

async fn get_recovery<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(method): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.recovery(p.tenant, p.account, &method).await {
        Ok(Some(env)) => Json(serde_json::json!({ "envelope": hex(&env) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "no recovery envelope for this method"),
        Err(e) => keys_refusal(&e),
    }
}

/// The 32-byte credential ref in the path, or a 400.
fn credential(path: &str) -> Result<[u8; 32], Response> {
    crate::rest::unhex::<32>(path).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "credential must be 64 hex characters"))
}

async fn put_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
    Json(body): Json<WrapIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cred = match credential(&cred) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(wrap) = unhex_vec(&body.wrap) else {
        return fail(StatusCode::BAD_REQUEST, "wrap must be hex");
    };
    match gw.server.set_passkey_wrap(p.tenant, p.account, cred, &wrap).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => keys_refusal(&e),
    }
}

async fn get_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cred = match credential(&cred) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match gw.server.passkey_wrap(p.tenant, p.account, cred).await {
        Ok(Some(w)) => Json(serde_json::json!({ "wrap": hex(&w) })).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "no passkey wrap for this credential"),
        Err(e) => keys_refusal(&e),
    }
}

async fn delete_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cred = match credential(&cred) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match gw.server.delete_passkey_wrap(p.tenant, p.account, cred).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no passkey wrap for this credential"),
        Err(e) => keys_refusal(&e),
    }
}

async fn list_passkeys<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match gw.server.passkey_wraps(p.tenant, p.account).await {
        Ok(list) => {
            Json(serde_json::json!({ "passkeys": list.iter().map(|c| hex(c)).collect::<Vec<_>>() })).into_response()
        }
        Err(e) => keys_refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
