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
//! - `PUT /v1/spaces/{space}/mls/tree/{epoch}` (raw bytes, `application/octet-stream`, up to
//!   `teisync_crypto::mls::MAX_MLS_TREE_BYTES`): stores the MLS ratchet tree of an MLS space's epoch for joining
//!   devices (#186), replacing one stored for it; the space keeps its newest 16 epochs' trees. Only the member whose
//!   `Rotate` started the epoch (204; 400 for a phase-1 or future epoch or an empty tree; 403 for anyone else; 413
//!   over the limit).
//! - `GET /v1/spaces/{space}/mls/tree/{epoch}`: that tree, raw (200 `application/octet-stream`), for a member or
//!   invitee by the space's log (403 for anyone else; 404 when none is stored).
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
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_crypto::mls::MAX_MLS_TREE_BYTES;
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SpaceId};
use teisync_server_core::{CoreError, MAX_KEY_EVENTS, ROLE_ADMIN};
use teisync_storage::{Member, MemberState, StoreError, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, person, principal, principal_read, unhex_vec};

/// A new private space.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NewPrivateSpace)]
struct SpaceIn {
    /// The space id (a UUID the device chose).
    id: String,
    /// The space's kind, from the schema.
    kind: String,
}

/// A recovery envelope.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryEnvelopeSet)]
struct EnvelopeIn {
    /// Hex of the envelope: the account root key sealed under a secret the server never sees, signed by the
    /// account.
    envelope: String,
}

/// A passkey wrap.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = PasskeyWrapSet)]
struct WrapIn {
    /// Hex of a postcard `PasskeyWrap` for the credential in the path.
    wrap: String,
}

/// The account's new card and box, after it revoked a device.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AccountBoxSet)]
struct BoxIn {
    /// Hex of the account's new `AccountCard`.
    card: String,
    /// Hex of the `AccountBox` that seals the new box key to each device the account keeps.
    #[serde(rename = "box")]
    account_box: String,
}

/// A move to a new identity.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = IdentityChangeSet)]
struct IdentityIn {
    /// Hex of a postcard `IdentityChange`, starting at the pinned identity.
    change: String,
    /// Hex of the new identity's `AccountCard`.
    card: String,
    /// The caller's device id (UUID), as its token names it: it stays.
    device: String,
}

/// A fresh start.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AccountReset)]
struct ResetIn {
    /// Hex of the new identity's `AccountCard`.
    card: String,
}

/// An admin's signed `Delete` entry.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = PrivateSpaceDelete)]
struct DeleteIn {
    /// Hex of a postcard `KeyPayload`: the log's next entry, a `Delete`.
    entry: String,
}

/// Key events to append.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = KeyEvents)]
struct KeysIn {
    /// Each the hex of a postcard `KeyPayload`: membership entries, device certificates, wrapped epoch keys.
    events: Vec<String>,
}

/// Where appended key events went.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `post_keys` writes it with `json!`
struct KeyEventsPosted {
    /// Each event's position in the space's key log, in the order given.
    seqs: Vec<u64>,
}

/// A private space just deleted.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `delete` writes it with `json!`
struct PrivateSpaceDeleted {
    /// How many members it had.
    members: u64,
}

/// An account's card.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `card` writes it with `json!`
struct AccountCardOut {
    /// Hex of its `AccountCard`.
    card: String,
}

/// The caller's account box.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `get_box` writes it with `json!`
struct AccountBoxOut {
    /// Hex of its `AccountBox`.
    #[schema(rename = "box")]
    account_box: String,
}

/// The devices a new identity or a fresh start removed.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `put_identity` and `put_reset` write it with `json!`
struct DevicesRevoked {
    /// Their ids (UUIDs).
    revoked: Vec<String>,
}

/// The caller's newest identity change.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `get_identity` writes it with `json!`
struct IdentityChangeOut {
    /// Hex of the postcard `IdentityChange`.
    change: String,
}

/// Whether the caller's account has keys.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `has_keys` writes it with `json!`
struct AccountHasKeys {
    /// True once a device of the account registered its card.
    keys: bool,
}

/// The caller's recovery envelope for a method.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `get_recovery` writes it with `json!`
struct RecoveryEnvelopeOut {
    /// Hex of the envelope.
    envelope: String,
}

/// A passkey wrap.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `get_passkey` writes it with `json!`
struct PasskeyWrapOut {
    /// Hex of the postcard `PasskeyWrap`.
    wrap: String,
}

/// The credentials holding a passkey wrap.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list_passkeys` writes it with `json!`
struct PasskeyList {
    /// Each a credential ref: hex of 32 bytes.
    passkeys: Vec<String>,
}

/// The routes, on the gateway's state.
pub fn keys_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces", post(create::<S, A, B>))
        .route("/v1/spaces/{space}/keys", post(post_keys::<S, A, B>))
        .route("/v1/spaces/{space}/delete", post(delete::<S, A, B>))
        .route(
            "/v1/spaces/{space}/mls/tree/{epoch}",
            // A tree is several MB: over the API's JSON body limit, so this route has its own.
            put(put_mls_tree::<S, A, B>).layer(DefaultBodyLimit::max(MAX_MLS_TREE_BYTES)).get(get_mls_tree::<S, A, B>),
        )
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

/// Creates a private space.
///
/// `POST /v1/spaces`: creates a private space with the caller as its only member and admin (201; 200 when the
/// caller already made it; 409 when the id is taken).
#[utoipa::path(
    post,
    path = "/v1/spaces",
    operation_id = "createPrivateSpace",
    tag = "keys",
    request_body = SpaceIn,
    responses(
        (status = 200, description = "The caller made it already"),
        (status = 201, description = "Created"),
        (status = 403, description = "Refused, or over the account's `spaces` limit (`quota`)", body = crate::openapi::Error),
        (status = 409, description = "The id is taken", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Appends key events to a private space.
///
/// `POST /v1/spaces/{space}/keys`: appends key events in one transaction: membership entries, device certificates,
/// wrapped epoch keys (409 when another admin changed the membership first: pull the space's keys and build the
/// change again). Leaving (`Leave`, signed by the leaver), handing over a role (`SetRole`, by an admin) and the
/// rotation that follows a leave (`Rotate` and its wrapped keys, by any remaining member) go here too; the log's
/// rules decide who may.
#[utoipa::path(
    post,
    path = "/v1/spaces/{space}/keys",
    operation_id = "postKeyEvents",
    tag = "keys",
    params(("space" = String, Path, description = "The space id (UUID)")),
    request_body = KeysIn,
    responses(
        (status = 200, description = "Appended", body = KeyEventsPosted),
        (status = 403, description = "The log's rules refuse an event", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
        (status = 409, description = "The membership changed first: pull the keys and build the change again", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Deletes a private space.
///
/// `POST /v1/spaces/{space}/delete`: deletes a private space on an admin's signed `Delete` entry (the log's next
/// one). The entry goes to every member's connections, then the space and everything in it are erased and its
/// files left to garbage collection (403 when the signer isn't an admin; 409 when the log moved on, or the space
/// was deleted with another entry). Repeating the same entry after a failure finishes the erase.
#[utoipa::path(
    post,
    path = "/v1/spaces/{space}/delete",
    operation_id = "deletePrivateSpace",
    tag = "keys",
    params(("space" = String, Path, description = "The space id (UUID)")),
    request_body = DeleteIn,
    responses(
        (status = 200, description = "Deleted", body = PrivateSpaceDeleted),
        (status = 403, description = "The signer isn't an admin", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
        (status = 409, description = "The log moved on, or the space was deleted with another entry", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// The space and epoch of an MLS tree route.
fn tree_path(space: &str, epoch: &str) -> Result<(SpaceId, u32), Response> {
    let Ok(space) = space.parse::<SpaceId>() else { return Err(fail(StatusCode::BAD_REQUEST, "bad space id")) };
    let Ok(epoch) = epoch.parse::<u32>() else { return Err(fail(StatusCode::BAD_REQUEST, "bad epoch")) };
    Ok((space, epoch))
}

/// Stores an MLS epoch's ratchet tree.
///
/// `PUT /v1/spaces/{space}/mls/tree/{epoch}`: stores the MLS ratchet tree of an MLS space's epoch for joining
/// devices (#186), replacing one stored for it; the space keeps its newest 16 epochs' trees. Only the member whose
/// `Rotate` started the epoch stores it. The body is the tree's raw bytes, up to 24 MiB.
#[utoipa::path(
    put,
    path = "/v1/spaces/{space}/mls/tree/{epoch}",
    operation_id = "putMlsTree",
    tag = "keys",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("epoch" = u32, Path, description = "The space epoch, an MLS epoch the log reached"),
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "The MLS ratchet tree, opaque to the server"),
    responses(
        (status = 204, description = "Stored"),
        (status = 400, description = "A phase-1 or future epoch, an empty tree, or not a private space", body = crate::openapi::Error),
        (status = 403, description = "The caller didn't start the epoch", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
        (status = 413, description = "Over 24 MiB", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_mls_tree<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((space, epoch)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (space, epoch) = match tree_path(&space, &epoch) {
        Ok(at) => at,
        Err(r) => return r,
    };
    // Only the epoch's committer may store it: checked before the body (up to 24 MiB) is read.
    if let Err(e) = gw.server.may_post_mls_tree(p.tenant, p.account, space, epoch).await {
        return keys_refusal(&e);
    }
    let Ok(body) = axum::body::to_bytes(body, MAX_MLS_TREE_BYTES).await else {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "an MLS tree is at most 24 MiB");
    };
    match gw.server.post_mls_tree(p.tenant, p.account, space, epoch, Vec::from(body)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => keys_refusal(&e),
    }
}

/// Reads an MLS epoch's ratchet tree.
///
/// `GET /v1/spaces/{space}/mls/tree/{epoch}`: the MLS ratchet tree stored for an epoch of the space (#186), raw, for
/// a member or invitee by the space's log (404 when none is stored: never posted, or older than the newest 16
/// epochs).
#[utoipa::path(
    get,
    path = "/v1/spaces/{space}/mls/tree/{epoch}",
    operation_id = "getMlsTree",
    tag = "keys",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("epoch" = u32, Path, description = "The space epoch"),
    ),
    responses(
        (status = 200, description = "The tree", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 403, description = "Not a member or invitee of the space", body = crate::openapi::Error),
        (status = 404, description = "No such space, or no tree stored for the epoch", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn get_mls_tree<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((space, epoch)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (space, epoch) = match tree_path(&space, &epoch) {
        Ok(at) => at,
        Err(r) => return r,
    };
    match gw.server.mls_tree(p.tenant, p.account, space, epoch).await {
        Ok(Some(tree)) => ([(axum::http::header::CONTENT_TYPE, "application/octet-stream")], tree).into_response(),
        Ok(None) => fail(StatusCode::NOT_FOUND, "no MLS tree stored for this epoch"),
        Err(e) => keys_refusal(&e),
    }
}

/// Reads an account's card.
///
/// `GET /v1/accounts/{account}/card`: an account's card (404 when it has none). Members use it to add the account
/// to a space. A read-only credential may call it.
#[utoipa::path(
    get,
    path = "/v1/accounts/{account}/card",
    operation_id = "getAccountCard",
    tag = "keys",
    params(("account" = String, Path, description = "The account id (UUID)")),
    responses(
        (status = 200, description = "The card", body = AccountCardOut),
        (status = 404, description = "The account has no card", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Moves the caller's account to a new box key.
///
/// `PUT /v1/account/box`: moves the caller's account to a random box key after it revoked a device (design §7.3):
/// the new card and the `AccountBox` that seals the key to each device the account keeps (204; 409 when the account
/// already has a newer one).
#[utoipa::path(
    put,
    path = "/v1/account/box",
    operation_id = "setAccountBox",
    tag = "keys",
    request_body = BoxIn,
    responses(
        (status = 204, description = "Stored"),
        (status = 403, description = "Refused", body = crate::openapi::Error),
        (status = 409, description = "The account already has a newer one", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_box<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<BoxIn>,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Reads the caller's account box.
///
/// `GET /v1/account/box`: the caller's account box (404 while the account has none). A device takes its grant
/// from it.
#[utoipa::path(
    get,
    path = "/v1/account/box",
    operation_id = "getAccountBox",
    tag = "keys",
    responses(
        (status = 200, description = "The box", body = AccountBoxOut),
        (status = 404, description = "The account has no account box", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Moves the caller's account to a new identity.
///
/// `PUT /v1/account/identity`: "lock everything" (design §7.3). The change must start at the pinned identity and
/// the card be the new identity's; `device` (the caller's, as its token names it) and the devices the change hands
/// the new root key to stay, every other device is removed and its connections closed, and every recovery envelope
/// goes (403 when the change starts at another identity).
#[utoipa::path(
    put,
    path = "/v1/account/identity",
    operation_id = "changeIdentity",
    tag = "keys",
    request_body = IdentityIn,
    responses(
        (status = 200, description = "Changed", body = DevicesRevoked),
        (status = 403, description = "The change starts at another identity, or the device isn't the token's", body = crate::openapi::Error),
        (status = 409, description = "Refused: the identity moved on", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_identity<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<IdentityIn>,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Starts the caller's account fresh.
///
/// `PUT /v1/account/reset`: "start fresh" (design §7.3), on its sign-in alone, when every device and the recovery
/// code are lost: the account is re-pinned to the card's identity, every device removed and its connections closed,
/// every recovery envelope deleted, and each private space the account is in gets a reset notice (404 when the
/// account has no keys yet; 409 when the card is the current identity). Only the identity provider's step-up guards
/// it.
#[utoipa::path(
    put,
    path = "/v1/account/reset",
    operation_id = "resetAccount",
    tag = "keys",
    request_body = ResetIn,
    responses(
        (status = 200, description = "Reset", body = DevicesRevoked),
        (status = 403, description = "Refused", body = crate::openapi::Error),
        (status = 404, description = "The account has no keys yet", body = crate::openapi::Error),
        (status = 409, description = "The card is the current identity", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_reset<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<ResetIn>,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Reads the caller's newest identity change.
///
/// `GET /v1/account/identity`: the caller's newest identity change (404 when it has none, or when the newest is a
/// fresh start). A device the account kept opens its new root key from it.
#[utoipa::path(
    get,
    path = "/v1/account/identity",
    operation_id = "getIdentityChange",
    tag = "keys",
    responses(
        (status = 200, description = "The change", body = IdentityChangeOut),
        (status = 404, description = "No identity change", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Says whether the caller's account has keys.
///
/// `GET /v1/account/keys`: true once a device of the account registered its card. A new phone asks it before it
/// holds any key, to offer "recover or link" or "create a key"; the answer says nothing else about the account.
#[utoipa::path(
    get,
    path = "/v1/account/keys",
    operation_id = "accountHasKeys",
    tag = "keys",
    responses(
        (status = 200, description = "Whether it has keys", body = AccountHasKeys),
    ),
    security(("device" = [])),
)]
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

/// Stores the caller's recovery envelope for a method.
///
/// `PUT /v1/recovery/{method}`: stores the caller's recovery envelope for a method (design §7.4): the account root
/// key sealed under a secret the server never sees, signed by the account. Methods starting `passkey-` are refused.
#[utoipa::path(
    put,
    path = "/v1/recovery/{method}",
    operation_id = "setRecoveryEnvelope",
    tag = "recovery",
    params(("method" = String, Path, description = "The recovery method's name (not starting `passkey-`)")),
    request_body = EnvelopeIn,
    responses(
        (status = 204, description = "Stored"),
        (status = 403, description = "Another identity signed it", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_recovery<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(method): Path<String>,
    headers: HeaderMap,
    Json(body): Json<EnvelopeIn>,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Reads the caller's recovery envelope for a method.
///
/// `GET /v1/recovery/{method}`: the caller's envelope (404 when it has none). A new device signs in, fetches it and
/// opens it with the secret.
#[utoipa::path(
    get,
    path = "/v1/recovery/{method}",
    operation_id = "getRecoveryEnvelope",
    tag = "recovery",
    params(("method" = String, Path, description = "The recovery method's name (not starting `passkey-`)")),
    responses(
        (status = 200, description = "The envelope", body = RecoveryEnvelopeOut),
        (status = 404, description = "No envelope for this method", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn get_recovery<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(method): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Stores a passkey wrap.
///
/// `PUT /v1/recovery/passkeys/{credential}`: stores the caller's passkey wrap for a credential. 400 when the wrap
/// names another credential, 403 when another identity signed it, 403 (`quota`) at 16.
#[utoipa::path(
    put,
    path = "/v1/recovery/passkeys/{credential}",
    operation_id = "setPasskeyWrap",
    tag = "recovery",
    params(("credential" = String, Path, description = "Hex of the credential's 32-byte ref (SHA-256 of the WebAuthn credential id)")),
    request_body = WrapIn,
    responses(
        (status = 204, description = "Stored"),
        (status = 403, description = "Another identity signed it, or 16 are stored (`quota`)", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn put_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
    Json(body): Json<WrapIn>,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Reads a passkey wrap.
///
/// `GET /v1/recovery/passkeys/{credential}`: the wrap (404 when there is none).
#[utoipa::path(
    get,
    path = "/v1/recovery/passkeys/{credential}",
    operation_id = "getPasskeyWrap",
    tag = "recovery",
    params(("credential" = String, Path, description = "Hex of the credential's 32-byte ref (SHA-256 of the WebAuthn credential id)")),
    responses(
        (status = 200, description = "The wrap", body = PasskeyWrapOut),
        (status = 404, description = "No passkey wrap for this credential", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn get_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Removes a passkey wrap.
///
/// `DELETE /v1/recovery/passkeys/{credential}`: removes it (204; 404 when there was none).
#[utoipa::path(
    delete,
    path = "/v1/recovery/passkeys/{credential}",
    operation_id = "deletePasskeyWrap",
    tag = "recovery",
    params(("credential" = String, Path, description = "Hex of the credential's 32-byte ref (SHA-256 of the WebAuthn credential id)")),
    responses(
        (status = 204, description = "Removed"),
        (status = 404, description = "No passkey wrap for this credential", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn delete_passkey<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(cred): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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

/// Lists the credentials holding a passkey wrap.
///
/// `GET /v1/recovery/passkeys`: the credentials holding a wrap.
#[utoipa::path(
    get,
    path = "/v1/recovery/passkeys",
    operation_id = "listPasskeys",
    tag = "recovery",
    responses(
        (status = 200, description = "The credentials", body = PasskeyList),
    ),
    security(("device" = [])),
)]
async fn list_passkeys<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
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
#[openapi(paths(
    create,
    post_keys,
    delete,
    put_mls_tree,
    get_mls_tree,
    card,
    put_box,
    get_box,
    put_identity,
    get_identity,
    put_reset,
    has_keys,
    put_recovery,
    get_recovery,
    put_passkey,
    get_passkey,
    delete_passkey,
    list_passkeys
))]
pub(crate) struct Doc;
