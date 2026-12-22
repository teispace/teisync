//! Invite codes for private spaces over HTTP (design §7.3), with the same bearer token as sync. The code never
//! reaches the server: devices send the id derived from it, sealed parts, and a MAC.
//!
//! - `POST /v1/spaces/{space}/invites` `{"id": "<hex16>", "offer": "<hex>", "escrow": "<hex>", "epoch": n,
//!   "ttl_ms": n}`: an admin files an invitation: the offer sealed under the invite key, the invite key sealed
//!   under the epoch key of `epoch`, open for `ttl_ms` (a minute to 7 days). 201 `{"expires_ms": n}`; 403 when
//!   not an admin; 409 when the id is taken; 403 `kind: quota` when the space has 20 open.
//! - `GET /v1/spaces/{space}/invites`: the open ones, oldest first, `{"invites": [{"id", "created_ms",
//!   "expires_ms", "claimed"}]}` (admins only; who claimed one isn't shown).
//! - `DELETE /v1/spaces/{space}/invites/{id}`: revokes one (204; 404 when there is none). A claim already in the
//!   key log still reaches admin devices.
//! - `POST /v1/invites/{id}/claim` `{"card": "<hex>", "mac": "<hex16>"}`: claims an invitation with the caller's
//!   own card (as registered) and the MAC under the invite key over the id and the card. 200 `{"space": "<uuid>",
//!   "offer": "<hex>"}`: the device opens the offer with the code; the claim goes to the space's key log, an
//!   admin device invites the card with a signed `Invite` entry, and the caller then accepts as for any
//!   invitation. 404 when no open invitation has the id (lapsed, revoked or never made); 409 when another
//!   account claimed it, or the caller is in the space already. Repeating a claim is safe. Claims have their own
//!   rate limit (`[limits.invite]`, on top of the HTTP one), so codes can't be guessed in bulk.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{ErrorKind, SpaceId};
use teisync_server_core::{CoreError, Limited, NewInvite, Who};
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, limited, principal, principal_read, unhex, unhex_vec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteIn {
    id: String,
    offer: String,
    escrow: String,
    epoch: u32,
    ttl_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimIn {
    card: String,
    mac: String,
}

/// The routes, on the gateway's state.
pub(crate) fn invites_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces/{space}/invites", post(create::<S, A, B>).get(list::<S, A, B>))
        .route("/v1/spaces/{space}/invites/{id}", delete(revoke::<S, A, B>))
        .route("/v1/invites/{id}/claim", post(claim::<S, A, B>))
        .with_state(gw)
}

fn invite_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Conflict, why) => fail(StatusCode::CONFLICT, why),
        CoreError::Refused(ErrorKind::NotFound, why) => fail(StatusCode::NOT_FOUND, why),
        CoreError::Refused(ErrorKind::TooLarge, why) => fail(StatusCode::PAYLOAD_TOO_LARGE, why),
        CoreError::Refused(ErrorKind::Quota, why) => fail_kind(StatusCode::FORBIDDEN, ErrorKind::Quota, why),
        CoreError::Store(StoreError::SpaceNotFound) => fail(StatusCode::NOT_FOUND, "no such space"),
        e => refusal(e),
    }
}

async fn create<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<InviteIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let (Some(id), Some(offer), Some(escrow)) =
        (unhex::<16>(&body.id), unhex_vec(&body.offer), unhex_vec(&body.escrow))
    else {
        return fail(StatusCode::BAD_REQUEST, "id (16 bytes), offer and escrow must be hex");
    };
    let invite = NewInvite { id, offer, escrow, epoch: body.epoch, ttl_ms: body.ttl_ms };
    match gw.server.create_invite(p.tenant, p.account, space, invite).await {
        Ok(stored) => {
            (StatusCode::CREATED, Json(serde_json::json!({ "expires_ms": stored.expires_ms }))).into_response()
        }
        Err(e) => invite_refusal(&e),
    }
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal_read(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    match gw.server.invites(p.tenant, p.account, space).await {
        Ok(list) => {
            let invites: Vec<_> = list
                .iter()
                .map(|i| {
                    serde_json::json!({
                        "id": hex(&i.id),
                        "created_ms": i.created_ms,
                        "expires_ms": i.expires_ms,
                        "claimed": i.claimed_by.is_some(),
                    })
                })
                .collect();
            Json(serde_json::json!({ "invites": invites })).into_response()
        }
        Err(e) => invite_refusal(&e),
    }
}

async fn revoke<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((space, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Some(id) = unhex::<16>(&id) else { return fail(StatusCode::BAD_REQUEST, "bad invitation id") };
    match gw.server.revoke_invite(p.tenant, p.account, space, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such invitation"),
        Err(e) => invite_refusal(&e),
    }
}

async fn claim<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ClaimIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) =
        gw.server.limiter().check(Limited::Invite, None, &Who::signed_in(p.tenant, p.account, p.device)).await
    {
        return limited(&r);
    }
    let Some(id) = unhex::<16>(&id) else { return fail(StatusCode::BAD_REQUEST, "bad invitation id") };
    let (Some(card), Some(mac)) = (unhex_vec(&body.card), unhex::<16>(&body.mac)) else {
        return fail(StatusCode::BAD_REQUEST, "card and mac (16 bytes) must be hex");
    };
    match gw.server.claim_invite(p.tenant, p.account, id, card, mac).await {
        Ok(claimed) => {
            let space = claimed.space;
            if let Some(posted) = claimed.posted {
                gw.publish_keys(p.tenant, posted).await;
            }
            Json(serde_json::json!({ "space": space.to_string(), "offer": hex(&claimed.offer) })).into_response()
        }
        Err(e) => invite_refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
