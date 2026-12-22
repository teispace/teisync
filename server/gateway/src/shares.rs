//! Share links over HTTP (#173, design §14.2 B4). The link key never reaches the server: it lives in the URL's
//! fragment, which browsers never send. Devices post the snapshot already sealed.
//!
//! Space admins, with the same bearer token as sync:
//! - `POST /v1/spaces/{space}/shares` `{"id": "<hex16>", "body": "<base64>", "ttl_ms": n, "max_opens": n?,
//!   "pin_check": "<hex32>"?, "live": "<channel>"?}` stores a link. The body is the sealed snapshot, 1 MiB at most. The link lasts
//!   `ttl_ms` (a minute to 30 days) and opens at most `max_opens` times (left out: no cap). With `pin_check` set,
//!   an open must send the same check. 201 `{"expires_ms": n, "tenant": "<uuid>"}` (the tenant goes in the
//!   link). With `live`, its holders also follow that ephemeral channel of the space (see
//!   [`crate::share_live`]); 400 when the schema declares no such channel. 403 when not an admin, 409 when the id
//!   is taken, 403 `kind: quota` when the space has 32 live links, 413 for a larger body.
//! - `GET /v1/spaces/{space}/shares` lists the live links, oldest first: `{"shares": [{"id", "created_by",
//!   "created_ms", "expires_ms", "max_opens", "opens", "pin", "locked"}]}`.
//! - `DELETE /v1/spaces/{space}/shares/{id}` revokes a link: the link and its body are deleted, and the next open is
//!   a 404; streams following its live part end at once. 204, or 404 when there is none.
//!
//! Anyone holding the link, without an account:
//! - `GET /v1/shares/{tenant}/{id}` `{"pin": bool, "expires_ms": n, "opens_left": n | null, "live": bool}`. Counts
//!   nothing. A link with a live part answers while it stands, with `opens_left` 0 once its opens are spent (its
//!   holders still follow it); which channel it follows is only in the sealed body.
//! - `POST /v1/shares/{tenant}/{id}/open` with an optional `{"pin_check": "<hex32>"}` counts one open and returns
//!   the sealed body (`application/octet-stream`). It is a POST so link previews in chat apps don't spend an open.
//!   401 when the link needs its PIN check and none came; 403 for a wrong one (counted: 5 and the link stops
//!   opening).
//! - `POST /v1/shares/{tenant}/{id}/live` follows the link's live part, as server-sent events (see
//!   [`crate::share_live`]).
//!
//! The reader, for browsers: `GET /s/{tenant}/{id}` serves one static page (with `/s/reader.js` and
//! `/s/reader.css`) whatever the link. The page reads the secret from the fragment, checks the id against it, asks
//! for the PIN when the link has one, opens the body with WebCrypto, and shows it. The page runs only its own
//! script, under a strict content security policy.
//!
//! Both public routes answer 404 alike when a link lapsed, ran out of opens, was revoked, is locked by wrong PINs,
//! its maker is no longer an admin, or it never existed. Their answers are `Cache-Control: no-store`, so a revoke
//! takes effect on the next request. They allow any origin (no credentials), so an app's own reader page can call
//! them. They have their own rate limit (`[limits.share]`): per link, and per tenant for links that exist.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, ErrorKind, SpaceId, TenantId};
use teisync_server_core::{CoreError, Limited, NewShare, ShareStatus};
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, fail_kind, hex, limited, principal, unhex};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareIn {
    id: String,
    body: String,
    ttl_ms: u64,
    #[serde(default)]
    max_opens: Option<u32>,
    #[serde(default)]
    pin_check: Option<String>,
    #[serde(default)]
    live: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OpenIn {
    #[serde(default)]
    pin_check: Option<String>,
}

/// The routes, on the gateway's state.
pub fn shares_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces/{space}/shares", post(create::<S, A, B>).get(list::<S, A, B>))
        .route("/v1/spaces/{space}/shares/{id}", delete(revoke::<S, A, B>))
        .route("/v1/shares/{tenant}/{id}", get(status::<S, A, B>).options(preflight))
        .route("/v1/shares/{tenant}/{id}/open", post(open::<S, A, B>).options(preflight))
        .route("/v1/shares/{tenant}/{id}/live", post(crate::share_live::follow::<S, A, B>).options(preflight))
        .route("/s/reader.js", get(|| async { asset("text/javascript; charset=utf-8", READER_JS) }))
        .route("/s/reader.css", get(|| async { asset("text/css; charset=utf-8", READER_CSS) }))
        .route("/s/{tenant}/{id}", get(|| async { asset("text/html; charset=utf-8", READER_HTML) }))
        .with_state(gw)
}

/// The reader page: the same for every link, so serving it reads nothing and learns nothing.
const READER_HTML: &str = include_str!("reader/index.html");
/// The reader's script: WebCrypto only, no third-party code.
const READER_JS: &str = include_str!("reader/reader.js");
const READER_CSS: &str = include_str!("reader/reader.css");
/// The reader runs only its own script and style, talks only to this server, and shows images from blob URLs.
const READER_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
    img-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A reader file, with headers that keep the page to itself: no framing, no referrer, its own script only.
fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(READER_CSP));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

pub(crate) fn share_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::Conflict, why) => fail(StatusCode::CONFLICT, why),
        CoreError::Refused(ErrorKind::NotFound, why) => fail(StatusCode::NOT_FOUND, why),
        CoreError::Refused(ErrorKind::TooLarge, why) => fail(StatusCode::PAYLOAD_TOO_LARGE, why),
        CoreError::Refused(ErrorKind::Unauthorized, why) => fail(StatusCode::UNAUTHORIZED, why),
        CoreError::Refused(ErrorKind::Quota, why) => fail_kind(StatusCode::FORBIDDEN, ErrorKind::Quota, why),
        CoreError::Store(StoreError::SpaceNotFound) => fail(StatusCode::NOT_FOUND, "no such space"),
        e => refusal(e),
    }
}

/// The headers every public answer carries: never cached, readable from any origin, no referrer.
pub(crate) fn public(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

async fn preflight() -> Response {
    let mut res = public(StatusCode::NO_CONTENT.into_response());
    let h = res.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type"));
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    res
}

/// The tenant and link id of a public route, within the link's rate.
async fn public_link<S: SyncStore, A, B>(
    gw: &Gateway<S, A, B>,
    tenant: &str,
    id: &str,
) -> Result<(TenantId, [u8; 16]), Response> {
    let (Ok(tenant), Some(id)) = (tenant.parse::<TenantId>(), unhex::<16>(id)) else {
        return Err(fail(StatusCode::NOT_FOUND, "no such share link"));
    };
    // The account scope holds one bucket per link: nobody is signed in here.
    gw.server
        .limiter()
        .check_account(Limited::Share, tenant, AccountId::from_bytes(id))
        .await
        .map_err(|r| limited(&r))?;
    Ok((tenant, id))
}

/// The link's status, if it can be opened, within the tenant's rate. The tenant's bucket is charged only for links
/// that exist, so requests for made-up ids can't use up a tenant's reads.
async fn live_link<S: SyncStore, A, B>(
    gw: &Gateway<S, A, B>,
    tenant: TenantId,
    id: [u8; 16],
) -> Result<ShareStatus, Response> {
    let status = gw.server.share_status(tenant, id).await.map_err(|e| share_refusal(&e))?;
    gw.server.limiter().check_tenant(Limited::Share, tenant).await.map_err(|r| limited(&r))?;
    Ok(status)
}

async fn create<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ShareIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Some(id) = unhex::<16>(&body.id) else { return fail(StatusCode::BAD_REQUEST, "id must be 16 bytes of hex") };
    let Ok(sealed) = base64::engine::general_purpose::STANDARD.decode(&body.body) else {
        return fail(StatusCode::BAD_REQUEST, "body must be base64");
    };
    let pin_check = match body.pin_check.as_deref().map(unhex::<32>) {
        Some(None) => return fail(StatusCode::BAD_REQUEST, "pin_check must be 32 bytes of hex"),
        Some(Some(c)) => Some(c),
        None => None,
    };
    let share =
        NewShare { id, body: sealed, ttl_ms: body.ttl_ms, max_opens: body.max_opens, pin_check, live: body.live };
    match gw.server.create_share(p.tenant, p.account, space, share).await {
        Ok(link) => {
            let out = serde_json::json!({ "expires_ms": link.expires_ms, "tenant": p.tenant.to_string() });
            (StatusCode::CREATED, Json(out)).into_response()
        }
        Err(e) => share_refusal(&e),
    }
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    match gw.server.shares(p.tenant, p.account, space).await {
        Ok(list) => Json(serde_json::json!({ "shares": shares_json(&list) })).into_response(),
        Err(e) => share_refusal(&e),
    }
}

/// Share links as the member and admin APIs list them (never the PIN check).
pub fn shares_json(list: &[teisync_storage::ShareLink]) -> Vec<serde_json::Value> {
    list.iter()
        .map(|l| {
            serde_json::json!({
                "id": hex(&l.id),
                "created_by": l.created_by.to_string(),
                "created_ms": l.created_ms,
                "expires_ms": l.expires_ms,
                "max_opens": l.max_opens,
                "opens": l.opens,
                "pin": l.pin_check.is_some(),
                "locked": l.pin_failures >= teisync_server_core::MAX_PIN_FAILURES,
            })
        })
        .collect()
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
    let Some(id) = unhex::<16>(&id) else { return fail(StatusCode::BAD_REQUEST, "bad share link id") };
    match gw.server.revoke_share(p.tenant, p.account, space, id).await {
        Ok(true) => {
            crate::share_live::end(&*gw.bus, p.tenant, space, &id).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such share link"),
        Err(e) => share_refusal(&e),
    }
}

async fn status<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((tenant, id)): Path<(String, String)>,
) -> Response {
    let (tenant, id) = match public_link(&gw, &tenant, &id).await {
        Ok(v) => v,
        Err(r) => return public(r),
    };
    public(match live_link(&gw, tenant, id).await {
        Ok(s) => Json(serde_json::json!({
            "pin": s.pin,
            "expires_ms": s.expires_ms,
            "opens_left": s.opens_left,
            "live": s.live,
        }))
        .into_response(),
        Err(r) => r,
    })
}

async fn open<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((tenant, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let (tenant, id) = match public_link(&gw, &tenant, &id).await {
        Ok(v) => v,
        Err(r) => return public(r),
    };
    // An empty body is an open without a PIN; the reader may send JSON under any content type (a simple request).
    let input = if body.iter().all(u8::is_ascii_whitespace) {
        OpenIn::default()
    } else {
        match serde_json::from_slice::<OpenIn>(&body) {
            Ok(v) => v,
            Err(_) => return public(fail(StatusCode::BAD_REQUEST, "expected {\"pin_check\": \"<hex32>\"} or nothing")),
        }
    };
    let pin_check = match input.pin_check.as_deref().map(unhex::<32>) {
        Some(None) => return public(fail(StatusCode::BAD_REQUEST, "pin_check must be 32 bytes of hex")),
        Some(Some(c)) => Some(c),
        None => None,
    };
    if let Err(r) = live_link(&gw, tenant, id).await {
        return public(r);
    }
    public(match gw.server.open_share(tenant, id, pin_check).await {
        Ok(sealed) => {
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"))], sealed).into_response()
        }
        Err(e) => share_refusal(&e),
    })
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
