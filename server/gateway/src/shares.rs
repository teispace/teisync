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
//! - `POST /v1/shares/{tenant}/{id}/files/{blob}` fetches one of the link's file copies (see
//!   [`crate::share_files`]).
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

/// A share link, as a space admin stores it.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NewShare)]
struct ShareIn {
    /// The link's id: 16 bytes, hex.
    id: String,
    /// The sealed snapshot, base64; 1 MiB at most.
    body: String,
    /// How long the link lasts: a minute to 30 days, in milliseconds.
    ttl_ms: u64,
    /// How many times it opens; left out, no cap.
    #[serde(default)]
    max_opens: Option<u32>,
    /// A PIN check (32 bytes, hex) an open must send.
    #[serde(default)]
    pin_check: Option<String>,
    /// An ephemeral channel of the space the link's holders also follow.
    #[serde(default)]
    live: Option<String>,
}

/// An open of a share link: no body, or the PIN check.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ShareOpen)]
struct OpenIn {
    /// The PIN check (32 bytes, hex), for a link that has a PIN.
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

pub(crate) async fn preflight() -> Response {
    let mut res = public(StatusCode::NO_CONTENT.into_response());
    let h = res.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type"));
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    res
}

/// The tenant and link id of a public route, within the link's rate.
pub(crate) async fn public_link<S: SyncStore, A, B>(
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

/// Stores a share link to a space.
///
/// `POST /v1/spaces/{space}/shares`: a space admin stores a link (#173, design §14.2 B4). The link key never
/// reaches the server: it lives in the URL's fragment, and devices post the snapshot already sealed. The link lasts
/// `ttl_ms` (a minute to 30 days) and opens at most `max_opens` times. With `pin_check` set, an open must send the
/// same check. 201 with when it lapses and the tenant (which goes in the link). With `live`, its holders also follow
/// that ephemeral channel of the space; 400 when the schema declares no such channel.
#[utoipa::path(
    post,
    path = "/v1/spaces/{space}/shares",
    operation_id = "createShare",
    tag = "shares",
    params(("space" = String, Path, description = "The space's id")),
    request_body = ShareIn,
    responses(
        (status = 201, description = "Stored", body = ShareCreated),
        (status = 403, description = "Not an admin of the space, or (`kind: quota`) the space has 32 live links", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
        (status = 409, description = "The id is taken", body = crate::openapi::Error),
        (
            status = 413, description = "The body is over 1 MiB (JSON), or the request over the server's limit (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
    ),
    security(("device" = [])),
)]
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

/// A share link just stored.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `create` writes it with `json!`
struct ShareCreated {
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// The tenant, which goes in the link.
    tenant: String,
}

/// Lists a space's live share links.
///
/// `GET /v1/spaces/{space}/shares`: the live links, oldest first (never the PIN check).
#[utoipa::path(
    get,
    path = "/v1/spaces/{space}/shares",
    operation_id = "listShares",
    tag = "shares",
    params(("space" = String, Path, description = "The space's id")),
    responses(
        (status = 200, description = "The live links", body = ShareList),
        (status = 403, description = "Not an admin of the space", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// A space's live share links.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
struct ShareList {
    /// Oldest first.
    shares: Vec<ShareShown>,
}

/// A share link as the member and admin APIs list it ([`shares_json`]): never the PIN check.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `shares_json` writes it with `json!`
#[schema(as = ShareLink)]
struct ShareShown {
    /// Its id: 16 bytes, hex.
    id: String,
    /// The account that made it.
    created_by: String,
    /// When it was made (Unix milliseconds).
    created_ms: i64,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// How many times it opens; `null` for no cap.
    max_opens: Option<u32>,
    /// How many times it was opened.
    opens: u32,
    /// Whether opening needs the PIN check.
    pin: bool,
    /// Whether wrong PINs locked it.
    locked: bool,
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

/// Revokes a share link.
///
/// `DELETE /v1/spaces/{space}/shares/{id}`: the link and its body are deleted, and the next open is a 404; streams
/// following its live part end at once. 204, or 404 when there is none.
#[utoipa::path(
    delete,
    path = "/v1/spaces/{space}/shares/{id}",
    operation_id = "revokeShare",
    tag = "shares",
    params(
        ("space" = String, Path, description = "The space's id"),
        ("id" = String, Path, description = "The link's id: 16 bytes, hex"),
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 403, description = "Not an admin of the space", body = crate::openapi::Error),
        (status = 404, description = "No such share link or space", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Reads a share link's status.
///
/// `GET /v1/shares/{tenant}/{id}`: whether it needs a PIN, when it lapses, how many opens it has left, and whether
/// it has a live part. Counts nothing. A link with a live part answers while it stands, with `opens_left` 0 once its
/// opens are spent (its holders still follow it). anyone holding the link may call it, without an account. Answers are `Cache-Control: no-store` and allow any origin. It has its own rate limit (`[limits.share]`): per link, and per tenant for links that exist. A link that lapsed, ran out of opens, was revoked, is locked by wrong PINs, whose maker is no longer an admin, or that never existed is 404 alike.
#[utoipa::path(
    get,
    path = "/v1/shares/{tenant}/{id}",
    operation_id = "shareStatus",
    tag = "shares",
    params(
        ("tenant" = String, Path, description = "The tenant, from the link"),
        ("id" = String, Path, description = "The link's id: 16 bytes, hex"),
    ),
    responses(
        (status = 200, description = "The link's status", body = ShareStatusShown),
        (status = 404, description = "No such share link", body = crate::openapi::Error),
        (status = 429, description = "Over the link's or the tenant's rate", body = crate::openapi::Error),
    ),
    security(()),
)]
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

/// Opens a share link: counts one open and returns the sealed body.
///
/// `POST /v1/shares/{tenant}/{id}/open`, with no body or `{"pin_check": "<hex32>"}` (as JSON under any content
/// type): counts one open and returns the sealed body (`application/octet-stream`). It is a POST so link previews
/// in chat apps don't spend an open. 401 when the link needs its PIN check and none came; 403 for a wrong one
/// (counted: 5 and the link stops opening). anyone holding the link may call it, without an account. Answers are `Cache-Control: no-store` and allow any origin. It has its own rate limit (`[limits.share]`): per link, and per tenant for links that exist. A link that lapsed, ran out of opens, was revoked, is locked by wrong PINs, whose maker is no longer an admin, or that never existed is 404 alike.
#[utoipa::path(
    post,
    path = "/v1/shares/{tenant}/{id}/open",
    operation_id = "openShare",
    tag = "shares",
    params(
        ("tenant" = String, Path, description = "The tenant, from the link"),
        ("id" = String, Path, description = "The link's id: 16 bytes, hex"),
    ),
    request_body(content = Option<OpenIn>, description = "Optional: the PIN check, for a link that has a PIN"),
    responses(
        (status = 200, description = "The sealed body", body = SealedBody, content_type = "application/octet-stream"),
        (status = 401, description = "The link needs its PIN check", body = crate::openapi::Error),
        (status = 403, description = "A wrong PIN check", body = crate::openapi::Error),
        (status = 404, description = "No such share link", body = crate::openapi::Error),
        (status = 429, description = "Over the link's or the tenant's rate", body = crate::openapi::Error),
    ),
    security(()),
)]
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

/// A share link's status, as anyone holding it sees it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `status` writes it with `json!`
#[schema(as = ShareStatus)]
struct ShareStatusShown {
    /// Whether opening needs the PIN check.
    pin: bool,
    /// When it lapses (Unix milliseconds).
    expires_ms: i64,
    /// Opens left; `null` for no cap.
    opens_left: Option<u32>,
    /// Whether it has a live part (not which channel: that is in the sealed body).
    live: bool,
}

/// A share link's sealed body: bytes only its holders open.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `open` answers the bytes
#[schema(value_type = String, format = Binary)]
struct SealedBody(Vec<u8>);

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(create, list, revoke, status, open))]
pub(crate) struct Doc;
