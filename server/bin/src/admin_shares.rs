//! The admin API's share links (#173, design §14.2 B4): the app's backend sees and revokes a space's links, for
//! support or abuse reports, without a device. It never sees what a link holds: the body is sealed and the key
//! is in the link's URL fragment.
//!
//! - `GET /v1/admin/spaces/{space}/shares?tenant=…`: the live links, oldest first, as members list them
//!   (`{"shares": [{"id", "created_by", "created_ms", "expires_ms", "max_opens", "opens", "pin", "locked"}]}`).
//! - `DELETE /v1/admin/spaces/{space}/shares/{id}?tenant=…`: revokes one (204; 404 when there is none). The link
//!   and its body are deleted, the next open is a 404, and streams following its live part end at once.
//!
//! Revokes go to the audit log (`share.revoke`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{SpaceId, TenantId};
use teisync_gateway::{RequestId, shares_json};
use teisync_storage::SyncStore;

use crate::admin::{Admin, fail, parse, store_fail};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces/{space}/shares", get(list::<S, A, B>))
        .route("/v1/admin/spaces/{space}/shares/{id}", delete(revoke::<S, A, B>))
        .with_state(admin)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct TenantQuery {
    /// The tenant the space is in (UUID).
    tenant: String,
}

/// 16 bytes from hex.
fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..32).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect();
    bytes?.try_into().ok()
}

fn now_ms() -> i64 {
    i64::try_from(crate::admin::now_ms()).unwrap_or(i64::MAX)
}

/// Lists a space's share links.
///
/// `GET /v1/admin/spaces/{space}/shares?tenant=…`: the space's live share links, oldest first, as members list them.
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/shares",
    operation_id = "adminListShares",
    tag = "admin-spaces",
    params(("space" = String, Path, description = "The space id (UUID)"), TenantQuery),
    responses(
        (status = 200, description = "The live share links", body = ShareLinksOut),
        (status = 404, description = "No such space", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<TenantQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<SpaceId>("space", &space)?))
    })();
    let (tenant, space) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.space(tenant, space).await {
        Ok(Some(_)) => {}
        Ok(None) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return store_fail(&e),
    }
    match a.store.shares(tenant, space, now_ms()).await {
        Ok(list) => Json(serde_json::json!({ "shares": shares_json(&list) })).into_response(),
        Err(e) => store_fail(&e),
    }
}

/// A space's live share links.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list` writes it with `json!`
#[schema(as = AdminShareLinks)]
struct ShareLinksOut {
    /// Oldest first.
    shares: Vec<ShareLinkOut>,
}

/// A share link as lists show it (`teisync_gateway::shares_json`): never what it holds.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `teisync_gateway::shares_json` writes it with `json!`
#[schema(as = AdminShareLink)]
struct ShareLinkOut {
    /// The link's id (32 hex digits).
    id: String,
    /// The account that made it.
    created_by: String,
    /// When it was made (Unix milliseconds).
    created_ms: i64,
    /// When it stops opening (Unix milliseconds).
    expires_ms: i64,
    /// The most times it opens; `null` for no limit.
    #[schema(required = true)]
    max_opens: Option<u32>,
    /// How many times it has opened.
    opens: u32,
    /// Whether it asks for a PIN.
    pin: bool,
    /// Whether too many wrong PINs have locked it.
    locked: bool,
}

/// Revokes a share link.
///
/// `DELETE /v1/admin/spaces/{space}/shares/{id}?tenant=…`: the link and its body are deleted, the next open is a
/// 404, and streams following its live part end at once. Audited (`share.revoke`).
#[utoipa::path(
    delete,
    path = "/v1/admin/spaces/{space}/shares/{id}",
    operation_id = "adminRevokeShare",
    tag = "admin-spaces",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("id" = String, Path, description = "The share link's id (32 hex digits)"),
        TenantQuery,
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such share link", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn revoke<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, id)): Path<(String, String)>,
    Query(q): Query<TenantQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let link: [u8; 16] = unhex16(&id).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "bad share link id"))?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<SpaceId>("space", &space)?, link))
    })();
    let (tenant, space, link) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.share_delete(tenant, space, link).await {
        Ok(true) => {
            a.gw.share_revoked(tenant, space, link).await;
            a.audit(rid, Some(tenant), "share.revoke", space, serde_json::json!({ "id": id.to_ascii_lowercase() }))
                .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such share link"),
        Err(e) => store_fail(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(list, revoke))]
pub(crate) struct Doc;
