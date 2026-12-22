//! Support access, the user's side (#191): the requests of support operators to act for this account, which the user
//! sees and decides on one of their own devices. The app's backend asks and exchanges (`teisync-server`'s
//! `/v1/admin/support/requests` and `/v1/admin/support/token`).
//!
//! - `GET /v1/support/requests`: this account's requests, newest first: `{"requests": [{"id", "operator", "reason",
//!   "read_only", "status", "created_ms", "expires_ms", "decided_ms", "ends_ms", "used_ms", "device"}]}`. `status` is
//!   `pending`, `lapsed`, `active`, `ended`, `denied` or `revoked`; `used_ms` is when the access last signed in.
//! - `POST /v1/support/requests/{id}/approve`, `…/deny`: decides a pending request (204; 404 when this account has
//!   no such request, 409 when it was decided already or lapsed).
//! - `POST /v1/support/requests/{id}/revoke`: ends a pending or active one: its access token is refused and its
//!   connections close (204; 404, 409 as above).
//!
//! Only the person's own token may decide: not an API key, not support access, not a read-only credential. Each
//! decision goes to the audit log (`support.approve`, `support.deny`, `support.revoke`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use teisync_auth::{Authenticator, Credential, Principal};
use teisync_bus::Bus;
use teisync_storage::{AuditEntry, SupportChange, SupportRequest, SyncStore};

use crate::Gateway;
use crate::rest::{fail, hex, principal, unhex};

/// The most requests one list returns.
const LIST_LIMIT: u32 = 200;

/// The routes, on the gateway's state.
pub fn support_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/support/requests", get(list::<S, A, B>))
        .route("/v1/support/requests/{id}/{decision}", post(decide::<S, A, B>))
        .with_state(gw)
}

/// A support request as the user and the app's backend see it: never a secret or hash.
pub fn support_shown(r: &SupportRequest, now_ms: i64) -> serde_json::Value {
    serde_json::json!({
        "id": hex(&r.id), "account": r.account.to_string(), "device": r.device.to_string(), "operator": r.operator,
        "reason": r.reason, "read_only": r.read_only, "status": r.status_at(now_ms), "created_ms": r.created_ms,
        "expires_ms": r.expires_ms, "decided_ms": r.decided_ms, "ends_ms": r.ends_ms, "used_ms": r.used_ms,
    })
}

/// The signed-in person themself: a full credential from their own sign-in.
async fn person<S: SyncStore, A: Authenticator, B: Bus>(
    gw: &Gateway<S, A, B>,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let p = principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), headers).await?;
    if p.credential != Credential::Token {
        return Err(fail(StatusCode::FORBIDDEN, "only the person's own sign-in decides on support access"));
    }
    Ok(p)
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let now = gw.clock.now_ms() as i64;
    match gw.server.store().support_requests(p.tenant, Some(p.account), LIST_LIMIT).await {
        Ok(rows) => {
            let shown: Vec<_> = rows.iter().map(|r| support_shown(r, now)).collect();
            Json(serde_json::json!({ "requests": shown })).into_response()
        }
        Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "storage unavailable"),
    }
}

async fn decide<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((id, decision)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let p = match person(&gw, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(id) = unhex::<16>(&id) else { return fail(StatusCode::NOT_FOUND, "no such support request") };
    let change = match decision.as_str() {
        "approve" => SupportChange::Approve(p.account),
        "deny" => SupportChange::Deny(p.account),
        "revoke" => SupportChange::Revoke(Some(p.account)),
        _ => return fail(StatusCode::NOT_FOUND, "approve, deny or revoke"),
    };
    let store = gw.server.store();
    match store.support_request(id).await {
        Ok(Some(r)) if r.tenant == p.tenant && r.account == p.account => {}
        Ok(_) => return fail(StatusCode::NOT_FOUND, "no such support request"),
        Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "storage unavailable"),
    }
    let now = gw.clock.now_ms() as i64;
    let row = match store.support_update(p.tenant, id, change, now).await {
        Ok(Some(r)) => r,
        Ok(None) => return fail(StatusCode::CONFLICT, "the request was decided already, lapsed or has ended"),
        Err(_) => return fail(StatusCode::SERVICE_UNAVAILABLE, "storage unavailable"),
    };
    if decision == "revoke" {
        gw.publish_reauthenticate(row.tenant, row.account, row.device).await;
    }
    let entry = AuditEntry {
        at_ms: now,
        tenant: Some(p.tenant),
        action: format!("support.{decision}"),
        target: hex(&id),
        request_id: None,
        detail: serde_json::json!({ "by": "user", "account": p.account.to_string() }).to_string(),
    };
    if let Err(e) = store.audit_append(entry).await {
        tracing::warn!(error = %e, "a support decision wasn't audited");
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
