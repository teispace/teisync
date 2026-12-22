//! The admin API's field keys of subjects (design §5.1): destroying one person's data wherever the server keeps it.
//!
//! A subject is what a collection's `subject` field holds: an account's id, or any id the app gives a person.
//!
//! - `DELETE /v1/admin/subjects/{id}/key?tenant=…`: destroys the subject's key. Every `server_encrypt = "subject_key"`
//!   value of theirs, in any space, and in any backup of the database, can't be opened again and reads as null, and new
//!   ones are refused. 204, also when it was destroyed before. On 503 it isn't done yet: ask again.
//! - `PUT /v1/admin/subjects/{id}/key?tenant=…`: lets a subject whose key was destroyed have new values, under a new
//!   key (the person came back). 204; the old values stay unreadable. 404 when nothing was destroyed.
//!
//! Both answer 409 when the server has no `[field_keys]`, and go to the audit log (`subject.shred`, `subject.renew`).
//! Erasing an account destroys its key too.

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::delete;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, ErrorKind, TenantId};
use teisync_gateway::RequestId;
use teisync_server_core::CoreError;
use teisync_storage::SyncStore;

use crate::admin::{Admin, core_fail, fail, parse};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/subjects/{id}/key", delete(shred::<S, A, B>).put(renew::<S, A, B>))
        .with_state(admin)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct SubjectQuery {
    /// The tenant (UUID).
    tenant: String,
}

fn refused(e: &CoreError) -> Response {
    if e.kind() == ErrorKind::Unsupported { fail(StatusCode::CONFLICT, e.to_string()) } else { core_fail(e) }
}

/// Destroys a subject's field key.
///
/// `DELETE /v1/admin/subjects/{id}/key?tenant=…`: every `server_encrypt = "subject_key"` value of the subject's, in
/// any space and any backup, can't be opened again and reads as null, and new ones are refused. 204, also when it
/// was destroyed before; on 503 it isn't done yet: ask again. Audited (`subject.shred`).
#[utoipa::path(
    delete,
    path = "/v1/admin/subjects/{id}/key",
    operation_id = "shredSubjectKey",
    tag = "admin-accounts",
    params(("id" = String, Path, description = "The subject: an account id, or any id the app gives a person (UUID)"), SubjectQuery),
    responses(
        (status = 204, description = "Destroyed (or destroyed before)"),
        (status = 409, description = "The server has no `[field_keys]`", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn shred<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(id): Path<String>,
    Query(q): Query<SubjectQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<AccountId>("subject", &id)?))
    })();
    let (tenant, subject) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(e) = a.gw.server.shred_subject(tenant, *subject.as_bytes()).await {
        return refused(&e);
    }
    a.audit(rid, Some(tenant), "subject.shred", subject, serde_json::json!({})).await;
    StatusCode::NO_CONTENT.into_response()
}

/// Lets a subject whose field key was destroyed have new values.
///
/// `PUT /v1/admin/subjects/{id}/key?tenant=…`: new values go under a new key (the person came back); the old values
/// stay unreadable. Audited (`subject.renew`).
#[utoipa::path(
    put,
    path = "/v1/admin/subjects/{id}/key",
    operation_id = "renewSubjectKey",
    tag = "admin-accounts",
    params(("id" = String, Path, description = "The subject: an account id, or any id the app gives a person (UUID)"), SubjectQuery),
    responses(
        (status = 204, description = "Renewed"),
        (status = 404, description = "No key of this subject was destroyed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The server has no `[field_keys]`", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn renew<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(id): Path<String>,
    Query(q): Query<SubjectQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<AccountId>("subject", &id)?))
    })();
    let (tenant, subject) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.gw.server.renew_subject(tenant, *subject.as_bytes()).await {
        Ok(true) => {
            a.audit(rid, Some(tenant), "subject.renew", subject, serde_json::json!({})).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "no key of this subject was destroyed"),
        Err(e) => refused(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(shred, renew))]
pub(crate) struct Doc;
