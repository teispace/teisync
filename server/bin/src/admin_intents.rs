//! The admin API's server mutations (design §6.4): finishing async intents and the kill switch per mutation.
//!
//! - `POST /v1/admin/spaces/{space}/intents/{intent}`: `{"tenant", "ops", "failed"?}` finishes the async intent
//!   `intent` (the call's change id, as its `intent.queued` event names it): writes `ops` as the server device (the
//!   same ops as `POST …/changes`; may be empty) with an `intent.done` event, or `intent.failed` with `failed` as
//!   its `reason`. Answers `{"seq", "again"}`; finishing again writes nothing and answers the first finish's seq
//!   with `again: true`, so the backend may retry. 404 for a space or intent it doesn't know.
//! - `GET /v1/admin/mutations`: the switches that turn mutations off, the configuration's (`origin: "config"`)
//!   and the stored ones (`"admin"`); a tenant's token sees those that apply to its tenant.
//! - `PUT /v1/admin/mutations/{name}`: `{"tenant"?, "version"?, "retryable", "message"}` turns `name` off for a
//!   tenant (every tenant when left out, with the server's token only) and a version (every version when left
//!   out). Devices' calls are then refused for now (`retryable`: `retry`, `mutation_paused: …`) or for good
//!   (`unsupported`, `mutation_disabled: …`, into "Couldn't sync" with the message). Every node applies it within
//!   `intents.reload_ms`; this one at once.
//! - `DELETE /v1/admin/mutations/{name}?tenant=…&version=…`: turns it back on (the switch with exactly that tenant
//!   and version). 404 when there was none.
//!
//! The configuration's switches can't be changed here (409). Every change goes to the audit log
//! (`intent.finish`, `mutation.off`, `mutation.on`); never the ops' values or the arguments.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{ChangeId, ErrorKind, SpaceId, TenantId};
use teisync_gateway::RequestId;
use teisync_server_core::{CoreError, ops_from_json};
use teisync_storage::{MutationSwitch, SyncStore};

use crate::admin::{Admin, Scope, core_fail, fail, parse, store_fail};
use crate::intents::{MAX_MESSAGE, reload, valid_name};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces/{space}/intents/{intent}", post(finish_intent::<S, A, B>))
        .route("/v1/admin/mutations", get(list_switches::<S, A, B>))
        .route("/v1/admin/mutations/{name}", put(put_switch::<S, A, B>).delete(delete_switch::<S, A, B>))
        .with_state(admin)
}

/// How the app's backend finished an async intent.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = IntentFinish)]
pub(crate) struct FinishIn {
    /// The tenant (UUID).
    tenant: String,
    /// The ops to write as the server (`ServerOp`s, as `POST …/changes` takes them); may be empty.
    #[schema(value_type = Vec<Object>)]
    ops: serde_json::Value,
    /// It failed, for this reason (what the app may show); leave out when it succeeded.
    #[serde(default)]
    failed: Option<String>,
}

/// The longest failure reason.
const MAX_REASON: usize = 500;

/// Finishes an async intent.
///
/// The app's backend did the work a queued call asked for (a payment, stock, an SMS) and writes its outcome into the
/// space as the server; connected devices get it live.
#[utoipa::path(
    post,
    path = "/v1/admin/spaces/{space}/intents/{intent}",
    operation_id = "finishIntent",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("intent" = String, Path, description = "The intent: the call's change id (UUID), as `intent.queued` names it"),
    ),
    request_body = FinishIn,
    responses(
        (status = 200, description = "Finished, now or before", body = IntentFinished),
        (status = 404, description = "No such space or intent", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A limit is reached", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn finish_intent<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, intent)): Path<(String, String)>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<FinishIn>,
) -> Result<Response, Response> {
    let scope = a.guard(&headers)?;
    let tenant: TenantId = scope.tenant(&body.tenant)?;
    let space: SpaceId = parse("space", &space)?;
    let intent: ChangeId = parse("intent", &intent)?;
    if body.failed.as_ref().is_some_and(|r| r.len() > MAX_REASON) {
        return Err(fail(StatusCode::BAD_REQUEST, format!("failed: at most {MAX_REASON} bytes")));
    }
    let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
    let ops = ops_from_json(schema, &body.ops).map_err(|(_, why)| fail(StatusCode::BAD_REQUEST, why))?;
    let failed = body.failed.is_some();
    let done = match a.gw.server.finish_intent(tenant, space, intent, ops, body.failed).await {
        Ok(done) => done,
        Err(CoreError::Refused(ErrorKind::NotFound, why)) => return Err(fail(StatusCode::NOT_FOUND, why)),
        Err(e) => return Err(core_fail(&e)),
    };
    let (seq, again) = (done.seq.0, done.again);
    if !again {
        a.gw.publish(tenant, *done.pushed).await;
        let detail = serde_json::json!({ "intent": intent.to_string(), "seq": seq, "failed": failed });
        a.audit(rid, Some(tenant), "intent.finish", space, detail).await;
    }
    Ok(Json(serde_json::json!({ "seq": seq, "again": again })).into_response())
}

/// An async intent finished.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct IntentFinished {
    /// Where the finish is in the space's log.
    seq: u64,
    /// It was finished before: nothing new was written.
    again: bool,
}

/// A switch, as listed.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handlers write it with `json!`
struct MutationSwitchOut {
    /// The mutation's name.
    name: String,
    /// The version it turns off; `null`: every version.
    version: Option<u32>,
    /// The tenant (UUID); `null`: every tenant.
    tenant: Option<String>,
    /// Refused for now (`retry`) rather than for good (`unsupported`).
    retryable: bool,
    /// What the app may show.
    message: String,
    /// When it was set (Unix milliseconds; 0 for the configuration's).
    updated_ms: i64,
    /// `config` or `admin`.
    origin: String,
}

/// The switches.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: the handler writes it with `json!`
struct MutationSwitches {
    /// The configuration's first, then the stored ones.
    switches: Vec<MutationSwitchOut>,
}

fn switch_json(s: &MutationSwitch, origin: &str) -> serde_json::Value {
    serde_json::json!({
        "name": s.name, "version": s.version, "tenant": s.tenant.map(|t| t.to_string()),
        "retryable": s.retryable, "message": s.message, "updated_ms": s.updated_ms, "origin": origin,
    })
}

/// Lists the mutations turned off.
#[utoipa::path(
    get,
    path = "/v1/admin/mutations",
    operation_id = "listMutationSwitches",
    tag = "admin-ops",
    responses((status = 200, description = "The switches", body = MutationSwitches)),
    security(("admin" = [])),
)]
async fn list_switches<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let only = a.guard(&headers)?.only();
    let stored = a.store.switches().await.map_err(|e| store_fail(&e))?;
    let configured = a.gw.server.switches().configured();
    let applies = |s: &&MutationSwitch| only.is_none() || s.tenant.is_none() || s.tenant == only;
    let list: Vec<_> = configured
        .iter()
        .filter(applies)
        .map(|s| switch_json(s, "config"))
        .chain(stored.iter().filter(applies).map(|s| switch_json(s, "admin")))
        .collect();
    Ok(Json(serde_json::json!({ "switches": list })).into_response())
}

/// How to turn a mutation off.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = MutationSwitchPut)]
pub(crate) struct SwitchIn {
    /// The tenant (UUID); leave out for every tenant (the server's admin token only).
    #[serde(default)]
    tenant: Option<String>,
    /// The version; leave out for every version.
    #[serde(default)]
    version: Option<u32>,
    /// Refuse calls for now (devices push them again later) rather than for good.
    retryable: bool,
    /// What the app may show its user (at most 500 bytes).
    message: String,
}

/// The tenant and version a switch route names, checked against the token.
fn key(scope: Scope, name: &str, tenant: Option<&str>) -> Result<Option<TenantId>, Response> {
    if !valid_name(name) {
        return Err(fail(StatusCode::BAD_REQUEST, "not a mutation name"));
    }
    scope.optional(tenant)
}

/// Whether the configuration holds the switch with this key.
fn configured<S: SyncStore, A, B>(
    a: &Admin<S, A, B>,
    tenant: Option<TenantId>,
    name: &str,
    version: Option<u32>,
) -> bool {
    a.gw.server.switches().configured().iter().any(|s| s.tenant == tenant && s.name == name && s.version == version)
}

/// Turns a mutation off.
#[utoipa::path(
    put,
    path = "/v1/admin/mutations/{name}",
    operation_id = "setMutationSwitch",
    tag = "admin-ops",
    params(("name" = String, Path, description = "The mutation's name (`order.place`)")),
    request_body = SwitchIn,
    responses(
        (status = 200, description = "Turned off", body = MutationSwitchOut),
        (status = 409, description = "The configuration holds this switch", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn put_switch<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<SwitchIn>,
) -> Result<Response, Response> {
    let tenant = key(a.guard(&headers)?, &name, body.tenant.as_deref())?;
    if body.message.len() > MAX_MESSAGE {
        return Err(fail(StatusCode::BAD_REQUEST, format!("message: at most {MAX_MESSAGE} bytes")));
    }
    if configured(&a, tenant, &name, body.version) {
        return Err(fail(StatusCode::CONFLICT, "the configuration holds this switch"));
    }
    let updated_ms = i64::try_from(a.gw.server.now_ms()).unwrap_or(i64::MAX);
    let (version, retryable, message) = (body.version, body.retryable, body.message);
    let switch = MutationSwitch { tenant, name: name.clone(), version, retryable, message, updated_ms };
    a.store.switch_put(switch.clone()).await.map_err(|e| store_fail(&e))?;
    if let Err(e) = reload(&a.gw.server).await {
        tracing::warn!(error = %e, "reading the mutation switches failed; the next reload applies the change");
    }
    let detail = serde_json::json!({ "name": name, "version": version, "retryable": retryable });
    a.audit(rid, tenant, "mutation.off", &name, detail).await;
    Ok(Json(switch_json(&switch, "admin")).into_response())
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct SwitchQuery {
    /// The tenant (UUID); leave out for the switch of every tenant (the server's admin token only).
    tenant: Option<String>,
    /// The version; leave out for the switch of every version.
    version: Option<u32>,
}

/// Turns a mutation back on.
#[utoipa::path(
    delete,
    path = "/v1/admin/mutations/{name}",
    operation_id = "clearMutationSwitch",
    tag = "admin-ops",
    params(("name" = String, Path, description = "The mutation's name (`order.place`)"), SwitchQuery),
    responses(
        (status = 204, description = "Turned back on"),
        (status = 404, description = "No such switch", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The configuration holds this switch", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn delete_switch<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    Query(q): Query<SwitchQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let tenant = key(a.guard(&headers)?, &name, q.tenant.as_deref())?;
    if configured(&a, tenant, &name, q.version) {
        return Err(fail(StatusCode::CONFLICT, "the configuration holds this switch"));
    }
    if !a.store.switch_delete(tenant, &name, q.version).await.map_err(|e| store_fail(&e))? {
        return Err(fail(StatusCode::NOT_FOUND, "no such switch"));
    }
    if let Err(e) = reload(&a.gw.server).await {
        tracing::warn!(error = %e, "reading the mutation switches failed; the next reload applies the change");
    }
    a.audit(rid, tenant, "mutation.on", &name, serde_json::json!({ "name": name, "version": q.version })).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(finish_intent, list_switches, put_switch, delete_switch))]
pub(crate) struct Doc;
