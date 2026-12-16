//! The admin API's space limits (design §8.3): what a space's plan allows, set by the app's backend.
//!
//! - `PUT /v1/admin/spaces/{space}/limits`: `{"tenant", "bytes", "records": {"<collection>": n}}` replaces the
//!   space's limits; leaving both out removes them. `bytes` caps the bytes of changes the space stores (any mode):
//!   a push past it waits on the device, nothing lost. `records` caps the live records of table collections
//!   (readable and server spaces only, since the server can't count a private space's records): a change that would
//!   pass one is refused for good with `quota` and a message starting `limit_reached`. Records already stored stay,
//!   and changes that delete records always go through.
//! - `GET /v1/admin/spaces/{space}/limits?tenant=…`: the limits, and the bytes the space stores.
//!
//! Changes go to the audit log (`space.limits`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{SpaceId, TenantId};
use teisync_gateway::RequestId;
use teisync_schema::CollectionKind;
use teisync_storage::{SpaceLimits, SpaceMode, SyncStore};

use crate::admin::{Admin, fail, parse, store_fail};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces/{space}/limits", put(set_limits::<S, A, B>).get(get_limits::<S, A, B>))
        .with_state(admin)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LimitsIn {
    tenant: String,
    /// The most bytes of changes the space may store.
    #[serde(default)]
    bytes: Option<u64>,
    /// The most live records per table collection, by name.
    #[serde(default)]
    records: BTreeMap<String, u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LimitsQuery {
    tenant: String,
}

/// `PUT /v1/admin/spaces/{space}/limits`: replaces the space's limits (see the module docs).
async fn set_limits<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<LimitsIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &body.tenant)?, parse::<SpaceId>("space", &space)?))
    })();
    let (tenant, space) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let info = match a.store.space(tenant, space).await {
        Ok(Some(info)) => info,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return store_fail(&e),
    };
    let mut limits = SpaceLimits { bytes: body.bytes, records: BTreeMap::new() };
    if !body.records.is_empty() {
        if info.mode == SpaceMode::Private {
            return fail(StatusCode::BAD_REQUEST, "a private space can't be held to record limits (use bytes)");
        }
        let Some(schema) = a.gw.server.schema() else {
            return fail(StatusCode::BAD_REQUEST, "record limits need the server to have a schema");
        };
        for (name, &max) in &body.records {
            match schema.collection(name) {
                Some(c) if c.kind == CollectionKind::Table => {
                    limits.records.insert(c.id, max);
                }
                Some(_) => return fail(StatusCode::BAD_REQUEST, format!("{name} is not a table collection")),
                None => return fail(StatusCode::BAD_REQUEST, format!("no collection {name}")),
            }
        }
    }
    match a.store.set_space_limits(tenant, space, &limits).await {
        Ok(()) => {
            let detail = serde_json::json!({ "bytes": body.bytes, "records": body.records });
            a.audit(rid, Some(tenant), "space.limits", space, detail).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/spaces/{space}/limits?tenant=…`: `{"bytes", "records", "stored_bytes"}`.
async fn get_limits<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    Query(q): Query<LimitsQuery>,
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
    let info = match a.store.space(tenant, space).await {
        Ok(Some(info)) => info,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return store_fail(&e),
    };
    let limits = match a.store.space_limits(tenant, space).await {
        Ok(l) => l,
        Err(e) => return store_fail(&e),
    };
    let schema = a.gw.server.schema();
    let records: BTreeMap<String, u64> = limits
        .records
        .iter()
        .map(|(id, max)| {
            let name = schema.and_then(|s| s.by_id(*id)).map_or_else(|| id.0.to_string(), |c| c.name.clone());
            (name, *max)
        })
        .collect();
    Json(serde_json::json!({ "bytes": limits.bytes, "records": records, "stored_bytes": info.bytes })).into_response()
}
