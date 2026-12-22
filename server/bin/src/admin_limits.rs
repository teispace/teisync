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
//! Account limits are caps summed across the spaces that count toward an account (its own, the personal space, the
//! ones the backend names it on):
//!
//! - `PUT /v1/admin/accounts/{account}/limits`: `{"tenant", "bytes", "spaces", "records": {"<collection>": n}}`
//!   replaces the account's limits; leaving all out removes them. `bytes` caps the bytes of changes its spaces store
//!   together (a push past it waits on the device), `records` the live records of a table collection across its
//!   readable and server spaces (a change past it is refused for good, `limit_reached`), `spaces` how many spaces a
//!   device may make that count toward it. A space's own limit and its account's both apply.
//! - `GET /v1/admin/accounts/{account}/limits?tenant=…`: the limits, and what its spaces hold (`used`).
//! - `POST /v1/admin/accounts/{account}/usage/rebuild`: `{"tenant"}` counts what its spaces hold again (a repair).
//! - `PUT /v1/admin/spaces/{space}/account`: `{"tenant", "account"}` makes a space count toward another account
//!   (`null`: none), moving what it holds.
//!
//! Changes go to the audit log (`space.limits`, `account.limits`, `account.usage_rebuild`, `space.account`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, CollectionId, SpaceId, TenantId};
use teisync_gateway::RequestId;
use teisync_schema::{CollectionKind, Schema};
use teisync_storage::{AccountLimits, AccountUsage, SpaceLimits, SpaceMode, SyncStore};

use crate::admin::{Admin, fail, parse, store_fail};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces/{space}/limits", put(set_limits::<S, A, B>).get(get_limits::<S, A, B>))
        .route("/v1/admin/spaces/{space}/account", put(set_space_account::<S, A, B>))
        .route(
            "/v1/admin/accounts/{account}/limits",
            put(set_account_limits::<S, A, B>).get(get_account_limits::<S, A, B>),
        )
        .route("/v1/admin/accounts/{account}/usage/rebuild", post(rebuild_usage::<S, A, B>))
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
        match table_ids(a.gw.server.schema().map(|s| &**s), &body.records) {
            Ok(records) => limits.records = records,
            Err(r) => return r,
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
    let records = by_name(a.gw.server.schema().map(|s| &**s), &limits.records);
    Json(serde_json::json!({ "bytes": limits.bytes, "records": records, "stored_bytes": info.bytes })).into_response()
}

/// Table collections by id from `records` by name: 400 for a name that isn't one, or without a schema.
fn table_ids(
    schema: Option<&Schema>,
    records: &BTreeMap<String, u64>,
) -> Result<BTreeMap<CollectionId, u64>, Response> {
    if records.is_empty() {
        return Ok(BTreeMap::new());
    }
    let Some(schema) = schema else {
        return Err(fail(StatusCode::BAD_REQUEST, "record limits need the server to have a schema"));
    };
    records
        .iter()
        .map(|(name, &max)| match schema.collection(name) {
            Some(c) if c.kind == CollectionKind::Table => Ok((c.id, max)),
            Some(_) => Err(fail(StatusCode::BAD_REQUEST, format!("{name} is not a table collection"))),
            None => Err(fail(StatusCode::BAD_REQUEST, format!("no collection {name}"))),
        })
        .collect()
}

/// Counts by collection name (the id, for one the schema doesn't know).
pub(crate) fn by_name(schema: Option<&Schema>, counts: &BTreeMap<CollectionId, u64>) -> BTreeMap<String, u64> {
    counts
        .iter()
        .map(|(id, n)| (schema.and_then(|s| s.by_id(*id)).map_or_else(|| id.0.to_string(), |c| c.name.clone()), *n))
        .collect()
}

pub(crate) fn usage_json(schema: Option<&Schema>, u: &AccountUsage) -> serde_json::Value {
    serde_json::json!({ "bytes": u.bytes, "spaces": u.spaces, "records": by_name(schema, &u.records) })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountLimitsIn {
    tenant: String,
    /// The most bytes of changes the account's spaces may store together.
    #[serde(default)]
    bytes: Option<u64>,
    /// The most spaces a device may make that count toward the account.
    #[serde(default)]
    spaces: Option<u64>,
    /// The most live records per table collection across the account's spaces, by name.
    #[serde(default)]
    records: BTreeMap<String, u64>,
}

/// `PUT /v1/admin/accounts/{account}/limits`: replaces the account's limits (see the module docs).
async fn set_account_limits<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<AccountLimitsIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let ids = (parse::<TenantId>("tenant", &body.tenant)?, parse::<AccountId>("account", &account)?);
        Ok::<_, Response>((ids, table_ids(a.gw.server.schema().map(|s| &**s), &body.records)?))
    })();
    let ((tenant, account), records) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let limits = AccountLimits { bytes: body.bytes, spaces: body.spaces, records };
    match a.store.set_account_limits(tenant, account, &limits).await {
        Ok(()) => {
            let detail = serde_json::json!({ "bytes": body.bytes, "spaces": body.spaces, "records": body.records });
            a.audit(rid, Some(tenant), "account.limits", account, detail).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// `GET /v1/admin/accounts/{account}/limits?tenant=…`: `{"bytes", "spaces", "records", "used": {"bytes", "spaces",
/// "records"}}`.
async fn get_account_limits<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    Query(q): Query<LimitsQuery>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &q.tenant)?, parse::<AccountId>("account", &account)?))
    })();
    let (tenant, account) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let limits = match a.store.account_limits(tenant, account).await {
        Ok(l) => l,
        Err(e) => return store_fail(&e),
    };
    let used = match a.store.account_usage(tenant, account).await {
        Ok(u) => u,
        Err(e) => return store_fail(&e),
    };
    let schema = a.gw.server.schema().map(|s| &**s);
    Json(serde_json::json!({
        "bytes": limits.bytes,
        "spaces": limits.spaces,
        "records": by_name(schema, &limits.records),
        "used": usage_json(schema, &used),
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantIn {
    tenant: String,
}

/// `POST /v1/admin/accounts/{account}/usage/rebuild`: counts what the account's spaces hold again and answers it.
async fn rebuild_usage<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(account): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<TenantIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &body.tenant)?, parse::<AccountId>("account", &account)?))
    })();
    let (tenant, account) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.account_usage_rebuild(tenant, account).await {
        Ok(used) => {
            let used = usage_json(a.gw.server.schema().map(|s| &**s), &used);
            a.audit(rid, Some(tenant), "account.usage_rebuild", account, used.clone()).await;
            Json(used).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpaceAccountIn {
    tenant: String,
    /// The account the space counts toward from now on; `null` for none.
    account: Option<String>,
}

/// `PUT /v1/admin/spaces/{space}/account`: `{"previous"}`, the account the space counted toward before.
async fn set_space_account<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<SpaceAccountIn>,
) -> Response {
    let parsed = (|| {
        a.guard(&headers)?;
        let account = body.account.as_deref().map(|x| parse::<AccountId>("account", x)).transpose()?;
        Ok::<_, Response>((parse::<TenantId>("tenant", &body.tenant)?, parse::<SpaceId>("space", &space)?, account))
    })();
    let (tenant, space, account) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.store.set_space_account(tenant, space, account).await {
        Ok(previous) => {
            let name = |a: Option<AccountId>| a.map(|a| a.to_string());
            let detail = serde_json::json!({ "account": name(account), "previous": name(previous) });
            a.audit(rid, Some(tenant), "space.account", space, detail).await;
            Json(serde_json::json!({ "previous": name(previous) })).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
