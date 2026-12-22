//! The read API for members (design §8.1), with the same bearer token as sync:
//!
//! - `GET /v1/spaces/{space}/records/{collection}?after=&limit=&deleted=`: one page of a readable or server space's
//!   records of `collection` (its name in the server's schema, or its id), in record id order, as
//!   [`RecordsPage::json`](teisync_server_core::RecordsPage::json) writes them: `{"collection", "as_of", "next",
//!   "records": [{"id", "seq", "deleted", "created_ms", "updated_ms", "created_by", "updated_by", "fields": {…}}]}`
//!   (`created_by` and `updated_by`: the accounts that created and last wrote the record, `null` when unknown).
//!   `limit` is 100 by default and at most 1000; `after` is the previous page's `next`, and a page with `next` set may have more after it,
//!   even when short. Deleted records (Trash) come only with `deleted=true`.
//! - `GET /v1/spaces/{space}/authors?after=&limit=`: which account each device that wrote in the space writes for
//!   (design §14.1, G1), in device id order: `{"authors": [{"device", "account"}], "next"}`. Devices name the
//!   authors of records (`created_by`, `updated_by`) with it. `limit` is 1000 by default and at most 1000; `after`
//!   is the previous page's `next` (a device id), set when the page is full. Private spaces too: their devices name
//!   authors from the device certificates instead.
//!
//! The caller must be allowed to read the space (`Access::can_read`: an active member by default), and sees only
//! the records `Access::can_read_record` lets through. 401 without a valid token; 403 when not allowed, or when the
//! space syncs by rules (its streams decide what each account sees); 404 for an unknown space or collection; 409 for
//! a private space (its records are sealed; members' devices read them) or a `privacy = "private"` collection; 400
//! for a key-value or series collection, whose data lives in the change log. The HTTP rate limit applies.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{DeviceId, ErrorKind, RecordId, SpaceId};
use teisync_server_core::{CoreError, DEFAULT_READ_PAGE, MAX_READ_PAGE, Reader, RecordsQuery};
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::rest::{Allow, fail, principal_for};

/// The query of a records read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadQuery {
    after: Option<String>,
    limit: Option<u32>,
    #[serde(default)]
    deleted: bool,
}

/// The query of an authors read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorsQuery {
    after: Option<String>,
    limit: Option<u32>,
}

/// The routes, on the gateway's state.
pub fn records_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces/{space}/records/{collection}", get(read::<S, A, B>))
        .route("/v1/spaces/{space}/authors", get(authors::<S, A, B>))
        .with_state(gw)
}

/// A refused records read as HTTP (see the module docs); the admin API's read answers the same way.
pub fn read_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(ErrorKind::NotFound, why) => fail(StatusCode::NOT_FOUND, why),
        CoreError::Refused(ErrorKind::Forbidden, why) => fail(StatusCode::FORBIDDEN, why),
        CoreError::Refused(ErrorKind::Unsupported, why) => fail(StatusCode::CONFLICT, why),
        CoreError::Refused(_, why) => fail(StatusCode::BAD_REQUEST, why),
        CoreError::Store(StoreError::SpaceNotFound) => fail(StatusCode::NOT_FOUND, "no such space"),
        CoreError::Corrupt(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "a stored record is damaged"),
        _ => fail(StatusCode::SERVICE_UNAVAILABLE, "try again later"),
    }
}

async fn read<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((space, collection)): Path<(String, String)>,
    query: Result<Query<ReadQuery>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let (store, allow) = (&**gw.server.store(), Allow { read_only: true, support: true });
    let p = match principal_for(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(Query(q)) = query else { return fail(StatusCode::BAD_REQUEST, "bad query") };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Ok(after) = q.after.as_deref().map(str::parse::<RecordId>).transpose() else {
        return fail(StatusCode::BAD_REQUEST, "after is not a valid record id");
    };
    let query = RecordsQuery {
        collection: &collection,
        after,
        limit: q.limit.unwrap_or(DEFAULT_READ_PAGE),
        deleted: q.deleted,
    };
    match gw.server.read_records(p.tenant, space, Reader::Account(p.account), query).await {
        Ok(page) => match gw.server.schema() {
            Some(schema) => axum::Json(page.json(schema)).into_response(),
            None => fail(StatusCode::NOT_FOUND, "the server has no schema"),
        },
        Err(e) => read_refusal(&e),
    }
}

async fn authors<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    query: Result<Query<AuthorsQuery>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let (store, allow) = (&**gw.server.store(), Allow { read_only: true, support: true });
    let p = match principal_for(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(Query(q)) = query else { return fail(StatusCode::BAD_REQUEST, "bad query") };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Ok(after) = q.after.as_deref().map(str::parse::<DeviceId>).transpose() else {
        return fail(StatusCode::BAD_REQUEST, "after is not a valid device id");
    };
    let limit = q.limit.unwrap_or(MAX_READ_PAGE).clamp(1, MAX_READ_PAGE);
    match gw.server.read_authors(p.tenant, space, p.account, after, limit).await {
        Ok(page) => {
            let next = (page.len() == limit as usize).then(|| page.last().map(|a| a.device.to_string())).flatten();
            let authors: Vec<serde_json::Value> = page
                .iter()
                .map(|a| serde_json::json!({ "device": a.device.to_string(), "account": a.account.to_string() }))
                .collect();
            axum::Json(serde_json::json!({ "authors": authors, "next": next })).into_response()
        }
        Err(e) => read_refusal(&e),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
