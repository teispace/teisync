//! The read API for members (design §8.1), with the same bearer token as sync:
//!
//! - `GET /v1/spaces/{space}/records/{collection}?after=&limit=&deleted=`: one page of a readable or server space's
//!   records of `collection` (its name in the server's schema, or its id), in record id order, as
//!   [`RecordsPage::json`](teisync_server_core::RecordsPage::json) writes them: `{"collection", "as_of", "next",
//!   "records": [{"id", "seq", "deleted", "created_ms", "updated_ms", "created_by", "updated_by", "fields": {…}}]}`
//!   (`created_by` and `updated_by`: the accounts that created and last wrote the record, `null` when unknown).
//!   `limit` is 100 by default and at most 1000; `after` is the previous page's `next`, and a page with `next` set may have more after it,
//!   even when short. Deleted records (Trash) come only with `deleted=true`.
//! - `GET /v1/spaces/{space}/search/{collection}?q=&limit=`: full-text search of a collection's `fts` fields (design
//!   §14.2 B6): the records holding every word of `q` (the last one as a prefix while typing), as written or by its
//!   key, so Nepali and Hindi find Devanagari and romanised forms; best first, at most `limit` (20 by default, at
//!   most 1000): `{"collection", "as_of", "hits": [{"score", "record": {…}}]}`. Never a private space (sealed: its
//!   devices search on their own) and never a field the server may not index. 400 for a collection the server
//!   searches nothing of.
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
use teisync_server_core::{
    CoreError, DEFAULT_READ_PAGE, DEFAULT_SEARCH_LIMIT, MAX_READ_PAGE, Reader, RecordsQuery, SearchQuery,
};
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::rest::{Allow, fail, principal_for};

/// The query of a records read.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct ReadQuery {
    /// The previous page's `next` (a record id).
    after: Option<String>,
    /// The most records a page holds: 100 by default, at most 1000.
    limit: Option<u32>,
    /// Include deleted records (Trash).
    #[serde(default)]
    deleted: bool,
}

/// The query of a search.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct SearchParams {
    /// What to search for: records holding every word (the last one as a prefix unless `q` ends with a space).
    q: String,
    /// The most hits: 20 by default, at most 1000.
    limit: Option<u32>,
}

/// The query of an authors read.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct AuthorsQuery {
    /// The previous page's `next` (a device id).
    after: Option<String>,
    /// The most authors a page holds: 1000 by default, at most 1000.
    limit: Option<u32>,
}

/// The routes, on the gateway's state.
pub fn records_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces/{space}/records/{collection}", get(read::<S, A, B>))
        .route("/v1/spaces/{space}/search/{collection}", get(search::<S, A, B>))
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

/// Reads a page of a space's records.
///
/// `GET /v1/spaces/{space}/records/{collection}`: one page of a readable or server space's records of `collection`
/// (its name in the server's schema, or its id), in record id order. `after` is the previous page's `next`, and a
/// page with `next` set may have more after it, even when short. Deleted records (Trash) come only with
/// `deleted=true`. The caller must be allowed to read the space (an active member by default), and sees only the
/// records it may read. 400 for a key-value or series collection, whose data lives in the change log. Read-only
/// credentials and support access may read.
#[utoipa::path(
    get,
    path = "/v1/spaces/{space}/records/{collection}",
    operation_id = "readRecords",
    tag = "spaces",
    params(
        ("space" = String, Path, description = "The space's id"),
        ("collection" = String, Path, description = "The collection's name in the server's schema, or its id"),
        ReadQuery,
    ),
    responses(
        (status = 200, description = "One page of records", body = RecordsPage),
        (status = 403, description = "Not allowed to read the space, or it syncs by rules", body = crate::openapi::Error),
        (status = 404, description = "No such space or collection, or the server has no schema", body = crate::openapi::Error),
        (status = 409, description = "A private space or a private collection: its records are sealed", body = crate::openapi::Error),
        (status = 500, description = "A stored record is damaged", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// Searches a space's records.
///
/// `GET /v1/spaces/{space}/search/{collection}`: the records of `collection` holding every word of `q` in its
/// `fts` fields, as written or by its key (so Nepali and Hindi find Devanagari and romanised forms), the last word
/// as a prefix unless `q` ends with a space; best first. The caller must be allowed to read the space, and finds
/// only the records it may read. Never a private space: its records are sealed, and its members' devices search them
/// on their own. 400 for a collection the server searches nothing of. Read-only credentials and support access may
/// search.
#[utoipa::path(
    get,
    path = "/v1/spaces/{space}/search/{collection}",
    operation_id = "searchRecords",
    tag = "spaces",
    params(
        ("space" = String, Path, description = "The space's id"),
        ("collection" = String, Path, description = "The collection's name in the server's schema, or its id"),
        SearchParams,
    ),
    responses(
        (status = 200, description = "The hits, best first", body = SearchPage),
        (status = 400, description = "A collection the server searches nothing of, or a bad query", body = crate::openapi::Error),
        (status = 403, description = "Not allowed to read the space, or it syncs by rules", body = crate::openapi::Error),
        (status = 404, description = "No such space or collection, or the server has no schema", body = crate::openapi::Error),
        (status = 409, description = "A private space or a private collection: its records are sealed", body = crate::openapi::Error),
        (status = 500, description = "A stored record is damaged", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn search<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((space, collection)): Path<(String, String)>,
    query: Result<Query<SearchParams>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let (store, allow) = (&**gw.server.store(), Allow { read_only: true, support: true });
    let p = match principal_for(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(Query(q)) = query else { return fail(StatusCode::BAD_REQUEST, "bad query") };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let query = SearchQuery { collection: &collection, text: &q.q, limit: q.limit.unwrap_or(DEFAULT_SEARCH_LIMIT) };
    match gw.server.search_records(p.tenant, space, Reader::Account(p.account), query).await {
        Ok(page) => match gw.server.schema() {
            Some(schema) => axum::Json(page.json(schema)).into_response(),
            None => fail(StatusCode::NOT_FOUND, "the server has no schema"),
        },
        Err(e) => read_refusal(&e),
    }
}

/// What a search found, as `teisync_server_core::SearchPage::json` writes it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `SearchPage::json` writes it with `json!`
struct SearchPage {
    /// The collection's name (its id when the schema doesn't name it).
    collection: String,
    /// The space's log position it was searched at.
    as_of: u64,
    /// The hits, best first.
    hits: Vec<SearchHitShown>,
}

/// One record a search found.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `SearchPage::json` writes it with `json!`
#[schema(as = SearchHit)]
struct SearchHitShown {
    /// How well it matches, by the storage backend's ranking (higher is better; comparable within one search).
    score: f64,
    /// The record.
    record: RecordShown,
}

/// A page of records, as `teisync_server_core::RecordsPage::json` writes it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `RecordsPage::json` writes it with `json!`
struct RecordsPage {
    /// The collection's name (its id when the schema doesn't name it).
    collection: String,
    /// The space's log position the page was read at.
    as_of: u64,
    /// Where the next page starts (`after`), or `null` when there is no more.
    next: Option<String>,
    /// The records, in id order.
    records: Vec<RecordShown>,
}

/// A record as the read API shows it.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `RecordsPage::json` writes it with `json!`
#[schema(as = Record)]
struct RecordShown {
    /// Its id.
    id: String,
    /// The log position of its last change.
    seq: u64,
    /// Whether it is deleted (in Trash).
    deleted: bool,
    /// When it was created (Unix milliseconds), `null` when unknown.
    created_ms: Option<u64>,
    /// When it was last written (Unix milliseconds).
    updated_ms: u64,
    /// The account that created it, `null` when unknown.
    created_by: Option<String>,
    /// The account that last wrote it, `null` when unknown.
    updated_by: Option<String>,
    /// Its fields by name, as the schema types them.
    #[schema(value_type = Object)]
    fields: serde_json::Value,
}

/// Reads which account each device that wrote in a space writes for.
///
/// `GET /v1/spaces/{space}/authors`: which account each device that wrote in the space writes for, in device id
/// order. Devices name the authors of records (`created_by`, `updated_by`) with it. `after` is the previous page's
/// `next` (a device id), set when the page is full. Private spaces too: their devices name authors from the device
/// certificates instead. Read-only credentials and support access may read.
#[utoipa::path(
    get,
    path = "/v1/spaces/{space}/authors",
    operation_id = "readAuthors",
    tag = "spaces",
    params(("space" = String, Path, description = "The space's id"), AuthorsQuery),
    responses(
        (status = 200, description = "One page of authors", body = AuthorsPage),
        (status = 403, description = "Not allowed to read the space", body = crate::openapi::Error),
        (status = 404, description = "No such space", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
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

/// A page of authors.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `authors` writes it with `json!`
struct AuthorsPage {
    /// In device id order.
    authors: Vec<Author>,
    /// Where the next page starts (`after`), or `null` when there is no more.
    next: Option<String>,
}

/// A device and the account it writes for.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `authors` writes it with `json!`
struct Author {
    /// The device.
    device: String,
    /// The account.
    account: String,
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(read, search, authors))]
pub(crate) struct Doc;
