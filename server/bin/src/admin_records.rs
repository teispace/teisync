//! The admin API's read of records (design §8.1), for the app's backend: support and admin tools, exports, AI and
//! MCP tools running on the server side.
//!
//! - `GET /v1/admin/spaces/{space}/records/{collection}?tenant=…&after=…&limit=…&deleted=…[&subject=…&issuer=…]`:
//!   one page of a readable or server space's records of `collection` (its name in the server's schema, or its id),
//!   in record id order, the same JSON as the members' route (`GET /v1/spaces/{space}/records/{collection}`):
//!   `{"collection", "as_of", "next", "records": [{"id", "seq", "deleted", "created_ms", "updated_ms",
//!   "created_by", "updated_by", "fields": {…}}]}`. `limit` is 100 by default and at most 1000; `after` is the previous page's `next`; deleted
//!   records come only with `deleted=true`.
//!
//! - `GET /v1/admin/spaces/{space}/search/{collection}?tenant=…&q=…&limit=…[&subject=…&issuer=…]`: full-text search
//!   of the collection's `fts` fields (design §14.2 B6), best first, the same JSON as the members' route
//!   (`GET /v1/spaces/{space}/search/{collection}`): `{"collection", "as_of", "hits": [{"score", "record": {…}}]}`.
//!   `limit` is 20 by default and at most 1000. 400 for a collection the server searches nothing of.
//!
//! Without `subject` the backend reads every record. With `subject` (and `issuer` when the tenant trusts several) it
//! reads on behalf of that account: the account must be allowed to read the space and sees only the records its
//! access rules let through, exactly as with its own token, so a support tool or an agent acting for a user sees
//! what the user sees. 404 for an unknown space or collection; 403 when the account may not read, or the space syncs
//! by rules; 409 for a private space (sealed) or a `privacy = "private"` collection; 400 for a key-value or series
//! collection.
//!
//! Every read answered goes to the audit log (`records.read`, and `records.search` for a search) with the collection,
//! how many records it returned and the account it read for; never values, never the subject or the search text.
//! Refused reads are not logged.

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{RecordId, SpaceId};
use teisync_gateway::{RequestId, answer, read_refusal};
use teisync_server_core::{DEFAULT_READ_PAGE, DEFAULT_SEARCH_LIMIT, Reader, RecordsQuery, SearchQuery};
use teisync_storage::{PAGE_BYTES, SyncStore};

use crate::admin::{Admin, fail, parse};

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces/{space}/records/{collection}", get(read_records::<S, A, B>))
        .route("/v1/admin/spaces/{space}/search/{collection}", get(search_records::<S, A, B>))
        .with_state(admin)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct RecordsIn {
    /// The tenant the space is in (UUID).
    tenant: String,
    /// The previous page's `next`.
    after: Option<String>,
    /// The most records to return (100 by default, at most 1000).
    limit: Option<u32>,
    /// Include deleted records (Trash).
    #[serde(default)]
    deleted: bool,
    /// Read on behalf of the account that signs in with this subject.
    subject: Option<String>,
    /// The issuer that subject is from; needed only when the tenant trusts several.
    issuer: Option<String>,
}

/// The query of a search.
#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct SearchIn {
    /// The tenant the space is in (UUID).
    tenant: String,
    /// What to search for: records holding every word (the last one as a prefix unless `q` ends with a space).
    q: String,
    /// The most hits (20 by default, at most 1000). The best ones that hold 8 MiB of records come, so there may be fewer
    /// though more match.
    limit: Option<u32>,
    /// Search on behalf of the account that signs in with this subject.
    subject: Option<String>,
    /// The issuer that subject is from; needed only when the tenant trusts several.
    issuer: Option<String>,
}

/// Searches a space's records.
///
/// `GET /v1/admin/spaces/{space}/search/{collection}`: the records of `collection` holding every word of `q` in its
/// `fts` fields, as written or by its key (so Nepali and Hindi find Devanagari and romanised forms), best first, as
/// the backend or (with `subject`) on behalf of an account, which then finds only what its access rules let through.
/// Never a private space. Every search answered goes to the audit log (`records.search`), without its text. The list
/// may be shorter than `limit` though more records match: it stops at 8 MiB of records, best first.
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/search/{collection}",
    operation_id = "adminSearchRecords",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("collection" = String, Path, description = "The collection's name in the server's schema, or its id"),
        SearchIn,
    ),
    responses(
        (status = 200, description = "The hits, best first", body = SearchPageOut),
        (status = 400, description = "A collection the server searches nothing of, or a bad query", body = teisync_gateway::openapi::Error),
        (status = 403, description = "The account may not read the space, or the space syncs by rules", body = teisync_gateway::openapi::Error),
        (status = 404, description = "No such space or collection, or the server has no schema", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space (sealed), or a `privacy = \"private\"` collection", body = teisync_gateway::openapi::Error),
        (status = 500, description = "A stored record is damaged", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn search_records<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection)): Path<(String, String)>,
    query: Result<Query<SearchIn>, QueryRejection>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        // The token first: nothing else is looked at for a caller without it.
        let scope = a.guard(&headers)?;
        let Query(q) = query.map_err(|e| fail(StatusCode::BAD_REQUEST, e.body_text()))?;
        let tenant = scope.tenant(&q.tenant)?;
        let space = parse::<SpaceId>("space", &space)?;
        let reader = match &q.subject {
            Some(sub) => Reader::Account(a.account(tenant, q.issuer.as_deref(), sub)?),
            None if q.issuer.is_some() => return Err(fail(StatusCode::BAD_REQUEST, "issuer needs a subject")),
            None => Reader::Backend,
        };
        Ok::<_, Response>((tenant, space, reader, q.q, q.limit.unwrap_or(DEFAULT_SEARCH_LIMIT)))
    })();
    let (tenant, space, reader, text, limit) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let query = SearchQuery { collection: &collection, text: &text, limit };
    let room = match a.read_room().await {
        Ok(room) => room,
        Err(r) => return r,
    };
    let page = match a.gw.server.search_records(tenant, space, reader, query).await {
        Ok(p) => p,
        Err(e) => return read_refusal(&e),
    };
    let Some(schema) = a.gw.server.schema() else { return fail(StatusCode::NOT_FOUND, "the server has no schema") };
    let (body, written) = page.write_json(schema, PAGE_BYTES as usize);
    // Never the values, the subject or what was searched for: which collection, how many hits, and for whom.
    let on_behalf_of = match reader {
        Reader::Account(account) => Some(account.to_string()),
        _ => None,
    };
    let detail = serde_json::json!({
        "collection": schema.by_id(page.coll).map_or_else(|| page.coll.0.to_string(), |c| c.name.clone()),
        "records": written,
        "on_behalf_of": on_behalf_of,
    });
    a.audit(rid, Some(tenant), "records.search", space, detail).await;
    drop(page);
    answer("application/json", body, room)
}

/// What a search found (`teisync_server_core::SearchPage::json`).
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `search_records` writes it with `json!`
#[schema(as = AdminSearchPage)]
struct SearchPageOut {
    /// The collection's name in the server's schema (its id, as text, when the schema doesn't name it).
    collection: String,
    /// The space's head when it was searched: a record may be newer (its `seq` says so).
    as_of: u64,
    /// The hits, best first: at most `limit`, and at most 8 MiB of records (the best always comes).
    hits: Vec<SearchHitOut>,
}

/// One record a search found.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `search_records` writes it with `json!`
#[schema(as = AdminSearchHit)]
struct SearchHitOut {
    /// How well it matches, from the record's own terms (higher is better; comparable within one search).
    score: f64,
    /// The record.
    record: RecordOut,
}

/// Reads a page of a space's records.
///
/// `GET /v1/admin/spaces/{space}/records/{collection}`: a page of a readable or server space's records of
/// `collection`, in record id order, as the backend or (with `subject`) on behalf of an account, which then sees only
/// what its access rules let through. Every read answered goes to the audit log (`records.read`).
#[utoipa::path(
    get,
    path = "/v1/admin/spaces/{space}/records/{collection}",
    operation_id = "adminReadRecords",
    tag = "admin-data",
    params(
        ("space" = String, Path, description = "The space id (UUID)"),
        ("collection" = String, Path, description = "The collection's name in the server's schema, or its id"),
        RecordsIn,
    ),
    responses(
        (status = 200, description = "A page of records", body = RecordsPageOut),
        (status = 403, description = "The account may not read the space, or the space syncs by rules", body = teisync_gateway::openapi::Error),
        (status = 404, description = "No such space or collection, or the server has no schema", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A private space (sealed), or a `privacy = \"private\"` collection", body = teisync_gateway::openapi::Error),
        (status = 500, description = "A stored record is damaged", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn read_records<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path((space, collection)): Path<(String, String)>,
    query: Result<Query<RecordsIn>, QueryRejection>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let parsed = (|| {
        // The token first: nothing else is looked at for a caller without it.
        let scope = a.guard(&headers)?;
        let Query(q) = query.map_err(|e| fail(StatusCode::BAD_REQUEST, e.body_text()))?;
        let tenant = scope.tenant(&q.tenant)?;
        let space = parse::<SpaceId>("space", &space)?;
        let after = q.after.as_deref().map(|s| parse::<RecordId>("after", s)).transpose()?;
        let reader = match &q.subject {
            Some(sub) => Reader::Account(a.account(tenant, q.issuer.as_deref(), sub)?),
            None if q.issuer.is_some() => return Err(fail(StatusCode::BAD_REQUEST, "issuer needs a subject")),
            None => Reader::Backend,
        };
        Ok::<_, Response>((tenant, space, after, reader, q.limit.unwrap_or(DEFAULT_READ_PAGE), q.deleted))
    })();
    let (tenant, space, after, reader, limit, deleted) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let query = RecordsQuery { collection: &collection, after, limit, deleted };
    let room = match a.read_room().await {
        Ok(room) => room,
        Err(r) => return r,
    };
    let page = match a.gw.server.read_records(tenant, space, reader, query).await {
        Ok(p) => p,
        Err(e) => return read_refusal(&e),
    };
    let Some(schema) = a.gw.server.schema() else { return fail(StatusCode::NOT_FOUND, "the server has no schema") };
    let (body, written) = page.write_json(schema, PAGE_BYTES as usize);
    // Never the values, never the subject: which collection, how many records, and for whom.
    let on_behalf_of = match reader {
        Reader::Account(account) => Some(account.to_string()),
        _ => None,
    };
    let detail = serde_json::json!({
        "collection": schema.by_id(page.coll).map_or_else(|| page.coll.0.to_string(), |c| c.name.clone()),
        "records": written,
        "deleted": deleted,
        "on_behalf_of": on_behalf_of,
    });
    a.audit(rid, Some(tenant), "records.read", space, detail).await;
    drop(page);
    answer("application/json", body, room)
}

/// A page of records (`teisync_server_core::RecordsPage::json`).
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `read_records` writes it with `json!`
#[schema(as = AdminRecordsPage)]
struct RecordsPageOut {
    /// The collection's name in the server's schema (its id, as text, when the schema doesn't name it).
    collection: String,
    /// The space's head when the page was read: a record may be newer (its `seq` says so).
    as_of: u64,
    /// Where the next page starts (pass it as `after`); `null` on the last page.
    #[schema(required = true)]
    next: Option<String>,
    /// The records, in record id order.
    records: Vec<RecordOut>,
}

/// One record as a read returns it.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `read_records` writes it with `json!`
#[schema(as = AdminRecord)]
struct RecordOut {
    /// The record id (UUID).
    id: String,
    /// The log position of the record's latest change.
    seq: u64,
    /// Whether the record is deleted (in Trash).
    deleted: bool,
    /// When it was created (Unix milliseconds), when known.
    #[schema(required = true)]
    created_ms: Option<u64>,
    /// When it last changed (Unix milliseconds).
    updated_ms: u64,
    /// The account that created it, when known.
    #[schema(required = true)]
    created_by: Option<String>,
    /// The account that last changed it, when known.
    #[schema(required = true)]
    updated_by: Option<String>,
    /// The collection's live fields by name, each its value as JSON or `null`.
    #[schema(value_type = Object)]
    fields: serde_json::Value,
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(read_records, search_records))]
pub(crate) struct Doc;
