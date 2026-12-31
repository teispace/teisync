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
//! - `POST /v1/spaces/{space}/fetch`: records by id, each with its whole merge state, for a device taking back what it
//!   let go of for its age (design §6.3, load by recency). The body is a protobuf `teisync.sync.v1.Fetch` naming at
//!   most 100 records (`records`; the rest is ignored); the answer a protobuf `SnapshotPage` (both
//!   `application/x-protobuf`): `records` as `plain`, Trash included, `removed` for those the server doesn't have or
//!   won't show, `snapshot_seq` the space's head before they were read (each holds every change up to it), and in
//!   `kv_changes` the changes holding the chunks of the series the records own (a ride's track). Server spaces, sync
//!   rules and private spaces answer as for a records read.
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
use teisync_foundation::{DeviceId, ErrorKind, RecordId, Seq, SpaceId, TenantId};
use teisync_merge::ChangeSet;
use teisync_server_core::{
    CoreError, DEFAULT_READ_PAGE, DEFAULT_SEARCH_LIMIT, MAX_READ_PAGE, PAGE_ROOM, ReadBy, Reader, RecordsQuery,
    SearchQuery, SeriesRest, Server,
};
use teisync_storage::{PAGE_BYTES, StoreError, SyncStore};

use crate::Gateway;
use crate::reads::{answer, answer_in_parts, reads_full};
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
    /// The most hits: 20 by default, at most 1000. The best ones that hold 8 MiB of records come, so there may be fewer
    /// though more match.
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
        .route("/v1/spaces/{space}/fetch", axum::routing::post(fetch::<S, A, B>))
        .with_state(gw)
}

/// A refused records read as HTTP (see the module docs); the admin API's read answers the same way.
pub fn read_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::ReadsFull(full) => reads_full(full),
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
    let room = match gw.server.reads().reserve(ReadBy::Account(p.tenant, p.account), PAGE_ROOM).await {
        Ok(room) => room,
        Err(full) => return reads_full(&full),
    };
    match gw.server.read_records(p.tenant, space, Reader::Account(p.account), query).await {
        Ok(page) => match gw.server.schema() {
            Some(schema) => answer("application/json", page.write_json(schema, PAGE_BYTES as usize).0, room),
            None => fail(StatusCode::NOT_FOUND, "the server has no schema"),
        },
        Err(e) => read_refusal(&e),
    }
}

/// Fetches records by id, with their merge state.
///
/// `POST /v1/spaces/{space}/fetch`: the records a protobuf `teisync.sync.v1.Fetch` names (at most 100), as a protobuf
/// `SnapshotPage`: each record's whole merge state (`plain`, Trash included), `removed` for those the server doesn't
/// have or won't show the caller, `snapshot_seq` the space's head before they were read, and in `kv_changes` the
/// changes holding the chunks of the series they own (a record comes with all of them or not at all). At 8 MiB the
/// answer stops with `has_more`: ask again for the records in neither list. A device takes back with it what it let go of for its age (load
/// by recency). Refused as a records read is: sync-rule spaces, private spaces. In a private space it takes
/// `month_buckets` instead (at most 100, each 16 bytes: a month blinded with an epoch's key, as in a sealed header's
/// months index) and answers with one page of the sealed changes whose months index names one of them, in `changes` in
/// log order, after the seq in `page_token` (8 bytes, big-endian; empty: from the start), at most `limit` (500), with
/// `has_more`, `next_page_token` and `snapshot_seq` (the head read first). Only a member who may read the space.
#[utoipa::path(
    post,
    path = "/v1/spaces/{space}/fetch",
    operation_id = "fetchRecords",
    tag = "spaces",
    params(("space" = String, Path, description = "The space's id")),
    request_body(content = Vec<u8>, content_type = "application/x-protobuf", description = "A `teisync.sync.v1.Fetch`"),
    responses(
        (status = 200, description = "A `teisync.sync.v1.SnapshotPage`", content_type = "application/x-protobuf", body = Vec<u8>),
        (status = 400, description = "Not a `Fetch`, more than 100 records or month buckets, both together, a bucket that isn't 16 bytes, a bad page token, or buckets of a space that isn't private", body = crate::openapi::Error),
        (status = 403, description = "Not allowed to read the space, or it syncs by rules", body = crate::openapi::Error),
        (status = 404, description = "No such space, or the server has no schema", body = crate::openapi::Error),
        (status = 409, description = "Records of a private space: they are sealed (ask for month buckets)", body = crate::openapi::Error),
        (status = 500, description = "A stored record is damaged", body = crate::openapi::Error),
    ),
    security(("device" = [])),
)]
async fn fetch<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    body: bytes::Bytes,
) -> Response {
    use prost::Message;
    use teisync_proto::pb;
    let (store, allow) = (&**gw.server.store(), Allow { read_only: true, support: true });
    let p = match principal_for(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers, allow).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let Ok(asked) = pb::Fetch::decode(body) else { return fail(StatusCode::BAD_REQUEST, "not a Fetch") };
    if !asked.month_buckets.is_empty() {
        return fetch_months(&gw, &p, space, &asked).await;
    }
    let mut keys = Vec::with_capacity(asked.records.len());
    for k in &asked.records {
        let Some(id) = RecordId::from_slice(&k.id) else { return fail(StatusCode::BAD_REQUEST, "bad record id") };
        keys.push((teisync_foundation::CollectionId(k.coll), id));
    }
    let room = match gw.server.reads().reserve(ReadBy::Account(p.tenant, p.account), PAGE_ROOM).await {
        Ok(room) => room,
        Err(full) => return reads_full(&full),
    };
    let (got, rest) = match gw.server.begin_fetch(p.tenant, space, Reader::Account(p.account), &keys).await {
        Ok(got) => got,
        Err(e) => return read_refusal(&e),
    };
    let Some(series) = series_changes(got.series) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "a stored change is damaged");
    };
    let page = pb::SnapshotPage {
        scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
        snapshot_seq: got.as_of.0,
        records: got
            .records
            .into_iter()
            .map(|r| pb::SnapshotRecord { body: Some(pb::snapshot_record::Body::Plain(r.into())) })
            .collect(),
        removed: got.removed.into_iter().map(|(c, i)| pb::RecordKey { coll: c.0, id: i.as_bytes().to_vec() }).collect(),
        kv_changes: series,
        has_more: got.more,
        ..pb::SnapshotPage::default()
    };
    let bytes = page.encode_to_vec();
    drop(page);
    let Some(rest) = rest else { return answer("application/x-protobuf", bytes, room) };
    // The first record's series don't fit one answer in memory: the same message goes out in parts, whose repeated fields
    // add up in the reader (protobuf: messages one after the other are one message). Its length goes first, so a device
    // never takes an answer that ends early for the whole: it would let the rest of the series go.
    let parts = SeriesParts { server: gw.server.clone(), tenant: p.tenant, space, rest };
    let mut length = 0;
    let mut measured = parts.clone();
    loop {
        match measured.next().await {
            Ok(Some(part)) => length += part.encoded_len(),
            Ok(None) => break,
            Err(e) => return read_refusal(&e),
        }
    }
    let parts = futures_util::stream::try_unfold(parts, |mut parts| async {
        let part = parts.next().await.map_err(|e| {
            tracing::warn!(kind = e.kind().code(), error = %e, "a fetch's series couldn't be read to the end");
            std::io::Error::other("the series couldn't be read")
        })?;
        Ok(part.map(|part| (part.encode_to_vec(), parts)))
    });
    answer_in_parts("application/x-protobuf", bytes, (parts, length), room)
}

/// The series of a fetch's first record, a part of the answer at a time.
struct SeriesParts<S> {
    server: Arc<Server<S>>,
    tenant: TenantId,
    space: SpaceId,
    rest: SeriesRest,
}

impl<S> Clone for SeriesParts<S> {
    fn clone(&self) -> Self {
        Self { server: self.server.clone(), rest: self.rest.clone(), ..*self }
    }
}

impl<S: SyncStore> SeriesParts<S> {
    async fn next(&mut self) -> Result<Option<teisync_proto::pb::SnapshotPage>, CoreError> {
        let Some(changes) = self.server.rest_of_series(self.tenant, self.space, &mut self.rest).await? else {
            return Ok(None);
        };
        let kv_changes = series_changes(changes).ok_or(CoreError::Encode)?;
        Ok(Some(teisync_proto::pb::SnapshotPage { kv_changes, ..Default::default() }))
    }
}

/// Changes of series as a fetch's `kv_changes`; `None` when one doesn't encode.
fn series_changes(changes: Vec<(Seq, ChangeSet)>) -> Option<Vec<teisync_proto::pb::SequencedChange>> {
    use teisync_proto::pb;
    let change = |(seq, cs): (Seq, _)| {
        let change = pb::ChangeEnvelope::try_from(teisync_client::Envelope::Plain(cs)).ok()?;
        Some(pb::SequencedChange { seq: seq.0, change: Some(change) })
    };
    changes.into_iter().map(change).collect()
}

/// `POST /v1/spaces/{space}/fetch` with `month_buckets` (a private space, load by recency): one page of the sealed
/// changes indexed under those blinded months, in `changes`, after the seq in `page_token` (8 bytes, big-endian;
/// empty: from the start).
async fn fetch_months<S: SyncStore, A: Authenticator, B: Bus>(
    gw: &Gateway<S, A, B>,
    p: &teisync_auth::Principal,
    space: SpaceId,
    asked: &teisync_proto::pb::Fetch,
) -> Response {
    use prost::Message;
    use teisync_proto::pb;
    if !asked.records.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "a fetch names records or month buckets, not both");
    }
    let mut months = Vec::with_capacity(asked.month_buckets.len());
    for m in &asked.month_buckets {
        let Ok(m) = <[u8; 16]>::try_from(m.as_slice()) else {
            return fail(StatusCode::BAD_REQUEST, "a month bucket is 16 bytes");
        };
        months.push(m);
    }
    let after = match asked.page_token.as_slice() {
        [] => 0,
        t => match <[u8; 8]>::try_from(t) {
            Ok(b) => u64::from_be_bytes(b),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "bad page token"),
        },
    };
    let room = match gw.server.reads().reserve(ReadBy::Account(p.tenant, p.account), PAGE_ROOM).await {
        Ok(room) => room,
        Err(full) => return reads_full(&full),
    };
    let got = match gw.server.fetch_months(p.tenant, space, p.account, &months, Seq(after), asked.limit).await {
        Ok(got) => got,
        Err(e) => return read_refusal(&e),
    };
    let mut changes = Vec::with_capacity(got.changes.len());
    for (seq, env) in got.changes {
        match pb::ChangeEnvelope::try_from(env) {
            Ok(change) => changes.push(pb::SequencedChange { seq: seq.0, change: Some(change) }),
            Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "a stored change is damaged"),
        }
    }
    let last = changes.last().map_or(after, |c| c.seq);
    let page = pb::SnapshotPage {
        scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
        snapshot_seq: got.as_of.0,
        page_token: asked.page_token.clone(),
        has_more: got.more,
        next_page_token: if got.more { last.to_be_bytes().to_vec() } else { Vec::new() },
        changes,
        ..pb::SnapshotPage::default()
    };
    let bytes = page.encode_to_vec();
    drop(page);
    answer("application/x-protobuf", bytes, room)
}

/// Searches a space's records.
///
/// `GET /v1/spaces/{space}/search/{collection}`: the records of `collection` holding every word of `q` in its
/// `fts` fields, as written or by its key (so Nepali and Hindi find Devanagari and romanised forms), the last word
/// as a prefix unless `q` ends with a space; best first. The caller must be allowed to read the space, and finds
/// only the records it may read. Never a private space: its records are sealed, and its members' devices search them
/// on their own. 400 for a collection the server searches nothing of. Read-only credentials and support access may
/// search. The list may be shorter than `limit` though more records match: it stops at 8 MiB of records, best first.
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
    let room = match gw.server.reads().reserve(ReadBy::Account(p.tenant, p.account), PAGE_ROOM).await {
        Ok(room) => room,
        Err(full) => return reads_full(&full),
    };
    match gw.server.search_records(p.tenant, space, Reader::Account(p.account), query).await {
        Ok(page) => match gw.server.schema() {
            Some(schema) => answer("application/json", page.write_json(schema, PAGE_BYTES as usize).0, room),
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
    /// The hits, best first: at most `limit`, and at most 8 MiB of records (the best always comes).
    hits: Vec<SearchHitShown>,
}

/// One record a search found.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `SearchPage::json` writes it with `json!`
#[schema(as = SearchHit)]
struct SearchHitShown {
    /// How well it matches, from the record's own terms (higher is better; comparable within one search).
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
#[openapi(paths(read, search, authors, fetch))]
pub(crate) struct Doc;
