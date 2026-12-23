//! Files in a share link (#173, design §14.2 B4), for anyone holding the link, without an account.
//!
//! The device that makes a link copies each file the link shows (a photo, papers, a thumbnail of each), sealed
//! under the link's own file key in chunks a browser opens with WebCrypto alone, and commits each copy for the link
//! through the files API (`POST /v1/files/commit` with `share`). The link's sealed body names the copies; the
//! server only knows which copies the link holds.
//!
//! `POST /v1/shares/{tenant}/{id}/files/{blob}` `{"proof": "<hex32>"}` answers one copy's sealed bytes
//! (`application/octet-stream`), streamed through this server from the blob store, so a revoke stops the next
//! request at once and the store needs no CORS of its own. `proof` is the link's proof of an open (as for its live
//! part): `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`. The link must still stand (not lapsed, revoked or
//! locked, its maker still an admin); its opens may be spent, so a holder who opened it with the last open still
//! fetches its files. 403 for a wrong proof; 404 as for an open, or for a file the link doesn't hold (another link's
//! copy, or any of the space's own files). Answers are `Cache-Control: no-store` and allow any origin. They have
//! the link's rate (`[limits.share]`) in a bucket of their own per link (so fetching images doesn't hold up an
//! open), and the tenant's for links that exist.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_blobs::{BlobId, ObjectKind, object_key};
use teisync_blobstore::BlobStore;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, TenantId};
use teisync_server_core::Limited;
use teisync_storage::SyncStore;

use crate::Gateway;
use crate::rest::{fail, limited, unhex};
use crate::shares::{preflight, public, share_refusal};

/// What the route needs: the gateway (links, limits) and the blob store (the copies' bytes).
struct LinkFiles<S, A, B, BS> {
    gw: Arc<Gateway<S, A, B>>,
    blobs: Arc<BS>,
}

/// A fetch of a link's file copy.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ShareFileFetch)]
struct FetchIn {
    /// The link's proof of an open (32 bytes, hex): `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`.
    proof: String,
}

/// The route, on the gateway's state and the blob store.
pub fn share_files_router<S: SyncStore, A: Authenticator, B: Bus, BS: BlobStore>(
    gw: Arc<Gateway<S, A, B>>,
    blobs: Arc<BS>,
) -> axum::Router {
    axum::Router::new()
        .route("/v1/shares/{tenant}/{id}/files/{blob}", post(fetch::<S, A, B, BS>).options(preflight))
        .with_state(Arc::new(LinkFiles { gw, blobs }))
}

/// Fetches one of a share link's file copies.
///
/// `POST /v1/shares/{tenant}/{id}/files/{blob}`, with `{"proof": "<hex32>"}` (as JSON under any content type):
/// the copy's sealed bytes (`application/octet-stream`), streamed through this server, for anyone who opened the
/// link (the proof is `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`). The link must still stand; its opens
/// may be spent. 403 for a wrong proof; 404 as for an open, or for a file the link doesn't hold. anyone holding the link may call it, without an account. Answers are `Cache-Control: no-store` and allow any origin. It has its own rate limit (`[limits.share]`): per link, and per tenant for links that exist.
#[utoipa::path(
    post,
    path = "/v1/shares/{tenant}/{id}/files/{blob}",
    operation_id = "fetchShareFile",
    tag = "shares",
    params(
        ("tenant" = String, Path, description = "The tenant, from the link"),
        ("id" = String, Path, description = "The link's id: 16 bytes, hex"),
        ("blob" = String, Path, description = "The copy's file id, from the link's sealed body: 16 bytes, hex"),
    ),
    request_body = FetchIn,
    responses(
        (status = 200, description = "The copy's sealed bytes", body = SealedCopy, content_type = "application/octet-stream"),
        (status = 400, description = "No proof, or a malformed one", body = crate::openapi::Error),
        (status = 403, description = "A wrong proof", body = crate::openapi::Error),
        (status = 404, description = "No such share link, or no such file in it", body = crate::openapi::Error),
        (status = 429, description = "Over the link's or the tenant's rate", body = crate::openapi::Error),
    ),
    security(()),
)]
async fn fetch<S: SyncStore, A: Authenticator, B: Bus, BS: BlobStore>(
    State(lf): State<Arc<LinkFiles<S, A, B, BS>>>,
    Path((tenant, id, blob)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    public(fetch_inner(&lf, &tenant, &id, &blob, &body).await)
}

async fn fetch_inner<S: SyncStore, A: Authenticator, B: Bus, BS: BlobStore>(
    lf: &LinkFiles<S, A, B, BS>,
    tenant: &str,
    id: &str,
    blob: &str,
    body: &[u8],
) -> Response {
    let (Ok(tenant), Some(id)) = (tenant.parse::<TenantId>(), unhex::<16>(id)) else {
        return fail(StatusCode::NOT_FOUND, "no such share link");
    };
    // A bucket per link of its own, apart from the one its status and opens use: a reader fetching a link's images
    // doesn't hold up an open.
    let bucket = AccountId::from_bytes(id.map(|b| b ^ 0x5a));
    if let Err(r) = lf.gw.server.limiter().check_account(Limited::Share, tenant, bucket).await {
        return limited(&r);
    }
    let Some(blob) = unhex::<16>(blob) else { return fail(StatusCode::NOT_FOUND, "no such file in this share link") };
    let Some(proof) = serde_json::from_slice::<FetchIn>(body).ok().and_then(|f| unhex::<32>(&f.proof)) else {
        return fail(StatusCode::BAD_REQUEST, "expected {\"proof\": \"<hex32>\"}");
    };
    if let Err(e) = lf.gw.server.share_file(tenant, id, &proof, blob).await {
        return share_refusal(&e);
    }
    // The tenant's bucket is charged only for links that exist and proofs that hold.
    if let Err(r) = lf.gw.server.limiter().check_tenant(Limited::Share, tenant).await {
        return limited(&r);
    }
    let Ok(key) = object_key(tenant, BlobId::from_bytes(blob), ObjectKind::Direct) else {
        return fail(StatusCode::NOT_FOUND, "no such file in this share link");
    };
    match lf.blobs.get(&key).await {
        Ok(Some(bytes)) => {
            let mut res = Body::from_stream(bytes).into_response();
            res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            res
        }
        Ok(None) => fail(StatusCode::NOT_FOUND, "the file isn't stored"),
        Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "try again"),
    }
}

/// A file copy's sealed bytes: only the link's holders open them.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `fetch` answers the bytes
#[schema(value_type = String, format = Binary)]
struct SealedCopy(Vec<u8>);

/// The OpenAPI description of this route (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(fetch))]
pub(crate) struct Doc;
