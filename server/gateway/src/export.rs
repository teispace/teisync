//! `GET /v1/spaces/{space}/export` (design §8b, #174), with the same bearer token as sync: a readable or server
//! space's data as `teisync-export` JSON, for its admins. 200 with the document (`Content-Disposition:
//! attachment`); 403 for a member who isn't an admin, or a private space (export it from a device); 404 for no
//! such space; 400 when the space can't be exported (no schema, a compacted log).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::SpaceId;
use teisync_server_core::CoreError;
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::devices::refusal;
use crate::rest::{fail, principal};

/// The route, on the gateway's state.
pub(crate) fn export_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new().route("/v1/spaces/{space}/export", get(export::<S, A, B>)).with_state(gw)
}

async fn export<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    let export = match gw.server.export_for(p.tenant, p.account, space).await {
        Ok(e) => e,
        Err(CoreError::Store(StoreError::SpaceNotFound)) => return fail(StatusCode::NOT_FOUND, "no such space"),
        Err(e) => return refusal(&e),
    };
    let Ok(json) = export.to_json() else { return fail(StatusCode::INTERNAL_SERVER_ERROR, "export failed") };
    let disposition = format!("attachment; filename=\"{space}.teisync-export.json\"");
    ([(header::CONTENT_TYPE, "application/json".to_owned()), (header::CONTENT_DISPOSITION, disposition)], json)
        .into_response()
}
