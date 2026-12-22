//! Asking to join a space (design §14.1, G9): `POST /v1/spaces/{space}/requests`, with the sync token. 202 when the
//! request is stored (an admin decides through the admin API), 200 when the account is in the space already; 403 for
//! a banned account, 400 for a private space, 404 for no such space. The HTTP rate limit applies.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{ErrorKind, SpaceId};
use teisync_server_core::{Asked, CoreError};
use teisync_storage::{StoreError, SyncStore};

use crate::Gateway;
use crate::rest::{fail, principal};

/// The routes, on the gateway's state.
pub fn members_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new().route("/v1/spaces/{space}/requests", post(ask::<S, A, B>)).with_state(gw)
}

async fn ask<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "bad space id") };
    match gw.server.ask_to_join(p.tenant, p.account, space).await {
        Ok(Asked::Member) => StatusCode::OK.into_response(),
        Ok(_) => StatusCode::ACCEPTED.into_response(),
        Err(CoreError::Store(StoreError::SpaceNotFound)) => fail(StatusCode::NOT_FOUND, "no such space"),
        Err(CoreError::Refused(ErrorKind::Forbidden, why)) => fail(StatusCode::FORBIDDEN, &why),
        Err(CoreError::Refused(ErrorKind::Conflict, why)) => fail(StatusCode::CONFLICT, &why),
        Err(CoreError::Refused(_, why)) => fail(StatusCode::BAD_REQUEST, &why),
        Err(_) => fail(StatusCode::SERVICE_UNAVAILABLE, "try again later"),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;
