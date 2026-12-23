//! Operations: health and readiness probes, Prometheus metrics, and per-request observability for every HTTP route.
//!
//! - `GET /healthz`: the process is up (200 `ok`).
//! - `GET /readyz`: storage and the bus answer within [`READY_TIMEOUT`] (200 `ready`; 503 with what failed, or
//!   `draining` once shutdown has begun).
//! - `GET /metrics`: the metrics in the OpenMetrics text format, on the separate metrics listener
//!   ([`ops_router`]) so it is never exposed with the public API.
//! - [`observe`], a middleware for every route: a request id (the client's `x-request-id` when it is sane, else a
//!   new one, echoed in the response), an `http` span around the request, the HTTP metrics by route template, and
//!   a warning for server errors.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_storage::SyncStore;
use teisync_telemetry::metrics;

use crate::rest::RateLimited;
use tracing::Instrument;

use crate::Gateway;

/// How long a readiness check waits for storage and the bus.
pub const READY_TIMEOUT: Duration = Duration::from_secs(2);
/// The request id header.
pub const REQUEST_ID: &str = "x-request-id";

/// The health and readiness routes, for the public listener.
pub(crate) fn probes<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> Router {
    Router::new().route("/healthz", get(|| async { "ok" })).route("/readyz", get(ready::<S, A, B>)).with_state(gw)
}

/// The metrics listener's routes: `/metrics`, `/healthz` and `/readyz`.
pub fn ops_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> Router {
    probes(gw).route("/metrics", get(metrics_text))
}

async fn metrics_text() -> Response {
    let ct = HeaderValue::from_static("application/openmetrics-text; version=1.0.0; charset=utf-8");
    ([(header::CONTENT_TYPE, ct)], metrics().encode()).into_response()
}

async fn ready<S: SyncStore, A: Authenticator, B: Bus>(State(gw): State<Arc<Gateway<S, A, B>>>) -> Response {
    if !gw.drain.is_ready() {
        return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!({ "draining": true }))).into_response();
    }
    let store = tokio::time::timeout(READY_TIMEOUT, gw.server.store().ping());
    let bus = tokio::time::timeout(READY_TIMEOUT, gw.bus.ping());
    let (store, bus) = tokio::join!(store, bus);
    let store_ok = matches!(store, Ok(Ok(())));
    let bus_ok = matches!(bus, Ok(Ok(())));
    if store_ok && bus_ok {
        return (StatusCode::OK, "ready").into_response();
    }
    tracing::warn!(storage = store_ok, bus = bus_ok, "not ready");
    let body = serde_json::json!({ "storage": store_ok, "bus": bus_ok });
    (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response()
}

/// The request's id, in the request's extensions for handlers that record it (the admin audit log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId(pub String);

/// A sane client request id: 1 to 64 characters of `[A-Za-z0-9._-]`.
fn sane(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The middleware for every HTTP route; add it with `Router::layer(axum::middleware::from_fn(observe))`.
pub async fn observe(mut req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get(REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| sane(v))
        .map_or_else(|| uuid::Uuid::new_v4().simple().to_string(), str::to_owned);
    let route: Cow<'static, str> =
        req.extensions().get::<MatchedPath>().map_or(Cow::Borrowed("unmatched"), |p| Cow::Owned(p.as_str().to_owned()));
    let method = method_name(req.method());
    let span = tracing::info_span!("http", request_id = %id, method, route = %route);
    let start = Instant::now();
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut res = next.run(req).instrument(span.clone()).await;
    let status = res.status();
    if let Some(RateLimited(scope)) = res.extensions().get::<RateLimited>() {
        metrics().rate_limited(scope, route.clone());
    }
    metrics().http(route, method, status.as_u16(), start.elapsed());
    if status.is_server_error() {
        span.in_scope(|| tracing::warn!(status = status.as_u16(), "request failed"));
    }
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert(REQUEST_ID, v);
    }
    res
}

/// A fixed label for the method (unknown ones share one).
fn method_name(m: &axum::http::Method) -> &'static str {
    match m.as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::sane;

    #[test]
    fn request_ids_are_checked() {
        assert!(sane("a1-B2_c3.d4"));
        assert!(!sane(""));
        assert!(!sane(&"a".repeat(65)));
        assert!(!sane("bad id"));
        assert!(!sane("x\r\ny"));
    }
}
