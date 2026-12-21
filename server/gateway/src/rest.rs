//! What the HTTP routes share: JSON errors, the bearer token and its rate limit, hex.

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use teisync_auth::{Authenticator, Principal};
use teisync_foundation::{Clock, ErrorKind};
use teisync_server_core::{Limited, Limiter, Refusal, Who};
use teisync_storage::SyncStore;
use teisync_telemetry::metrics;

/// A JSON error: `{"error": msg}`.
pub(crate) fn fail(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// A JSON error with its kind: `{"error": msg, "kind": kind}`.
pub(crate) fn fail_kind(status: StatusCode, kind: ErrorKind, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg, "kind": kind.code() }))).into_response()
}

/// `429 Too Many Requests` with `Retry-After` (whole seconds, rounded up) and
/// `{"error", "kind": "quota", "retry_after_ms"}`.
pub(crate) fn limited(r: &Refusal) -> Response {
    metrics().limited(r.op.name(), r.scope);
    metrics().error(ErrorKind::Quota);
    let body = serde_json::json!({ "error": r.message(), "kind": ErrorKind::Quota.code(), "retry_after_ms": r.retry_after_ms });
    let mut res = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(r.retry_after_ms.div_ceil(1000).max(1)));
    // For `observe`, which knows the route.
    res.extensions_mut().insert(RateLimited(r.scope));
    res
}

/// A response refused by a rate limit in this scope (a response extension, counted by [`crate::observe`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RateLimited(pub(crate) &'static str);

/// The signed-in principal from `Authorization: Bearer <token>`, within its account's and tenant's HTTP rate. A
/// token bound to a device that was removed is refused, even before it expires, and so is a read-only credential
/// (`403`): only routes that read take one, through [`principal_read`], so a new route is closed to it by default.
pub(crate) async fn principal<A: Authenticator, S: SyncStore>(
    auth: &A,
    store: &S,
    clock: &dyn Clock,
    limiter: &Limiter,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let p = principal_read(auth, store, clock, limiter, headers).await?;
    if p.read_only {
        return Err(fail(StatusCode::FORBIDDEN, "this credential is read-only"));
    }
    Ok(p)
}

/// [`principal`] for a route that only reads: a read-only credential is welcome too.
pub(crate) async fn principal_read<A: Authenticator, S: SyncStore>(
    auth: &A,
    store: &S,
    clock: &dyn Clock,
    limiter: &Limiter,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "sign-in required"))?;
    let p = auth
        .authenticate(token, clock.now_ms())
        .await
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "sign-in required"))?;
    limiter
        .check(Limited::Http, None, &Who::signed_in(p.tenant, p.account, p.device))
        .await
        .map_err(|r| limited(&r))?;
    if let Some(device) = p.device {
        match store.device(p.tenant, p.account, device).await {
            Ok(Some(d)) if d.revoked_ms.is_some() => {
                return Err(fail(StatusCode::UNAUTHORIZED, "this device was removed"));
            }
            Ok(_) => {}
            Err(e) => return Err(fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable")),
        }
    }
    Ok(p)
}

/// Bytes from lowercase or uppercase hex.
pub(crate) fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Exactly `N` bytes from hex.
pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex_vec(s)?.try_into().ok()
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
