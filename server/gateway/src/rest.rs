//! What the HTTP routes share: JSON errors, the bearer token, hex.

use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use teisync_auth::{Authenticator, Principal};
use teisync_foundation::Clock;

/// A JSON error: `{"error": msg}`.
pub(crate) fn fail(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// The signed-in principal from `Authorization: Bearer <token>`.
pub(crate) async fn principal<A: Authenticator>(
    auth: &A,
    clock: &dyn Clock,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "sign-in required"))?;
    auth.authenticate(token, clock.now_ms()).await.map_err(|_| fail(StatusCode::UNAUTHORIZED, "sign-in required"))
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
