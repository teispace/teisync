//! The OpenAPI description of the routes devices and people call (`docs/openapi.json`, assembled by the server
//! binary with the admin API's): each module's handlers carry `#[utoipa::path]`, and its `Doc` lists them.

use utoipa::OpenApi;

pub use crate::push::NotifyQueued;

/// An error, as every route answers one: `{"error": "…"}`, with a `kind` on some, and `retry_after_ms` on a rate
/// limit.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code, clippy::struct_field_names)] // a description: the handlers write it with `json!`
pub struct Error {
    /// What went wrong, for a person (never a private value).
    error: String,
    /// The error's kind (`teisync_foundation::ErrorKind::code`), on some routes: `quota` for a rate limit.
    kind: Option<String>,
    /// With `429`: how long to wait before trying again, in milliseconds (`Retry-After` has it in whole seconds,
    /// rounded up).
    retry_after_ms: Option<u64>,
}

/// The description of every route this crate serves (besides the WebSocket and the probes), one part per module;
/// the server merges them (a schema name in two parts must describe the same thing).
#[must_use]
pub fn parts() -> Vec<utoipa::openapi::OpenApi> {
    #[derive(OpenApi)]
    #[openapi(components(schemas(Error)))]
    struct Shared;
    vec![
        Shared::openapi(),
        <crate::contacts::Doc as OpenApi>::openapi(),
        <crate::devices::Doc as OpenApi>::openapi(),
        <crate::ephemeral_http::Doc as OpenApi>::openapi(),
        <crate::files::Doc as OpenApi>::openapi(),
        <crate::invites::Doc as OpenApi>::openapi(),
        <crate::keys::Doc as OpenApi>::openapi(),
        <crate::links::Doc as OpenApi>::openapi(),
        <crate::members::Doc as OpenApi>::openapi(),
        <crate::push::Doc as OpenApi>::openapi(),
        <crate::records::Doc as OpenApi>::openapi(),
        <crate::scheduled::Doc as OpenApi>::openapi(),
        <crate::sessions::Doc as OpenApi>::openapi(),
        <crate::share_files::Doc as OpenApi>::openapi(),
        <crate::share_live::Doc as OpenApi>::openapi(),
        <crate::shares::Doc as OpenApi>::openapi(),
        <crate::support::Doc as OpenApi>::openapi(),
    ]
}
