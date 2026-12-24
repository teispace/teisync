//! The OpenAPI 3.1 description of the server's HTTP API (`docs/openapi.json`), built from the handlers'
//! `#[utoipa::path]` attributes and the request and response types' `ToSchema` derives.
//!
//! The tests below fail when the committed file differs from what the code describes, and when a route in a router
//! has no description or a description no route. `server/bin/tests/openapi.rs` calls every described operation on a
//! running server and checks each answer's status and body against the description.

use utoipa::OpenApi;
use utoipa::openapi::path::Operation;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{
    Components, ContentBuilder, HeaderBuilder, OpenApi as Spec, Ref, RefOr, ResponseBuilder, schema::Type,
};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "teisync server",
        version = "1",
        description = "The teisync server's HTTP API besides the sync WebSocket (`/v1/sync`, whose messages are the \
                       protobufs of `crates/proto`): the admin API (`/v1/admin`), for the app's backend and \
                       operators, and the routes devices and people call.\n\n\
                       Errors answer `{\"error\": \"…\"}` (JSON), except a body or query that doesn't parse, which \
                       answers plain text (400, 413, 415 or 422). A refusal that clears with time is `503` with \
                       `Retry-After` in seconds when the server knows when; a rate limit is `429` with \
                       `Retry-After` and `retry_after_ms`. Lists are pages: pass the `next` of one page as `after` \
                       to get the next; `next` is `null` on the last.",
        license(name = "Apache-2.0", identifier = "Apache-2.0"),
    ),
    tags(
        (name = "admin-spaces", description = "Spaces and their members, status, parent, limits and share links, as the app's backend manages them"),
        (name = "admin-data", description = "Reading and writing spaces' data as the server: changes, records, series, windows, exports, Trash"),
        (name = "admin-accounts", description = "Accounts: erasure, devices, file quotas, limits, field keys"),
        (name = "admin-events", description = "Event feeds (webhooks and pulled feeds) and the external membership feed"),
        (name = "admin-api-keys", description = "API keys for the app's own services"),
        (name = "admin-support", description = "Support access to an account, as the person approves it"),
        (name = "admin-ops", description = "The tenants and the server's region, the audit log, and the sync inspector"),
        (name = "auth", description = "Server sessions: exchange a sign-in token, refresh, log out"),
        (name = "devices", description = "A device's registration and the account's devices"),
        (name = "keys", description = "Private spaces' keys, the account's identity and boxed keys, and account cards"),
        (name = "recovery", description = "Account recovery: methods, passkeys, trusted contacts and their asks"),
        (name = "links", description = "Linking a new device to the account"),
        (name = "spaces", description = "Spaces as their members see them: invites, join requests, records, authors"),
        (name = "files", description = "Files: upload and download URLs, commits, releases, usage"),
        (name = "shares", description = "Share links: making them, and opening them without an account"),
        (name = "push", description = "Push targets and notifications"),
        (name = "scheduled", description = "Scheduled notifications"),
        (name = "ephemeral", description = "Ephemeral messages (presence, cursors) over HTTP"),
        (name = "support", description = "Support access, as the person sees and decides it"),
    ),
)]
struct Base;

/// The descriptions the whole one is merged from: the gateway's, and the admin API's, a module at a time.
fn parts() -> Vec<Spec> {
    let mut parts = teisync_gateway::openapi::parts();
    parts.push(crate::admin::Doc::openapi());
    parts.push(crate::admin_events::Doc::openapi());
    parts.push(crate::admin_feed::Doc::openapi());
    parts.push(crate::admin_inspect::Doc::openapi());
    parts.push(crate::admin_intents::Doc::openapi());
    parts.push(crate::admin_limits::Doc::openapi());
    parts.push(crate::admin_records::Doc::openapi());
    parts.push(crate::admin_shares::Doc::openapi());
    parts.push(crate::admin_subjects::Doc::openapi());
    parts.push(crate::api_keys::Doc::openapi());
    parts.push(crate::support::Doc::openapi());
    parts
}

/// The whole description.
pub(crate) fn spec() -> Spec {
    let mut doc = Base::openapi();
    for part in parts() {
        doc.merge(part);
    }
    common(&mut doc);
    doc
}

/// `teisync-server openapi`: writes the description to standard output.
pub(crate) fn print() -> std::process::ExitCode {
    use std::io::Write;
    match spec().to_pretty_json() {
        Ok(json) if writeln!(std::io::stdout(), "{json}").is_ok() => std::process::ExitCode::SUCCESS,
        _ => std::process::ExitCode::FAILURE,
    }
}

/// The security schemes, and the answers any route may give, written once and referred to from each operation.
fn common(doc: &mut Spec) {
    let components = doc.components.get_or_insert_with(Components::new);
    let bearer = |what: &str| {
        SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).description(Some(what)).build())
    };
    components.add_security_scheme(
        "admin",
        bearer(
            "The server's admin token (`[admin] token`), which acts on every tenant, or a tenant's own \
             (`[[admin.tenant]]`), which acts on that tenant only: a route naming another tenant answers 403, and one \
             that may leave the tenant out means the token's own",
        ),
    );
    components.add_security_scheme(
        "device",
        bearer(
            "A sign-in token from one of the tenant's issuers, a server session's access token (`/v1/auth/exchange`), \
             or an API key; each route says which of the narrower credentials (read-only, support access) it takes",
        ),
    );
    let error = || ContentBuilder::new().schema(Some(Ref::from_schema_name("Error"))).build();
    let text = || ContentBuilder::new().schema(Some(utoipa::openapi::schema::Object::with_type(Type::String))).build();
    let retry_after = || {
        HeaderBuilder::new()
            .schema(Some(utoipa::openapi::schema::Object::with_type(Type::Integer)))
            .description(Some("Seconds to wait before trying again"))
            .build()
    };
    let answers = [
        (
            "BadRequest",
            ResponseBuilder::new()
                .description("The request is malformed: JSON from the handler, or plain text when the query string or JSON body doesn't parse")
                .content("application/json", error())
                .content("text/plain", text())
                .build(),
        ),
        (
            "Unauthorized",
            ResponseBuilder::new().description("The credential is missing or not valid").content("application/json", error()).build(),
        ),
        (
            "Forbidden",
            ResponseBuilder::new()
                .description("The credential can't do this: a tenant's admin token naming another tenant, a read-only credential on a route that writes, support access on a route that touches keys or devices, or an account the route's rules refuse")
                .content("application/json", error())
                .build(),
        ),
        (
            "TooLarge",
            ResponseBuilder::new().description("The body is over the server's limit").content("text/plain", text()).build(),
        ),
        (
            "UnsupportedMediaType",
            ResponseBuilder::new().description("The body isn't `application/json`").content("text/plain", text()).build(),
        ),
        (
            "Unprocessable",
            ResponseBuilder::new()
                .description("The JSON body doesn't match the request's schema (a missing or unknown field, a wrong type)")
                .content("text/plain", text())
                .build(),
        ),
        (
            "TooManyRequests",
            ResponseBuilder::new()
                .description("Over a rate limit: `Retry-After` (seconds) and `retry_after_ms` say when to try again")
                .content("application/json", error())
                .header("Retry-After", retry_after())
                .build(),
        ),
        (
            "Unavailable",
            ResponseBuilder::new()
                .description("Storage or another service is unavailable, or a queue is full; `Retry-After` says when to try again when the server knows")
                .content("application/json", error())
                .header("Retry-After", retry_after())
                .build(),
        ),
    ];
    for (name, answer) in answers {
        components.responses.insert(name.to_owned(), RefOr::T(answer));
    }
    for item in doc.paths.paths.values_mut() {
        for op in
            [&mut item.get, &mut item.put, &mut item.post, &mut item.delete, &mut item.patch].into_iter().flatten()
        {
            add_common(op);
        }
    }
}

/// Adds the answers an operation may give besides its own, unless it describes them itself.
fn add_common(op: &mut Operation) {
    let signed = op.security.as_ref().is_some_and(|s| s.iter().any(|r| *r != SecurityRequirement::default()));
    let device = SecurityRequirement::new("device", Vec::<String>::new());
    let admin = SecurityRequirement::new("admin", Vec::<String>::new());
    let as_device = op.security.as_ref().is_some_and(|s| s.contains(&device));
    // A tenant's admin token is refused another tenant's.
    let as_admin = op.security.as_ref().is_some_and(|s| s.contains(&admin));
    let has_body = op.request_body.is_some();
    let mut add = |status: &str, name: &str| {
        op.responses.responses.entry(status.to_owned()).or_insert_with(|| RefOr::Ref(Ref::from_response_name(name)));
    };
    add("400", "BadRequest");
    if signed {
        add("401", "Unauthorized");
    }
    if as_device || as_admin {
        add("403", "Forbidden");
    }
    if has_body {
        add("413", "TooLarge");
        add("415", "UnsupportedMediaType");
        add("422", "Unprocessable");
    }
    // Every route but the probes is behind the per-address and per-route rates (`ip_gate`).
    add("429", "TooManyRequests");
    add("503", "Unavailable");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    /// The repository, from this crate.
    fn root() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    /// `docs/openapi.json` is what the code describes; `TEISYNC_BLESS=1` writes it.
    #[test]
    fn the_committed_description_is_current() {
        let fresh = format!("{}\n", spec().to_pretty_json().unwrap());
        let path = root().join("docs/openapi.json");
        if std::env::var_os("TEISYNC_BLESS").is_some() {
            std::fs::write(&path, &fresh).unwrap();
            return;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == fresh,
            "docs/openapi.json is stale: run `TEISYNC_BLESS=1 cargo test -p teisync-server --bin teisync-server \
             openapi` and commit it"
        );
    }

    /// Routes left out of the description, with why: pages and their assets, probes on the metrics listener, the
    /// WebSocket, and the file store's signed URLs (handed out by `/v1/files/batch`).
    const UNDESCRIBED: &[(&str, &str)] = &[
        ("get", "/healthz"),
        ("get", "/readyz"),
        ("get", "/metrics"),
        ("get", "/v1/sync"),
        ("get", "/v1/admin/inspector"),
        ("get", "/v1/admin/inspector.css"),
        ("get", "/v1/admin/inspector.js"),
        ("get", "/s/reader.css"),
        ("get", "/s/reader.js"),
        ("get", "/s/{tenant}/{id}"),
    ];

    /// The sources whose routers the server serves.
    const SOURCES: &[&str] = &["server/bin/src", "server/gateway/src", "server/blobstore/src"];

    /// Every `(method, path)` a `.route("…", …)` in the server's sources serves, outside tests (`OPTIONS`, a CORS
    /// preflight, aside).
    fn routed() -> BTreeSet<(String, String)> {
        let mut out = BTreeSet::new();
        let mut files: Vec<_> = SOURCES.iter().map(|s| root().join(s)).collect();
        while let Some(path) = files.pop() {
            if path.is_dir() {
                files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let text = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            for call in text.split(".route(").skip(1) {
                let Some(args) = balanced(call) else { panic!("unbalanced .route( in {}", path.display()) };
                let Some(literal) = args.trim_start().strip_prefix('"') else {
                    // A path built at run time: the file store's, whose URLs are signed and handed out.
                    assert!(
                        path.ends_with("blobstore/src/fs.rs"),
                        "a .route( without a literal path in {}",
                        path.display()
                    );
                    continue;
                };
                let route = literal.split('"').next().unwrap();
                for method in ["get", "put", "post", "delete", "patch"] {
                    let called = args.match_indices(&format!("{method}(")).any(|(i, _)| {
                        i == 0 || !args.as_bytes()[i - 1].is_ascii_alphanumeric() && args.as_bytes()[i - 1] != b'_'
                    });
                    if called {
                        out.insert((method.to_owned(), route.to_owned()));
                    }
                }
            }
        }
        out
    }

    /// The text up to the parenthesis that closes the one just opened.
    fn balanced(s: &str) -> Option<&str> {
        let mut depth = 1;
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&s[..i]);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Every `(method, path)` the description has.
    fn described() -> BTreeSet<(String, String)> {
        let doc = spec();
        let mut out = BTreeSet::new();
        for (path, item) in &doc.paths.paths {
            for (method, op) in [
                ("get", &item.get),
                ("put", &item.put),
                ("post", &item.post),
                ("delete", &item.delete),
                ("patch", &item.patch),
            ] {
                if op.is_some() {
                    out.insert((method.to_owned(), path.clone()));
                }
            }
        }
        out
    }

    #[test]
    fn every_route_is_described_and_every_description_routed() {
        let routed = routed();
        let skipped: BTreeSet<_> = UNDESCRIBED.iter().map(|(m, p)| ((*m).to_owned(), (*p).to_owned())).collect();
        let described = described();
        let missing: Vec<_> = routed.difference(&described).filter(|r| !skipped.contains(r)).collect();
        let stray: Vec<_> = described.difference(&routed).collect();
        let stale_skips: Vec<_> = skipped.difference(&routed).collect();
        assert!(
            missing.is_empty() && stray.is_empty() && stale_skips.is_empty(),
            "routes without a #[utoipa::path]: {missing:?}\ndescriptions without a route: {stray:?}\n\
             UNDESCRIBED entries without a route: {stale_skips:?}"
        );
    }

    /// Merging keeps one schema of a name: two modules that name different shapes alike would lose one.
    #[test]
    fn a_schema_name_means_one_shape() {
        let mut seen = std::collections::BTreeMap::new();
        for part in parts() {
            for (name, schema) in part.components.map(|c| c.schemas).unwrap_or_default() {
                let json = serde_json::to_string(&schema).unwrap();
                if let Some(before) = seen.insert(name.clone(), json.clone()) {
                    assert_eq!(before, json, "two schemas are named {name}");
                }
            }
        }
    }

    #[test]
    fn operations_have_unique_ids_tags_and_summaries() {
        let doc = spec();
        let mut ids = BTreeSet::new();
        for (path, item) in &doc.paths.paths {
            for op in [&item.get, &item.put, &item.post, &item.delete, &item.patch].into_iter().flatten() {
                let id = op.operation_id.clone().unwrap_or_default();
                assert!(!id.is_empty() && ids.insert(id.clone()), "{path}: operation id {id:?} missing or repeated");
                assert!(op.tags.as_ref().is_some_and(|t| t.len() == 1), "{path} {id}: one tag");
                assert!(op.summary.as_ref().is_some_and(|s| !s.is_empty()), "{path} {id}: a summary (its doc comment)");
                let security = op.security.as_ref().map_or(0, Vec::len);
                assert!(security > 0, "{path} {id}: say who may call it (`security(())` for anyone)");
            }
        }
    }
}
