//! `docs/openapi.json` against a running server: every operation it describes is called, and each answer's status
//! must be one the operation lists, with a body its schema accepts. The binary's own tests keep the file equal to
//! what the code describes and every route described; this one keeps the description true to what the server does.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{ADMIN, TENANT, http, http_full, token};
use serde_json::{Map, Value, json};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// Sessions on, so that `/v1/auth/*` is served; and a second tenant with its own admin token, which every admin
/// operation is called with too, on the first tenant's ids.
const EXTRA: &str = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
[[tenants]]
id = "0193a1b2-0000-7000-8000-0000000000b2"
issuer = "https://other.test"
audiences = ["teisync"]
hs256_dev_secret = "another-tenant's-secret-long-enough"
[[admin.tenant]]
id = "0193a1b2-0000-7000-8000-0000000000b2"
token = "the-other-tenant's-own-admin-token"
"#;

/// The second tenant's own admin token (`EXTRA`).
const OTHER_ADMIN: &str = "the-other-tenant's-own-admin-token";

fn spec() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/openapi.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// What `$ref` points at, within the description.
fn resolve<'a>(spec: &'a Value, v: &'a Value) -> &'a Value {
    match v.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let pointer = r.strip_prefix('#').unwrap();
            resolve(spec, spec.pointer(pointer).unwrap_or_else(|| panic!("no {r} in the description")))
        }
        None => v,
    }
}

/// The JSON types a schema allows (none: anything).
fn types(schema: &Value) -> Vec<&str> {
    match schema.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Whether `v` fits `schema`, for the part of JSON Schema the description uses; why not, at `at`.
fn check(spec: &Value, schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let schema = resolve(spec, schema);
    for key in ["oneOf", "anyOf"] {
        if let Some(options) = schema.get(key).and_then(Value::as_array) {
            let fits = options.iter().filter(|o| check(spec, o, v, at).is_ok()).count();
            if fits == 0 || key == "oneOf" && fits > 1 {
                return Err(format!("{at}: {v} fits {fits} of the {key} options"));
            }
        }
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        for s in all {
            check(spec, s, v, at)?;
        }
    }
    let allowed = types(schema);
    let actual = type_of(v);
    let fits = allowed.contains(&actual) || actual == "integer" && allowed.contains(&"number");
    if !allowed.is_empty() && !fits {
        return Err(format!("{at}: {actual} where the description says {allowed:?}: {v}"));
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array)
        && !options.contains(v)
    {
        return Err(format!("{at}: {v} isn't one of {options:?}"));
    }
    match v {
        Value::Object(o) => {
            let props = schema.get("properties").and_then(Value::as_object);
            for r in schema.get("required").and_then(Value::as_array).into_iter().flatten() {
                let r = r.as_str().unwrap();
                if !o.contains_key(r) {
                    return Err(format!("{at}: required {r:?} is missing: {v}"));
                }
            }
            for (k, x) in o {
                match props.and_then(|p| p.get(k)) {
                    Some(s) => check(spec, s, x, &format!("{at}.{k}"))?,
                    None => match schema.get("additionalProperties") {
                        Some(Value::Bool(false)) => return Err(format!("{at}: {k:?} isn't described")),
                        Some(extra @ Value::Object(_)) => check(spec, extra, x, &format!("{at}.{k}"))?,
                        // A described object answers only the fields it describes.
                        _ if props.is_some() => return Err(format!("{at}: {k:?} isn't described: {v}")),
                        _ => {}
                    },
                }
            }
        }
        Value::Array(items) => {
            if let Some(s) = schema.get("items") {
                for (i, x) in items.iter().enumerate() {
                    check(spec, s, x, &format!("{at}[{i}]"))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// A small value `schema` accepts: required fields only, ids and tenants as UUIDs.
fn sample(spec: &Value, schema: &Value, name: &str) -> Value {
    let schema = resolve(spec, schema);
    if let Some(first) = ["oneOf", "anyOf"].iter().find_map(|k| schema.get(*k).and_then(Value::as_array)) {
        return sample(spec, &first[0], name);
    }
    if let Some(e) = schema.get("enum").and_then(Value::as_array) {
        return e[0].clone();
    }
    let ts = types(schema);
    let t = ts.iter().find(|t| **t != "null").copied().unwrap_or(if schema.get("properties").is_some() {
        "object"
    } else {
        "string"
    });
    match t {
        "object" => {
            let mut o = Map::new();
            for r in schema.get("required").and_then(Value::as_array).into_iter().flatten() {
                let r = r.as_str().unwrap();
                o.insert(r.to_owned(), sample(spec, &schema["properties"][r], r));
            }
            Value::Object(o)
        }
        "array" => json!([]),
        "integer" | "number" => json!(1),
        "boolean" => json!(false),
        _ if name == "tenant" => json!(TENANT),
        _ => json!(uuid::Uuid::now_v7().to_string()),
    }
}

/// Bodies that get further than a sample would, so that more answers are successes whose bodies are checked.
fn chosen(id: &str, space: &str) -> Option<Value> {
    Some(match id {
        "putEventFeed" => json!({ "kind": "pull", "tenant": TENANT }),
        "setSpaceStatus" => json!({ "tenant": TENANT, "status": "active" }),
        "putWindow" => json!({ "tenant": TENANT, "space": space, "ids": [] }),
        "leaseEvents" => json!({ "limit": 10 }),
        _ => return None,
    })
}

/// Text for a path or query parameter: the tenant, a name, or a fresh id.
fn param(name: &str, space: &str) -> String {
    match name {
        "tenant" => TENANT.to_owned(),
        "space" => space.to_owned(),
        "collection" => "note".to_owned(),
        "feed" | "stream" | "name" | "method" | "decision" | "credential" => "contract".to_owned(),
        _ => uuid::Uuid::now_v7().to_string(),
    }
}

/// The response the description gives `op` for `status`, if any.
fn described<'a>(spec: &'a Value, op: &'a Value, status: u16) -> Option<&'a Value> {
    op["responses"].get(status.to_string()).map(|r| resolve(spec, r))
}

/// The header's value in a raw response head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Calls `method path` as the operation's security says, an admin operation with the token `admin`, and checks the
/// answer against the description.
async fn call(
    spec: &Value,
    addr: &str,
    (method, path, op): (&str, &str, &Value),
    space: &str,
    admin: &str,
) -> Result<u16, String> {
    let id = op["operationId"].as_str().unwrap_or(path);
    let mut url = path.to_owned();
    let mut query = Vec::new();
    for p in op["parameters"].as_array().into_iter().flatten() {
        let p = resolve(spec, p);
        let name = p["name"].as_str().unwrap();
        match p["in"].as_str() {
            Some("path") => url = url.replace(&format!("{{{name}}}"), &param(name, space)),
            Some("query") if p["required"] == true => query.push(format!("{name}={}", param(name, space))),
            _ => {}
        }
    }
    if !query.is_empty() {
        url = format!("{url}?{}", query.join("&"));
    }
    let body = match chosen(id, space) {
        Some(b) => b.to_string(),
        None => op
            .pointer("/requestBody/content/application~1json/schema")
            .map_or_else(String::new, |s| sample(spec, s, "").to_string()),
    };
    let security = op["security"].to_string();
    let bearer = if security.contains("\"admin\"") {
        Some(admin.to_owned())
    } else if security.contains("\"device\"") {
        Some(token(&common::subject("contract")))
    } else {
        None
    };
    let auth = bearer.map(|b| format!("Bearer {b}"));
    let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("Authorization", a.as_str())).collect();
    let (status, head, text) =
        tokio::time::timeout(Duration::from_secs(20), http_full(addr, method, &url, &headers, &body))
            .await
            .map_err(|_| format!("{id} ({method} {url}): no answer in 20 s"))?;
    let who = if admin == ADMIN { "" } else { " with another tenant's admin token" };
    let at = format!("{id} ({method} {url} {body}){who} answered {status}");
    if status == 405 || status == 404 && text.is_empty() {
        return Err(format!("{at}: no such route"));
    }
    let Some(response) = described(spec, op, status) else {
        return Err(format!("{at}, which the description doesn't list: {text}"));
    };
    let Some(content) = response.get("content").and_then(Value::as_object) else {
        return if text.is_empty() { Ok(status) } else { Err(format!("{at} with a body it doesn't describe: {text}")) };
    };
    let ty = header(&head, "content-type").unwrap_or_default().split(';').next().unwrap_or_default().trim();
    let Some(media) = content.get(ty) else {
        return Err(format!("{at} as {ty:?}, which it doesn't describe ({:?})", content.keys().collect::<Vec<_>>()));
    };
    if ty == "application/json"
        && let Some(schema) = media.get("schema")
    {
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{at}: not JSON ({e}): {text}"))?;
        check(spec, schema, &v, "body").map_err(|e| format!("{at}: {e}"))?;
    }
    Ok(status)
}

/// Every operation, deletes last (so that what the others read is still there).
fn operations(spec: &Value) -> Vec<(String, String, Value)> {
    let mut ops = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            if ["get", "put", "post", "delete", "patch"].contains(&method.as_str()) {
                ops.push((method.to_uppercase(), path.clone(), op.clone()));
            }
        }
    }
    ops.sort_by_key(|(m, p, _)| (m == "DELETE", p.clone()));
    ops
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_answers_as_described() {
    let spec = spec();
    let opts = common::Options { extra: EXTRA, ..common::Options::default() };
    let server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();

    // A pull feed first, so that the feed routes answer with the events what follows makes.
    let feed = json!({ "kind": "pull", "tenant": TENANT }).to_string();
    let (status, body) = http(&addr, "PUT", "/v1/admin/events/feeds/contract", ADMIN, &feed).await;
    // 200 when it is there already: on Postgres and MySQL the suites share one database.
    assert!(status == 201 || status == 200, "{status} {body}");

    // A space to call the space routes on, besides an unknown one.
    let owner = common::subject("contract");
    let body = json!({ "tenant": TENANT, "kind": "notes", "mode": "readable",
        "members": [{ "subject": owner, "role": 1 }] });
    let (status, created) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{created}");
    let create = &spec["paths"]["/v1/admin/spaces"]["post"];
    let created: Value = serde_json::from_str(&created).unwrap();
    check(&spec, &create["responses"]["201"]["content"]["application/json"]["schema"], &created, "body").unwrap();
    let space = created["id"].as_str().unwrap().to_owned();

    let mut failures = Vec::new();
    let mut answered = 0;
    // An unknown space and the real one with the server's admin token, then the real one with the other tenant's
    // (only the admin operations: a tenant's own token is refused another tenant's).
    let unknown = uuid::Uuid::now_v7().to_string();
    for (space, admin) in [(&unknown, ADMIN), (&space, ADMIN), (&space, OTHER_ADMIN)] {
        for (method, path, op) in operations(&spec) {
            if admin == OTHER_ADMIN && !path.starts_with("/v1/admin/") {
                continue;
            }
            match call(&spec, &addr, (&method, &path, &op), space, admin).await {
                Ok(_) => answered += 1,
                Err(e) => failures.push(e),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} answers differ from docs/openapi.json:\n{}",
        failures.len(),
        failures.len() + answered,
        failures.join("\n")
    );
}
