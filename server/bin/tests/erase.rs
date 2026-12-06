//! Erasing an account through the admin API, as the app's backend does once its own deletion is final: the spaces
//! only the account was in go with everything in them, shared spaces keep what it wrote but not its membership, its
//! open connections close, an `account.erased` event is written, and a repeat (or an unknown subject) is a 404.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, subject, token};
use serde_json::{Value, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn call(addr: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let text = if body.is_null() { String::new() } else { body.to_string() };
    let (status, out) = http(addr, method, path, ADMIN, &text).await;
    (status, serde_json::from_str(&out).unwrap_or(Value::Null))
}

async fn create(addr: &str, members: &[&str]) -> SpaceId {
    let members: Vec<Value> = members.iter().map(|m| json!({ "subject": m, "role": 2 })).collect();
    let body = json!({ "tenant": TENANT, "kind": "notes", "mode": "readable", "members": members });
    let (status, out) = call(addr, "POST", "/v1/admin/spaces", &body).await;
    assert_eq!(status, 201, "{out}");
    out["id"].as_str().unwrap().parse().unwrap()
}

fn notes(c: &Client, space: SpaceId) -> usize {
    c.read(|s| s.list(space, "note", false)).unwrap().len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: erase, then what the backend and the audit log hear
async fn erasing_an_account_removes_it_and_leaves_shared_spaces_whole() {
    let run = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let feed = format!("erase-{run}");
    let spec = json!({ "kind": "pull", "tenant": TENANT, "kinds": ["account.*", "member.changed", "space.deleted"] });
    assert_eq!(call(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), &spec).await.0, 201);

    let (ana, ben) = (subject("ana"), subject("ben"));
    let (solo, shared) = (create(&addr, &[&ana]).await, create(&addr, &[&ana, &ben]).await);
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{sub}.db"))).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&ana), open(&ben));
    for c in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    for space in [solo, shared] {
        a.write(space, |w| w.create("note", [("body", "ana's".into())])).unwrap();
    }
    assert!(eventually(|| notes(&b, shared) == 1).await, "ben has ana's note");

    // Refusals: no admin token, nothing to name the issuer by, an issuer nobody trusts.
    let path = format!("/v1/admin/accounts/{ana}?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, "nope", "").await.0, 401);
    assert_eq!(call(&addr, "DELETE", &format!("/v1/admin/accounts/{ana}"), &Value::Null).await.0, 400);
    let elsewhere = format!("/v1/admin/accounts/{ana}?issuer=https%3A%2F%2Fother.test");
    assert_eq!(call(&addr, "DELETE", &elsewhere, &Value::Null).await.0, 404);

    // Erased, named by issuer alone.
    let by_issuer = format!("/v1/admin/accounts/{ana}?issuer=https%3A%2F%2Fauth.test");
    let (status, out) = call(&addr, "DELETE", &by_issuer, &Value::Null).await;
    assert_eq!(status, 204, "{out}");
    tokio::time::timeout(Duration::from_secs(5), a.status().wait_for(|s| *s != SyncStatus::Live))
        .await
        .expect("ana's connection closes")
        .unwrap();
    // Her own space is gone; the shared one keeps her note, without her.
    let members = |s: SpaceId| format!("/v1/admin/spaces/{s}/members?tenant={TENANT}");
    assert_eq!(call(&addr, "GET", &members(solo), &Value::Null).await.0, 404);
    let (status, out) = call(&addr, "GET", &members(shared), &Value::Null).await;
    assert_eq!(status, 200, "{out}");
    let member_states: Vec<&str> =
        out["members"].as_array().unwrap().iter().map(|m| m["state"].as_str().unwrap()).collect();
    assert_eq!(member_states.iter().filter(|s| **s == "active").count(), 1, "{out}");
    assert_eq!(member_states.iter().filter(|s| **s == "removed").count(), 1, "{out}");
    assert_eq!(notes(&b, shared), 1);

    // The backend hears of it once.
    let (status, page) = call(&addr, "GET", &format!("/v1/admin/events/{feed}"), &Value::Null).await;
    assert_eq!(status, 200, "{page}");
    let ours: Vec<&Value> =
        page["events"].as_array().unwrap().iter().filter(|e| e["subject"] == ana.as_str()).collect();
    assert_eq!(ours.len(), 1, "{page}");
    assert_eq!((ours[0]["kind"].as_str(), ours[0]["source"].as_str()), (Some("account.erased"), Some("admin")));

    // And of what the erasure did to each space, in order, each naming the erased account and why (issue #132).
    let tenant: teisync_foundation::TenantId = TENANT.parse().unwrap();
    let id = teisync_auth::account_id(tenant, "https://auth.test", &ana).to_string();
    let all = page["events"].as_array().unwrap();
    let left = all
        .iter()
        .position(|e| {
            e["kind"] == "member.changed" && e["space"] == shared.to_string().as_str() && e["by"] == id.as_str()
        })
        .unwrap_or_else(|| panic!("ana's membership ended: {page}"));
    assert_eq!(all[left]["member"]["account"], id.as_str());
    assert_eq!(
        (all[left]["member"]["state"].as_str(), all[left]["cause"].as_str()),
        (Some("removed"), Some("account.erased"))
    );
    let deleted = all
        .iter()
        .position(|e| e["kind"] == "space.deleted" && e["space"] == solo.to_string().as_str())
        .unwrap_or_else(|| panic!("ana's own space went: {page}"));
    assert_eq!(
        (all[deleted]["cause"].as_str(), all[deleted]["by"].as_str()),
        (Some("account.erased"), Some(id.as_str()))
    );
    let erased = all.iter().position(|e| e["kind"] == "account.erased").unwrap();
    assert!(deleted < erased && left < erased, "the account goes last: {page}");
    assert!(
        !all.iter().any(|e| e["kind"] == "member.changed" && e["space"] == solo.to_string().as_str()),
        "a deleted space's pending events go with it"
    );

    // Done is done: a repeat and a subject never seen are both 404, and nothing more is written.
    assert_eq!(call(&addr, "DELETE", &path, &Value::Null).await.0, 404);
    let never = format!("/v1/admin/accounts/{}?tenant={TENANT}", subject("never"));
    assert_eq!(call(&addr, "DELETE", &never, &Value::Null).await.0, 404);
    let (_, page) = call(&addr, "GET", &format!("/v1/admin/events/{feed}"), &Value::Null).await;
    assert_eq!(page["events"].as_array().unwrap().iter().filter(|e| e["subject"] == ana.as_str()).count(), 1);

    // Audited, by account, not subject.
    let mut path = "/v1/admin/audit?limit=1000".to_owned();
    let mut entries = Vec::new();
    loop {
        let (_, page) = call(&addr, "GET", &path, &Value::Null).await;
        entries.extend(page["entries"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(n) => path = format!("/v1/admin/audit?limit=1000&after={n}"),
            None => break,
        }
    }
    assert!(entries.iter().any(|e| e["action"] == "account.erase"));
    assert!(!Value::from(entries).to_string().contains(&ana), "the audit log names accounts, not subjects");
    drop((a, b));
    drop(server);
}
