//! API keys for server devices (#191) through the real binary: the admin API makes, lists, rotates and revokes
//! them; a key signs a device in on sync and over HTTP; a read-only key only reads; a revoked key loses its open
//! connection at once and every route; a key can't be exchanged for a session; the audit log and the metrics
//! never show a secret.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, http};
use serde_json::{Value, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const SESSIONS: &str = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
"#;

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

/// A new key from the admin API: its whole body (with `key`, shown this once).
async fn make_key(addr: &str, subject: &str, device: &str, read_only: bool) -> Value {
    let body =
        json!({ "tenant": TENANT, "subject": subject, "device": device, "name": "exporter", "read_only": read_only });
    let (status, out) = http(addr, "POST", "/v1/admin/api-keys", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    json_of(&out)
}

/// The notes the read API returns to `auth`, or its status when it refuses.
async fn notes(addr: &str, space: SpaceId, auth: &str) -> Result<usize, u16> {
    let (status, out) = http(addr, "GET", &format!("/v1/spaces/{space}/records/note"), auth, "").await;
    if status != 200 {
        return Err(status);
    }
    Ok(json_of(&out)["records"].as_array().map_or(0, Vec::len))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: make, use, read only, rotate, revoke, audit
async fn a_server_device_signs_in_with_an_api_key() {
    let server = common::start_with(SCHEMA, &Options { extra: SESSIONS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let svc = common::subject("svc");
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{svc}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId = json_of(&out)["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let client = |name: &str| {
        Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{name}.db"))).server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };
    let device = |c: &Client| c.read(|s| Ok(s.device_id())).unwrap().to_string();

    // A key for the service's device; only the admin token makes one.
    let writer = client("writer");
    let made = make_key(&addr, &svc, &device(&writer), false).await;
    let key = made["key"].as_str().unwrap().to_owned();
    assert!(key.starts_with("tsk_"));
    assert_eq!(made["device"], device(&writer));
    let no_admin = json!({ "tenant": TENANT, "subject": svc, "name": "x" }).to_string();
    assert_eq!(http(&addr, "POST", "/v1/admin/api-keys", &key, &no_admin).await.0, 401);

    // Lists show the key without its secret.
    let (status, out) =
        http(&addr, "GET", &format!("/v1/admin/api-keys?tenant={TENANT}&subject={svc}"), ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let listed = json_of(&out);
    assert_eq!(listed["keys"].as_array().unwrap().len(), 1);
    assert_eq!(listed["keys"][0]["id"], made["id"]);
    assert!(listed["keys"][0].get("key").is_none() && !out.contains(&key[37..]), "no secret in lists");

    // On sync: the device signs in with the key and writes; over HTTP it reads what it wrote.
    writer.set_token(key.clone());
    writer.start();
    tokio::time::timeout(Duration::from_secs(10), writer.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    writer.write(space, |w| w.create("note", [("body", "nightly".into())])).unwrap();
    let mut seen = Ok(0);
    for _ in 0..250 {
        seen = notes(&addr, space, &key).await;
        if seen == Ok(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen, Ok(1), "the key reads over HTTP what its device pushed");

    // A full key still isn't the person: it can't reset or change the account's identity or box, read or change its
    // recovery material, link a device or remove one (#188), so a leaked key can't take the account over or wipe it.
    let other_device = format!("/v1/devices/{}", uuid::Uuid::new_v4());
    let credential = format!("/v1/recovery/passkeys/{}", "ab".repeat(32));
    for (method, path, body) in [
        ("PUT", "/v1/account/reset", r#"{"card":"00"}"#),
        ("PUT", "/v1/account/identity", r#"{"change":"00","card":"00","device":"00"}"#),
        ("PUT", "/v1/recovery/code", r#"{"envelope":"00"}"#),
        ("PUT", credential.as_str(), r#"{"wrap":"00"}"#),
        ("DELETE", credential.as_str(), ""),
        ("PUT", "/v1/recovery/contacts", r#"{"contacts":"00"}"#),
        ("DELETE", "/v1/recovery/contacts", ""),
        ("DELETE", other_device.as_str(), ""),
        ("PUT", "/v1/account/box", r#"{"card":"00","box":"00"}"#),
        ("GET", "/v1/recovery/code", ""),
        ("GET", "/v1/recovery/passkeys", ""),
        ("GET", "/v1/links", ""),
        ("POST", "/v1/links", r#"{"id":"00","public":"00","commitment":"00"}"#),
        ("GET", "/v1/recovery/asks", ""),
        ("POST", "/v1/recovery/asks", r#"{"id":"00","contact":"00","public":"00","commitment":"00"}"#),
    ] {
        let (status, out) = http(&addr, method, path, &key, body).await;
        assert_eq!(status, 403, "{method} {path}: {out}");
        assert!(out.contains("own sign-in"), "{method} {path}: {out}");
    }

    let elsewhere = make_key(&addr, &svc, &uuid::Uuid::new_v4().to_string(), false).await;

    // A read-only key reads on HTTP and sync but writes nowhere.
    let reader = client("reader");
    let ro = make_key(&addr, &svc, &device(&reader), true).await;
    let ro_key = ro["key"].as_str().unwrap().to_owned();
    assert_eq!(notes(&addr, space, &ro_key).await, Ok(1));
    assert_eq!(http(&addr, "GET", "/v1/devices", &ro_key, "").await.0, 200);
    let remove = format!("/v1/devices/{}", uuid::Uuid::new_v4());
    let (status, out) = http(&addr, "DELETE", &remove, &ro_key, "").await;
    assert_eq!(status, 403, "{out}");
    assert!(out.contains("read-only"));
    reader.set_token(ro_key.clone());
    reader.start();
    eventually("the read-only device reads the note on sync", || {
        reader.read(|s| s.list(space, "note", false)).map_or(0, |l| l.len()) == 1
    })
    .await;
    reader.write(space, |w| w.create("note", [("body", "refused".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(notes(&addr, space, &key).await, Ok(1), "the read-only device's push was refused");
    // A key bound to another device: HTTP names no device, but sync refuses it for this one.
    let wrong_device = elsewhere["key"].as_str().unwrap();
    assert_eq!(notes(&addr, space, wrong_device).await, Ok(1));
    let impostor = client("impostor");
    impostor.set_token(wrong_device);
    impostor.start();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(*impostor.status().borrow(), SyncStatus::Live, "the key is for another device");
    impostor.stop();

    // Bad keys: another secret under a real id, a mangled key, an unknown id.
    let mut other_secret = key.clone();
    other_secret.replace_range(40..41, if &key[40..41] == "A" { "B" } else { "A" });
    let unknown = format!("tsk_{}{}", "0".repeat(32), &key[36..]);
    for bad in [other_secret.as_str(), &key[..key.len() - 1], unknown.as_str()] {
        assert_eq!(notes(&addr, space, bad).await, Err(401), "{bad:.8}");
    }

    // A key is never exchanged for a session (which would outlive its revocation).
    let exchange = json!({ "id_token": key, "device": device(&writer) }).to_string();
    assert_eq!(http(&addr, "POST", "/v1/auth/exchange", "", &exchange).await.0, 401);

    // Rotation: the new key works at once, the old one through its grace.
    let ro_id = ro["id"].as_str().unwrap();
    let rotate = |grace: u64| {
        let addr = addr.clone();
        let path = format!("/v1/admin/api-keys/{ro_id}/rotate?tenant={TENANT}");
        async move { http(&addr, "POST", &path, ADMIN, &json!({ "grace_secs": grace }).to_string()).await }
    };
    assert_eq!(rotate(8 * 24 * 3600).await.0, 400, "grace is at most 7 days");
    let (status, out) = rotate(600).await;
    assert_eq!(status, 201, "{out}");
    let rotated = json_of(&out);
    let new_ro = rotated["key"].as_str().unwrap().to_owned();
    assert!(rotated["read_only"].as_bool().unwrap() && rotated["device"] == ro["device"], "the same scope");
    assert_eq!(notes(&addr, space, &new_ro).await, Ok(1));
    assert_eq!(notes(&addr, space, &ro_key).await, Ok(1), "the old key works through its grace");
    let (status, out) =
        http(&addr, "GET", &format!("/v1/admin/api-keys?tenant={TENANT}&subject={svc}"), ADMIN, "").await;
    assert_eq!(status, 200);
    let old = json_of(&out)["keys"].as_array().unwrap().iter().find(|k| k["id"] == ro["id"]).cloned().unwrap();
    assert!(old["ended_ms"].as_i64().is_some(), "the old key has an end: {old}");

    // Revoking: the device's open connection closes and every route refuses the key.
    let id = made["id"].as_str().unwrap();
    let path = format!("/v1/admin/api-keys/{id}?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 204);
    tokio::time::timeout(Duration::from_secs(10), writer.status().wait_for(|s| *s != SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notes(&addr, space, &key).await, Err(401));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(*writer.status().borrow(), SyncStatus::Live, "it can't sign in again");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 204, "again: already ended");
    let unknown_path = format!("/v1/admin/api-keys/{}?tenant={TENANT}", "0".repeat(32));
    assert_eq!(http(&addr, "DELETE", &unknown_path, ADMIN, "").await.0, 404);
    let rotate_revoked = format!("/v1/admin/api-keys/{id}/rotate?tenant={TENANT}");
    assert_eq!(http(&addr, "POST", &rotate_revoked, ADMIN, "{}").await.0, 409);

    // The audit log names keys by id; neither it nor the metrics carry a secret.
    let mut audit = String::new();
    let mut after = String::new();
    loop {
        let path = format!("/v1/admin/audit?tenant={TENANT}&limit=1000{after}");
        let (status, page) = http(&addr, "GET", &path, ADMIN, "").await;
        assert_eq!(status, 200, "{page}");
        audit.push_str(&page);
        match json_of(&page)["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    for action in ["api_key.create", "api_key.rotate", "api_key.revoke"] {
        assert!(audit.contains(action), "{action} in the audit log");
    }
    for secret in [&key, &ro_key, &new_ro] {
        assert!(!audit.contains(&secret[37..]), "no secret in the audit log");
    }
    let (_, metrics) = http(&server.metrics, "GET", "/metrics", "", "").await;
    assert!(metrics.contains("teisync_api_key_auth_total{result=\"ok\"}"), "{metrics}");
    assert!(metrics.contains("teisync_api_key_auth_total{result=\"wrong_secret\"}"));
    assert!(!metrics.contains(id), "no key ids in metrics");
    writer.stop();
    reader.stop();
}
