//! Support access (#191) through the real binary: the app's backend asks to act for a user, nothing works until the
//! user approves on their own device, the backend exchanges the request (RFC 8693) for a short, read-only token
//! that reads as the user, the user sees when it was used and revokes it, and every step is audited without a
//! secret.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http};
use serde_json::{Value, json};
use teisync::{Client, Config, Schema, SpaceId, SupportStatus, SyncStatus, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

/// `POST /v1/admin/support/token`, form-encoded (RFC 8693 §2.1), with `auth` as the client's bearer token.
async fn exchange(addr: &str, auth: &str, form: &[(&str, String)]) -> (u16, Value) {
    let body = form.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /v1/admin/support/token HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {auth}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let (head, rest) = out.split_once("\r\n\r\n").unwrap();
    assert!(head.to_ascii_lowercase().contains("cache-control: no-store"), "{head}");
    (status, json_of(rest))
}

/// Percent-encodes a form value.
fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            b' ' => "+".to_owned(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

const GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const REQUEST_TYPE: &str = "urn:teisync:params:oauth:token-type:support-request";

/// An exchange of `token`, with `extra` parameters.
fn form(token: &str, extra: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    let mut f = vec![
        ("grant_type", GRANT.to_owned()),
        ("subject_token", token.to_owned()),
        ("subject_token_type", REQUEST_TYPE.to_owned()),
    ];
    f.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
    f
}

async fn ask(addr: &str, subject: &str, reason: &str) -> Value {
    let body = json!({ "tenant": TENANT, "subject": subject, "operator": "sam@support", "reason": reason });
    let (status, out) = http(addr, "POST", "/v1/admin/support/requests", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    json_of(&out)
}

async fn notes(addr: &str, space: SpaceId, auth: &str) -> Result<usize, u16> {
    let (status, out) = http(addr, "GET", &format!("/v1/spaces/{space}/records/note"), auth, "").await;
    if status != 200 {
        return Err(status);
    }
    Ok(json_of(&out)["records"].as_array().map_or(0, Vec::len))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: ask, approve, exchange, use, see, revoke, deny, audit
async fn support_acts_for_a_user_only_after_they_approve() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let ana = common::subject("ana");
    let ana_token = common::token(&ana);
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{ana}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId = json_of(&out)["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let client = Client::open(
        Config::new(schema).path(server.dir.join("ana.db")).token(ana_token.clone()).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    client.start();
    tokio::time::timeout(Duration::from_secs(10), client.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    client.write(space, |w| w.create("note", [("body", "my diary".into())])).unwrap();
    for _ in 0..250 {
        if notes(&addr, space, &ana_token).await == Ok(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(notes(&addr, space, &ana_token).await, Ok(1));

    // The backend asks; the request token does nothing until Ana approves.
    let asked = ask(&addr, &ana, "ticket 42: notes missing").await;
    let (id, request_token) = (asked["id"].as_str().unwrap().to_owned(), asked["request_token"].as_str().unwrap());
    assert!(request_token.starts_with("tsr_"));
    assert_eq!((asked["status"].as_str(), asked["read_only"].as_bool()), (Some("pending"), Some(true)));
    let (status, out) = exchange(&addr, ADMIN, &form(request_token, &[])).await;
    assert_eq!((status, out["error"].as_str()), (400, Some("invalid_grant")), "{out}");
    assert_eq!(notes(&addr, space, request_token).await, Err(401), "a request token isn't access");

    // Ana sees it on her device; only her own sign-in decides (not an API key of her account).
    let pending = client.support_requests().await.unwrap();
    let mine = pending.iter().find(|r| r.id == id).unwrap();
    assert_eq!(
        (mine.status, mine.operator.as_str(), mine.reason.as_str()),
        (SupportStatus::Pending, "sam@support", "ticket 42: notes missing")
    );
    let key = json!({ "tenant": TENANT, "subject": ana, "name": "bot" }).to_string();
    let (_, made) = http(&addr, "POST", "/v1/admin/api-keys", ADMIN, &key).await;
    let api_key = json_of(&made)["key"].as_str().unwrap().to_owned();
    let path = |what: &str| format!("/v1/support/requests/{id}/{what}");
    assert_eq!(http(&addr, "POST", &path("approve"), &api_key, "").await.0, 403);
    assert_eq!(http(&addr, "GET", "/v1/support/requests", &api_key, "").await.0, 403);
    client.approve_support(&id).await.unwrap();
    assert_eq!(client.approve_support(&id).await.unwrap_err().kind(), teisync::ErrorKind::Conflict, "decided once");

    // The exchange: RFC 8693's answer, a read-only token acting for Ana.
    let with = |extra: (&'static str, &'static str)| form(request_token, &[extra]);
    assert_eq!(exchange(&addr, "not-the-admin-token-but-long-enough-xx", &with(("scope", "read"))).await.0, 401);
    let cases = [
        (("scope", "read write"), "invalid_scope"),
        (("actor_token", "x"), "invalid_request"),
        (("audience", "https://elsewhere"), "invalid_target"),
        (("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token"), "invalid_request"),
    ];
    for (extra, want) in cases {
        let (status, out) = exchange(&addr, ADMIN, &with(extra)).await;
        assert_eq!((status, out["error"].as_str()), (400, Some(want)), "{extra:?}");
    }
    let mut wrong_grant = with(("scope", "read"));
    wrong_grant[0].1 = "client_credentials".into();
    assert_eq!(exchange(&addr, ADMIN, &wrong_grant).await.1["error"], "unsupported_grant_type");
    let (status, out) = exchange(&addr, ADMIN, &with(("scope", "read"))).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["issued_token_type"], "urn:ietf:params:oauth:token-type:access_token");
    assert_eq!((out["token_type"].as_str(), out["scope"].as_str()), (Some("Bearer"), Some("read")));
    assert!((3590..=3600).contains(&out["expires_in"].as_i64().unwrap()), "{out}");
    let access = out["access_token"].as_str().unwrap().to_owned();
    assert!(access.starts_with("tss_"));

    // It reads as Ana's data, writes nothing, can't decide on support access itself, and never reaches her keys,
    // recovery or devices.
    assert_eq!(notes(&addr, space, &access).await, Ok(1));
    for path in ["/v1/devices", "/v1/account/box", "/v1/account/keys", "/v1/recovery/code"] {
        assert_eq!(http(&addr, "GET", path, &access, "").await.0, 403, "{path}");
    }
    let remove = format!("/v1/devices/{}", uuid::Uuid::new_v4());
    assert_eq!(http(&addr, "DELETE", &remove, &access, "").await.0, 403);
    assert_eq!(http(&addr, "POST", &path("revoke"), &access, "").await.0, 403);
    // A session can't be made from it.
    let exchange_session = json!({ "id_token": access, "device": uuid::Uuid::new_v4().to_string() }).to_string();
    assert_ne!(http(&addr, "POST", "/v1/auth/exchange", "", &exchange_session).await.0, 200);

    // Ana sees it in use, then ends it: refused at once.
    let seen = client.support_requests().await.unwrap();
    let mine = seen.iter().find(|r| r.id == id).unwrap();
    assert_eq!(mine.status, SupportStatus::Active);
    assert!(mine.used_ms.is_some() && mine.ends_ms.is_some(), "{mine:?}");
    client.revoke_support(&id).await.unwrap();
    assert_eq!(notes(&addr, space, &access).await, Err(401));
    let (status, out) = exchange(&addr, ADMIN, &with(("scope", "read"))).await;
    assert_eq!((status, out["error"].as_str()), (400, Some("invalid_grant")), "no new token after revoking");

    // Denied over HTTP: never exchangeable, never approvable later.
    let second = ask(&addr, &ana, "ticket 43").await;
    let id2 = second["id"].as_str().unwrap();
    assert_eq!(http(&addr, "POST", &format!("/v1/support/requests/{id2}/deny"), &ana_token, "").await.0, 204);
    assert_eq!(http(&addr, "POST", &format!("/v1/support/requests/{id2}/approve"), &ana_token, "").await.0, 409);
    let f2 = form(second["request_token"].as_str().unwrap(), &[]);
    assert_eq!(exchange(&addr, ADMIN, &f2).await.1["error"], "invalid_grant");
    // Write access, when asked for and approved, still stops at the account's keys and devices.
    let body =
        json!({ "tenant": TENANT, "subject": ana, "operator": "sam@support", "reason": "fix", "read_only": false });
    let (status, out) = http(&addr, "POST", "/v1/admin/support/requests", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let third = json_of(&out);
    client.approve_support(third["id"].as_str().unwrap()).await.unwrap();
    let (status, out) = exchange(&addr, ADMIN, &form(third["request_token"].as_str().unwrap(), &[])).await;
    assert_eq!((status, out["scope"].as_str()), (200, Some("read write")), "{out}");
    let writer = out["access_token"].as_str().unwrap();
    assert_eq!(notes(&addr, space, writer).await, Ok(1));
    assert_eq!(http(&addr, "GET", "/v1/account/box", writer, "").await.0, 403);
    assert_eq!(http(&addr, "DELETE", &remove, writer, "").await.0, 403);
    let revoke = format!("/v1/admin/support/requests/{}?tenant={TENANT}", third["id"].as_str().unwrap());
    assert_eq!(http(&addr, "DELETE", &revoke, ADMIN, "").await.0, 204);
    assert_eq!(notes(&addr, space, writer).await, Err(401), "the backend ended it");

    // Someone else can't see or decide Ana's requests.
    let bob = common::token(&common::subject("bob"));
    assert_eq!(http(&addr, "POST", &format!("/v1/support/requests/{id2}/revoke"), &bob, "").await.0, 404);
    let (_, list) = http(&addr, "GET", "/v1/support/requests", &bob, "").await;
    assert!(!list.contains(id2));

    // The backend's list and the audit log, without secrets.
    let (status, out) =
        http(&addr, "GET", &format!("/v1/admin/support/requests?tenant={TENANT}&subject={ana}"), ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let statuses: Vec<_> = json_of(&out)["requests"].as_array().unwrap().iter().map(|r| r["status"].clone()).collect();
    assert_eq!(statuses, vec![json!("revoked"), json!("denied"), json!("revoked")]);
    assert!(!out.contains(&request_token[37..]) && !out.contains(&access[37..]));
    let mut audit = String::new();
    let mut after = String::new();
    loop {
        let (status, page) =
            http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000{after}"), ADMIN, "").await;
        assert_eq!(status, 200, "{page}");
        audit.push_str(&page);
        match json_of(&page)["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    for action in ["support.request", "support.approve", "support.exchange", "support.revoke", "support.deny"] {
        assert!(audit.contains(action), "{action} in the audit log");
    }
    assert!(!audit.contains(&request_token[37..]) && !audit.contains(&access[37..]), "no secret in the audit log");
    let (_, metrics) = http(&server.metrics, "GET", "/metrics", "", "").await;
    assert!(metrics.contains("teisync_support_auth_total{result=\"ok\"}"), "{metrics}");
    assert!(metrics.contains("teisync_support_auth_total{result=\"ended\"}"));
    client.stop();
}
