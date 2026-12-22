//! Tenant isolation (#198): two tenants on one server, and nothing of one reaches the other.
//!
//! Tenant A is the usual test tenant. Tenant B's issuer names accounts directly (`subject_is_account`), so B's user
//! Mallory signs in as **the very account id** of A's user Alice, gets a session and an API key for Alice's device
//! id, and makes spaces and files with A's ids: the strongest collisions a tenant can arrange. With every kind of
//! credential B has (its issuer's token, a device-bound session, an API key, support access) and as no one (share
//! links), Mallory tries every client route on A's ids; the admin API is tried with `tenant = B` and A's ids. Each
//! try must be refused (or answer only B's own data), and A's data must be as it was.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, http_full, subject, token};
use serde_json::{Value, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 50
ttl_ms = 60000
"#;

/// Tenant B: its own issuer and secret, and its subjects are account ids.
const TENANT_B: &str = "0193a1b2-0000-7000-8000-0000000000b2";
const ISSUER_B: &str = "https://b.test";
const SECRET_B: &str = "tenant b's dev-only secret, at least thirty-two bytes";
const SESSIONS_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const RELAY_SECRET: &str = "a relay secret of 16+ bytes";

fn extra() -> String {
    format!(
        r#"
[[tenants]]
id = "{TENANT_B}"
issuer = "{ISSUER_B}"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET_B}"
subject_is_account = true
residency = "eu"
[sessions]
issuer = "https://sync.test"
key = "{SESSIONS_KEY}"
[notify]
poll_ms = 50
[notify.relay]
url = "http://127.0.0.1:9/relay"
secret = "{RELAY_SECRET}"
[limits.http]
ip = {{ per_sec = 10000, burst = 10000 }}
device = {{ per_sec = 10000, burst = 10000 }}
account = {{ per_sec = 10000, burst = 10000 }}
tenant = {{ per_sec = 10000, burst = 10000 }}
"#
    )
}

async fn start() -> common::Running {
    common::start_with(SCHEMA, &common::Options { extra: &extra(), ..Default::default() }).await
}

/// A sign-in token from tenant B's issuer for `sub` (an account id).
fn token_b(sub: &str) -> String {
    use jsonwebtoken::{EncodingKey, Header, encode};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = json!({ "iss": ISSUER_B, "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET_B.as_bytes()).unwrap()).unwrap()
}

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

/// 16 random bytes as hex: the ids clients choose.
fn hex16() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn now_ms() -> u64 {
    u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// A public request (no `Authorization`): (status, body).
async fn public(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let (status, _, body) = http_full(addr, method, path, &[], body).await;
    (status, body)
}

/// Polls the async check `f` for up to 10 s.
async fn until<F: std::future::Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    for _ in 0..500 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn client(server: &common::Running, schema: &Arc<Schema>, name: &str, token: &str) -> Client {
    let addr = &server.addr;
    let c = Client::open(
        Config::new(schema.clone())
            .path(server.dir.join(format!("{name}.db")))
            .token(token.to_owned())
            .account(Arc::new(teisync::keys::AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    c
}

/// Makes a space through the admin API in `tenant`: `mode`, an optional id, `members` as (subject, role).
async fn admin_space(addr: &str, tenant: &str, mode: &str, id: Option<SpaceId>, members: &[(&str, u8)]) -> SpaceId {
    let members: Vec<Value> = members.iter().map(|(s, r)| json!({ "subject": s, "role": r })).collect();
    let mut body = json!({ "tenant": tenant, "kind": "notes", "mode": mode, "members": members });
    if let Some(id) = id {
        body["id"] = id.to_string().into();
    }
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    json_of(&out)["id"].as_str().unwrap().parse().unwrap()
}

/// The note bodies of `space` the read API shows `auth`, or its refusal.
async fn notes(addr: &str, space: SpaceId, auth: &str) -> Result<Vec<String>, u16> {
    let (status, out) = http(addr, "GET", &format!("/v1/spaces/{space}/records/note"), auth, "").await;
    if status != 200 {
        return Err(status);
    }
    Ok(json_of(&out)["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["fields"]["body"].as_str().map(str::to_owned))
        .collect())
}

/// Percent-encodes a form value.
fn form_encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Exchanges an approved support request for its access token (RFC 8693), as the server's admin.
async fn support_token(addr: &str, request_token: &str) -> (u16, Value) {
    support_token_with(addr, ADMIN, request_token).await
}

/// The body of Alice's note. It must never appear in anything tenant B is answered.
const CANARY: &str = "alice's private canary note";

/// What tenant A holds: Alice, her spaces, her device and everything she made with them.
struct TenantA {
    alice: String,
    /// Alice's account id, which Mallory in tenant B signs in as.
    account: String,
    token: String,
    /// A readable space with the canary note in it.
    space: SpaceId,
    /// A private space of Alice's, with an open invitation.
    private: SpaceId,
    invite: String,
    share: String,
    device: teisync::DeviceId,
    link: String,
    support: String,
    /// Alice's card as the server answers it to her.
    card: String,
    client: Client,
}

async fn set_up_a(server: &common::Running, schema: &Arc<Schema>) -> TenantA {
    let addr = server.addr.clone();
    let alice = subject("alice");
    let tenant_a: teisync::TenantId = TENANT.parse().unwrap();
    let account = teisync_auth::account_id(tenant_a, "https://auth.test", &alice).to_string();
    let tok = token(&alice);
    let space = admin_space(&addr, TENANT, "readable", None, &[(&alice, 1)]).await;
    let private = admin_space(&addr, TENANT, "private", None, &[(&alice, 1)]).await;

    // Alice's device writes the canary and registers her card.
    let client = client(server, schema, "alice", &tok);
    live(&client).await;
    client.write(space, |w| w.create("note", [("body", CANARY.into())])).unwrap();
    until("the canary on the server", || async { notes(&addr, space, &tok).await == Ok(vec![CANARY.into()]) }).await;
    let card = card_of(&addr, &account, &tok).await;
    let (status, out) = http(&addr, "GET", "/v1/account/keys", &tok, "").await;
    assert_eq!((status, json_of(&out)["keys"].clone()), (200, Value::Bool(true)), "{out}");

    // A share link, an invitation, a push target on a device of hers, a link request, a timer, support access.
    let share = hex16();
    let made = json!({ "id": share, "body": "c2VhbGVk", "ttl_ms": 600_000 });
    let (status, out) = http(&addr, "POST", &format!("/v1/spaces/{space}/shares"), &tok, &made.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let invite = hex16();
    let inv = json!({ "id": invite, "offer": "0a0b", "escrow": "0c0d", "epoch": 1, "ttl_ms": 600_000 });
    let (status, out) = http(&addr, "POST", &format!("/v1/spaces/{private}/invites"), &tok, &inv.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let device = client.read(|s| Ok(s.device_id())).unwrap();
    let target =
        json!({ "device": device.to_string(), "platform": "apns", "token": "ab".repeat(32), "topic": "app.x" });
    let (status, out) = http(&addr, "PUT", "/v1/push/targets/app", &tok, &target.to_string()).await;
    assert_eq!(status, 204, "{out}");
    let _pending = teisync::link_request(&format!("http://{addr}"), &tok).await.unwrap();
    let (status, out) = http(&addr, "GET", "/v1/links", &tok, "").await;
    assert_eq!(status, 200, "{out}");
    let link = json_of(&out)["links"][0]["id"].as_str().unwrap().to_owned();
    let timer = json!({ "space": space.to_string(), "to": "members", "class": "normal", "sealed": "00",
        "fire_at_ms": now_ms() + 86_400_000 });
    let (status, out) = http(&addr, "PUT", "/v1/scheduled/dead-man", &tok, &timer.to_string()).await;
    assert_eq!(status, 200, "{out}");
    let ask = json!({ "tenant": TENANT, "subject": alice, "operator": "sam@a", "reason": "ticket" });
    let (status, out) = http(&addr, "POST", "/v1/admin/support/requests", ADMIN, &ask.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let support = json_of(&out)["id"].as_str().unwrap().to_owned();
    TenantA { alice, account, token: tok, space, private, invite, share, device, link, support, card, client }
}

/// The card the server answers `auth` for `account`, once there is one.
async fn card_of(addr: &str, account: &str, auth: &str) -> String {
    let path = format!("/v1/accounts/{account}/card");
    for _ in 0..500 {
        let (status, out) = http(addr, "GET", &path, auth, "").await;
        if status == 200 {
            return out;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no card for {account}");
}

/// Every credential tenant B can hold, all of them Mallory's, whose account id is Alice's.
struct TenantB {
    /// (what it is, the bearer credential)
    creds: Vec<(&'static str, String)>,
    /// The issuer's token: Mallory herself.
    token: String,
}

async fn set_up_b(addr: &str, a: &TenantA) -> TenantB {
    let mallory = a.account.clone();
    let tok = token_b(&mallory);
    // A device-bound session, for Alice's device id.
    let exchange = json!({ "id_token": tok, "device": a.device.to_string() });
    let (status, _, out) = http_full(addr, "POST", "/v1/auth/exchange", &[], &exchange.to_string()).await;
    assert_eq!(status, 200, "{out}");
    let session = json_of(&out)["access_token"].as_str().unwrap().to_owned();
    // An API key of Mallory's, for Alice's device id too.
    let key = json!({ "tenant": TENANT_B, "subject": mallory, "device": a.device.to_string(), "name": "bot" });
    let (status, out) = http(addr, "POST", "/v1/admin/api-keys", ADMIN, &key.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let api_key = json_of(&out)["key"].as_str().unwrap().to_owned();
    // Support access Mallory approved.
    let ask = json!({ "tenant": TENANT_B, "subject": mallory, "operator": "sam@b", "reason": "ticket" });
    let (status, out) = http(addr, "POST", "/v1/admin/support/requests", ADMIN, &ask.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let asked = json_of(&out);
    let id = asked["id"].as_str().unwrap();
    let (status, out) = http(addr, "POST", &format!("/v1/support/requests/{id}/approve"), &tok, "").await;
    assert_eq!(status, 204, "{out}");
    let (status, out) = support_token(addr, asked["request_token"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{out}");
    let support = out["access_token"].as_str().unwrap().to_owned();
    TenantB {
        creds: vec![("token", tok.clone()), ("session", session), ("api key", api_key), ("support", support)],
        token: tok,
    }
}

/// Refused, as a request about something the caller's tenant doesn't have.
const fn refused(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404)
}

/// Checks that Alice's things are all as they were.
async fn a_is_intact(addr: &str, a: &TenantA) {
    let tok = &a.token;
    assert_eq!(notes(addr, a.space, tok).await, Ok(vec![CANARY.to_owned()]));
    assert_eq!(public(addr, "GET", &format!("/v1/shares/{TENANT}/{}", a.share), "").await.0, 200);
    let (_, out) = http(addr, "GET", &format!("/v1/spaces/{}/invites", a.private), tok, "").await;
    assert!(out.contains(&a.invite), "{out}");
    let (_, out) = http(addr, "GET", &format!("/v1/push/targets?device={}", a.device), tok, "").await;
    assert!(out.contains("\"app\""), "{out}");
    let (_, out) = http(addr, "GET", "/v1/scheduled", tok, "").await;
    assert!(out.contains("dead-man"), "{out}");
    assert_eq!(http(addr, "GET", &format!("/v1/links/{}", a.link), tok, "").await.0, 200);
    let (_, out) = http(addr, "GET", "/v1/support/requests", tok, "").await;
    assert!(out.contains(&a.support) && out.contains("pending"), "{out}");
    let (_, out) = http(addr, "GET", "/v1/devices", tok, "").await;
    let devices = json_of(&out);
    let mine = devices["devices"].as_array().unwrap().iter().find(|d| d["device"] == a.device.to_string()).unwrap();
    assert!(mine["revoked_ms"].is_null(), "{out}");
    assert_eq!(card_of(addr, &a.account, tok).await, a.card);
    let (_, out) = http(addr, "GET", &format!("/v1/admin/spaces/{}/members?tenant={TENANT}", a.space), ADMIN, "").await;
    assert!(out.contains(&a.account), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one matrix: every client route, every credential of the other tenant
async fn no_credential_of_one_tenant_reaches_another_tenants_data() {
    let server = start().await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let a = set_up_a(&server, &schema).await;
    let b = set_up_b(&addr, &a).await;
    let (s, p, dev) = (a.space, a.private, a.device);
    let blob = hex16();
    let tries: Vec<(&str, String, Value)> = vec![
        ("GET", format!("/v1/spaces/{s}/records/note"), Value::Null),
        ("GET", format!("/v1/spaces/{s}/authors"), Value::Null),
        ("POST", format!("/v1/spaces/{s}/keys"), json!({ "events": ["00"] })),
        ("POST", format!("/v1/spaces/{p}/keys"), json!({ "events": ["00"] })),
        ("POST", format!("/v1/spaces/{p}/delete"), json!({ "entry": "00" })),
        ("POST", format!("/v1/spaces/{s}/requests"), Value::Null),
        ("GET", format!("/v1/spaces/{s}/shares"), Value::Null),
        ("POST", format!("/v1/spaces/{s}/shares"), json!({ "id": hex16(), "body": "AA==", "ttl_ms": 60_000 })),
        ("DELETE", format!("/v1/spaces/{s}/shares/{}", a.share), Value::Null),
        ("GET", format!("/v1/spaces/{p}/invites"), Value::Null),
        (
            "POST",
            format!("/v1/spaces/{p}/invites"),
            json!({ "id": hex16(), "offer": "0a", "escrow": "0b", "epoch": 1, "ttl_ms": 600_000 }),
        ),
        ("DELETE", format!("/v1/spaces/{p}/invites/{}", a.invite), Value::Null),
        ("POST", format!("/v1/spaces/{s}/notify"), json!({ "to": "members", "class": "normal", "sealed": "00" })),
        ("POST", format!("/v1/spaces/{s}/notify"), json!({ "to": [a.account], "class": "normal", "sealed": "00" })),
        ("GET", format!("/v1/push/targets?device={dev}"), Value::Null),
        ("DELETE", format!("/v1/push/targets/app?device={dev}"), Value::Null),
        (
            "PUT",
            "/v1/push/targets/app".to_owned(),
            json!({ "device": dev.to_string(), "platform": "fcm", "token": "t" }),
        ),
        ("POST", "/v1/scheduled/dead-man/extend".to_owned(), Value::Null),
        ("DELETE", "/v1/scheduled/dead-man".to_owned(), Value::Null),
        ("GET", format!("/v1/links/{}", a.link), Value::Null),
        ("PUT", format!("/v1/links/{}/challenge", a.link), json!({ "nonce": "00".repeat(32) })),
        ("DELETE", format!("/v1/links/{}", a.link), Value::Null),
        ("POST", format!("/v1/support/requests/{}/approve", a.support), Value::Null),
        ("POST", format!("/v1/support/requests/{}/revoke", a.support), Value::Null),
        (
            "POST",
            "/v1/files/batch".to_owned(),
            json!({ "operation": "upload", "space": s.to_string(), "blob": blob, "objects": [{ "kind": "d", "size": 4 }] }),
        ),
        (
            "POST",
            "/v1/files/commit".to_owned(),
            json!({ "space": s.to_string(), "blob": blob, "size": 4, "objects": [{ "kind": "d" }] }),
        ),
        ("POST", "/v1/files/release".to_owned(), json!({ "space": s.to_string(), "blob": blob })),
        ("GET", format!("/v1/files/usage?space={s}"), Value::Null),
    ];
    for (what, cred) in &b.creds {
        for (method, path, body) in &tries {
            let body = if body.is_null() { String::new() } else { body.to_string() };
            let (status, out) = http(&addr, method, path, cred, &body).await;
            assert!(refused(status), "{what}: {method} {path} answered {status}: {out}");
            assert!(!out.contains(CANARY), "{what}: {method} {path}: {out}");
        }
        // Lists answer only the caller's own tenant-B data.
        for path in ["/v1/scheduled", "/v1/support/requests", "/v1/links", "/v1/devices", "/v1/push/targets"] {
            let (status, out) = http(&addr, "GET", path, cred, "").await;
            assert!(status == 200 || refused(status), "{what}: GET {path}: {status} {out}");
            for id in [a.link.as_str(), a.support.as_str(), "dead-man", "\"app\""] {
                assert!(!out.contains(id), "{what}: GET {path} shows tenant A's {id}: {out}");
            }
        }
        // Account keys and recovery answer for Mallory's own account, which has none: never Alice's, who has keys.
        let (status, out) = http(&addr, "GET", "/v1/account/keys", cred, "").await;
        assert!(refused(status) || json_of(&out)["keys"] == false, "{what}: account keys: {status} {out}");
        for path in ["/v1/account/box", "/v1/account/identity", "/v1/recovery/code", "/v1/recovery/passkeys"] {
            let (status, out) = http(&addr, "GET", path, cred, "").await;
            assert!(refused(status) || out.contains("[]"), "{what}: GET {path}: {status} {out}");
        }
        for path in ["/v1/recovery/contacts", "/v1/recovery/asks"] {
            let (status, out) = http(&addr, "GET", path, cred, "").await;
            assert!(status == 200 || refused(status), "{what}: GET {path}: {status} {out}");
            assert!(!out.contains(&a.account), "{what}: GET {path} shows tenant A's account: {out}");
        }
        // The card at Alice's account id is never Alice's.
        let (status, out) = http(&addr, "GET", &format!("/v1/accounts/{}/card", a.account), cred, "").await;
        assert!(status != 200 || out != a.card, "{what}: tenant B got Alice's card");
        // Ephemeral messages into A's space are refused.
        let msg = json!({ "messages": [{ "space": s.to_string(), "channel": "location", "payload": "00" }] });
        let (status, out) = http(&addr, "POST", "/v1/ephemeral", cred, &msg.to_string()).await;
        assert!(
            refused(status) || (status == 200 && json_of(&out)["results"][0]["status"] == "refused"),
            "{what}: ephemeral: {status} {out}"
        );
    }

    // Claiming A's invitation with Mallory's own card: tenant B has no such invitation.
    let mallory = client(&server, &schema, "mallory", &b.token);
    live(&mallory).await;
    let card = card_of(&addr, &a.account, &b.token).await;
    assert_ne!(card, a.card, "Mallory's card is her own");
    let claim = json!({ "card": json_of(&card)["card"], "mac": "00".repeat(16) });
    let (status, out) =
        http(&addr, "POST", &format!("/v1/invites/{}/claim", a.invite), &b.token, &claim.to_string()).await;
    assert_eq!(status, 404, "{out}");

    // Share links name their tenant: A's link isn't B's.
    let proof = json!({ "proof": "00".repeat(32) }).to_string();
    for (method, path, body) in [
        ("GET", format!("/v1/shares/{TENANT_B}/{}", a.share), ""),
        ("POST", format!("/v1/shares/{TENANT_B}/{}/open", a.share), ""),
        ("POST", format!("/v1/shares/{TENANT_B}/{}/live", a.share), proof.as_str()),
    ] {
        let (status, out) = public(&addr, method, &path, body).await;
        assert_eq!(status, 404, "{method} {path}: {out}");
    }

    // A refresh token of A's, relabelled as B's, is refused.
    let exchange = json!({ "id_token": a.token });
    let (status, _, out) = http_full(&addr, "POST", "/v1/auth/exchange", &[], &exchange.to_string()).await;
    assert_eq!(status, 200, "{out}");
    let refresh = json_of(&out)["refresh_token"].as_str().unwrap().to_owned();
    let (_, random) = refresh.split_once('.').unwrap();
    let relabelled = json!({ "refresh_token": format!("{TENANT_B}.{random}") });
    assert_eq!(public(&addr, "POST", "/v1/auth/refresh", &relabelled.to_string()).await.0, 401);
    assert_eq!(public(&addr, "POST", "/v1/auth/logout", &relabelled.to_string()).await.0, 204);
    let original = json!({ "refresh_token": refresh });
    assert_eq!(public(&addr, "POST", "/v1/auth/refresh", &original.to_string()).await.0, 200, "still A's");

    // Over sync: Mallory's device is told of none of A's spaces, and its writes into them are refused.
    assert!(mallory.spaces().unwrap().is_empty(), "{:?}", mallory.spaces());
    mallory.write(s, |w| w.create("note", [("body", "from tenant b".into())])).unwrap();
    until("Mallory's write refused", || async {
        mallory.read(teisync::Store::couldnt_sync).unwrap().iter().any(|(cs, _, _)| cs.space_id == s)
    })
    .await;
    // Removing "her" device in B ends B's session bound to that id, and nothing of A's.
    let (status, out) = http(&addr, "DELETE", &format!("/v1/devices/{dev}"), &b.token, "").await;
    assert!(status == 204 || status == 404, "{status} {out}");
    a_is_intact(&addr, &a).await;
    assert_eq!(*a.client.status().borrow(), SyncStatus::Live, "Alice's device stays connected");
    drop((mallory, a.client));
    drop(server);
    let _ = a.alice;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one matrix: every admin route, named with the other tenant
async fn the_admin_api_acts_only_in_the_tenant_it_names() {
    let server = start().await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let a = set_up_a(&server, &schema).await;
    let key = json!({ "tenant": TENANT, "subject": a.alice, "name": "exporter" });
    let (status, out) = http(&addr, "POST", "/v1/admin/api-keys", ADMIN, &key.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let made = json_of(&out);
    let (key_id, a_key) = (made["id"].as_str().unwrap().to_owned(), made["key"].as_str().unwrap().to_owned());
    let (s, acct, dev) = (a.space, a.account.clone(), a.device);
    let q = format!("tenant={TENANT_B}");

    // Reads with tenant B find nothing of A's.
    for path in [
        format!("/v1/admin/spaces/{s}/members?{q}"),
        format!("/v1/admin/spaces/{s}/export?{q}"),
        format!("/v1/admin/spaces/{s}/export?{q}&format=zip"),
        format!("/v1/admin/spaces/{s}/records/note?{q}"),
        format!("/v1/admin/spaces/{s}/shares?{q}"),
    ] {
        let (status, out) = http(&addr, "GET", &path, ADMIN, "").await;
        assert!(refused(status), "GET {path}: {status} {out}");
        assert!(!out.contains(CANARY) && !out.contains(&a.share), "GET {path}: {out}");
    }
    for path in [
        format!("/v1/admin/spaces?{q}"),
        format!("/v1/admin/audit?{q}&limit=1000"),
        format!("/v1/admin/api-keys?{q}&subject={acct}"),
        format!("/v1/admin/support/requests?{q}&subject={acct}"),
        format!("/v1/admin/spaces/{s}/limits?{q}"),
        format!("/v1/admin/accounts/{acct}/quota?{q}"),
        format!("/v1/admin/inspect?{q}&account={acct}"),
    ] {
        let (status, out) = http(&addr, "GET", &path, ADMIN, "").await;
        assert!(status == 200 || refused(status), "GET {path}: {status} {out}");
        for id in [s.to_string(), key_id.clone(), a.support.clone(), CANARY.to_owned()] {
            assert!(!out.contains(&id), "GET {path} shows tenant A's {id}: {out}");
        }
    }

    // Writes with tenant B change nothing of A's.
    let b = |mut v: Value| {
        v["tenant"] = TENANT_B.into();
        v.to_string()
    };
    let writes: Vec<(&str, String, String)> = vec![
        ("PUT", format!("/v1/admin/spaces/{s}/status"), b(json!({ "status": "frozen" }))),
        ("PUT", format!("/v1/admin/spaces/{s}/parent"), b(json!({ "parent": null }))),
        (
            "PUT",
            format!("/v1/admin/spaces/{s}/members"),
            b(json!({ "members": [{ "subject": acct, "role": 1, "removed": true }] })),
        ),
        ("POST", format!("/v1/admin/spaces/{s}/changes"), b(json!({ "ops": [] }))),
        (
            "POST",
            format!("/v1/admin/spaces/{s}/notify?{q}"),
            json!({ "to": "members", "class": "normal", "sealed": "00" }).to_string(),
        ),
        ("DELETE", format!("/v1/admin/spaces/{s}/shares/{}?{q}", a.share), String::new()),
        ("PUT", format!("/v1/admin/spaces/{s}/limits"), b(json!({ "bytes": 1 }))),
        ("DELETE", format!("/v1/admin/api-keys/{key_id}?{q}"), String::new()),
        ("POST", format!("/v1/admin/api-keys/{key_id}/rotate?{q}"), String::new()),
        ("DELETE", format!("/v1/admin/support/requests/{}?{q}", a.support), String::new()),
        ("DELETE", format!("/v1/admin/accounts/{acct}/devices/{dev}?{q}"), String::new()),
        ("POST", "/v1/admin/trash/purge".to_owned(), b(json!({ "older_than_days": 0 }))),
        ("DELETE", format!("/v1/admin/spaces/{s}?{q}"), String::new()),
        // Last: erases B's account with Alice's id, and only that.
        ("DELETE", format!("/v1/admin/accounts/{acct}?{q}"), String::new()),
    ];
    for (method, path, body) in &writes {
        let (status, out) = http(&addr, method, path, ADMIN, body).await;
        assert!(status < 500, "{method} {path}: {status} {out}");
        assert!(!out.contains(CANARY), "{method} {path}: {out}");
    }

    // Alice, her key, her space and her device are as they were, and her space still takes writes.
    a_is_intact(&addr, &a).await;
    assert_eq!(http(&addr, "GET", "/v1/devices", &a_key, "").await.0, 200, "the API key still works");
    let (status, out) = http(&addr, "GET", &format!("/v1/admin/spaces?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    assert!(out.contains(&s.to_string()), "{out}");
    a.client.write(s, |w| w.create("note", [("body", "still writable".into())])).unwrap();
    until("the second note", || async { notes(&addr, s, &a.token).await.is_ok_and(|n| n.len() == 2) }).await;
    let (_, audit) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert!(!audit.contains(TENANT_B), "B's actions aren't in A's audit log: {audit}");
    drop(a.client);
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_ids_in_two_tenants_never_meet() {
    let server = start().await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let a = set_up_a(&server, &schema).await;
    let s = a.space;

    // Tenant B makes a space with the very id of A's, with Mallory (Alice's account id) as its admin.
    assert_eq!(admin_space(&addr, TENANT_B, "readable", Some(s), &[(&a.account, 1)]).await, s);
    let tok_b = token_b(&a.account);
    let mallory = client(&server, &schema, "mallory", &tok_b);
    live(&mallory).await;
    assert_eq!(mallory.spaces().unwrap().iter().map(|g| g.space).collect::<Vec<_>>(), vec![s]);

    // Both write in "their" space while both are connected: each sees only its own tenant's notes.
    let (theirs, _) = mallory.write(s, |w| w.create("note", [("body", "b's note".into())])).unwrap();
    let (ours, _) = a.client.write(s, |w| w.create("note", [("body", "a's second".into())])).unwrap();
    until("both on the server", || async {
        notes(&addr, s, &tok_b).await == Ok(vec!["b's note".to_owned()])
            && notes(&addr, s, &a.token).await.is_ok_and(|n| n.len() == 2)
    })
    .await;
    for c in [&mallory, &a.client] {
        until("pushed", || async { c.read(|st| st.pending(s, 10)).unwrap().is_empty() }).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(a.client.read(|st| st.get(s, "note", theirs)).unwrap().is_none(), "B's note reached A's device");
    assert!(mallory.read(|st| st.get(s, "note", ours)).unwrap().is_none(), "A's note reached B's device");
    let mut notes_a = notes(&addr, s, &a.token).await.unwrap();
    notes_a.sort();
    assert_eq!(notes_a, vec!["a's second".to_owned(), CANARY.to_owned()]);

    // One blob id in both tenants: two objects, each under its tenant, and B's bytes never reach A.
    let blob = hex16();
    let upload = |tok: String| {
        let (addr, blob) = (addr.clone(), blob.clone());
        async move {
            let body = json!({ "operation": "upload", "space": s.to_string(), "blob": blob,
                "objects": [{ "kind": "d", "size": 4 }] });
            let (status, out) = http(&addr, "POST", "/v1/files/batch", &tok, &body.to_string()).await;
            assert_eq!(status, 200, "{out}");
            json_of(&out)["objects"][0].clone()
        }
    };
    let (obj_a, obj_b) = (upload(a.token.clone()).await, upload(tok_b.clone()).await);
    let hex = |t: &str| t.replace('-', "");
    let (key_a, key_b) = (obj_a["key"].as_str().unwrap(), obj_b["key"].as_str().unwrap());
    assert!(key_a.starts_with(&hex(TENANT)) && key_b.starts_with(&hex(TENANT_B)), "{key_a} {key_b}");
    let url = obj_b["action"]["url"].as_str().unwrap();
    let path = url.strip_prefix(&format!("http://{addr}")).unwrap();
    let (status, _, out) = http_full(&addr, "PUT", path, &[], "bbbb").await;
    assert!((200..300).contains(&status), "{status} {out}");
    let commit = json!({ "space": s.to_string(), "blob": blob, "size": 4, "objects": [{ "kind": "d" }] });
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &tok_b, &commit.to_string()).await;
    assert!((200..300).contains(&status), "{status} {out}");
    // A's device can't download B's file, nor commit it into A's space as if it were A's.
    let download = json!({ "operation": "download", "blob": blob, "objects": [{ "kind": "d" }] });
    let (status, out) = http(&addr, "POST", "/v1/files/batch", &a.token, &download.to_string()).await;
    assert!(refused(status), "{status} {out}");
    let (status, out) = http(&addr, "POST", "/v1/files/commit", &a.token, &commit.to_string()).await;
    assert!(status >= 400, "A commits B's bytes: {status} {out}");
    let (status, out) = http(&addr, "POST", "/v1/files/batch", &tok_b, &download.to_string()).await;
    assert_eq!(status, 200, "B still reads its own: {out}");
    drop((mallory, a.client));
    drop(server);
}

/// Made-up refresh tokens naming a tenant can't spend that tenant's request budget (#198): the tenant in a refresh
/// token is only the caller's word until the server finds the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn made_up_refresh_tokens_spend_no_tenants_budget() {
    let extra = format!(
        r#"
[sessions]
issuer = "https://sync.test"
key = "{SESSIONS_KEY}"
[limits.http]
ip = {{ per_sec = 10000, burst = 10000 }}
[[limits.tenant]]
id = "{TENANT}"
http = {{ tenant = {{ per_sec = 1, burst = 5 }} }}
"#
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    for _ in 0..20 {
        let junk = json!({ "refresh_token": format!("{TENANT}.{}", "A".repeat(43)) }).to_string();
        assert_eq!(public(&addr, "POST", "/v1/auth/refresh", &junk).await.0, 401);
        assert_eq!(public(&addr, "POST", "/v1/auth/logout", &junk).await.0, 204);
    }
    let (status, out) = http(&addr, "GET", "/v1/devices", &token(&subject("victim")), "").await;
    assert_eq!(status, 200, "the tenant's budget is untouched: {out}");
    drop(server);
}

/// Tenant A's and tenant B's own admin tokens (`[[admin.tenant]]`).
const ADMIN_A: &str = "tenant-a's-own-admin-token-long-enough";
const ADMIN_B: &str = "tenant-b's-own-admin-token-long-enough";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one matrix: every admin route with a tenant's own token
async fn a_tenants_admin_token_acts_for_that_tenant_only() {
    let extra = format!(
        "{}\n[[admin.tenant]]\nid = \"{TENANT}\"\ntoken = \"{ADMIN_A}\"\n[[admin.tenant]]\nid = \"{TENANT_B}\"\ntoken_env = \"TENANCY_ADMIN_B\"\n",
        extra()
    );
    let opts = common::Options { extra: &extra, env: &[("TENANCY_ADMIN_B", ADMIN_B)], ..Default::default() };
    let server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let a = set_up_a(&server, &schema).await;
    let (s, acct, dev) = (a.space, a.account.clone(), a.device);
    let qa = format!("tenant={TENANT}");

    // B's token on A's tenant: refused everywhere, before anything is read or changed.
    let in_a = |mut v: Value| {
        v["tenant"] = TENANT.into();
        v.to_string()
    };
    let key = json!({ "tenant": TENANT, "subject": a.alice, "name": "exporter" });
    let (status, out) = http(&addr, "POST", "/v1/admin/api-keys", ADMIN_A, &key.to_string()).await;
    assert_eq!(status, 201, "A's token works in A: {out}");
    let key_id = json_of(&out)["id"].as_str().unwrap().to_owned();
    let routes: Vec<(&str, String, String)> = vec![
        ("POST", "/v1/admin/spaces".to_owned(), in_a(json!({ "kind": "notes", "mode": "readable" }))),
        ("GET", format!("/v1/admin/spaces?{qa}"), String::new()),
        ("GET", format!("/v1/admin/spaces/{s}/members?{qa}"), String::new()),
        ("GET", format!("/v1/admin/spaces/{s}/export?{qa}"), String::new()),
        ("GET", format!("/v1/admin/spaces/{s}/records/note?{qa}"), String::new()),
        ("GET", format!("/v1/admin/spaces/{s}/shares?{qa}"), String::new()),
        ("GET", format!("/v1/admin/spaces/{s}/limits?{qa}"), String::new()),
        ("GET", format!("/v1/admin/accounts/{acct}/quota?{qa}"), String::new()),
        ("GET", format!("/v1/admin/audit?{qa}"), String::new()),
        ("GET", format!("/v1/admin/inspect?{qa}&subject={}", a.alice), String::new()),
        ("GET", format!("/v1/admin/api-keys?{qa}&subject={}", a.alice), String::new()),
        ("GET", format!("/v1/admin/support/requests?{qa}&subject={}", a.alice), String::new()),
        ("PUT", format!("/v1/admin/spaces/{s}/status"), in_a(json!({ "status": "frozen" }))),
        ("PUT", format!("/v1/admin/spaces/{s}/parent"), in_a(json!({ "parent": null }))),
        (
            "PUT",
            format!("/v1/admin/spaces/{s}/members"),
            in_a(json!({ "members": [{ "subject": a.alice, "role": 1, "removed": true }] })),
        ),
        ("POST", format!("/v1/admin/spaces/{s}/changes"), in_a(json!({ "ops": [] }))),
        (
            "POST",
            format!("/v1/admin/spaces/{s}/notify?{qa}"),
            json!({ "to": "members", "class": "normal", "sealed": "00" }).to_string(),
        ),
        ("DELETE", format!("/v1/admin/spaces/{s}/shares/{}?{qa}", a.share), String::new()),
        ("PUT", format!("/v1/admin/spaces/{s}/limits"), in_a(json!({ "bytes": 1 }))),
        ("PUT", format!("/v1/admin/accounts/{acct}/quota"), in_a(json!({ "file_bytes": 1 }))),
        ("POST", "/v1/admin/api-keys".to_owned(), in_a(json!({ "subject": a.alice, "name": "x" }))),
        ("DELETE", format!("/v1/admin/api-keys/{key_id}?{qa}"), String::new()),
        ("POST", format!("/v1/admin/api-keys/{key_id}/rotate?{qa}"), String::new()),
        (
            "POST",
            "/v1/admin/support/requests".to_owned(),
            in_a(json!({ "subject": a.alice, "operator": "o", "reason": "r" })),
        ),
        ("DELETE", format!("/v1/admin/support/requests/{}?{qa}", a.support), String::new()),
        ("DELETE", format!("/v1/admin/accounts/{}/devices/{dev}?{qa}", a.alice), String::new()),
        (
            "POST",
            "/v1/admin/devices/remove".to_owned(),
            in_a(json!({ "devices": [{ "subject": a.alice, "device": dev.to_string() }] })),
        ),
        ("POST", "/v1/admin/trash/purge".to_owned(), in_a(json!({ "older_than_days": 1 }))),
        ("PUT", "/v1/admin/windows/top".to_owned(), in_a(json!({ "space": s.to_string(), "key": "k", "ids": [] }))),
        ("PUT", format!("/v1/admin/accounts/{acct}/limits"), in_a(json!({ "bytes": 1 }))),
        ("GET", format!("/v1/admin/accounts/{acct}/limits?{qa}"), String::new()),
        ("POST", format!("/v1/admin/accounts/{acct}/usage/rebuild"), in_a(json!({}))),
        ("PUT", format!("/v1/admin/spaces/{s}/account"), in_a(json!({ "account": acct }))),
        ("GET", format!("/v1/admin/spaces/{s}/series/note/{}?{qa}", hex16()), String::new()),
        ("DELETE", format!("/v1/admin/subjects/{acct}/key?{qa}"), String::new()),
        ("PUT", format!("/v1/admin/subjects/{acct}/key?{qa}"), String::new()),
        ("DELETE", format!("/v1/admin/spaces/{s}?{qa}"), String::new()),
        ("DELETE", format!("/v1/admin/accounts/{}?{qa}", a.alice), String::new()),
    ];
    for (method, path, body) in &routes {
        let body = if body.is_empty() && *method == "POST" { "{}" } else { body.as_str() };
        let (status, out) = http(&addr, method, path, ADMIN_B, body).await;
        assert_eq!(status, 403, "{method} {path}: {out}");
        assert!(out.contains("another tenant"), "{method} {path}: {out}");
    }
    assert_eq!(
        http(&addr, "GET", &format!("/v1/admin/spaces?{qa}"), "no-such-admin-token-xxxxxxxxxxxxxxxx", "").await.0,
        401
    );

    // Where the tenant may be left out, it is the token's own: B's audit log, B's account (with Alice's id).
    let (status, out) = http(&addr, "GET", "/v1/admin/audit?limit=1000", ADMIN_B, "").await;
    assert_eq!(status, 200, "{out}");
    assert!(!out.contains(&s.to_string()) && !out.contains(TENANT), "only B's entries: {out}");
    let (status, out) = http(&addr, "GET", "/v1/admin/audit?limit=1000", ADMIN_A, "").await;
    assert_eq!(status, 200, "{out}");
    assert!(out.contains("api_key.create") && !out.contains(TENANT_B), "{out}");
    let (status, out) =
        http(&addr, "DELETE", &format!("/v1/admin/accounts/{acct}?issuer={ISSUER_B}"), ADMIN_B, "").await;
    assert!(status == 204 || status == 404, "erases only B's account: {status} {out}");

    // Feeds: a tenant's token makes feeds of its tenant, and sees and drains only those.
    let pull = json!({ "kind": "pull" });
    let (feed_a, feed_b, feed_all) = (format!("a-{}", hex16()), format!("b-{}", hex16()), format!("all-{}", hex16()));
    let put = |tok: &'static str, name: String, body: Value| {
        let addr = addr.clone();
        async move { http(&addr, "PUT", &format!("/v1/admin/events/feeds/{name}"), tok, &body.to_string()).await }
    };
    let (status, out) = put(ADMIN_A, feed_a.clone(), pull.clone()).await;
    assert_eq!(status, 201, "{out}");
    assert_eq!(json_of(&out)["tenant"], TENANT, "limited to A's events");
    assert_eq!(put(ADMIN_B, feed_b.clone(), json!({ "kind": "pull", "tenant": TENANT })).await.0, 403);
    assert_eq!(put(ADMIN_B, feed_b.clone(), pull.clone()).await.0, 201);
    assert_eq!(put(ADMIN, feed_all.clone(), pull.clone()).await.0, 201, "the server's token: every tenant");
    let hook = json!({ "kind": "webhook", "url": "http://169.254.169.254/latest", "secret": "a-webhook-secret-16+" });
    assert_eq!(put(ADMIN_B, feed_b.clone(), hook).await.0, 403, "webhooks (posts from inside) are the operator's");
    assert_eq!(put(ADMIN_B, feed_b.clone(), json!({ "kind": "pull", "max_pending": u64::MAX })).await.0, 400);
    assert_eq!(
        put(ADMIN, feed_b.clone(), json!({ "kind": "pull", "tenant": TENANT })).await.0,
        409,
        "a feed's events stay with its tenant: it doesn't move to another"
    );
    assert_eq!(put(ADMIN_B, feed_a.clone(), pull.clone()).await.0, 409, "A's feed isn't B's to replace");
    assert_eq!(put(ADMIN_B, feed_all.clone(), pull.clone()).await.0, 409, "nor the server's");
    let (_, listed) = http(&addr, "GET", "/v1/admin/events/feeds", ADMIN_B, "").await;
    assert!(listed.contains(&feed_b) && !listed.contains(&feed_a) && !listed.contains(&feed_all), "{listed}");
    for (method, path, body) in [
        ("GET", format!("/v1/admin/events/{feed_a}"), "{}"),
        ("POST", format!("/v1/admin/events/{feed_a}/lease"), "{}"),
        ("POST", format!("/v1/admin/events/{feed_all}/lease"), "{}"),
        ("POST", format!("/v1/admin/events/{feed_a}/redeliver"), "{}"),
        ("POST", format!("/v1/admin/events/{feed_a}/replay"), "{}"),
        ("POST", format!("/v1/admin/events/{feed_a}/ack"), r#"{"events": [1]}"#),
        ("POST", format!("/v1/admin/events/{feed_a}/discard"), r#"{"all": true}"#),
        ("POST", format!("/v1/admin/events/feeds/{feed_a}/rotate"), "{}"),
        ("DELETE", format!("/v1/admin/events/feeds/{feed_a}"), "{}"),
    ] {
        let (status, out) = http(&addr, method, &path, ADMIN_B, body).await;
        assert_eq!(status, 404, "{method} {path}: {out}");
    }
    let (status, out) = http(&addr, "POST", &format!("/v1/admin/events/{feed_b}/lease"), ADMIN_B, "{}").await;
    assert_eq!(status, 200, "{out}");

    // Support access: B's token can't exchange A's request, even with its request token.
    let ask = json!({ "tenant": TENANT, "subject": a.alice, "operator": "sam@a", "reason": "ticket" });
    let (_, out) = http(&addr, "POST", "/v1/admin/support/requests", ADMIN_A, &ask.to_string()).await;
    let asked = json_of(&out);
    let id = asked["id"].as_str().unwrap();
    let (status, _) = http(&addr, "POST", &format!("/v1/support/requests/{id}/approve"), &a.token, "").await;
    assert_eq!(status, 204);
    let request_token = asked["request_token"].as_str().unwrap();
    assert_eq!(support_token_with(&addr, ADMIN_B, request_token).await.0, 400, "B's token: invalid_grant");
    assert_eq!(support_token_with(&addr, ADMIN_A, request_token).await.0, 200, "A's own token");

    // The membership feed takes only the token's tenant's events.
    let event = json!([{ "specversion": "1.0", "id": hex16(), "source": "https://idp.test", "type": "teisync.member.set",
        "subject": s.to_string(), "sequence": 1, "data": { "tenant": TENANT, "subject": a.alice, "role": 2, "state": "removed" } }]);
    let (status, out) = http(&addr, "POST", "/v1/admin/membership/events", ADMIN_B, &event.to_string()).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(json_of(&out)["results"][0]["status"], "refused", "{out}");

    // A's own token works in A, and A is as it was.
    a_is_intact(&addr, &a).await;
    let (status, out) = http(&addr, "GET", &format!("/v1/admin/spaces/{s}/members?{qa}"), ADMIN_A, "").await;
    assert_eq!(status, 200, "{out}");
    drop(a.client);
    drop(server);
}

/// [`support_token`] with `admin` as the client's token.
async fn support_token_with(addr: &str, admin: &str, request_token: &str) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
        ("subject_token", request_token),
        ("subject_token_type", "urn:teisync:params:oauth:token-type:support-request"),
        ("scope", "read"),
    ];
    let body = form.iter().map(|(k, v)| format!("{k}={}", form_encode(v))).collect::<Vec<_>>().join("&");
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /v1/admin/support/token HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {admin}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let (_, rest) = out.split_once("\r\n\r\n").unwrap();
    (status, json_of(rest))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_residency_is_labelled_listed_exported_and_counted() {
    let extra = format!("{}\n[[admin.tenant]]\nid = \"{TENANT_B}\"\ntoken = \"{ADMIN_B}\"\n", extra());
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();

    // The admin API lists the tenants with their labels; a tenant's own token sees only its own.
    let (status, out) = http(&addr, "GET", "/v1/admin/tenants", ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let all = json_of(&out);
    assert_eq!(all["region"], Value::Null);
    let find = |id: &str| all["tenants"].as_array().unwrap().iter().find(|t| t["id"] == id).cloned().unwrap();
    assert_eq!((find(TENANT)["residency"].clone(), find(TENANT_B)["residency"].clone()), (Value::Null, "eu".into()));
    assert_eq!(find(TENANT_B)["issuers"], json!([ISSUER_B]));
    let (status, out) = http(&addr, "GET", "/v1/admin/tenants", ADMIN_B, "").await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(json_of(&out)["tenants"].as_array().unwrap().len(), 1, "{out}");
    assert!(!out.contains(TENANT), "{out}");

    // Exports carry the label of a labelled tenant, and none for the other.
    for (tenant, want) in [(TENANT_B, Some("eu")), (TENANT, None)] {
        let s = admin_space(&addr, tenant, "readable", None, &[]).await;
        let (status, out) =
            http(&addr, "GET", &format!("/v1/admin/spaces/{s}/export?tenant={tenant}"), ADMIN, "").await;
        assert_eq!(status, 200, "{out}");
        // The body is chunked: its JSON lines sit between the chunk sizes.
        let space = json_of(out.lines().find(|l| l.contains(r#""type":"space""#)).unwrap());
        assert_eq!((space["type"].as_str(), space["residency"].as_str()), (Some("space"), want), "{space}");
    }

    // The metrics count tenants by label, never by id.
    let (status, out) = public(&server.metrics, "GET", "/metrics", "").await;
    assert_eq!(status, 200);
    assert!(out.contains("teisync_tenants{residency=\"eu\"} 1"), "{out}");
    assert!(out.contains("teisync_tenants{residency=\"none\"} 1"), "{out}");
    assert!(!out.contains(TENANT_B), "no tenant ids in labels");
    drop(server);
}
