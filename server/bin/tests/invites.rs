//! Invitations to an end-to-end encrypted space through the real binary: an invited account sees the invitation
//! and nothing else until it accepts, reads history only when invited with it, and can decline.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const SECRET: &str = "a dev-only secret of at least thirty-two bytes";
const TENANT: &str = "0193a1b2-0000-7000-8000-000000000003";
const ISSUER: &str = "https://auth.test";

fn token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = serde_json::json!({ "iss": ISSUER, "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes()).unwrap()).unwrap()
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

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

/// Retries while the invitee's card isn't on the server yet (it registers when its client starts).
async fn invite(a: &Client, space: SpaceId, who: teisync::AccountId, history: bool) {
    for _ in 0..100 {
        match a.invite_account(space, who, ROLE_WRITER, history).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r.unwrap(),
        }
    }
    panic!("the invitee never registered its card");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invitees_accept_or_decline() {
    let dir = std::env::temp_dir().join(format!("teisync-invites-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr = format!("127.0.0.1:{port}");
    std::fs::write(dir.join("schema.toml"), SCHEMA).unwrap();
    std::fs::write(
        dir.join("teisync.toml"),
        format!(
            r#"
listen = "{addr}"
schema = "{schema}"
[storage]
url = "sqlite:{db}"
[[tenants]]
id = "{TENANT}"
issuer = "{ISSUER}"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET}"
"#,
            db = dir.join("server.db").display(),
            schema = dir.join("schema.toml").display()
        ),
    )
    .unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg(dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..600 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let client = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(dir.join(format!("{sub}.db")))
                .token(token(sub))
                .account(Arc::new(AccountKeys::generate().unwrap()))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    // Subjects of their own: the database may hold earlier runs' accounts with other identity keys.
    let unique = |name: &str| format!("{name}-{}", uuid::Uuid::new_v4().simple());
    let (alice, bob, carol) = (unique("alice"), unique("bob"), unique("carol"));
    let (a, b, c) = (client(&alice), client(&bob), client(&carol));
    for x in [&a, &b, &c] {
        tokio::time::timeout(Duration::from_secs(10), x.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let account = |sub: &str| teisync_auth::account_id(tenant, ISSUER, sub);

    let space = a.create_private_space("trip").await.unwrap();
    eventually("alice holds the space's key", || a.has_key(space).unwrap()).await;
    let (old, _) = a.write(space, |w| w.create("note", [("body", "before bob".into())])).unwrap();
    eventually("alice's note is stored", || a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;

    // Bob is invited without history: he sees the invitation, and no data, until he accepts.
    invite(&a, space, account(&bob), false).await;
    eventually("bob sees the invitation", || b.invitations().unwrap().iter().any(|i| i.space == space)).await;
    assert_eq!(b.invitations().unwrap()[0].role, ROLE_WRITER);
    assert_eq!(a.members(space).unwrap().len(), 1, "bob isn't a member yet");
    let (during, _) = a.write(space, |w| w.create("note", [("body", "while bob decides".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&b, space, during), None, "no data before accepting");

    b.accept(space).await.unwrap();
    eventually("alice sees bob join", || a.members(space).unwrap().len() == 2).await;
    eventually("bob reads what came after his invitation", || {
        body(&b, space, during) == Some(Value::from("while bob decides"))
    })
    .await;
    assert_eq!(body(&b, space, old), None, "no history: bob can't open what came before");
    assert_eq!(b.invitations().unwrap(), vec![]);
    let (reply, _) = b.write(space, |w| w.create("note", [("body", "in".into())])).unwrap();
    eventually("alice reads bob's note", || body(&a, space, reply) == Some(Value::from("in"))).await;

    // Carol is invited with history and declines: she never joins.
    invite(&a, space, account(&carol), true).await;
    eventually("carol sees the invitation", || !c.invitations().unwrap().is_empty()).await;
    c.decline(space).await.unwrap();
    eventually("carol's invitation is gone", || c.invitations().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.members(space).unwrap().len(), 2);
    assert_eq!(body(&c, space, old), None);
    assert!(c.accept(space).await.is_err(), "a declined invitation can't be accepted");

    drop((a, b, c));
    child.kill().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
