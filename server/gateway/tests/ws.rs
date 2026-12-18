//! Two SDK clients sync through the gateway over real WebSockets, with JWT auth and the memory bus.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, Value, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_foundation::{Clock, SystemClock, TenantId};
use teisync_gateway::{Gateway, router};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str, exp_s: u64) -> String {
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": exp_s, "iat": exp_s - 3600 });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_sync_over_websockets() {
    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), clock.clone()));

    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let account = account_id(tenant, ISS, "user-1");
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
    };
    server.store().create_space(tenant, ns).await.unwrap();

    let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
    let http = tokio::spawn(async move { axum::serve(listener, router(gw)).await });

    let exp = clock.now_ms() / 1000 + 3600;
    let a = Client::open(Config::new(schema.clone()).token(token("user-1", exp)), WsTransport::new(&url)).unwrap();
    let b = Client::open(Config::new(schema.clone()).token(token("user-1", exp)), WsTransport::new(&url)).unwrap();
    a.start();
    b.start();
    tokio::time::timeout(Duration::from_secs(5), a.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), b.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    let (note, _) = a.write(space, |w| w.create("note", [("body", "over the wire".into())])).unwrap();
    eventually(|| b.read(|s| s.get(space, "note", note)).unwrap().is_some()).await;
    b.write(space, |w| w.set("note", note, "body", "and back")).unwrap();
    eventually(|| a.read(|s| s.get(space, "note", note)).unwrap().unwrap().get("body") == Value::from("and back"))
        .await;

    // A bad token never goes live.
    let c = Client::open(Config::new(schema).token("not-a-token"), WsTransport::new(&url)).unwrap();
    c.start();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(*c.status().borrow(), SyncStatus::Live);

    drop((a, b, c));
    http.abort();
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// Waits up to 5 s for the client's status to pass `f`.
async fn status_becomes(c: &Client, f: impl FnMut(&SyncStatus) -> bool) {
    let mut s = c.status();
    tokio::time::timeout(Duration::from_secs(5), s.wait_for(f)).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_close_and_shutdown_sends_devices_elsewhere() {
    use futures_util::StreamExt;
    use teisync_gateway::Timeouts;
    use tokio_tungstenite::tungstenite::Message;

    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), clock.clone()));
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    // Devices ping every 30 s, so a 1 s idle limit closes a quiet one.
    let timeouts = Timeouts { idle: Duration::from_secs(1), ..Timeouts::default() };
    let gw = Arc::new(
        Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock.clone()).with_timeouts(timeouts),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
    let http = tokio::spawn({
        let gw = gw.clone();
        async move { axum::serve(listener, router(gw)).await }
    });

    let exp = clock.now_ms() / 1000 + 3600;
    let a = Client::open(Config::new(schema).token(token("user-1", exp)), WsTransport::new(&url)).unwrap();
    a.start();
    status_becomes(&a, |s| *s == SyncStatus::Live).await;
    status_becomes(&a, |s| *s != SyncStatus::Live).await;
    assert!(teisync_telemetry::metrics().encode().contains("teisync_connections_closed_total{reason=\"idle\"}"));

    // The device comes back; a second socket hasn't said hello yet. Shutdown reaches both.
    status_becomes(&a, |s| *s == SyncStatus::Live).await;
    let (mut raw, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    // The server counts the raw socket once it has accepted it, a moment after the client's connect returns.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while gw.drain.open() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(gw.drain.open() >= 2, "{}", gw.drain.open());
    gw.drain.start();
    match tokio::time::timeout(Duration::from_secs(5), raw.next()).await.unwrap() {
        Some(Ok(Message::Close(Some(f)))) => assert_eq!(u16::from(f.code), 1012, "service restart"),
        other => panic!("{other:?}"),
    }
    status_becomes(&a, |s| *s != SyncStatus::Live).await;
    assert!(teisync_telemetry::metrics().encode().contains("teisync_connections_closed_total{reason=\"shutdown\"} 1"));
    drop((a, raw));
    assert!(gw.drain.closed(Duration::from_secs(5)).await, "{} still open", gw.drain.open());

    http.abort();
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
