//! The MLS ratchet-tree routes (#186) over HTTP: a tree of several MB goes through though the API's JSON body limit
//! is smaller, and comes back raw.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_crypto::delivery::{AccountCard, KeyPayload};
use teisync_crypto::keys::{AccountKeys, DeviceKeys};
use teisync_crypto::membership::{Action, GroupKeys, Log};
use teisync_crypto::mls::{MlsEvent, MlsKind};
use teisync_foundation::{Clock, DeviceId, SpaceId, SystemClock, TenantId};
use teisync_gateway::{Gateway, keys_router};
use teisync_server_core::Server;
use teisync_storage::SyncStore;
use teisync_storage_sqlite::SqliteStore;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str, exp_s: u64) -> String {
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": exp_s, "iat": exp_s - 3600 });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

/// One HTTP/1.1 request with a raw body: the status, the head and the body.
async fn http(addr: &str, method: &str, path: &str, bearer: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(out[..at].to_vec()).unwrap();
    let status = head[9..12].parse().unwrap();
    (status, head, out[at + 4..].to_vec())
}

#[tokio::test]
async fn a_tree_of_several_mb_goes_through_its_route() {
    let path = std::env::temp_dir().join(format!("teisync-gw-tree-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Arc::new(Server::new(Arc::new(store), None, clock.clone()));
    let tenant = TenantId::new_random();

    // Alice's private space, switched to MLS at epoch 1 with its commit.
    let account = account_id(tenant, ISS, "alice");
    let keys = AccountKeys::generate().unwrap();
    let cert = keys.certify(DeviceId::new_random(), &DeviceKeys::generate().unwrap().public(), 1);
    server.register_device(tenant, account, None, &cert.to_bytes().unwrap()).await.unwrap();
    server.register_card(tenant, account, &AccountCard::new(&keys).unwrap().to_bytes().unwrap()).await.unwrap();
    let space = SpaceId::new_v7(1);
    assert!(server.create_private_space(tenant, account, space, "club").await.unwrap());
    let mut log = Log::genesis(space, &keys).unwrap();
    let mut events = vec![KeyPayload::Member(log.entries()[0].clone()).to_bytes().unwrap()];
    for action in [Action::SetGroupKeys { keys: GroupKeys::Mls { suite: 0x0003 } }, Action::Rotate { epoch: 1 }] {
        let e = log.sign(&keys, action).unwrap();
        log.apply(e.clone()).unwrap();
        events.push(KeyPayload::Member(e).to_bytes().unwrap());
    }
    let commit = MlsEvent::new(&keys, space, 1, MlsKind::Commit { external: false, prev: None }, vec![7; 100]);
    events.push(KeyPayload::Mls(commit.unwrap()).to_bytes().unwrap());
    server.post_keys(tenant, account, space, events).await.unwrap();

    let auth = TenantAuthenticator::new(vec![TenantConfig::new(
        tenant,
        ISS,
        vec!["teisync".into()],
        KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]),
    )])
    .unwrap();
    let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock.clone()));
    // As the server binary does: JSON bodies are held to a few MB.
    let app = keys_router(gw).layer(axum::extract::DefaultBodyLimit::max(4 << 20));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let serving = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let bearer = token("alice", clock.now_ms() / 1000 + 3600);
    let route = format!("/v1/spaces/{space}/mls/tree");

    let tree: Vec<u8> = (0..6u32 << 20).map(|i| (i % 251) as u8).collect();
    let (status, _, _) = http(&addr, "PUT", &format!("{route}/1"), &bearer, &tree).await;
    assert_eq!(status, 204, "over the JSON limit, within the tree's");
    let (status, head, body) = http(&addr, "GET", &format!("{route}/1"), &bearer, &[]).await;
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("content-type: application/octet-stream"), "{head}");
    assert!(body == tree, "the tree comes back raw");
    let (status, _, _) = http(&addr, "GET", &format!("{route}/0"), &bearer, &[]).await;
    assert_eq!(status, 404, "none stored for that epoch");
    // Another device of the committer's account asks whether a tree is there without reading it.
    let (status, head, body) = http(&addr, "HEAD", &format!("{route}/1"), &bearer, &[]).await;
    assert_eq!((status, body.len()), (200, 0), "{head}");
    let (status, _, body) = http(&addr, "HEAD", &format!("{route}/0"), &bearer, &[]).await;
    assert_eq!((status, body.len()), (404, 0));
    let (status, _, _) = http(&addr, "PUT", &format!("{route}/0"), &bearer, &[1; 10]).await;
    assert_eq!(status, 400, "a phase-1 epoch");
    let (status, _, _) = http(&addr, "GET", &format!("{route}/one"), &bearer, &[]).await;
    assert_eq!(status, 400, "a bad epoch");
    let stranger = token("bob", clock.now_ms() / 1000 + 3600);
    let (status, _, _) = http(&addr, "GET", &format!("{route}/1"), &stranger, &[]).await;
    assert_eq!(status, 403);
    // A PUT from someone who may not store it is refused before its body is read: only the head goes out here,
    // announcing 20 MiB, and the answer comes all the same.
    let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "PUT {route}/1 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {stranger}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        20u32 << 20
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    tokio::time::timeout(std::time::Duration::from_secs(10), c.read_exact(&mut answer)).await.unwrap().unwrap();
    assert_eq!(&answer[9..12], b"403", "{}", String::from_utf8_lossy(&answer));
    // Over the tree's limit from its committer: 413.
    let big = vec![1u8; teisync_crypto::mls::MAX_MLS_TREE_BYTES + 1];
    let (status, _, _) = http(&addr, "PUT", &format!("{route}/1"), &bearer, &big).await;
    assert_eq!(status, 413);
    serving.abort();
    let _ = std::fs::remove_file(&path);
}
