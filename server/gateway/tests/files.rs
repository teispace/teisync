//! Files: presigned upload, commit, download, and who may do what.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use jsonwebtoken::{EncodingKey, Header, encode};
use sha2::{Digest, Sha256};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_blobstore::{FsBlobStore, fs_routes};
use teisync_foundation::{Clock, SpaceId, SystemClock, TenantId};
use teisync_gateway::{Files, files_router};
use teisync_server_core::{Limiter, Limits, ROLE_ADMIN, ROLE_READER};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

async fn http(addr: &str, method: &str, url: &str, auth: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
    let path = url.split_once(addr).map_or(url, |(_, p)| p);
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = auth.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (status, out[at..].to_vec())
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut out, x| {
        use std::fmt::Write;
        let _ = write!(out, "{x:02x}");
        out
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_commit_download() {
    let dir = std::env::temp_dir().join(format!("teisync-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = SqliteStore::open(dir.join("db")).await.unwrap();
    store.migrate().await.unwrap();
    let store = Arc::new(store);
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let space = SpaceId::new_v7(1);
    let members = vec![
        Member { account: account_id(tenant, ISS, "writer"), role: ROLE_ADMIN, state: MemberState::Active },
        Member { account: account_id(tenant, ISS, "reader"), role: ROLE_READER, state: MemberState::Active },
    ];
    let ns = NewSpace { id: space, kind: "t".into(), mode: SpaceMode::Private, parent: None, created_ms: 1, members };
    store.create_space(tenant, ns).await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let blobs = Arc::new(FsBlobStore::new(dir.join("objects"), format!("http://{addr}"), [9; 32]));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // Room for one 18-byte file per tenant.
    let limits = Limits { max_tenant_file_bytes: Some(30), ..Limits::default() };
    let limiter = Arc::new(Limiter::new(limits, clock.clone()));
    let files = Arc::new(Files { store, auth: Arc::new(auth), blobs: blobs.clone(), clock, limiter });
    let app = files_router(files).merge(fs_routes(blobs));
    let task = tokio::spawn(axum::serve(listener, app).into_future());

    let chunk = b"sealed chunk bytes";
    let addr_hex = hex(&Sha256::digest(chunk));
    let blob = hex(&[5u8; 16]);
    let req = |op: &str| {
        format!(
            r#"{{"operation":"{op}","space":"{space}","blob":"{blob}","objects":[{{"kind":"c","name":"{addr_hex}","size":{}}}]}}"#,
            chunk.len()
        )
    };
    let batch = format!("http://{addr}/v1/files/batch");
    let (w, r, x) = (token("writer"), token("reader"), token("stranger"));

    // Who may upload.
    assert_eq!(http(&addr, "POST", &batch, None, req("upload").as_bytes()).await.0, 401);
    assert_eq!(http(&addr, "POST", &batch, Some(&r), req("upload").as_bytes()).await.0, 403);
    let (st, body) = http(&addr, "POST", &batch, Some(&w), req("upload").as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let put = v["objects"][0]["action"]["url"].as_str().unwrap().to_owned();

    // Commit before the bytes are there fails; upload, then commit.
    let commit =
        format!(r#"{{"space":"{space}","blob":"{blob}","size":18,"objects":[{{"kind":"c","name":"{addr_hex}"}}]}}"#);
    let commit_url = format!("http://{addr}/v1/files/commit");
    assert_eq!(http(&addr, "POST", &commit_url, Some(&w), commit.as_bytes()).await.0, 409);
    assert_eq!(http(&addr, "PUT", &put, None, chunk).await.0, 200);
    assert_eq!(http(&addr, "POST", &commit_url, Some(&w), commit.as_bytes()).await.0, 204);

    // A second upload request needs no URL: the chunk is stored.
    let (_, body) = http(&addr, "POST", &batch, Some(&w), req("upload").as_bytes()).await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["objects"][0]["action"].is_null());

    // Members read; strangers don't see the file.
    let (st, body) = http(&addr, "POST", &batch, Some(&r), req("download").as_bytes()).await;
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let get = v["objects"][0]["action"]["url"].as_str().unwrap().to_owned();
    assert_eq!(http(&addr, "GET", &get, None, b"").await, (200, chunk.to_vec()));
    assert_eq!(http(&addr, "POST", &batch, Some(&x), req("download").as_bytes()).await.0, 404);

    // The tenant's file quota: the same file again is free, a second one doesn't fit.
    assert_eq!(http(&addr, "POST", &commit_url, Some(&w), commit.as_bytes()).await.0, 204);
    let second = req("upload").replace(&blob, &hex(&[6u8; 16]));
    let (st, body) = http(&addr, "POST", &batch, Some(&w), second.as_bytes()).await;
    assert_eq!(st, 507, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["kind"], "quota");
    let second = commit.replace(&blob, &hex(&[6u8; 16]));
    assert_eq!(http(&addr, "POST", &commit_url, Some(&w), second.as_bytes()).await.0, 507);

    task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
