//! Files: presigned upload, commit, download, and who may do what.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use jsonwebtoken::{EncodingKey, Header, encode};
use sha2::{Digest, Sha256};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_blobstore::{BlobStore, FsBlobStore, fs_routes};
use teisync_foundation::{Clock, SpaceId, SystemClock, TenantId};
use teisync_gateway::{FilePolicy, Files, files_router};
use teisync_server_core::{Events, Limiter, Limits, ROLE_ADMIN, ROLE_READER};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str) -> String {
    token_for(sub, 3600)
}

/// A token that works for `secs`.
fn token_for(sub: &str, secs: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": now + secs, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

async fn http(addr: &str, method: &str, url: &str, auth: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
    // Sealed objects upload as `application/octet-stream`, as their URLs say.
    let ty = if method == "PUT" { "application/octet-stream" } else { "application/json" };
    http_typed(addr, method, url, auth, ty, body).await
}

async fn http_typed(addr: &str, method: &str, url: &str, auth: Option<&str>, ty: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let path = url.split_once(addr).map_or(url, |(_, p)| p);
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = auth.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: {ty}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    // A server that refuses early (413) answers and closes without reading the body: keep whatever was read.
    let _ = s.write_all(body).await;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if !out.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("{e}"),
        }
    }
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
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "t".into(),
        mode: SpaceMode::Private,
        parent: None,
        created_ms: 1,
        members,
    };
    store.create_space(tenant, ns).await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let blobs = Arc::new(FsBlobStore::new(dir.join("objects"), format!("http://{addr}"), [9; 32]));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // Room for one 18-byte file per tenant.
    let limits = Limits { max_tenant_file_bytes: Some(30), ..Limits::default() };
    let limiter = Arc::new(Limiter::new(limits, clock.clone()));
    let files = Arc::new(Files {
        store,
        auth: Arc::new(auth),
        blobs: blobs.clone(),
        clock,
        limiter,
        events: Arc::new(Events::default()),
        policy: FilePolicy::default(),
        schema: None,
    });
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

/// A clock the test moves.
#[derive(Debug)]
struct TestClock(std::sync::atomic::AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story, told in order
async fn release_quota_usage_and_garbage_collection() {
    let dir = std::env::temp_dir().join(format!("teisync-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = SqliteStore::open(dir.join("db")).await.unwrap();
    store.migrate().await.unwrap();
    let store = Arc::new(store);
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let writer = account_id(tenant, ISS, "writer");
    let space = SpaceId::new_v7(1);
    let members = vec![Member { account: writer, role: ROLE_ADMIN, state: MemberState::Active }];
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "t".into(),
        mode: SpaceMode::Private,
        parent: None,
        created_ms: 1,
        members,
    };
    store.create_space(tenant, ns).await.unwrap();
    // A feed takes file events.
    let spec = r#"{"kind":"pull","kinds":["file.*"]}"#;
    let feed = teisync_storage::FeedId("files".into());
    store.feed_put(&feed, spec, 1).await.unwrap();
    let events = Arc::new(Events::default());
    assert_eq!(events.set_feeds(&store.feeds().await.unwrap()), vec![]);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let blobs = Arc::new(FsBlobStore::new(dir.join("objects"), format!("http://{addr}"), [9; 32]));
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let clock = Arc::new(TestClock(std::sync::atomic::AtomicU64::new(start)));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    // Room for 50 bytes per account by default; the backend gives this account less below.
    let limits = Limits { max_account_file_bytes: Some(50), ..Limits::default() };
    let limiter = Arc::new(Limiter::new(limits, dyn_clock.clone()));
    let policy = FilePolicy::default();
    let files = Arc::new(Files {
        store: store.clone(),
        auth: Arc::new(auth),
        blobs: blobs.clone(),
        clock: dyn_clock,
        limiter,
        events,
        policy,
        schema: None,
    });
    let app = files_router(files.clone()).merge(fs_routes(blobs.clone()));
    let task = tokio::spawn(axum::serve(listener, app).into_future());
    // The test's clock moves on by months.
    let w = token_for("writer", 400 * 86_400);
    let url = |p: &str| format!("http://{addr}/v1/files/{p}");

    let upload = |id: u8, body: &'static [u8]| {
        let (addr, w, url) = (addr.clone(), w.clone(), url);
        async move {
            let name = hex(&Sha256::digest(body));
            let blob = hex(&[id; 16]);
            let obj = format!(r#"[{{"kind":"c","name":"{name}","size":{}}}]"#, body.len());
            let req = format!(r#"{{"operation":"upload","space":"{space}","blob":"{blob}","objects":{obj}}}"#);
            let (st, out) = http(&addr, "POST", &url("batch"), Some(&w), req.as_bytes()).await;
            if st != 200 {
                return st;
            }
            let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
            if let Some(put) = v["objects"][0]["action"]["url"].as_str() {
                assert_eq!(http(&addr, "PUT", put, None, body).await.0, 200);
            }
            let commit = format!(r#"{{"space":"{space}","blob":"{blob}","size":{},"objects":{obj}}}"#, body.len());
            http(&addr, "POST", &url("commit"), Some(&w), commit.as_bytes()).await.0
        }
    };
    let usage = || {
        let (addr, w, url) = (addr.clone(), w.clone(), url);
        async move {
            let (st, out) = http(&addr, "GET", &format!("{}?space={space}", url("usage")), Some(&w), b"").await;
            assert_eq!(st, 200, "{}", String::from_utf8_lossy(&out));
            serde_json::from_slice::<serde_json::Value>(&out).unwrap()
        }
    };
    let release = |id: u8| {
        let (addr, w, url) = (addr.clone(), w.clone(), url);
        async move {
            let req = format!(r#"{{"space":"{space}","blob":"{}"}}"#, hex(&[id; 16]));
            http(&addr, "POST", &url("release"), Some(&w), req.as_bytes()).await.0
        }
    };

    // The account's quota counts what it committed.
    assert_eq!(upload(1, b"thirty bytes of sealed chunk..").await, 204);
    let u = usage().await;
    assert_eq!((u["account"]["bytes"].as_u64(), u["account"]["quota"].as_u64()), (Some(30), Some(50)));
    assert_eq!(u["space"]["bytes"], 30);
    assert_eq!(upload(2, b"another thirty bytes of chunk.").await, 507, "past the default quota");
    // The backend sells this account more.
    store.set_account_file_quota(tenant, writer, Some(100)).await.unwrap();
    assert_eq!(upload(2, b"another thirty bytes of chunk.").await, 204);
    assert_eq!(usage().await["account"]["bytes"], 60);

    // Releasing frees the quota at once, twice is the same, and a file never held is fine too.
    assert_eq!(release(1).await, 204);
    assert_eq!(release(1).await, 204);
    assert_eq!(release(9).await, 204);
    assert_eq!(usage().await["account"]["bytes"], 30);

    // An upload never committed: its object goes after the upload expiry.
    let orphan = b"bytes nobody commits";
    let name = hex(&Sha256::digest(orphan));
    let req = format!(
        r#"{{"operation":"upload","space":"{space}","blob":"{}","objects":[{{"kind":"c","name":"{name}","size":{}}}]}}"#,
        hex(&[3; 16]),
        orphan.len()
    );
    let (_, out) = http(&addr, "POST", &url("batch"), Some(&w), req.as_bytes()).await;
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(http(&addr, "PUT", v["objects"][0]["action"]["url"].as_str().unwrap(), None, orphan).await.0, 200);

    // The fs store keeps a directory per file.
    let objects = dir.join("objects");
    let gone = |id: u8| {
        let prefix = teisync_blobs::blob_prefix(tenant, teisync_blobs::BlobId::from_bytes([id; 16]));
        let path = objects.join(prefix);
        async move { !path.exists() }
    };
    let gc = || async { files.collect_garbage().await.unwrap() };
    let tick = |d: std::time::Duration| clock.0.fetch_add(d.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);

    // Nothing is due yet.
    assert_eq!(gc().await.looked, 0);
    tick(policy.upload_expiry);
    let r = gc().await;
    assert_eq!((r.deleted, r.failed), (1, 0), "{r:?}");
    assert!(gone(3).await && !gone(1).await && !gone(2).await);

    // Committing a released file again takes it back; its release starts a new grace period.
    assert_eq!(upload(1, b"thirty bytes of sealed chunk..").await, 204);
    assert_eq!(release(1).await, 204);
    tick(policy.release_grace / 2);
    assert_eq!(gc().await.deleted, 0);
    assert!(!gone(1).await, "within the grace period");
    tick(policy.release_grace);
    let r = gc().await;
    assert_eq!((r.purged, r.deleted), (1, 1), "{r:?}");
    assert!(gone(1).await && !gone(2).await, "held files stay");
    assert_eq!(store.blob_holders(tenant, [1; 16]).await.unwrap(), vec![]);

    // The feed saw what happened, without names or contents.
    let evs = store
        .outbox_read(&feed, teisync_storage::OutboxState::Pending, teisync_storage::OutboxPos::ZERO, 100)
        .await
        .unwrap();
    let kinds: Vec<String> = evs
        .iter()
        .map(|e| serde_json::from_slice::<serde_json::Value>(&e.payload).unwrap()["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, ["file.added", "file.added", "file.released", "file.added", "file.released", "file.removed"]);
    let first: serde_json::Value = serde_json::from_slice(&evs[0].payload).unwrap();
    assert_eq!((first["blob"].as_str(), first["size"].as_u64()), (Some(hex(&[1; 16]).as_str()), Some(30)));

    task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story, told in order
async fn upload_policies_bound_size_and_type() {
    let dir = std::env::temp_dir().join(format!("teisync-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = SqliteStore::open(dir.join("db")).await.unwrap();
    store.migrate().await.unwrap();
    let store = Arc::new(store);
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let space = SpaceId::new_v7(1);
    let members =
        vec![Member { account: account_id(tenant, ISS, "writer"), role: ROLE_ADMIN, state: MemberState::Active }];
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "t".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members,
    };
    store.create_space(tenant, ns).await.unwrap();
    let schema = teisync_schema::Schema::from_toml(
        r#"
version = 1
[collections.post]
id = 1
[collections.post.fields]
photo = { tag = 1, type = "blob", upload = "direct", max_bytes = 10, types = ["image/*"] }
doc = { tag = 2, type = "blob", max_bytes = 100 }
"#,
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let blobs = Arc::new(FsBlobStore::new(dir.join("objects"), format!("http://{addr}"), [9; 32]));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let files = Arc::new(Files {
        store,
        auth: Arc::new(auth),
        blobs: blobs.clone(),
        clock: clock.clone(),
        limiter: Arc::new(Limiter::new(Limits::default(), clock)),
        events: Arc::new(Events::default()),
        policy: FilePolicy::default(),
        schema: Some(Arc::new(schema)),
    });
    let app = files_router(files).merge(fs_routes(blobs.clone()));
    let task = tokio::spawn(axum::serve(listener, app).into_future());
    let (batch, commit) = (format!("http://{addr}/v1/files/batch"), format!("http://{addr}/v1/files/commit"));
    let w = token("writer");
    // An upload request for one direct object of `size` bytes, with optional `field` and `media_type`.
    let up = |blob: u8, size: u64, extra: &str| {
        format!(
            r#"{{"operation":"upload","space":"{space}","blob":"{}","objects":[{{"kind":"d","size":{size}}}]{extra}}}"#,
            hex(&[blob; 16])
        )
    };
    let done = |blob: u8, size: u64, extra: &str| {
        format!(
            r#"{{"space":"{space}","blob":"{}","size":{size},"objects":[{{"kind":"d"}}]{extra}}}"#,
            hex(&[blob; 16])
        )
    };
    let photo = r#","field":"post.photo","media_type":"image/png""#;
    let kind = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).unwrap()["kind"].clone();

    // Refused before any URL: too large, another type, a bad media type.
    let (st, body) = http(&addr, "POST", &batch, Some(&w), up(1, 11, photo).as_bytes()).await;
    assert_eq!((st, kind(&body)), (413, "too_large".into()));
    let text = r#","field":"post.photo","media_type":"text/plain""#;
    assert_eq!(http(&addr, "POST", &batch, Some(&w), up(1, 5, text).as_bytes()).await.0, 415);
    let bad = r#","field":"post.photo","media_type":"image/png\r\nx: y""#;
    assert_eq!(http(&addr, "POST", &batch, Some(&w), up(1, 5, bad).as_bytes()).await.0, 400);
    // A field this schema doesn't have (retired, or an app's typo) gets the loosest policy, never a refusal for good.
    let nope = r#","field":"post.nope","media_type":"image/png""#;
    assert_eq!(http(&addr, "POST", &batch, Some(&w), up(9, 100, nope).as_bytes()).await.0, 200);
    assert_eq!(http(&addr, "POST", &batch, Some(&w), up(9, 101, nope).as_bytes()).await.0, 413);
    // No declared type (a device's upload queued before it named types): stored as bytes, never as another type.
    let untyped = r#","field":"post.photo""#;
    let (st, body) = http(&addr, "POST", &batch, Some(&w), up(8, 5, untyped).as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["objects"][0]["action"]["headers"], serde_json::json!([["content-type", "application/octet-stream"]]));

    // Within the policy: the URL holds the size and the type, and the store enforces both.
    let (st, body) = http(&addr, "POST", &batch, Some(&w), up(1, 5, photo).as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let action = &v["objects"][0]["action"];
    assert_eq!(action["method"], "PUT");
    assert_eq!(action["headers"], serde_json::json!([["content-type", "image/png"]]));
    let put = action["url"].as_str().unwrap().to_owned();
    assert_eq!(http_typed(&addr, "PUT", &put, None, "text/html", b"<b>!</b>").await.0, 415);
    assert_eq!(http_typed(&addr, "PUT", &put, None, "image/png", b"png!!!").await.0, 413);
    assert_eq!(http_typed(&addr, "PUT", &put, None, "image/png", b"png!!").await.0, 200);
    // A commit that declares more than the field takes, or another type, is refused too; the bytes stay for the
    // device's own commit (a request's word never deletes them).
    assert_eq!(http(&addr, "POST", &commit, Some(&w), done(1, 11, photo).as_bytes()).await.0, 413);
    assert_eq!(http(&addr, "POST", &commit, Some(&w), done(1, 5, text).as_bytes()).await.0, 415);
    assert_eq!(http(&addr, "POST", &commit, Some(&w), done(1, 5, photo).as_bytes()).await.0, 204);

    // Naming no field gets the loosest policy (`doc`: 100 bytes, any type), never more.
    assert_eq!(http(&addr, "POST", &batch, Some(&w), up(2, 101, "").as_bytes()).await.0, 413);
    let (st, body) = http(&addr, "POST", &batch, Some(&w), up(2, 50, "").as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let put = v["objects"][0]["action"]["url"].as_str().unwrap().to_owned();
    assert_eq!(http(&addr, "PUT", &put, None, &[7; 50]).await.0, 200);
    // A commit for the photo field finds 50 stored bytes, whatever it declares: refused. Another field takes 50
    // bytes, so they stay (another writer can't delete a device's upload by naming a stricter field).
    assert_eq!(http(&addr, "POST", &commit, Some(&w), done(2, 5, photo).as_bytes()).await.0, 413);
    let key = format!("{}/b/{}/d", hex(tenant.as_bytes()), hex(&[2; 16]));
    assert_eq!(blobs.head(&key).await.unwrap(), Some(50));
    // Bytes no field could take (a store that doesn't bind sizes, such as presigned PUTs on R2) go at once.
    let key = format!("{}/b/{}/d", hex(tenant.as_bytes()), hex(&[4; 16]));
    let path = dir.join("objects").join(&key);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, [0u8; 101]).unwrap();
    assert_eq!(http(&addr, "POST", &commit, Some(&w), done(4, 5, "").as_bytes()).await.0, 413);
    assert_eq!(blobs.head(&key).await.unwrap(), None);

    // A device that sends forms gets the same limits; the fs store has no forms and answers a signed PUT.
    let forms = r#","field":"post.photo","media_type":"image/png","forms":true"#;
    let (st, body) = http(&addr, "POST", &batch, Some(&w), up(5, 5, forms).as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["objects"][0]["action"]["method"], "PUT");

    // Sealed objects: the chunks and manifest of a file over the field's limit are refused up front.
    let sealed = format!(
        r#"{{"operation":"upload","space":"{space}","blob":"{}","field":"post.doc","objects":[{{"kind":"c","name":"{}","size":70000}}, {{"kind":"m","name":"{}","size":100}}]}}"#,
        hex(&[3; 16]),
        hex(&[1; 32]),
        hex(&[2; 32])
    );
    assert_eq!(http(&addr, "POST", &batch, Some(&w), sealed.as_bytes()).await.0, 413);
    let sealed = sealed.replace("70000", "200");
    let (st, body) = http(&addr, "POST", &batch, Some(&w), sealed.as_bytes()).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["objects"][0]["action"]["headers"], serde_json::json!([["content-type", "application/octet-stream"]]));

    task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story, told in order
async fn retention_ends_reads_and_collects_the_file() {
    let dir = std::env::temp_dir().join(format!("teisync-files-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = SqliteStore::open(dir.join("db")).await.unwrap();
    store.migrate().await.unwrap();
    let store = Arc::new(store);
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let writer = account_id(tenant, ISS, "writer");
    let (stories, chat) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    for id in [stories, chat] {
        let members = vec![Member { account: writer, role: ROLE_ADMIN, state: MemberState::Active }];
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: "t".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members,
        };
        store.create_space(tenant, ns).await.unwrap();
    }
    let spec = r#"{"kind":"pull","kinds":["file.*"]}"#;
    let feed = teisync_storage::FeedId("files".into());
    store.feed_put(&feed, spec, 1).await.unwrap();
    let events = Arc::new(Events::default());
    assert_eq!(events.set_feeds(&store.feeds().await.unwrap()), vec![]);
    let schema = teisync_schema::Schema::from_toml(
        r#"
version = 1
[collections.story]
id = 1
fields = { media = { tag = 1, type = "blob", upload = "direct", retain = "24h" } }
[collections.message]
id = 2
fields = { photo = { tag = 1, type = "blob", upload = "direct" } }
"#,
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let blobs = Arc::new(FsBlobStore::new(dir.join("objects"), format!("http://{addr}"), [9; 32]));
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let clock = Arc::new(TestClock(std::sync::atomic::AtomicU64::new(start)));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let files = Arc::new(Files {
        store: store.clone(),
        auth: Arc::new(auth),
        blobs: blobs.clone(),
        clock: dyn_clock.clone(),
        limiter: Arc::new(Limiter::new(Limits::default(), dyn_clock)),
        events,
        policy: FilePolicy::default(),
        schema: Some(Arc::new(schema)),
    });
    let app = files_router(files.clone()).merge(fs_routes(blobs.clone()));
    let task = tokio::spawn(axum::serve(listener, app).into_future());
    let w = token_for("writer", 10 * 86_400);
    let url = |p: &str| format!("http://{addr}/v1/files/{p}");
    let day = 86_400_000u64;

    // Uploads and commits a 5-byte direct file `id` to `space`, naming `field` when given.
    let upload = |id: u8, space: SpaceId, field: &'static str| {
        let (addr, w, url) = (addr.clone(), w.clone(), url);
        async move {
            let blob = hex(&[id; 16]);
            let field = if field.is_empty() { String::new() } else { format!(r#","field":"{field}""#) };
            let req = format!(
                r#"{{"operation":"upload","space":"{space}","blob":"{blob}","objects":[{{"kind":"d","size":5}}]{field}}}"#
            );
            let (st, out) = http(&addr, "POST", &url("batch"), Some(&w), req.as_bytes()).await;
            assert_eq!(st, 200, "{}", String::from_utf8_lossy(&out));
            let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
            if let Some(put) = v["objects"][0]["action"]["url"].as_str() {
                assert_eq!(http(&addr, "PUT", put, None, b"story").await.0, 200);
            }
            let commit = format!(r#"{{"space":"{space}","blob":"{blob}","size":5,"objects":[{{"kind":"d"}}]{field}}}"#);
            http(&addr, "POST", &url("commit"), Some(&w), commit.as_bytes()).await.0
        }
    };
    let download = |id: u8| {
        let (addr, w, url) = (addr.clone(), w.clone(), url);
        async move {
            let req = format!(r#"{{"operation":"download","blob":"{}","objects":[{{"kind":"d"}}]}}"#, hex(&[id; 16]));
            let (st, out) = http(&addr, "POST", &url("batch"), Some(&w), req.as_bytes()).await;
            (st, serde_json::from_slice::<serde_json::Value>(&out).unwrap_or_default())
        }
    };
    let key = |id: u8| format!("{}/b/{}/d", hex(tenant.as_bytes()), hex(&[id; 16]));

    // A story kept for a day; a chat photo kept until released; one file in both.
    assert_eq!(upload(1, stories, "story.media").await, 204);
    assert_eq!(upload(2, chat, "message.photo").await, 204);
    assert_eq!(upload(3, stories, "story.media").await, 204);
    assert_eq!(upload(3, chat, "").await, 204);
    let (st, v) = download(1).await;
    assert_eq!((st, v["expires_at_ms"].as_u64()), (200, Some(start + day)), "devices learn the expiry");
    assert!(download(2).await.1.get("expires_at_ms").is_none());
    assert!(download(3).await.1.get("expires_at_ms").is_none(), "the chat keeps it");

    // Just before the day ends, all three read; at its end the story doesn't, before any collection runs.
    clock.0.store(start + day - 1, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(download(1).await.0, 200);
    clock.0.store(start + day, std::sync::atomic::Ordering::Relaxed);
    let (st, v) = download(1).await;
    assert_eq!((st, v["kind"].as_str()), (410, Some("not_found")));
    assert_eq!(download(3).await.0, 200, "still in the chat");

    // Collection forgets the expired holds (`file.removed`) and deletes the story nobody else holds.
    let report = files.collect_garbage().await.unwrap();
    assert_eq!((report.purged, report.deleted, report.failed), (2, 1, 0), "{report:?}");
    assert_eq!(blobs.head(&key(1)).await.unwrap(), None);
    assert_eq!(blobs.head(&key(2)).await.unwrap(), Some(5));
    assert_eq!(blobs.head(&key(3)).await.unwrap(), Some(5), "held by the chat");
    assert_eq!(download(1).await.0, 404, "forgotten");
    let removed = store
        .outbox_read(&feed, teisync_storage::OutboxState::Pending, teisync_storage::OutboxPos::ZERO, 100)
        .await
        .unwrap();
    let kinds: Vec<String> = removed
        .iter()
        .map(|e| serde_json::from_slice::<serde_json::Value>(&e.payload).unwrap()["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds.iter().filter(|k| *k == "file.removed").count(), 2, "{kinds:?}");
    task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
