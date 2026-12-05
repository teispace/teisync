//! The real binary: configure, create a space through the admin API, sync two clients through it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, FileMode, FilesConfig, Schema, SpaceId, SyncStatus, UploadState, Value, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, photo = { tag = 2, type = "blob" }, clip = { tag = 3, type = "blob" } }
"#;
const SECRET: &str = "a dev-only secret of at least thirty-two bytes";
const FILES_SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ADMIN: &str = "an-admin-token-that-is-long-enough-1234";
const TENANT: &str = "0193a1b2-0000-7000-8000-000000000001";

fn token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims =
        serde_json::json!({ "iss": "https://auth.test", "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes()).unwrap()).unwrap()
}

/// A tiny HTTP/1.1 request; returns (status, body).
async fn http(addr: &str, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    (status, out.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: admin, devices, sync, backend writes, files
async fn the_binary_serves_sync_and_admin() {
    let dir = std::env::temp_dir().join(format!("teisync-smoke-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("schema.toml"), SCHEMA).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr = format!("127.0.0.1:{port}");
    std::fs::write(
        dir.join("teisync.toml"),
        format!(
            r#"
listen = "{addr}"
schema = "{schema}"
[storage]
url = "sqlite:{db}"
[admin]
token = "{ADMIN}"
[[tenants]]
id = "{TENANT}"
issuer = "https://auth.test"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET}"
[files]
store = "fs"
dir = "{files}"
public_url = "http://{addr}"
secret = "{FILES_SECRET}"
"#,
            files = dir.join("objects").display(),
            schema = dir.join("schema.toml").display(),
            db = dir.join("data.db").display()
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
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The admin API needs its token.
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"rider-1","role":1}}]}}"#
    );
    assert_eq!(http(&addr, "POST", "/v1/admin/spaces", "wrong", &space_json).await.0, 401);
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    // A device registers its signing key (certified by the account identity); it can be removed.
    let (me, device) = (teisync_crypto::keys::AccountKeys::generate().unwrap(), teisync::DeviceId::new_random());
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let hex = postcard::to_stdvec(&cert).unwrap().iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    });
    let body = format!(r#"{{"cert":"{hex}"}}"#);
    assert_eq!(http(&addr, "POST", "/v1/devices", "wrong", &body).await.0, 401);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token("rider-1"), &body).await.0, 204);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token("rider-1"), &body).await.0, 204, "idempotent");
    assert_eq!(http(&addr, "POST", "/v1/devices", &token("rider-1"), r#"{"cert":"00"}"#).await.0, 400);
    let gone = format!("/v1/devices/{device}");
    assert_eq!(http(&addr, "DELETE", &gone, &token("rider-1"), "").await.0, 204);
    assert_eq!(http(&addr, "DELETE", &gone, &token("rider-1"), "").await.0, 404);
    assert_eq!(http(&addr, "POST", "/v1/devices", &token("rider-1"), &body).await.0, 403, "removed for good");

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let files = |name: &str| FilesConfig { url: format!("http://{addr}"), dir: dir.join(name) };
    let a = Client::open(
        Config::new(schema.clone()).token(token("rider-1")).files(files("a-files")),
        WsTransport::new(&url),
    )
    .unwrap();
    let b = Client::open(Config::new(schema).token(token("rider-1")).files(files("b-files")), WsTransport::new(&url))
        .unwrap();
    a.start();
    b.start();
    for c in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let (note, _) = a.write(space, |w| w.create("note", [("body", "from the binary".into())])).unwrap();
    let mut ok = false;
    for _ in 0..250 {
        if b.read(|s| s.get(space, "note", note))
            .unwrap()
            .is_some_and(|r| r.get("body") == Value::from("from the binary"))
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "b got the note");

    // The app's backend writes through the admin API; connected devices get it live.
    let rec = "0193a1b2-0000-7000-8000-00000000abcd";
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"note","id":"{rec}","fields":{{"body":"from the backend"}}}}]}}"#
    );
    let (status, body) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{body}");
    let rec: teisync::RecordId = rec.parse().unwrap();
    let mut ok = false;
    for _ in 0..250 {
        if a.read(|s| s.get(space, "note", rec))
            .unwrap()
            .is_some_and(|r| r.get("body") == Value::from("from the backend"))
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "a got the backend's note");

    // Files: a sealed photo (two chunks) and a direct clip; the record syncs at once, the bytes follow.
    let photo: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    let clip = b"not really a video".to_vec();
    let p = a.attach(space, &photo, FileMode::Sealed, "image/jpeg", Some("ride.jpg".into())).unwrap();
    let c = a.attach(space, &clip, FileMode::Direct, "video/mp4", None).unwrap();
    let (rec, _) = a
        .write(space, |w| w.create("note", [("body", "with files".into()), ("photo", p.clone()), ("clip", c.clone())]))
        .unwrap();
    let mut done = false;
    for _ in 0..500 {
        if a.upload_state(&p).unwrap() == Some(UploadState::Done)
            && a.upload_state(&c).unwrap() == Some(UploadState::Done)
        {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(done, "uploaded: {:?} {:?}", a.upload_state(&p), a.upload_state(&c));
    let mut row = None;
    for _ in 0..250 {
        row = b.read(|s| s.get(space, "note", rec)).unwrap();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = row.expect("b got the note with files");
    assert_eq!(b.fetch(&row.get("photo")).await.unwrap(), photo, "b downloaded and opened the sealed photo");
    assert_eq!(b.fetch(&row.get("clip")).await.unwrap(), clip, "b downloaded the direct clip");
    assert_eq!(b.fetch(&row.get("clip")).await.unwrap(), clip, "and again from its cache");

    drop((a, b));
    child.kill().await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
