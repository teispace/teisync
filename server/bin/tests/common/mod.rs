//! Shared by the binary's tests: start `teisync-server` with a schema, sign in, talk HTTP.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const SECRET: &str = "a dev-only secret of at least thirty-two bytes";
pub(crate) const FILES_SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const ADMIN: &str = "an-admin-token-that-is-long-enough-1234";
pub(crate) const TENANT: &str = "0193a1b2-0000-7000-8000-000000000001";

/// A subject no earlier run used: the suites share one database and tenant on MySQL and Postgres, so a test that
/// counts an account's spaces or devices names its own accounts.
pub(crate) fn subject(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

/// A sign-in token for `sub`.
pub(crate) fn token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims =
        serde_json::json!({ "iss": "https://auth.test", "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes()).unwrap()).unwrap()
}

/// A tiny HTTP/1.1 request; returns (status, body).
pub(crate) async fn http(addr: &str, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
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

/// A running server; killed and its directory removed on drop.
pub(crate) struct Running {
    pub(crate) addr: String,
    pub(crate) dir: PathBuf,
    child: tokio::process::Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the binary with `schema`, SQLite, the admin API, one tenant and the fs file store.
pub(crate) async fn start(schema: &str) -> Running {
    let dir = std::env::temp_dir().join(format!("teisync-bin-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("schema.toml"), schema).unwrap();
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
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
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
    Running { addr, dir, child }
}

/// Polls `f` for up to 5 s.
pub(crate) async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..250 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}
