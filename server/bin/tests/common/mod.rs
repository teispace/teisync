//! Shared by the binary's tests: start `teisync-server` with a schema, sign in, talk HTTP.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};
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
    let (status, _, body) = http_full(addr, method, path, &[("Authorization", &format!("Bearer {auth}"))], body).await;
    (status, body)
}

/// A tiny HTTP/1.1 request with extra headers; returns (status, response headers, body).
pub(crate) async fn http_full(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let extra = headers.iter().fold(String::new(), |mut s, (k, v)| {
        use std::fmt::Write;
        let _ = write!(s, "{k}: {v}\r\n");
        s
    });
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let (head, rest) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    (status, head.to_owned(), rest.to_owned())
}

/// The database files of a server kept on SQLite ([`Options::sqlite`]), copied from `from` to `to` (the server is down).
pub(crate) fn copy_db(from: &Path, to: &Path) {
    // A copy of nothing would restore nothing: a server on a shared database, say.
    assert!(from.exists(), "no database at {}", from.display());
    for suffix in ["", "-wal", "-shm"] {
        let (f, t) = (format!("{}{suffix}", from.display()), format!("{}{suffix}", to.display()));
        let _ = std::fs::remove_file(&t);
        if Path::new(&f).exists() {
            std::fs::copy(&f, &t).unwrap();
        }
    }
}

/// Puts the database of the server in `dir` (kept on SQLite, and down) back as `backup` has it, and gives it a new
/// epoch, as an operator restores one (design §6.5).
pub(crate) fn restore_db(dir: &Path, backup: &Path) {
    copy_db(backup, &dir.join("data.db"));
    new_epoch(dir);
}

/// Gives the database of the server in `dir` (kept on SQLite, and down) a new epoch.
pub(crate) fn new_epoch(dir: &Path) {
    let db = dir.join("data.db");
    let before = backend_epoch(&db);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg("new-epoch")
        .arg(dir.join("teisync.toml"))
        // Its own file, not the shared database of some CI jobs.
        .env_remove("TEISYNC_DATABASE_URL")
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let after = backend_epoch(&db);
    assert_eq!(printed["backend_epoch"], hex(&after), "{printed}");
    assert_ne!(before, after, "the database has a new epoch");
}

/// The epoch of a server's SQLite database.
fn backend_epoch(db: &Path) -> Vec<u8> {
    let db = rusqlite::Connection::open(db).unwrap();
    db.query_row("SELECT value FROM meta WHERE key = 'backend_epoch'", [], |r| r.get(0)).unwrap()
}

/// A running server; killed and its directory removed on drop.
pub(crate) struct Running {
    pub(crate) addr: String,
    /// The metrics listener (`/metrics`, `/healthz`, `/readyz`).
    pub(crate) metrics: String,
    pub(crate) dir: PathBuf,
    child: tokio::process::Child,
    /// Standard error, read as it comes (a full pipe would block the server's logging), when started with `logs`.
    stderr: Option<tokio::task::JoinHandle<Vec<u8>>>,
}

impl Running {
    /// The server's process id.
    pub(crate) fn pid(&self) -> u32 {
        self.child.id().unwrap()
    }

    /// Sends SIGTERM and waits up to `within` for the process to exit; its exit status, or `None` if still up.
    #[cfg(unix)]
    pub(crate) async fn terminate(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let pid = self.child.id().unwrap().to_string();
        let sent = std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        assert!(sent.success());
        tokio::time::timeout(within, self.child.wait()).await.ok().map(Result::unwrap)
    }

    /// Kills the server (no clean shutdown, as a crash would) and starts it again on the same directory and
    /// database, with `opts`, on fresh ports.
    pub(crate) async fn restart(&mut self, opts: &Options<'_>) {
        let _ = self.child.kill().await;
        for _ in 0..5 {
            if let Some(mut fresh) = try_start(&self.dir, opts).await {
                std::mem::swap(&mut self.child, &mut fresh.child);
                self.addr.clone_from(&fresh.addr);
                self.metrics.clone_from(&fresh.metrics);
                // `fresh` now holds the killed process; the directory stays ours.
                fresh.dir = PathBuf::new();
                return;
            }
        }
        panic!("teisync-server didn't start again in 5 tries");
    }

    /// Stops the server and returns what it logged (when started with `logs`).
    pub(crate) async fn stop_and_logs(mut self) -> String {
        let _ = self.child.start_kill();
        let Some(reader) = self.stderr.take() else { return String::new() };
        let bytes = tokio::time::timeout(Duration::from_secs(10), reader).await.unwrap().unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// How to start the server.
pub(crate) struct Options<'a> {
    /// More TOML tables, appended to the configuration.
    pub(crate) extra: &'a str,
    /// `RUST_LOG`.
    pub(crate) rust_log: &'a str,
    /// Capture standard error for [`Running::stop_and_logs`].
    pub(crate) logs: bool,
    /// More environment variables for the server.
    pub(crate) env: &'a [(&'a str, &'a str)],
    /// `[storage] max_connections` (the server's default when `None`).
    pub(crate) pool: Option<usize>,
    /// Stay on the test's own SQLite file even when `TEISYNC_DATABASE_URL` names a shared database: for a test that
    /// restores the database by copying its file, or that needs a feed no other test's server drains.
    pub(crate) sqlite: bool,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self { extra: "", rust_log: "warn", logs: false, env: &[], pool: None, sqlite: false }
    }
}

fn free_addr() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    format!("127.0.0.1:{port}")
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the binary with `schema`, SQLite, the admin API, one tenant, the fs file store and a metrics listener.
pub(crate) async fn start(schema: &str) -> Running {
    start_with(schema, &Options::default()).await
}

/// [`start`] with options.
///
/// The ports come from binding port 0 and letting go, so another test can take one before the server binds it: the
/// server then exits (or, worse, the port answers for someone else's server). A start whose process is gone once its
/// ports answer is retried on fresh ports.
pub(crate) async fn start_with(schema: &str, opts: &Options<'_>) -> Running {
    let dir = std::env::temp_dir().join(format!("teisync-bin-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("schema.toml"), schema).unwrap();
    for _ in 0..5 {
        if let Some(running) = try_start(&dir, opts).await {
            return running;
        }
    }
    panic!("teisync-server didn't start in 5 tries (each up to 30 s)");
}

/// One start on fresh ports; `None` when the process exited (a port was taken) or never listened.
async fn try_start(dir: &Path, opts: &Options<'_>) -> Option<Running> {
    let addr = free_addr();
    // Two lookups can hand back the same free port, and the server refuses one address for both.
    let metrics = std::iter::repeat_with(free_addr).find(|m| *m != addr).unwrap();
    std::fs::write(
        dir.join("teisync.toml"),
        format!(
            r#"
listen = "{addr}"
schema = "{schema}"
[storage]
url = "sqlite:{db}"
{pool}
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
[metrics]
listen = "{metrics}"
{extra}
"#,
            extra = opts.extra,
            pool = opts.pool.map_or_else(String::new, |n| format!("max_connections = {n}")),
            files = dir.join("objects").display(),
            schema = dir.join("schema.toml").display(),
            db = dir.join("data.db").display()
        ),
    )
    .unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"));
    cmd.arg(dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", opts.rust_log)
        .envs(opts.env.iter().copied())
        .kill_on_drop(true);
    if opts.sqlite {
        cmd.env_remove("TEISYNC_DATABASE_URL");
    }
    if opts.logs {
        cmd.stderr(std::process::Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    // Up to 30 s: a cold start under a full parallel `cargo test` can take well over the usual few hundred ms.
    let mut up = false;
    for _ in 0..600 {
        if child.try_wait().unwrap().is_some() {
            return None;
        }
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !up {
        let _ = child.start_kill();
        return None;
    }
    for _ in 0..600 {
        if tokio::net::TcpStream::connect(&metrics).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A port that answered for another test's server while ours failed to bind it.
    tokio::time::sleep(Duration::from_millis(20)).await;
    if child.try_wait().unwrap().is_some() {
        return None;
    }
    let stderr = child.stderr.take().map(|mut err| {
        tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = err.read_to_end(&mut out).await;
            out
        })
    });
    Some(Running { addr, metrics, dir: dir.to_path_buf(), child, stderr })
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

/// Polls the async check `f` for up to 5 s.
pub(crate) async fn eventually_async<F: std::future::Future<Output = bool>>(mut f: impl FnMut() -> F) -> bool {
    for _ in 0..250 {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

/// Registers a new device for `user` and gives it the push target `target` (named `app`; its `device` is filled
/// in); returns the device.
pub(crate) async fn push_device(addr: &str, user: &str, mut target: serde_json::Value) -> teisync::DeviceId {
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let device = teisync::DeviceId::new_random();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(addr, "POST", "/v1/devices", &token(user), &cert).await.0, 204);
    target["device"] = device.to_string().into();
    let (status, body) = http(addr, "PUT", "/v1/push/targets/app", &token(user), &target.to_string()).await;
    assert_eq!(status, 204, "{body}");
    device
}
