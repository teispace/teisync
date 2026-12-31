//! A device whose registration is slow, fails or is refused, through the real binary: it connects and registers side by
//! side and gets a private space's key by sync, so it can write there before the server has its signing key. Those
//! writes wait and sync once it is registered; its readable spaces don't wait; a refusal shows in `sync_info`. A server
//! that lost the registration gets it again.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{
    Client, Config, ErrorKind, PrivateState, RecordId, Schema, SpaceId, Store, SyncStatus, Value, WsTransport,
};
use teisync_foundation::TenantId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// What becomes of a device's `POST /v1/devices`.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Registration {
    Pass,
    After(Duration),
    /// Answered with this status, and never sent on.
    Answered(u16),
}

/// The server behind a proxy that holds up registrations as `how` says, and counts those it saw. It stays where it is
/// when the server starts again on another port.
struct Proxy {
    addr: String,
    how: Arc<Mutex<Registration>>,
    seen: Arc<Mutex<usize>>,
}

impl Proxy {
    async fn new(server: Arc<Mutex<String>>, how: Registration) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (how, seen) = (Arc::new(Mutex::new(how)), Arc::new(Mutex::new(0)));
        let (h, s) = (how.clone(), seen.clone());
        tokio::spawn(async move {
            loop {
                let (near, _) = l.accept().await.unwrap();
                let server = server.lock().unwrap().clone();
                tokio::spawn(relay(near, server, h.clone(), s.clone()));
            }
        });
        Self { addr, how, seen }
    }
}

/// One request, one connection; a sync connection passes as it is.
async fn relay(
    mut near: TcpStream,
    server: String,
    how: Arc<Mutex<Registration>>,
    seen: Arc<Mutex<usize>>,
) -> std::io::Result<()> {
    let mut req = Vec::new();
    let head = loop {
        if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        if near.read_buf(&mut req).await? == 0 {
            return Ok(());
        }
    };
    let lines = String::from_utf8_lossy(&req[..head - 4]).into_owned();
    let length = |l: &str| l.to_ascii_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse().unwrap());
    let body: usize = lines.lines().find_map(length).unwrap_or(0);
    while req.len() < head + body {
        near.read_buf(&mut req).await?;
    }
    if lines.starts_with("POST /v1/devices ") {
        *seen.lock().unwrap() += 1;
        let how = *how.lock().unwrap();
        match how {
            Registration::Pass => {}
            Registration::After(d) => tokio::time::sleep(d).await,
            Registration::Answered(status) => {
                let body = r#"{"error":"not today"}"#;
                let head = format!("HTTP/1.1 {status} No\r\nContent-Type: application/json\r\nConnection: close\r\n");
                return near.write_all(format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        }
    }
    let mut far = TcpStream::connect(server).await?;
    if lines.starts_with("GET /v1/sync ") {
        far.write_all(&req).await?;
        return tokio::io::copy_bidirectional(&mut near, &mut far).await.map(drop);
    }
    far.write_all(format!("{lines}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    far.write_all(&req[head..]).await?;
    tokio::io::copy(&mut far, &mut near).await?;
    near.shutdown().await
}

fn body(c: &Client, space: SpaceId, note: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

fn waiting(c: &Client, space: SpaceId) -> usize {
    c.read(|s| s.pending(space, 10)).unwrap().len()
}

/// Long enough for a few of the client's own pauses between tries.
async fn eventually(what: &str, c: &Client, mut f: impl FnMut() -> bool) {
    for _ in 0..2_250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}: {:?}, refused {:?}", c.sync_info().unwrap(), refusals(c));
}

/// Code and reason of each change the server refused.
fn refusals(c: &Client) -> Vec<(String, String)> {
    c.read(Store::couldnt_sync).unwrap().into_iter().map(|(_, code, why)| (code, why)).collect()
}

/// An account with a private personal space and a readable one: its first device, registered and synced, and a second one
/// whose registration goes through a proxy. The second one has the private space's key and has written two notes there
/// and one in the readable space, before the server has its signing key.
struct Pair {
    subject: String,
    server: common::Running,
    /// Where the proxies find the server.
    addr: Arc<Mutex<String>>,
    proxy: Proxy,
    first: Client,
    second: Client,
    private: SpaceId,
    notes: [RecordId; 2],
}

const PRIVATE: &str = "[personal_space]\nmode = \"private\"";

async fn pair(how: Registration) -> Pair {
    pair_on(how, &common::Options { extra: PRIVATE, ..common::Options::default() }).await
}

async fn pair_on(how: Registration, opts: &common::Options<'_>) -> Pair {
    let server = common::start_with(SCHEMA, opts).await;
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let alice = common::subject("alice");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let private = SpaceId::personal(tenant, teisync_auth::account_id(tenant, "https://auth.test", &alice));
    let made = format!(
        r#"{{"tenant":"{}","kind":"notes","mode":"readable","members":[{{"subject":"{alice}","role":1}}]}}"#,
        common::TENANT
    );
    let (status, out) = common::http(&server.addr, "POST", "/v1/admin/spaces", common::ADMIN, &made).await;
    assert_eq!(status, 201, "{out}");
    let readable = serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let open = |name: &str, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.open_private_space(private).unwrap();
        c.start();
        c
    };
    let addr = Arc::new(Mutex::new(server.addr.clone()));
    let first = open("first", &Proxy::new(addr.clone(), Registration::Pass).await.addr);
    eventually("the first device starts the space", &first, || {
        first.private_state(private).unwrap() == PrivateState::Private
    })
    .await;

    let proxy = Proxy::new(addr.clone(), how).await;
    let second = open("second", &proxy.addr);
    eventually("the second device has the key", &second, || {
        second.private_state(private).unwrap() == PrivateState::Private
    })
    .await;
    let note = |space, body: &str| second.write(space, |w| w.create("note", [("body", body.into())])).unwrap().0;
    let notes = [note(private, "one"), note(private, "two")];
    note(readable, "plain");
    eventually("a readable space doesn't wait", &second, || waiting(&second, readable) == 0).await;
    Pair { subject: alice, server, addr, proxy, first, second, private, notes }
}

impl Pair {
    /// Nothing was refused, and both notes wait.
    fn waits(&self) {
        assert_eq!(refusals(&self.second), []);
        assert_eq!(waiting(&self.second, self.private), 2);
    }

    /// Stops the server, changes its files with `f`, and starts it again. The devices keep running.
    async fn down(&mut self, f: impl FnOnce(&Path)) {
        assert!(self.server.terminate(Duration::from_secs(10)).await.is_some());
        f(&self.server.dir);
        self.server.restart(&ON_FILE).await;
        self.addr.lock().unwrap().clone_from(&self.server.addr);
    }

    /// A note the second device writes to the private space now reaches the first one.
    async fn writes_on(&self, text: &str) {
        let (note, _) = self.second.write(self.private, |w| w.create("note", [("body", text.into())])).unwrap();
        eventually("the first device reads the new note", &self.second, || {
            body(&self.first, self.private, note) == Some(Value::from(text))
        })
        .await;
        self.syncs().await;
    }

    async fn syncs(&self) {
        eventually("the first device reads both notes", &self.second, || {
            let read = self.notes.map(|n| body(&self.first, self.private, n));
            read == [Some(Value::from("one")), Some(Value::from("two"))]
        })
        .await;
        assert_eq!(refusals(&self.second), []);
        assert_eq!(waiting(&self.second, self.private), 0);
        assert_eq!(self.second.sync_info().unwrap().last_error, None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_writes_wait_for_a_slow_registration() {
    let p = pair(Registration::After(Duration::from_millis(1_500))).await;
    p.waits();
    p.syncs().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_writes_wait_while_the_registration_fails() {
    let p = pair(Registration::Answered(503)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    p.waits();
    *p.proxy.how.lock().unwrap() = Registration::Pass;
    p.syncs().await;
    assert!(*p.proxy.seen.lock().unwrap() > 1, "it tried again by itself");
}

/// The app sees why, while the rest syncs; nothing is undone, and the writes go up once the server takes the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_registration_is_shown_and_undoes_nothing() {
    let p = pair(Registration::Answered(403)).await;
    let error = || p.second.sync_info().unwrap().last_error;
    eventually("the refusal is shown", &p.second, || error().is_some()).await;
    // The server was asked about the writes too, and says they wait.
    tokio::time::sleep(Duration::from_secs(3)).await;
    p.waits();
    let e = error().unwrap();
    assert_eq!(
        (e.kind, e.message.as_str()),
        (ErrorKind::Forbidden, "the server didn't register this device: not today")
    );
    assert_eq!(p.second.sync_info().unwrap().status, SyncStatus::Live);
    // Shown again after a reconnect, which clears what a lost connection left.
    p.second.stop();
    tokio::time::sleep(Duration::from_millis(100)).await;
    p.second.start();
    eventually("it is shown again", &p.second, || {
        p.second.sync_info().unwrap().status == SyncStatus::Live && error().is_some()
    })
    .await;
    *p.proxy.how.lock().unwrap() = Registration::Pass;
    p.syncs().await;
}

/// The server on a SQLite file of the test's own, which it copies and changes while the server is down.
const ON_FILE: common::Options<'_> =
    common::Options { extra: PRIVATE, rust_log: "warn", logs: false, env: &[], pool: None, sqlite: true };

/// The server's SQLite files, copied from `from` to `to`.
fn copy_db(from: &Path, to: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let (f, t) = (format!("{}{suffix}", from.display()), format!("{}{suffix}", to.display()));
        let _ = std::fs::remove_file(&t);
        if Path::new(&f).exists() {
            std::fs::copy(&f, &t).unwrap();
        }
    }
}

/// The server is put back to a backup from before the device registered. The device never stops: it registers again
/// when it hears of the new epoch, sends what the restore lost, and syncs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_server_gets_the_registration_it_lost() {
    let mut p = pair_on(Registration::Answered(503), &ON_FILE).await;
    p.down(|dir| copy_db(&dir.join("data.db"), &dir.join("backup.db"))).await;
    *p.proxy.how.lock().unwrap() = Registration::Pass;
    p.syncs().await;
    let before = *p.proxy.seen.lock().unwrap();

    p.down(|dir| {
        copy_db(&dir.join("backup.db"), &dir.join("data.db"));
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
            .arg("new-epoch")
            .arg(dir.join("teisync.toml"))
            .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
            .env("RUST_LOG", "warn")
            .env_remove("TEISYNC_DATABASE_URL")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    })
    .await;
    p.writes_on("after the restore").await;
    assert!(*p.proxy.seen.lock().unwrap() > before);
}

/// The server lost the registration and its epoch is the same: its answer to the device's next change says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_the_server_cant_check_registers_the_device_again() {
    let mut p = pair_on(Registration::Pass, &ON_FILE).await;
    p.syncs().await;
    let device = p.second.read(|s| Ok(s.device_id())).unwrap();
    p.down(|dir| {
        let db = rusqlite::Connection::open(dir.join("data.db")).unwrap();
        let gone = db.execute("DELETE FROM devices WHERE device_id = ?1", [device.as_bytes().as_slice()]).unwrap();
        assert_eq!(gone, 1);
    })
    .await;
    p.writes_on("still here").await;
}

/// A server that takes every registration and still says it has none: the device doesn't register for each answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_never_has_the_registration_isnt_asked_over_and_over() {
    // Taken, as the device sees it; the server never hears of it.
    let p = pair(Registration::Answered(200)).await;
    // Its changes go up again after 2, 4 and 8 s.
    tokio::time::sleep(Duration::from_secs(16)).await;
    p.waits();
    assert_eq!(*p.proxy.seen.lock().unwrap(), 2, "at the start, and once more when the server said it had none");
    *p.proxy.how.lock().unwrap() = Registration::Pass;
    p.second.set_token(common::token(&p.subject));
    p.syncs().await;
}
