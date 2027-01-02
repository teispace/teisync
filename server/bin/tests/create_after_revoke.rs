//! Starting private spaces once an account revoked a device (design §7.3): its box key moved then, and a new space's log
//! names the newest one. Every device of the account starts spaces: the one that revoked, one that was in no space and
//! heard nothing of it, one that joined later, and the background task for a space the app's backend made.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, DeviceId, ErrorKind, PrivateState, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_crypto::delivery::AccountBox;
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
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

fn device(c: &Client) -> DeviceId {
    c.read(|s| Ok(s.device_id())).unwrap()
}

/// A device of `sub`, connected.
async fn open(server: &common::Running, name: &str, sub: &str, keys: &Arc<AccountKeys>) -> Client {
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
            .path(server.dir.join(format!("{name}.db")))
            .token(common::token(sub))
            .account(keys.clone())
            .server(format!("http://{}", server.addr)),
        WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    c
}

/// Waits until the account of `c` has `n` devices.
async fn registered(c: &Client, n: usize) {
    for _ in 0..250 {
        if c.devices().await.unwrap().len() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the account's devices registered");
}

/// A note `by` writes in `space` reaches `to`.
async fn reads(by: &Client, to: &Client, space: SpaceId) {
    eventually("the writer holds the key", || by.has_key(space).unwrap()).await;
    let (note, _) = by.write(space, |w| w.create("note", [("body", "milk".into())])).unwrap();
    eventually("the other reads the note", || body(to, space, note) == Some(Value::from("milk"))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_device_starts_private_spaces_after_a_revoke() {
    let server = common::start(SCHEMA).await;
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let (alice, bob) = (common::subject("alice"), common::subject("bob"));
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let b = open(&server, "bob", &bob, &Arc::new(AccountKeys::generate().unwrap())).await;
    registered(&b, 1).await;
    let phone = open(&server, "phone", &alice, &keys).await;
    let laptop = open(&server, "laptop", &alice, &keys).await;
    let old = open(&server, "old", &alice, &keys).await;
    registered(&phone, 3).await;
    old.stop();
    phone.revoke_device(device(&old)).await.unwrap();

    // The laptop is in no space, and learns of the account's new box key when it needs it; the phone revoked the old one.
    let by_laptop = laptop.create_private_space("notes").await.unwrap();
    reads(&laptop, &phone, by_laptop).await;
    let by_phone = phone.create_private_space("notes").await.unwrap();
    reads(&phone, &laptop, by_phone).await;
    // Another member joins, and both write.
    let bob_account = teisync_auth::account_id(tenant, "https://auth.test", &bob);
    phone.add_account(by_phone, bob_account, ROLE_WRITER).await.unwrap();
    eventually("bob holds the key", || b.has_key(by_phone).unwrap()).await;
    reads(&b, &laptop, by_phone).await;
    reads(&laptop, &b, by_phone).await;

    // Spaces the backend made: started by the app, and by the background task of a device that opened one.
    let made = || async {
        let body = format!(
            r#"{{"tenant":"{}","kind":"notes","mode":"private","members":[{{"subject":"{alice}","role":1}}]}}"#,
            common::TENANT
        );
        let (status, out) = common::http(&server.addr, "POST", "/v1/admin/spaces", common::ADMIN, &body).await;
        assert_eq!(status, 201, "{out}");
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
    };
    let (by_app, opened) = (made().await, made().await);
    laptop.start_private_space(by_app).await.unwrap();
    reads(&laptop, &phone, by_app).await;
    drop(laptop);
    let laptop = open(&server, "laptop", &alice, &keys).await;
    laptop.open_private_space(opened).unwrap();
    eventually("the log is started", || laptop.private_state(opened).unwrap() == PrivateState::Private).await;
    reads(&laptop, &phone, opened).await;

    // A new device starts one as soon as another gave it the account's box key, and creates nothing before.
    let tablet = open(&server, "tablet", &alice, &keys).await;
    let mut by_tablet = None;
    for _ in 0..250 {
        match tablet.create_private_space("notes").await {
            Ok(space) => {
                by_tablet = Some(space);
                break;
            }
            Err(e) => assert_eq!(e.kind(), ErrorKind::Retry, "{e}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    reads(&tablet, &phone, by_tablet.unwrap()).await;
    let state = |s| phone.private_state(s).unwrap();
    assert!([by_phone, by_laptop, by_app, opened].into_iter().all(|s| state(s) == PrivateState::Private));
    drop((phone, laptop, tablet, old, b));
}

/// The devices the account box on the server has a grant for; `None` when it has none.
async fn granted(server: &common::Running, sub: &str) -> Option<Vec<DeviceId>> {
    let box_of = reqwest::Client::new().get(format!("http://{}/v1/account/box", server.addr));
    let r = box_of.bearer_auth(common::token(sub)).send().await.unwrap();
    if r.status() == 404 {
        return None;
    }
    let out: serde_json::Value = r.json().await.unwrap();
    let hex = out["box"].as_str().unwrap();
    let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    Some(AccountBox::from_bytes(&bytes).unwrap().devices().collect())
}

/// A new device of an account in no space gets the account's box key from one that is online: when that one lists the
/// account's devices, or when its connection comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_of_an_account_in_no_space_starts_one() {
    let server = common::start(SCHEMA).await;
    for reconnects in [false, true] {
        let name = if reconnects { "reconnects" } else { "lists" };
        let alice = common::subject(name);
        let keys = Arc::new(AccountKeys::generate().unwrap());
        let phone = open(&server, &format!("{name}-phone"), &alice, &keys).await;
        registered(&phone, 1).await;
        // (Of a device that is gone already: the account's box key moves all the same.)
        phone.revoke_device(DeviceId::new_random()).await.unwrap();
        let tablet = open(&server, &format!("{name}-tablet"), &alice, &keys).await;
        registered(&tablet, 2).await;
        if reconnects {
            phone.stop();
            let mut status = phone.status();
            tokio::time::timeout(Duration::from_secs(10), status.wait_for(|s| *s != SyncStatus::Live))
                .await
                .unwrap()
                .unwrap();
            phone.start();
        } else {
            registered(&phone, 2).await;
        }
        for _ in 0..120 {
            if granted(&server, &alice).await.unwrap().contains(&device(&tablet)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let space = tablet.create_private_space("notes").await.unwrap();
        reads(&tablet, &phone, space).await;
        drop((phone, tablet));
    }
}

/// A way to `addr` that stops the first key events of a space while `broken`: the server is busy (1), or takes them and
/// its answer is lost (2). `tried` counts those it stopped.
async fn way_to(addr: String, broken: Arc<AtomicU8>, tried: Arc<AtomicUsize>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let way = listener.local_addr().unwrap().to_string();
    let forward = move |req: axum::extract::Request| {
        let (addr, broken, tried) = (addr.clone(), broken.clone(), tried.clone());
        async move {
            let (head, body) = req.into_parts();
            let broken = if head.uri.path().ends_with("/keys") { broken.load(Ordering::SeqCst) } else { 0 };
            if broken != 0 {
                tried.fetch_add(1, Ordering::SeqCst);
            }
            if broken == 1 {
                return (StatusCode::SERVICE_UNAVAILABLE, axum::body::Bytes::new());
            }
            let mut r = reqwest::Client::new().request(head.method, format!("http://{addr}{}", head.uri));
            for name in ["authorization", "content-type"] {
                if let Some(value) = head.headers.get(name) {
                    r = r.header(name, value);
                }
            }
            let r = r.body(axum::body::to_bytes(body, usize::MAX).await.unwrap()).send().await.unwrap();
            let status = if broken == 2 { StatusCode::BAD_GATEWAY } else { r.status() };
            (status, r.bytes().await.unwrap())
        }
    };
    tokio::spawn(axum::serve(listener, axum::Router::new().fallback(forward)).into_future());
    way
}

/// The network fails once a new space is there: the app has the space, what it writes there waits on the device, also over
/// a restart, and goes up sealed once the space has started. The server never sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_to_a_space_that_hasnt_started_wait_and_go_up_sealed() {
    // On SQLite even in the MySQL and Postgres jobs: the test reads the database file.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let server = common::start_with(SCHEMA, &sqlite).await;
    let (alice, keys) = (common::subject("alice"), Arc::new(AccountKeys::generate().unwrap()));
    let broken = Arc::new(AtomicU8::new(0));
    let tried = Arc::new(AtomicUsize::new(0));
    let way = way_to(server.addr.clone(), broken.clone(), tried.clone()).await;
    let phone = || async {
        let c = Client::open(
            Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
                .path(server.dir.join("phone.db"))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{way}")),
            WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
        )
        .unwrap();
        c.start();
        let mut status = c.status();
        let live = status.wait_for(|s| *s == SyncStatus::Live);
        tokio::time::timeout(Duration::from_secs(10), live).await.unwrap().unwrap();
        c
    };
    let mut a = phone().await;
    registered(&a, 1).await;
    let laptop = open(&server, "laptop", &alice, &keys).await;
    let mut written = Vec::new();
    for how in [1, 2] {
        broken.store(how, Ordering::SeqCst);
        let space = a.create_private_space("notes").await.unwrap();
        let text = format!("written before the start {how}");
        let (note, _) = a.write(space, |w| w.create("note", [("body", text.as_str().into())])).unwrap();
        if how == 1 {
            for _ in 0..2 {
                // Connected, and the start was tried again since.
                let before = tried.load(Ordering::SeqCst);
                eventually("the start is tried again", || tried.load(Ordering::SeqCst) > before).await;
                assert_eq!(a.private_state(space).unwrap(), PrivateState::Waiting);
                assert_eq!(a.read(|s| s.pending(space, 10)).unwrap().len(), 1, "it waits here");
                drop(a);
                a = phone().await;
            }
        }
        broken.store(0, Ordering::SeqCst);
        eventually("the space started", || a.private_state(space).unwrap() == PrivateState::Private).await;
        eventually("the other device reads it", || body(&laptop, space, note) == Some(Value::from(text.as_str())))
            .await;
        // (The other device may have it before this one hears that the server took it.)
        eventually("the server took it", || a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
        written.push(text);
    }
    assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap().len(), 0, "accepted sealed, not refused as plain");
    let mut db = Vec::new();
    for suffix in ["", "-wal"] {
        db.extend(std::fs::read(server.dir.join(format!("data.db{suffix}"))).unwrap_or_default());
    }
    assert_ne!(db.len(), 0, "the server's database file");
    for text in &written {
        assert!(!db.windows(text.len()).any(|w| w == text.as_bytes()), "the server never sees {text:?}");
    }
    drop((a, laptop, server));
}

/// A space this device created, and one the app started, listed as readable before its key log started: what is written
/// there waits on the device, and goes up sealed once it is listed as private. The server never sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_listed_as_readable_before_it_started_sends_nothing_plain() {
    // On SQLite even in the MySQL and Postgres jobs: the test reads and changes the database file.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let (alice, keys) = (common::subject("alice"), Arc::new(AccountKeys::generate().unwrap()));
    let phone = open(&server, "phone", &alice, &keys).await;
    registered(&phone, 1).await;
    drop(phone);
    let mut made = Vec::new();
    for (kind, mode) in [("notes", "private"), ("board", "readable")] {
        let body = format!(
            r#"{{"tenant":"{}","kind":"{kind}","mode":"{mode}","members":[{{"subject":"{alice}","role":1}}]}}"#,
            common::TENANT
        );
        let (status, out) = common::http(&server.addr, "POST", "/v1/admin/spaces", common::ADMIN, &body).await;
        assert_eq!(status, 201, "{out}");
        let out: serde_json::Value = serde_json::from_str(&out).unwrap();
        made.push(out["id"].as_str().unwrap().parse::<SpaceId>().unwrap());
    }
    let (started, readable) = (made[0], made[1]);
    let created = {
        // Never connected, so that nothing but these two calls starts the spaces.
        let way = way_to(server.addr.clone(), Arc::new(AtomicU8::new(1)), Arc::default()).await;
        let phone = Client::open(
            Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
                .path(server.dir.join("phone.db"))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{way}")),
            WsTransport::new(format!("ws://{way}/v1/sync")),
        )
        .unwrap();
        phone.start_private_space(started).await.unwrap_err();
        phone.create_private_space("notes").await.unwrap()
    };
    let spaces = [created, started];
    let mut notes = Vec::new();
    for mode in [1, 0] {
        assert!(server.terminate(Duration::from_secs(10)).await.is_some());
        let db = rusqlite::Connection::open(server.dir.join("data.db")).unwrap();
        assert_eq!(db.execute("UPDATE spaces SET mode = ?1 WHERE kind = 'notes'", [mode]).unwrap(), 2);
        drop(db);
        server.restart(&sqlite).await;
        let phone = open(&server, "phone", &alice, &keys).await;
        if mode == 1 {
            for space in spaces {
                assert_eq!(phone.private_state(space).unwrap(), PrivateState::NotPrivateOnServer);
                notes.push(phone.write(space, |w| w.create("note", [("body", "a secret".into())])).unwrap().0);
            }
            // A later change to a space that is readable went up: nothing of the earlier ones did.
            phone.write(readable, |w| w.create("note", [("body", "for all".into())])).unwrap();
            eventually("the later change is up", || phone.read(|s| s.pending(readable, 10)).unwrap().is_empty()).await;
            for space in spaces {
                assert_eq!(phone.read(|s| s.pending(space, 10)).unwrap().len(), 1, "it waits here");
            }
        } else {
            let laptop = open(&server, "laptop", &alice, &keys).await;
            for (space, note) in spaces.into_iter().zip(&notes) {
                eventually("the other device reads it", || {
                    body(&laptop, space, *note) == Some(Value::from("a secret"))
                })
                .await;
            }
        }
        let mut db = Vec::new();
        for suffix in ["", "-wal"] {
            db.extend(std::fs::read(server.dir.join(format!("data.db{suffix}"))).unwrap_or_default());
        }
        assert!(!db.windows(8).any(|w| w == b"a secret"), "the server never sees it (listed as mode {mode})");
    }
    drop(server);
}
