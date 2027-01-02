//! Starting private spaces once an account revoked a device (design §7.3): its box key moved then, and a new space's log
//! names the newest one. Every device of the account starts spaces: the one that revoked, one that was in no space and
//! heard nothing of it, one that joined later, and the background task for a space the app's backend made.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, DeviceId, ErrorKind, PrivateState, Schema, SpaceId, SyncStatus, Value, WsTransport};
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

/// The server was restored to before the revoke, and has no box of the account: a new space starts all the same, for
/// both devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_space_starts_after_a_restore_lost_the_account_box() {
    // On SQLite even in the MySQL and Postgres jobs: the restore copies the database file.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let alice = common::subject("alice");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let phone = open(&server, "phone", &alice, &keys).await;
    let laptop = open(&server, "laptop", &alice, &keys).await;
    registered(&phone, 2).await;
    drop((phone, laptop));
    let backup = server.dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::copy_db(&server.dir.join("data.db"), &backup);
    server.restart(&sqlite).await;
    let phone = open(&server, "phone", &alice, &keys).await;
    // (Of a device that is gone already: the account's box key moves all the same.)
    phone.revoke_device(DeviceId::new_random()).await.unwrap();
    drop(phone);
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::restore_db(&server.dir, &backup);
    server.restart(&sqlite).await;

    let phone = open(&server, "phone", &alice, &keys).await;
    let space = phone.create_private_space("notes").await.unwrap();
    eventually("the phone holds the key", || phone.has_key(space).unwrap()).await;
    let laptop = open(&server, "laptop", &alice, &keys).await;
    reads(&phone, &laptop, space).await;
    drop((phone, laptop, server));
}
