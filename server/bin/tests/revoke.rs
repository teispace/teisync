//! Revoking a device through the real binary (design §7.3): the account moves to a new box key only its
//! remaining devices get, its private spaces start a new epoch, the devices that remain read old and new notes,
//! the revoked one reads nothing new, and a device that joins later gets the new box key from a trusted device.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, DeviceId, Schema, SpaceId, SyncStatus, Value, WsTransport};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, revoke, read on, join later
async fn a_revoked_device_reads_nothing_new() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let (alice, bob) = (common::subject("alice"), common::subject("bob"));
    let alice_keys = Arc::new(AccountKeys::generate().unwrap());
    let client = |sub: &str, name: &str, keys: Arc<AccountKeys>| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(common::token(sub))
                .account(keys)
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let b = client(&bob, "bob", Arc::new(AccountKeys::generate().unwrap()));
    let a1 = client(&alice, "alice-1", alice_keys.clone());
    let a2 = client(&alice, "alice-2", alice_keys.clone());
    let a3 = client(&alice, "alice-3", alice_keys.clone());
    for c in [&b, &a1, &a2, &a3] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Bob's space; Alice is a writer (not an admin) on three devices.
    let space = b.create_private_space("trip").await.unwrap();
    eventually("bob holds the space's key", || b.has_key(space).unwrap()).await;
    let alice_account = teisync_auth::account_id(tenant, "https://auth.test", &alice);
    let mut added = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..100 {
        added = b.add_account(space, alice_account, ROLE_WRITER).await;
        if added.as_ref().is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    added.unwrap();
    let (before, _) = b.write(space, |w| w.create("note", [("body", "before the phone was lost".into())])).unwrap();
    for c in [&a1, &a2, &a3] {
        eventually("every alice device reads bob's note", || {
            body(c, space, before) == Some(Value::from("before the phone was lost"))
        })
        .await;
    }
    let mut registered = false;
    for _ in 0..250 {
        if a1.devices().await.unwrap().iter().filter(|d| d.revoked_ms.is_none()).count() == 3 {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(registered, "alice's three devices registered");

    // The third device is lost: it goes offline, and the first revokes it.
    let lost = device(&a3);
    a3.stop();
    a1.revoke_device(lost).await.unwrap();
    let listed = a1.devices().await.unwrap();
    assert!(listed.iter().any(|d| d.device == lost && d.revoked_ms.is_some()), "the server lists it as revoked");
    assert!(a1.revoke_device(device(&a1)).await.is_err(), "a device can't revoke itself");

    // Alice's next note is sealed with the new epoch: Bob and her other device read it.
    let (after, _) = a1.write(space, |w| w.create("note", [("body", "new lock code 4821".into())])).unwrap();
    eventually("bob reads alice's new note", || body(&b, space, after) == Some(Value::from("new lock code 4821")))
        .await;
    eventually("the device alice kept reads it", || body(&a2, space, after) == Some(Value::from("new lock code 4821")))
        .await;
    let (reply, _) = b.write(space, |w| w.create("note", [("body", "got it".into())])).unwrap();
    eventually("the device alice kept reads bob's reply", || body(&a2, space, reply) == Some(Value::from("got it")))
        .await;
    assert_eq!(body(&a2, space, before), Some(Value::from("before the phone was lost")), "history stays");

    // The lost device comes back online: the server refuses it, and it holds no key that opens the new notes.
    a3.start();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(body(&a3, space, after), None);
    assert_eq!(body(&a3, space, reply), None);

    // A new device of Alice's (her root key from a recovery code, say) gets the new box key from a trusted device.
    let a4 = client(&alice, "alice-4", Arc::new(AccountKeys::from_root(alice_keys.root().clone())));
    eventually("the new device reads the notes made after the revocation", || {
        body(&a4, space, after) == Some(Value::from("new lock code 4821"))
            && body(&a4, space, reply) == Some(Value::from("got it"))
    })
    .await;

    drop((a1, a2, a3, a4, b));
}

/// A revoked device stops for good and tells the app, keeping its data until the app erases it (design §8b, #182):
/// at once when it is connected, and at its next connection when it was offline; opened again it is refused again.
/// The device that revoked it syncs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_stops_keeps_its_data_and_says_so() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let alice = common::subject("alice");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let path = |name: &str| server.dir.join(format!("{name}.db"));
    let client = |name: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(path(name))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (kept, online, offline) = (client("kept"), client("online"), client("offline"));
    for c in [&kept, &online, &offline] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let space = kept.create_private_space("journal").await.unwrap();
    let (note, _) = kept.write(space, |w| w.create("note", [("body", "dear diary".into())])).unwrap();
    for c in [&online, &offline] {
        eventually("each device reads the note", || body(c, space, note) == Some(Value::from("dear diary"))).await;
    }
    let mut registered = false;
    for _ in 0..250 {
        if kept.devices().await.unwrap().iter().filter(|d| d.revoked_ms.is_none()).count() == 3 {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(registered, "the three devices registered");
    let revoked = |c: &Client| {
        let mut status = c.status();
        async move {
            tokio::time::timeout(Duration::from_secs(10), status.wait_for(|s| *s == SyncStatus::Revoked))
                .await
                .expect("the device hears it was removed")
                .unwrap();
        }
    };

    // Connected when it is revoked: it hears at once and stops, its data and keys still there.
    kept.revoke_device(device(&online)).await.unwrap();
    revoked(&online).await;
    assert_eq!(body(&online, space, note), Some(Value::from("dear diary")), "nothing is erased");
    assert!(online.has_key(space).unwrap(), "nor its keys");
    // It syncs nothing any more: a write stays on the device, and start does nothing.
    let (unsent, _) = online.write(space, |w| w.create("note", [("body", "from the lost phone".into())])).unwrap();
    online.start();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(*online.status().borrow(), SyncStatus::Revoked);
    assert_eq!(online.unsynced().unwrap().changes, 1, "the write never went up");
    assert_eq!(body(&kept, space, unsent), None);
    // The app erases it when it chooses.
    online.wipe().unwrap();
    assert_eq!(body(&online, space, note), None, "its records are gone");
    assert!(!path("online").exists(), "and its database file");

    // Offline when it is revoked: it hears at its next connection, and keeps its data.
    let lost = device(&offline);
    offline.stop();
    kept.revoke_device(lost).await.unwrap();
    offline.start();
    revoked(&offline).await;
    assert_eq!(body(&offline, space, note), Some(Value::from("dear diary")));
    // Opened again before the app erased it: refused again, still not erased.
    drop(offline);
    let offline = client("offline");
    revoked(&offline).await;
    assert_eq!(device(&offline), lost, "the same device");
    assert_eq!(body(&offline, space, note), Some(Value::from("dear diary")));
    offline.wipe().unwrap();
    assert_eq!(body(&offline, space, note), None);
    assert!(!path("offline").exists());

    // The device that revoked them keeps its data and syncs on.
    assert_eq!(body(&kept, space, note), Some(Value::from("dear diary")));
    kept.write(space, |w| w.create("note", [("body", "still here".into())])).unwrap();
    assert!(kept.flush(Duration::from_secs(10)).await.unwrap().is_empty(), "the server takes its next note");
    drop((kept, online, offline));
}
