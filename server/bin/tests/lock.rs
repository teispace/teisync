//! Locking everything through the real binary (design §7.3): an account moves to a new root key. The device kept
//! takes it, the account's spaces hear of the move and start a new epoch, members see the identity change, and a
//! lost device that kept the old root key reads nothing new.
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
#[allow(clippy::too_many_lines)] // one story: share, lock everything, read on
async fn locking_everything_leaves_the_old_root_key_behind() {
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
    let live = |c: &Client| {
        let mut status = c.status();
        async move {
            tokio::time::timeout(Duration::from_secs(10), status.wait_for(|s| *s == SyncStatus::Live))
                .await
                .unwrap()
                .unwrap();
        }
    };
    let b = client(&bob, "bob", Arc::new(AccountKeys::generate().unwrap()));
    let a1 = client(&alice, "alice-1", alice_keys.clone());
    let a2 = client(&alice, "alice-2", alice_keys.clone());
    let a3 = client(&alice, "alice-3", alice_keys.clone());
    for c in [&b, &a1, &a2, &a3] {
        live(c).await;
    }

    // Bob's space; Alice is a writer on three devices.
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
    let code = teisync::keys::RecoveryCode::generate().unwrap();
    a1.save_recovery(&code).await.unwrap();

    // The third device is lost with the root key on it: the first locks everything and keeps the second.
    let (kept, lost) = (device(&a2), device(&a3));
    a3.stop();
    let new_keys = Arc::new(a1.rotate_account(&[kept]).await.unwrap());
    assert_ne!(new_keys.identity_public(), alice_keys.identity_public());
    let url = format!("http://{addr}");
    let recovered = teisync::recover(&url, &common::token(&alice), &code).await;
    assert!(recovered.is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound), "the old envelope is gone");
    drop(a1);
    let a1 = client(&alice, "alice-1", new_keys.clone());
    let listed = a1.devices().await.unwrap();
    // Only devices certified by the new identity are listed: the lost one never will be.
    assert!(!listed.iter().any(|d| d.device == lost), "the lost device is gone");

    // The kept device takes the new root key from the change.
    let taken = a2.adopt_account_change().await.unwrap().unwrap();
    assert_eq!(taken.identity_public(), new_keys.identity_public());
    drop(a2);
    let a2 = client(&alice, "alice-2", Arc::new(taken));
    live(&a1).await;
    live(&a2).await;
    assert!(a2.adopt_account_change().await.unwrap().is_none(), "nothing more to take");

    // The space hears of the move; Bob sees it as a key change of the same member.
    eventually("bob sees alice's new identity", || {
        b.identity_changes(space).unwrap().iter().map(|m| (m.old, m.new, m.signed)).collect::<Vec<_>>()
            == vec![(alice_keys.identity_public(), new_keys.identity_public(), true)]
    })
    .await;
    eventually("alice's device holds the new epoch's key", || a1.has_key(space).unwrap()).await;
    let (after, _) = a1.write(space, |w| w.create("note", [("body", "new lock code 4821".into())])).unwrap();
    eventually("bob reads alice's new note", || body(&b, space, after) == Some(Value::from("new lock code 4821")))
        .await;
    eventually("the device alice kept reads it", || body(&a2, space, after) == Some(Value::from("new lock code 4821")))
        .await;
    let (reply, _) = b.write(space, |w| w.create("note", [("body", "got it".into())])).unwrap();
    eventually("alice reads bob's reply", || body(&a1, space, reply) == Some(Value::from("got it"))).await;
    assert_eq!(body(&a1, space, before), Some(Value::from("before the phone was lost")), "history stays");
    assert!(b.members(space).unwrap().iter().any(|(m, _)| *m == new_keys.identity_public()));

    // The lost device comes back with the old root key: it opens nothing written since.
    a3.start();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(body(&a3, space, after), None);
    assert_eq!(body(&a3, space, reply), None);
    assert!(a3.adopt_account_change().await.is_err(), "nothing sealed to it");

    drop((a1, a2, a3, b));
}
