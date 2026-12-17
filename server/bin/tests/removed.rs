//! A device the app's backend removes (#150): the account's other devices notice by themselves and move its keys
//! on, so the removed device holds nothing that opens what is written next.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http};
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, DeviceId, Schema, SpaceId, SyncStatus, Value, WsTransport};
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

/// The account box the server holds for the account `sub` signs in as.
async fn account_box(addr: &str, sub: &str) -> Option<AccountBox> {
    let (status, out) = http(addr, "GET", "/v1/account/box", &common::token(sub), "").await;
    if status != 200 {
        return None;
    }
    let out: serde_json::Value = serde_json::from_str(&out).unwrap();
    let hex = out["box"].as_str().unwrap();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    Some(AccountBox::from_bytes(&bytes).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_other_devices_rekey_when_the_backend_removes_one() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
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
    let laptop = client(&alice, "alice-laptop", alice_keys.clone());
    let phone = client(&alice, "alice-phone", alice_keys.clone());
    for c in [&b, &laptop, &phone] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Bob's space, with Alice as a writer on both her devices.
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
    let (before, _) = b.write(space, |w| w.create("note", [("body", "before".into())])).unwrap();
    for c in [&laptop, &phone] {
        eventually("both of alice's devices read bob's note", || body(c, space, before) == Some(Value::from("before")))
            .await;
    }
    let mut registered = false;
    for _ in 0..250 {
        if laptop.devices().await.unwrap().iter().filter(|d| d.revoked_ms.is_none()).count() == 2 {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(registered, "both devices registered");
    assert!(account_box(&addr, &alice).await.is_none(), "no random box key yet: both derive it from the root");

    // The app's backend signs the phone out. Nobody calls anything on the laptop.
    let phone_id = device(&phone);
    let path = format!("/v1/admin/accounts/{alice}/devices/{phone_id}?issuer=https://auth.test&tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 204);
    let mut moved = None;
    for _ in 0..500 {
        moved = account_box(&addr, &alice).await;
        if moved.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let moved = moved.expect("the laptop moved the account to a random box key by itself");
    assert!(moved.generation() >= 1);
    assert_eq!(moved.hybrid_for(phone_id), None, "the removed phone has no grant");
    assert!(moved.hybrid_for(device(&laptop)).is_some(), "the laptop has one");

    // What the laptop writes next is sealed with the new epoch: Bob reads it, the phone doesn't.
    let mut after = None;
    for _ in 0..500 {
        // Writes wait while the rotation is in flight.
        if let Ok((id, _)) = laptop.write(space, |w| w.create("note", [("body", "after".into())])) {
            after = Some(id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let after = after.unwrap();
    eventually("bob reads the laptop's new note", || body(&b, space, after) == Some(Value::from("after"))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&phone, space, after), None, "the removed phone reads nothing new");
    drop((laptop, phone, b));
}
