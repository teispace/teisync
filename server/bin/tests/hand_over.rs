//! Moving an account to a new phone (#126, design §7.4): the old phone links the new one, then hands the account
//! over and leaves it. The new phone reads every private space's history (the old phone grants it the account's
//! newest box key first), the account's keys move on without the old phone, and a space's other members read what
//! the new phone writes.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TENANT, http};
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

async fn active(c: &Client) -> Vec<DeviceId> {
    c.devices().await.unwrap().into_iter().filter(|d| d.revoked_ms.is_none()).map(|d| d.device).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: link, refusals, hand over, the keys move on
async fn the_old_phone_hands_the_account_to_the_new_one() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let url = format!("http://{addr}");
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
                .server(url.clone()),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let b = client(&bob, "bob", Arc::new(AccountKeys::generate().unwrap()));
    let old = client(&alice, "alice-old", alice_keys.clone());
    let tablet = client(&alice, "alice-tablet", alice_keys.clone());
    for c in [&b, &old, &tablet] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Bob's space, with Alice as a writer.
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
    let (first, _) = b.write(space, |w| w.create("note", [("body", "before the tablet went".into())])).unwrap();
    eventually("the old phone reads bob's note", || {
        body(&old, space, first) == Some(Value::from("before the tablet went"))
    })
    .await;
    for _ in 0..250 {
        if active(&old).await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(active(&old).await.len(), 2, "both of alice's devices registered");

    // The tablet is revoked first, so the account is on a random box key the new phone can't derive from the root
    // key: it reads history only with a grant.
    let tablet_id = device(&tablet);
    tablet.stop();
    old.revoke_device(tablet_id).await.unwrap();
    let moved = account_box(&addr, &alice).await.expect("a random box key");
    let generation = moved.generation();
    assert!(generation >= 1);
    let (second, _) = old.write(space, |w| w.create("note", [("body", "on the new box key".into())])).unwrap();
    eventually("bob reads the old phone's note", || body(&b, space, second) == Some(Value::from("on the new box key")))
        .await;

    // The new phone asks to link; the old one scans its QR code, the codes match, and it approves.
    let token = common::token(&alice);
    let req = teisync::link_request(&url, &token).await.unwrap();
    let payload = req.payload();
    let (shown, approval) = tokio::join!(req.code(), old.link_begin(&payload));
    let (shown, approval) = (shown.unwrap(), approval.unwrap());
    assert_eq!(approval.code(), shown);
    // Only an approved link hands over.
    let e = old.hand_over(&approval, Duration::ZERO).await.unwrap_err();
    assert!(e.to_string().contains("approve the link first"), "{e}");
    old.link_approve(&approval).await.unwrap();
    let linked = Arc::new(req.finish().await.unwrap());

    // The new phone hasn't signed in yet: nothing to hand over to, and the old phone stays in the account. Writes
    // are taken again once it failed.
    let e = old.hand_over(&approval, Duration::from_millis(300)).await.unwrap_err();
    assert!(e.to_string().contains("hasn't signed in"), "{e}");
    assert!(active(&old).await.contains(&device(&old)));

    // A write that hasn't reached the server holds the hand-over back: nothing syncs from a removed device.
    old.stop();
    let (third, _) = old.write(space, |w| w.create("note", [("body", "written on the way out".into())])).unwrap();
    let e = old.hand_over(&approval, Duration::from_millis(300)).await.unwrap_err();
    assert!(e.to_string().contains("flush"), "{e}");
    old.start();
    assert!(old.flush(Duration::from_secs(10)).await.unwrap().is_empty(), "the write synced");

    // The new phone signs in with the keys, and so does a device recovered with the code meanwhile: the old phone
    // can't tell which is the new phone, so it refuses rather than guess, and stays.
    let code = teisync::keys::RecoveryCode::generate().unwrap();
    old.save_recovery(&code).await.unwrap();
    let recovered = Arc::new(teisync::recover(&url, &token, &code).await.unwrap());
    let new = client(&alice, "alice-new", linked);
    let other = client(&alice, "alice-recovered", recovered);
    for c in [&new, &other] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let other_id = device(&other);
    for _ in 0..250 {
        let listed = active(&old).await;
        if listed.contains(&other_id) && listed.contains(&device(&new)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let e = old.hand_over(&approval, Duration::from_secs(10)).await.unwrap_err();
    assert!(e.to_string().contains("more than one device"), "{e}");
    assert!(active(&old).await.contains(&device(&old)));
    let (fourth, _) = old.write(space, |w| w.create("note", [("body", "after a refusal".into())])).unwrap();
    assert!(old.flush(Duration::from_secs(10)).await.unwrap().is_empty(), "writes are taken again");
    // The user revokes the device that isn't the new phone; then the old phone hands over to the one left.
    other.stop();
    old.revoke_device(other_id).await.unwrap();
    let generation = account_box(&addr, &alice).await.unwrap().generation();

    // From the start of the hand-over, writes that would sync are refused, and they stay refused once it is done.
    let old_id = device(&old);
    let (out, refused) = tokio::join!(old.hand_over(&approval, Duration::from_secs(10)), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        old.write(space, |w| w.create("note", [("body", "lost on the way out".into())])).is_err()
    });
    let out = out.unwrap();
    assert!(refused, "a write during the hand-over is refused");
    assert!(old.write(space, |w| w.create("note", [("body", "too late".into())])).is_err());
    assert_eq!(out.device, device(&new), "the device the link brought in");
    assert!(out.rekeyed, "the old phone saw the new one move the account's keys on");
    let listed = new.devices().await.unwrap();
    assert!(listed.iter().any(|d| d.device == old_id && d.revoked_ms.is_some()), "the old phone is removed");

    // The new phone reads the space's whole history, the notes sealed on the newer box key too.
    for (note, text) in [
        (first, "before the tablet went"),
        (second, "on the new box key"),
        (third, "written on the way out"),
        (fourth, "after a refusal"),
    ] {
        eventually("the new phone reads the history", || body(&new, space, note) == Some(Value::from(text))).await;
    }

    // It moved the account's keys on by itself: a newer box key, which the old phone has no grant for.
    let mut box_now = None;
    for _ in 0..500 {
        box_now = account_box(&addr, &alice).await.filter(|ab| ab.generation() > generation);
        if box_now.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let box_now = box_now.expect("the new phone moved the account to a newer box key");
    assert_eq!(box_now.hybrid_for(old_id), None, "the old phone has no grant");
    assert_eq!(box_now.hybrid_for(device(&new)), Some(true), "the new phone has a hybrid one");

    // What the new phone writes next reaches bob, on the new epoch.
    let mut after = None;
    for _ in 0..500 {
        // Writes wait while the rotation is in flight.
        if let Ok((id, _)) = new.write(space, |w| w.create("note", [("body", "from the new phone".into())])) {
            after = Some(id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let after = after.unwrap();
    eventually("bob reads the new phone's note", || body(&b, space, after) == Some(Value::from("from the new phone")))
        .await;

    // The old phone did no more key work and is wiped by the app.
    old.wipe().unwrap();
    drop((old, new, other, tablet, b));
}
