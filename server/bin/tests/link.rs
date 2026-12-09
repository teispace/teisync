//! Linking a new device from a trusted one through the real binary (design §7.4): the new device asks, both show
//! the same six digits, the trusted device approves and the new device gets the account keys, then the account's
//! newer box key from the trusted device, and reads what was written after a revocation. A request turned down
//! ends; an account has at most three open; each step lands in the audit log.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http};
use teisync::keys::AccountKeys;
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
#[allow(clippy::too_many_lines)] // one story: link, deny, limit, audit
async fn a_trusted_device_links_a_new_one() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let url = format!("http://{addr}");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let alice = common::subject("alice");
    let token = common::token(&alice);
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let client = |name: &str, keys: Arc<AccountKeys>| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(token.clone())
                .account(keys)
                .server(url.clone()),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };

    // No device of the account yet: it has no keys, and there is nothing to link from.
    assert!(!teisync::account_has_keys(&url, &token).await.unwrap(), "no device registered a card yet");
    let e = teisync::link_request(&url, &token).await.unwrap_err();
    assert!(matches!(e, teisync::Error::Server { status: 404, .. }), "{e:?}");

    // Two devices; the second is lost and revoked, so the account moves to a random box key.
    let (a1, a2) = (client("a1", keys.clone()), client("a2", keys.clone()));
    for c in [&a1, &a2] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let space = a1.create_private_space("notes").await.unwrap();
    eventually("a1 holds the space's key", || a1.has_key(space).unwrap()).await;
    let mut both = false;
    for _ in 0..250 {
        if a1.devices().await.unwrap().iter().filter(|d| d.revoked_ms.is_none()).count() == 2 {
            both = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(both, "both devices registered");
    assert!(teisync::account_has_keys(&url, &token).await.unwrap(), "a new phone would offer recovery or a link");
    let lost = device(&a2);
    a2.stop();
    a1.revoke_device(lost).await.unwrap();
    let (note, _) = a1.write(space, |w| w.create("note", [("body", "after the revocation".into())])).unwrap();

    // The new device asks; the trusted one scans its QR payload. Both show the same code.
    let req = teisync::link_request(&url, &token).await.unwrap();
    let listed = a1.link_requests().await.unwrap();
    assert_eq!(listed.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(), vec![req.id().as_str()]);
    assert!(!listed[0].challenged);
    let scanned = req.payload();
    let (shown, approval) = tokio::join!(req.code(), a1.link_begin(&scanned));
    let (shown, approval) = (shown.unwrap(), approval.unwrap());
    assert_eq!(shown.len(), 6);
    assert_eq!(approval.code(), shown, "the codes match");
    assert!(a1.link_requests().await.unwrap()[0].challenged);
    // Another device can't take over a request that's being answered.
    let e = a1.link_begin(&req.id()).await.unwrap_err();
    assert!(matches!(e, teisync::Error::Server { status: 409, .. }), "{e:?}");

    a1.link_approve(&approval).await.unwrap();
    let linked = req.finish().await.unwrap();
    assert_eq!(linked.identity_public(), keys.identity_public(), "the account's own keys");
    assert_eq!(a1.link_requests().await.unwrap(), vec![], "the request ended");

    // The new device signs in with them, gets the account's newer box key from a1, and reads the new note.
    let a3 = client("a3", Arc::new(linked));
    eventually("the linked device reads the note written after the revocation", || {
        body(&a3, space, note) == Some(Value::from("after the revocation"))
    })
    .await;

    // A request turned down ends, and the new device's wait fails.
    let denied = teisync::link_request(&url, &token).await.unwrap();
    let (code, deny) = tokio::join!(denied.code(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        a1.link_deny(&denied.id()).await
    });
    deny.unwrap();
    assert!(matches!(code.unwrap_err(), teisync::Error::Server { status: 404, .. }));

    // Three open at most.
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(teisync::link_request(&url, &token).await.unwrap());
    }
    let e = teisync::link_request(&url, &token).await.unwrap_err();
    assert!(matches!(e, teisync::Error::Server { status: 403, .. }), "{e:?}");
    for r in &open {
        r.cancel().await.unwrap();
    }
    teisync::link_request(&url, &token).await.unwrap().cancel().await.unwrap();

    // The audit log has each request, the approval and the cancels, for this account, and no key.
    let account = teisync_auth::account_id(tenant, "https://auth.test", &alice).to_string();
    let (status, page) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert_eq!(status, 200, "{page}");
    let v: serde_json::Value = serde_json::from_str(&page).unwrap();
    let actions: Vec<&str> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["target"] == account.as_str())
        .filter_map(|e| e["action"].as_str())
        .collect();
    let count = |a: &str| actions.iter().filter(|x| **x == a).count();
    assert_eq!(count("device.link.request"), 6, "{actions:?}");
    assert_eq!(count("device.link.approve"), 1, "{actions:?}");
    assert_eq!(count("device.link.cancel"), 6, "{actions:?}");
    assert!(!page.contains(&req.payload()[15..]), "no key in the audit log");

    drop((a1, a2, a3));
}
