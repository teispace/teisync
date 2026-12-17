//! Starting fresh through the real binary (design §7.3): an account that lost every device and its recovery code
//! gets a new root key on its sign-in alone. Members see the change as unsigned and the space still names the old
//! identity; until an admin re-adds the new card, the account reads nothing there.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, lose everything, start fresh, be re-added
async fn starting_fresh_needs_an_admin_to_let_the_new_identity_in() {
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
    live(&b).await;
    live(&a1).await;

    // Bob's space; Alice is a writer.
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
    eventually("alice reads bob's note", || body(&a1, space, before) == Some(Value::from("before the phone was lost")))
        .await;
    let code = teisync::keys::RecoveryCode::generate().unwrap();
    a1.save_recovery(&code).await.unwrap();

    // Alice loses her only device and her code: she starts fresh on her sign-in.
    drop(a1);
    let url = format!("http://{addr}");
    let nobody = teisync::reset_account(&url, &common::token(&common::subject("nobody"))).await;
    let nobody = nobody.map(|_| ()).unwrap_err();
    assert_eq!(nobody.kind(), teisync::ErrorKind::NotFound, "no keys to reset: {nobody:?}");
    let fresh = Arc::new(teisync::reset_account(&url, &common::token(&alice)).await.unwrap());
    assert_ne!(fresh.identity_public(), alice_keys.identity_public());
    let recovered = teisync::recover(&url, &common::token(&alice), &code).await;
    assert!(recovered.is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound), "the old envelope is gone");
    let a2 = client(&alice, "alice-2", fresh.clone());
    live(&a2).await;

    // Bob hears of it as unsigned: the space still names the old identity, and the new one reads nothing.
    let mut card = None;
    eventually("bob sees alice's fresh start", || {
        let changes = b.identity_changes(space).unwrap();
        card = changes.first().and_then(|m| m.card.clone());
        changes.iter().map(|m| (m.old, m.new, m.signed)).collect::<Vec<_>>()
            == vec![(alice_keys.identity_public(), fresh.identity_public(), false)]
    })
    .await;
    assert!(b.members(space).unwrap().iter().any(|(m, _)| *m == alice_keys.identity_public()));
    assert!(!a2.has_key(space).unwrap());
    assert_eq!(body(&a2, space, before), None);

    // Bob confirms with Alice (not through the app) and lets the new identity in.
    let card = teisync::keys::AccountCard::from_bytes(&card.unwrap()).unwrap();
    assert_eq!(card.identity(), fresh.identity_public());
    b.remove_member(space, alice_keys.identity_public()).await.unwrap();
    b.add_member(space, &card, ROLE_WRITER).await.unwrap();
    let (after, _) = b.write(space, |w| w.create("note", [("body", "welcome back".into())])).unwrap();
    eventually("the new identity reads what follows", || body(&a2, space, after) == Some(Value::from("welcome back")))
        .await;
    let (reply, _) = a2.write(space, |w| w.create("note", [("body", "thanks".into())])).unwrap();
    eventually("bob reads her reply", || body(&b, space, reply) == Some(Value::from("thanks"))).await;
    // History comes back only because Bob's device hands it over (the space keeps history for new members).
    eventually("bob's add hands over the history", || {
        body(&a2, space, before) == Some(Value::from("before the phone was lost"))
    })
    .await;

    drop((a2, b));
}
