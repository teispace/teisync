//! Recovery contacts through the real binary (design §7.4): an account splits its root key among three contacts,
//! loses every device, and gets the key back on a new device from two of them, each after comparing a code on a
//! call. One contact alone gives nothing back, and a contact can turn an ask down.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::{AccountId, TenantId};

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

async fn card(c: &Client, account: AccountId) -> teisync::keys::AccountCard {
    for _ in 0..250 {
        match c.card_of(account).await {
            Ok(card) => return card,
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(e) => panic!("card: {e}"),
        }
    }
    panic!("timed out: a contact's card");
}

/// The first ask to `contact`, once it shows up.
async fn first_ask(contact: &Client) -> String {
    for _ in 0..250 {
        if let Some(a) = contact.recovery_asks().await.unwrap().into_iter().next() {
            return a.id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: an ask");
}

/// One ask, both sides: the contact begins while the owner's device waits for its code, they compare the digits
/// (on a call), the contact approves and the owner's device collects the share.
async fn ask_and_answer(recovery: &teisync::ContactRecovery, contact: &Client, identity: teisync::keys::SignPublic) {
    let id = recovery.ask(identity).await.unwrap();
    let (owner_code, approval) =
        tokio::join!(recovery.code(&id), async { contact.recovery_ask_begin(&first_ask(contact).await).await });
    let approval = approval.unwrap();
    assert_eq!(approval.code(), owner_code.unwrap(), "the owner reads the same digits on the call");
    let (approved, collected) = tokio::join!(contact.recovery_ask_approve(&approval), recovery.collect(&id));
    approved.unwrap();
    collected.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: save contacts, lose everything, ask two, read on
async fn two_of_three_contacts_give_the_account_back() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let url = format!("http://{addr}");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let client = |sub: &str, keys: Arc<AccountKeys>| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{sub}-{}.db", uuid::Uuid::new_v4())))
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
    let subs: Vec<String> = ["alice", "bob", "carol", "dave"].iter().map(|s| common::subject(s)).collect();
    let alice_keys = Arc::new(AccountKeys::generate().unwrap());
    let a1 = client(&subs[0], alice_keys.clone());
    let contacts: Vec<Client> =
        subs[1..].iter().map(|s| client(s, Arc::new(AccountKeys::generate().unwrap()))).collect();
    live(&a1).await;
    for c in &contacts {
        live(c).await;
    }

    // Alice keeps a note in her own space, and saves Bob, Carol and Dave as contacts, any two of them.
    let space = a1.create_private_space("diary").await.unwrap();
    eventually("alice holds her space's key", || a1.has_key(space).unwrap()).await;
    let (note, _) = a1.write(space, |w| w.create("note", [("body", "the safe's code is 4821".into())])).unwrap();
    let mut cards = Vec::new();
    for s in &subs[1..] {
        cards.push(card(&a1, teisync_auth::account_id(tenant, "https://auth.test", s)).await);
    }
    assert!(a1.save_recovery_contacts(&cards[..1], 1).await.is_err(), "never one contact alone");
    a1.save_recovery_contacts(&cards, 2).await.unwrap();
    let saved = a1.recovery_contacts().await.unwrap().unwrap();
    assert_eq!(saved.threshold, 2);
    assert_eq!(saved.contacts, cards.iter().map(teisync::keys::AccountCard::identity).collect::<Vec<_>>());
    // Wait until the note reached the server.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Every device is lost. A new one asks Dave first, who turns it down, then Bob and Carol.
    drop(a1);
    let recovery = teisync::contact_recovery(&url, &common::token(&subs[0])).await.unwrap();
    assert_eq!(recovery.threshold(), 2);
    let ask = recovery.ask(cards[2].identity()).await.unwrap();
    assert_eq!(first_ask(&contacts[2]).await, ask);
    contacts[2].recovery_ask_deny(&ask).await.unwrap();
    let denied = recovery.code(&ask).await;
    assert!(denied.is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound), "a denied ask ends");

    ask_and_answer(&recovery, &contacts[0], cards[0].identity()).await;
    assert_eq!(recovery.collected(), 1);
    assert!(recovery.finish().is_err(), "one share is not enough");
    ask_and_answer(&recovery, &contacts[1], cards[1].identity()).await;
    let keys = Arc::new(recovery.finish().unwrap());
    assert_eq!(keys.identity_public(), alice_keys.identity_public());

    // The new device reads what the lost one wrote.
    let a2 = client(&subs[0], keys);
    live(&a2).await;
    eventually("the new device reads the note", || {
        body(&a2, space, note) == Some(Value::from("the safe's code is 4821"))
    })
    .await;
    drop((a2, contacts));
}
