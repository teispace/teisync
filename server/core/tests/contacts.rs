//! Recovery contacts: what the server keeps, and who may take which step of an ask.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_crypto::contacts::{ContactSet, ShareAnswer};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::keys::{AccountKeys, BoxKeys, DeviceKeys};
use teisync_crypto::link::{LinkKey, LinkSecret, commitment};
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SystemClock, TenantId};
use teisync_server_core::{AskSide, CoreError, MAX_OPEN_ASKS, Server};
use teisync_storage::SyncStore;
use teisync_storage_sqlite::SqliteStore;

struct Who {
    account: AccountId,
    keys: AccountKeys,
    card: AccountCard,
}

async fn register(server: &Server<SqliteStore>, tenant: TenantId) -> Who {
    let keys = AccountKeys::generate().unwrap();
    let account = AccountId::new_random();
    let cert = keys.certify(DeviceId::new_random(), &DeviceKeys::generate().unwrap().public(), 1);
    server.register_device(tenant, account, None, &cert.to_bytes().unwrap()).await.unwrap();
    let card = AccountCard::new(&keys).unwrap();
    server.register_card(tenant, account, &card.to_bytes().unwrap()).await.unwrap();
    Who { account, keys, card }
}

fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>) -> ErrorKind {
    match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refusal expected: {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: keep the set, then every step of an ask and its refusals
async fn contacts_hand_shares_back_only_through_the_checked_exchange() {
    let path = std::env::temp_dir().join(format!("teisync-contacts-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let (alice, bob, carol, eve) = (
        register(&server, tenant).await,
        register(&server, tenant).await,
        register(&server, tenant).await,
        register(&server, tenant).await,
    );

    // The set: signed by the account's own identity, naming registered accounts only, under its own route.
    let set = ContactSet::seal(&alice.keys, &[bob.card.clone(), carol.card.clone()], 2, 1).unwrap();
    let bytes = set.to_bytes().unwrap();
    assert_eq!(refused(server.set_recovery_contacts(tenant, eve.account, &bytes).await), ErrorKind::Forbidden);
    let stranger = AccountCard::new(&AccountKeys::generate().unwrap()).unwrap();
    let unknown = ContactSet::seal(&alice.keys, &[bob.card.clone(), stranger], 2, 1).unwrap();
    let unknown = unknown.to_bytes().unwrap();
    assert_eq!(refused(server.set_recovery_contacts(tenant, alice.account, &unknown).await), ErrorKind::Invalid);
    assert_eq!(refused(server.set_recovery_contacts(tenant, alice.account, &[1, 2, 3]).await), ErrorKind::Invalid);
    assert_eq!(refused(server.set_recovery(tenant, alice.account, "contacts", &bytes).await), ErrorKind::Invalid);
    server.set_recovery_contacts(tenant, alice.account, &bytes).await.unwrap();
    assert_eq!(server.recovery_contacts(tenant, alice.account).await.unwrap(), Some(bytes.clone()));

    // An ask goes only to a contact in the set; only the two sides see it.
    let new = LinkSecret::generate().unwrap();
    let id = new.id();
    let pq = |s: &LinkSecret| s.key().pq.map(|k| k.as_bytes().to_vec());
    let open = |s: &LinkSecret, to: &Who| {
        server.ask_open(tenant, alice.account, to.card.identity().0, s.id(), s.public().0, pq(s), s.commitment())
    };
    assert_eq!(refused(open(&new, &eve).await), ErrorKind::Invalid);
    let bad_pq =
        server.ask_open(tenant, alice.account, bob.card.identity().0, [7; 16], [7; 32], Some(vec![7; 9]), [7; 32]);
    assert_eq!(refused(bad_pq.await), ErrorKind::Invalid, "pq is an ML-KEM-768 key");
    open(&new, &bob).await.unwrap();
    assert_eq!(server.ask(tenant, bob.account, id).await.unwrap().1, AskSide::Contact);
    assert_eq!(server.ask(tenant, alice.account, id).await.unwrap().1, AskSide::Owner);
    assert_eq!(refused(server.ask(tenant, carol.account, id).await), ErrorKind::NotFound);
    assert_eq!(server.asks(tenant, bob.account).await.unwrap().len(), 1);
    assert_eq!(server.asks(tenant, carol.account).await.unwrap(), vec![]);

    // Each side takes its own steps, in order, once.
    let c_nonce = [9; 32];
    assert_eq!(refused(server.ask_challenge(tenant, alice.account, id, c_nonce).await), ErrorKind::Forbidden);
    assert_eq!(refused(server.ask_reveal(tenant, bob.account, id, new.nonce()).await), ErrorKind::Forbidden);
    server.ask_challenge(tenant, bob.account, id, c_nonce).await.unwrap();
    assert_eq!(refused(server.ask_challenge(tenant, bob.account, id, c_nonce).await), ErrorKind::Conflict);
    let share = set.open_share(&bob.keys).unwrap();
    let answer = |by: &Who| {
        ShareAnswer::new(&by.keys, &set, &share, &id, &new.key(), &new.nonce(), &c_nonce).unwrap().to_bytes().unwrap()
    };
    assert_eq!(refused(server.ask_answer(tenant, bob.account, id, &answer(&bob)).await), ErrorKind::Conflict);
    server.ask_reveal(tenant, alice.account, id, new.nonce()).await.unwrap();
    // Carol's signature isn't Bob's, and a stale transcript isn't this ask's.
    assert_eq!(refused(server.ask_answer(tenant, bob.account, id, &answer(&carol)).await), ErrorKind::Forbidden);
    let stale = ShareAnswer::new(&bob.keys, &set, &share, &id, &new.key(), &new.nonce(), &[8; 32]).unwrap();
    let stale = stale.to_bytes().unwrap();
    assert_eq!(refused(server.ask_answer(tenant, bob.account, id, &stale).await), ErrorKind::Forbidden);
    // The new device sent its ML-KEM key: a classic answer to its box key alone is for another transcript.
    let stripped = LinkKey::classic(new.public());
    let classic = ShareAnswer::new(&bob.keys, &set, &share, &id, &stripped, &new.nonce(), &c_nonce).unwrap();
    let classic = classic.to_bytes().unwrap();
    assert_eq!(refused(server.ask_answer(tenant, bob.account, id, &classic).await), ErrorKind::Forbidden);
    server.ask_answer(tenant, bob.account, id, &answer(&bob)).await.unwrap();
    assert_eq!(refused(server.ask_answer(tenant, bob.account, id, &answer(&bob)).await), ErrorKind::Conflict);
    let (got, _) = server.ask(tenant, alice.account, id).await.unwrap();
    let got = ShareAnswer::from_bytes(&got.link.answer.unwrap()).unwrap();
    assert!(got.open(&set, &new, &c_nonce).is_ok(), "the owner opens the share it was handed");
    server.ask_cancel(tenant, alice.account, id).await.unwrap();
    assert_eq!(refused(server.ask(tenant, bob.account, id).await), ErrorKind::NotFound);

    // A device made before #129 sends no ML-KEM key and gets a classic answer, as before.
    let old = BoxKeys::generate().unwrap();
    let (old_id, old_nonce) = ([5; 16], [6; 32]);
    let old_key = LinkKey::classic(old.public());
    let commit = commitment(&old_id, &old_key, &old_nonce);
    server.ask_open(tenant, alice.account, bob.card.identity().0, old_id, old.public().0, None, commit).await.unwrap();
    server.ask_challenge(tenant, bob.account, old_id, c_nonce).await.unwrap();
    server.ask_reveal(tenant, alice.account, old_id, old_nonce).await.unwrap();
    let hybrid = ShareAnswer::new(&bob.keys, &set, &share, &old_id, &new.key(), &old_nonce, &c_nonce).unwrap();
    let hybrid = hybrid.to_bytes().unwrap();
    assert_eq!(refused(server.ask_answer(tenant, bob.account, old_id, &hybrid).await), ErrorKind::Forbidden);
    let classic = ShareAnswer::new(&bob.keys, &set, &share, &old_id, &old_key, &old_nonce, &c_nonce).unwrap();
    server.ask_answer(tenant, bob.account, old_id, &classic.to_bytes().unwrap()).await.unwrap();
    server.ask_cancel(tenant, bob.account, old_id).await.unwrap();

    // A wrong reveal ends the ask.
    let other = LinkSecret::generate().unwrap();
    open(&other, &carol).await.unwrap();
    server.ask_challenge(tenant, carol.account, other.id(), [1; 32]).await.unwrap();
    assert_eq!(refused(server.ask_reveal(tenant, alice.account, other.id(), [2; 32]).await), ErrorKind::Invalid);
    assert_eq!(refused(server.ask(tenant, carol.account, other.id()).await), ErrorKind::NotFound);

    // At most eight open at once.
    for _ in 0..MAX_OPEN_ASKS {
        open(&LinkSecret::generate().unwrap(), &carol).await.unwrap();
    }
    assert_eq!(refused(open(&LinkSecret::generate().unwrap(), &carol).await), ErrorKind::Quota);

    // Forgetting the set: an ask can't be opened any more.
    assert!(server.delete_recovery_contacts(tenant, alice.account).await.unwrap());
    assert!(!server.delete_recovery_contacts(tenant, alice.account).await.unwrap());
    assert_eq!(refused(open(&LinkSecret::generate().unwrap(), &bob).await), ErrorKind::NotFound);
    let _ = std::fs::remove_file(&path);
}
