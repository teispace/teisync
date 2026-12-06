//! Invite codes: who may file, list and revoke invitations, and how a claim is taken once and reaches admins.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Incoming, Keyring, StoreKeyring};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::invite::InviteCode;
use teisync_crypto::keys::{AccountKeys, DeviceKeys};
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SpaceId, SystemClock, TenantId};
use teisync_schema::Schema;
use teisync_server_core::{CoreError, MAX_OPEN_INVITES, NewInvite, ROLE_WRITER, Server};
use teisync_storage::{MemberState, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

struct Who {
    account: AccountId,
    keys: Arc<AccountKeys>,
}

async fn register(server: &Server<SqliteStore>, tenant: TenantId) -> Who {
    let keys = AccountKeys::generate().unwrap();
    let account = AccountId::new_random();
    let device = DeviceId::new_random();
    let cert = keys.certify(device, &DeviceKeys::generate().unwrap().public(), 1);
    server.register_device(tenant, account, None, &cert.to_bytes().unwrap()).await.unwrap();
    server.register_card(tenant, account, &AccountCard::new(&keys).unwrap().to_bytes().unwrap()).await.unwrap();
    Who { account, keys: Arc::new(keys) }
}

fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>) -> ErrorKind {
    match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refusal expected: {other:?}"),
    }
}

/// Posts `events` from `who` and feeds them to `ring` at the seqs they got.
async fn post(
    server: &Server<SqliteStore>,
    tenant: TenantId,
    who: &Who,
    space: SpaceId,
    ring: &StoreKeyring,
    store: &mut Store,
    events: Vec<Vec<u8>>,
) {
    let posted = server.post_keys(tenant, who.account, space, events.clone()).await.unwrap();
    for (seq, e) in posted.seqs.iter().zip(&events) {
        ring.receive(store, space, *seq, e).unwrap();
    }
}

fn card(who: &Who) -> Vec<u8> {
    AccountCard::new(&who.keys).unwrap().to_bytes().unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: file, claim, act, repeat, revoke, fill up
async fn a_code_is_claimed_once_and_its_claim_reaches_the_admins() {
    let path = std::env::temp_dir().join(format!("teisync-invites-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let (alice, bob, carol, dave) = (
        register(&server, tenant).await,
        register(&server, tenant).await,
        register(&server, tenant).await,
        register(&server, tenant).await,
    );
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut sa = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ra = StoreKeyring::open(&mut sa, alice.keys.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    server.create_private_space(tenant, alice.account, space, "group").await.unwrap();
    post(&server, tenant, &alice, space, &ra, &mut sa, ra.create_events(space, 1).unwrap()).await;
    let add = ra.add_events(space, &AccountCard::new(&carol.keys).unwrap(), ROLE_WRITER).unwrap();
    post(&server, tenant, &alice, space, &ra, &mut sa, add).await;

    let draft = ra.new_invite(space, ROLE_WRITER, false).unwrap();
    let new = |ttl_ms| NewInvite {
        id: draft.id,
        offer: draft.offer.clone(),
        escrow: draft.escrow.clone(),
        epoch: draft.epoch,
        ttl_ms,
    };
    // Only an admin files invitations, open from a minute to a week.
    assert_eq!(refused(server.create_invite(tenant, carol.account, space, new(3_600_000)).await), ErrorKind::Forbidden);
    assert_eq!(
        refused(server.create_invite(tenant, alice.account, space, new(8 * 86_400_000)).await),
        ErrorKind::Invalid
    );
    let filed = server.create_invite(tenant, alice.account, space, new(3_600_000)).await.unwrap();
    assert_eq!(filed.created_by, alice.account);
    assert_eq!(refused(server.create_invite(tenant, alice.account, space, new(3_600_000)).await), ErrorKind::Conflict);
    assert_eq!(refused(server.invites(tenant, carol.account, space).await), ErrorKind::Forbidden);
    assert_eq!(server.invites(tenant, alice.account, space).await.unwrap().len(), 1);

    // Bob holds the code. He claims with his own card only, and a wrong id says nothing.
    let typed = InviteCode::parse(&draft.code.display()).unwrap();
    let (id, key) = (typed.id(), typed.key());
    let mac = key.mac(&id, &card(&bob));
    let claim = |who: &Who, card: Vec<u8>| server.claim_invite(tenant, who.account, id, card, mac);
    assert_eq!(refused(claim(&bob, card(&carol)).await), ErrorKind::Forbidden);
    assert_eq!(refused(server.claim_invite(tenant, bob.account, [9; 16], card(&bob), mac).await), ErrorKind::NotFound);
    let got = claim(&bob, card(&bob)).await.unwrap();
    assert_eq!(got.space, space);
    let offer = key.open_offer(&id, &got.offer).unwrap();
    assert_eq!((offer.space, offer.role, offer.history), (space, ROLE_WRITER, false));
    // The claim goes to the members (Alice acts on it; Carol isn't an admin), not to Bob.
    let posted = got.posted.unwrap();
    let to: Vec<AccountId> = posted.deliveries.iter().map(|(a, _)| *a).collect();
    assert!(to.contains(&alice.account) && to.contains(&carol.account) && !to.contains(&bob.account));
    let (_, run) = posted.deliveries.iter().find(|(a, _)| *a == alice.account).unwrap();
    let Some(Incoming::KeyEvent { seq, payload, .. }) = run.first() else { panic!("a key event") };
    ra.receive(&mut sa, space, *seq, payload).unwrap();
    assert_eq!(ra.claims().len(), 1);
    // Single use: Dave can't take it; Bob may repeat his.
    assert_eq!(refused(claim(&dave, card(&dave)).await), ErrorKind::Conflict);
    assert!(claim(&bob, card(&bob)).await.unwrap().posted.is_some(), "not invited yet: the claim goes out again");

    // Alice's device invites Bob as the code offers; a repeat now says nothing new.
    let (at, c) = ra.claims().remove(0);
    post(&server, tenant, &alice, space, &ra, &mut sa, ra.claim_events(at, &c).unwrap().unwrap()).await;
    assert_eq!(
        server.store().membership(tenant, space, bob.account).await.unwrap().unwrap().state,
        MemberState::Invited
    );
    assert!(ra.claim_events(at, &c).unwrap().is_none());
    assert!(claim(&bob, card(&bob)).await.unwrap().posted.is_none());
    assert!(server.invites(tenant, alice.account, space).await.unwrap()[0].claimed_by.is_some());

    // A revoked code stops working; a member can't claim one.
    let second = ra.new_invite(space, ROLE_WRITER, true).unwrap();
    let file = |d: &teisync_client::NewInvite| NewInvite {
        id: d.id,
        offer: d.offer.clone(),
        escrow: d.escrow.clone(),
        epoch: d.epoch,
        ttl_ms: 60_000,
    };
    server.create_invite(tenant, alice.account, space, file(&second)).await.unwrap();
    let mac2 = second.code.key().mac(&second.id, &card(&carol));
    assert_eq!(
        refused(server.claim_invite(tenant, carol.account, second.id, card(&carol), mac2).await),
        ErrorKind::Conflict
    );
    assert_eq!(refused(server.revoke_invite(tenant, carol.account, space, second.id).await), ErrorKind::Forbidden);
    assert!(server.revoke_invite(tenant, alice.account, space, second.id).await.unwrap());
    assert!(!server.revoke_invite(tenant, alice.account, space, second.id).await.unwrap());
    let mac2 = second.code.key().mac(&second.id, &card(&dave));
    assert_eq!(
        refused(server.claim_invite(tenant, dave.account, second.id, card(&dave), mac2).await),
        ErrorKind::NotFound
    );

    // A space has a few open at a time.
    for _ in 1..MAX_OPEN_INVITES {
        let d = ra.new_invite(space, ROLE_WRITER, false).unwrap();
        server.create_invite(tenant, alice.account, space, file(&d)).await.unwrap();
    }
    let d = ra.new_invite(space, ROLE_WRITER, false).unwrap();
    assert_eq!(refused(server.create_invite(tenant, alice.account, space, file(&d)).await), ErrorKind::Quota);
    let _ = std::fs::remove_file(&path);
}
