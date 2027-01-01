//! Key delivery: who may post which key events, what the server mirrors, and who receives what.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Incoming, Keyring, Outgoing, StoreKeyring};
use teisync_crypto::delivery::{AccountCard, KeyPayload, SignedWrap};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, EpochKey};
use teisync_crypto::membership::{Action, Log};
use teisync_foundation::{AccountId, Clock, DeviceId, ErrorKind, Seq, SpaceId, SystemClock, TenantId};
use teisync_schema::Schema;
use teisync_server_core::{CoreError, KeyPosted, ROLE_ADMIN, ROLE_WRITER, Server};
use teisync_storage::{Member, MemberState, NewSpace, ParentUpdate, SpaceMode, SpaceUpdate, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

struct Who {
    account: AccountId,
    keys: Arc<AccountKeys>,
}

async fn register(server: &Server<SqliteStore>, tenant: TenantId, keys: AccountKeys) -> Who {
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

fn seqs_for(posted: &KeyPosted, account: AccountId) -> Vec<(u64, u64, bool)> {
    posted
        .deliveries
        .iter()
        .find(|(a, _)| *a == account)
        .map(|(_, m)| {
            m.iter()
                .map(|i| match i {
                    Incoming::KeyEvent { seq, prev, payload, .. } => (seq.0, prev.0, payload.is_empty()),
                    other => panic!("{other:?}"),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: create, add, conflict, remove, pull
async fn members_post_signed_key_events_and_each_gets_its_own() {
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let bob = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let carol = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store_a = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = StoreKeyring::open(&mut store_a, alice.keys.clone()).unwrap();

    // Alice creates the space; a retry is fine, someone else's id isn't.
    let space = SpaceId::new_v7(1);
    assert!(server.create_private_space(tenant, alice.account, space, "notes").await.unwrap());
    assert!(!server.create_private_space(tenant, alice.account, space, "notes").await.unwrap());
    assert_eq!(refused(server.create_private_space(tenant, bob.account, space, "notes").await), ErrorKind::Conflict);
    assert_eq!(
        refused(server.create_private_space(tenant, bob.account, SpaceId::new_v7(2), "").await),
        ErrorKind::Invalid
    );

    // Only members post, and every event must be signed by the sender itself.
    let created = ring.create_events(space, 1).unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, created.clone()).await), ErrorKind::Forbidden);
    let posted = server.post_keys(tenant, alice.account, space, created.clone()).await.unwrap();
    assert_eq!(posted.seqs, vec![Seq(1), Seq(2), Seq(3), Seq(4)]);
    assert_eq!(seqs_for(&posted, alice.account), vec![(1, 0, false), (2, 1, false), (3, 2, false), (4, 3, false)]);
    for (i, e) in created.iter().enumerate() {
        ring.receive(&mut store_a, space, Seq(i as u64 + 1), e).unwrap();
    }
    let replay = server.post_keys(tenant, alice.account, space, vec![created[0].clone()]).await;
    assert_eq!(refused(replay), ErrorKind::Conflict, "the log's index moved on");

    // Adding Bob: the server mirrors him in; his key goes to him alone.
    let add = ring.add_events(space, &AccountCard::new(&bob.keys).unwrap(), ROLE_WRITER).unwrap();
    let posted = server.post_keys(tenant, alice.account, space, add.clone()).await.unwrap();
    assert_eq!(posted.seqs, vec![Seq(5), Seq(6), Seq(7)], "the entry, the binding of his ML-KEM key, his key");
    let m = server.store().membership(tenant, space, bob.account).await.unwrap().unwrap();
    assert_eq!((m.role, m.state), (ROLE_WRITER, MemberState::Active));
    assert_eq!(posted.members, vec![m], "open connections are told");
    assert_eq!(seqs_for(&posted, bob.account), vec![(5, 4, false), (6, 5, false), (7, 6, false)]);
    assert_eq!(
        seqs_for(&posted, alice.account),
        vec![(5, 4, false), (6, 5, false), (7, 6, true)],
        "bob's key isn't hers"
    );
    for (i, e) in add.iter().enumerate() {
        ring.receive(&mut store_a, space, Seq(i as u64 + 5), e).unwrap();
    }
    // A change made on a stale copy of the log (another admin got there first) is a conflict; nothing is stored.
    let mut stale = Log::replay(space, ring.log(space).unwrap().entries()[..1].to_vec()).unwrap();
    let late = stale
        .sign(
            &alice.keys,
            Action::Add { account: carol.keys.identity_public(), boxk: carol.keys.box_public(), role: 3 },
        )
        .unwrap();
    stale.apply(late.clone()).unwrap();
    let late = KeyPayload::Member(late).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, alice.account, space, vec![late]).await), ErrorKind::Conflict);
    assert_eq!(server.store().membership(tenant, space, carol.account).await.unwrap(), None);

    // Bob, a writer, can't change members or hand out keys of his own making.
    let log = ring.log(space).unwrap();
    let sneaky =
        log.sign(&bob.keys, Action::SetRole { account: bob.keys.identity_public(), role: ROLE_ADMIN }).unwrap();
    let sneaky = KeyPayload::Member(sneaky).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![sneaky]).await), ErrorKind::Invalid);
    let forged = log.sign(&alice.keys, Action::Remove { account: alice.keys.identity_public() }).unwrap();
    let forged = KeyPayload::Member(forged).to_bytes().unwrap();
    // Relayed by a member (after a restore, design §6.5), it is checked as Alice's: the log refuses removing its
    // last admin.
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![forged]).await), ErrorKind::Invalid);
    let to_carol = SignedWrap::new(
        &bob.keys,
        &EpochKey::generate(space, 0).unwrap(),
        carol.keys.identity_public(),
        &teisync_crypto::wrap::Recipient::classic(carol.keys.box_public()),
    )
    .unwrap();
    let to_carol = KeyPayload::Epoch(to_carol).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![to_carol]).await), ErrorKind::Invalid);

    // Bob's box has an ML-KEM key in the log: even an admin's classic wrap to it is a downgrade, refused.
    assert!(log.requires_hybrid(&bob.keys.identity_public(), bob.keys.box_public()));
    let classic = SignedWrap::new(
        &alice.keys,
        &EpochKey::generate(space, 0).unwrap(),
        bob.keys.identity_public(),
        &teisync_crypto::wrap::Recipient::classic(bob.keys.box_public()),
    )
    .unwrap();
    let classic = KeyPayload::Epoch(classic).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, alice.account, space, vec![classic]).await), ErrorKind::Forbidden);
    // Nor may Bob bind an ML-KEM key his card doesn't publish.
    let other = AccountKeys::generate().unwrap();
    let swap = log
        .sign(
            &bob.keys,
            Action::BindPq {
                account: bob.keys.identity_public(),
                boxk: bob.keys.box_public(),
                pq: other.pq_public().clone(),
            },
        )
        .unwrap();
    let swap = KeyPayload::Member(swap).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![swap]).await), ErrorKind::Forbidden);

    // Removing Bob: he hears of it, but not the new key; the server stops serving him.
    let remove = ring.remove_events(space, bob.keys.identity_public()).unwrap();
    let posted = server.post_keys(tenant, alice.account, space, remove).await.unwrap();
    assert_eq!(posted.seqs, vec![Seq(8), Seq(9), Seq(10)]);
    assert_eq!(seqs_for(&posted, bob.account), vec![(8, 7, false), (9, 8, false), (10, 9, true)]);
    let m = server.store().membership(tenant, space, bob.account).await.unwrap().unwrap();
    assert_eq!(m.state, MemberState::Removed);
    assert_eq!(posted.members, vec![m], "bob's open connections leave the space");

    // Pulls: everything for the account after its cursor, closed by an empty event at the head.
    let hello = |device| Outgoing::Hello { device, schema: 0, cursors: vec![], account: None };
    let (sa, welcome) = server.hello(tenant, alice.account, &hello(DeviceId::new_random())).await.unwrap();
    assert!(welcome.contains(&Incoming::KeyPoke { space, seq: Seq(10) }));
    let pulled = server.pull_keys(&sa, space, Seq(3)).await.unwrap();
    let got: Vec<(u64, u64, bool)> = pulled
        .iter()
        .map(|m| match m {
            Incoming::KeyEvent { seq, prev, payload, .. } => (seq.0, prev.0, payload.is_empty()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        got,
        vec![(4, 3, false), (5, 4, false), (6, 5, false), (8, 6, false), (9, 8, false), (10, 9, false), (10, 10, true)]
    );
    let (sb, _) = server.hello(tenant, bob.account, &hello(DeviceId::new_random())).await.unwrap();
    assert_eq!(refused(server.pull_keys(&sb, space, Seq::ZERO).await), ErrorKind::Forbidden);
    assert_eq!(
        server.account_card(tenant, bob.account).await.unwrap(),
        Some(AccountCard::new(&bob.keys).unwrap().to_bytes().unwrap())
    );
    assert_eq!(
        refused(
            server
                .register_card(tenant, bob.account, &AccountCard::new(&carol.keys).unwrap().to_bytes().unwrap())
                .await
        ),
        ErrorKind::Forbidden,
        "a card must match the pinned identity"
    );

    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// Posts `events` from `who` and feeds them to every keyring of `rings` at the seqs they got.
async fn post_and_apply(
    server: &Server<SqliteStore>,
    tenant: TenantId,
    who: &Who,
    space: SpaceId,
    rings: &mut [(&StoreKeyring, &mut Store)],
    events: Vec<Vec<u8>>,
) -> KeyPosted {
    let posted = server.post_keys(tenant, who.account, space, events.clone()).await.unwrap();
    for (ring, store) in rings.iter_mut() {
        for (seq, e) in posted.seqs.iter().zip(&events) {
            ring.receive(store, space, *seq, e).unwrap();
        }
    }
    posted
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: leave, rotate, hand over, delete, with forgeries refused on the way
async fn the_server_takes_leaves_role_changes_and_deletes_only_as_the_log_allows() {
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let bob = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let carol = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let (mut sa, mut sb, mut sc) = (
        Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap(),
        Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap(),
        Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap(),
    );
    let ra = StoreKeyring::open(&mut sa, alice.keys.clone()).unwrap();
    let rb = StoreKeyring::open(&mut sb, bob.keys.clone()).unwrap();
    let rc = StoreKeyring::open(&mut sc, carol.keys.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    server.create_private_space(tenant, alice.account, space, "group").await.unwrap();
    let mut all = vec![(&ra, &mut sa), (&rb, &mut sb), (&rc, &mut sc)];
    post_and_apply(&server, tenant, &alice, space, &mut all, ra.create_events(space, 1).unwrap()).await;
    for who in [&bob, &carol] {
        let add = ra.add_events(space, &AccountCard::new(&who.keys).unwrap(), ROLE_WRITER).unwrap();
        post_and_apply(&server, tenant, &alice, space, &mut all, add).await;
    }
    assert_eq!(rc.current(space).unwrap().epoch, 0);

    // The server can't write a leave for Bob: one signed by anyone else is checked as its signer's (a relay, design
    // §6.5), here Alice's, the last admin's, which the log refuses.
    let log = ra.log(space).unwrap();
    let forged = KeyPayload::Member(log.sign(&alice.keys, Action::Leave).unwrap()).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![forged]).await), ErrorKind::Invalid);
    // A delete never goes through the key log.
    let del = KeyPayload::Member(log.sign(&alice.keys, Action::Delete).unwrap()).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, alice.account, space, vec![del]).await), ErrorKind::Invalid);

    // Bob leaves: the server mirrors him out and tells his connections, then stops serving him.
    let posted = post_and_apply(&server, tenant, &bob, space, &mut all, rb.leave_events(space).unwrap()).await;
    let m = server.store().membership(tenant, space, bob.account).await.unwrap().unwrap();
    assert_eq!(m.state, MemberState::Left);
    assert_eq!(posted.members, vec![m]);
    assert!(!seqs_for(&posted, bob.account).is_empty(), "bob hears of his own leave");
    // He can't start the next epoch on his way out.
    let mut bobs = ra.log(space).unwrap();
    let late = bobs.sign(&bob.keys, Action::Rotate { epoch: 1 }).unwrap();
    assert!(bobs.apply(late.clone()).is_err());
    let late = KeyPayload::Member(late).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, bob.account, space, vec![late]).await), ErrorKind::Forbidden);

    // Carol, a writer, starts it; Bob gets nothing of it.
    let rotate = rc.rotate_events(space).unwrap().unwrap();
    let posted = post_and_apply(&server, tenant, &carol, space, &mut all, rotate).await;
    assert!(seqs_for(&posted, bob.account).is_empty(), "nothing goes to bob any more");
    assert_eq!(ra.current(space).unwrap().epoch, 1);
    assert!(rb.epoch(space, 1).is_none());
    // Alice's copy of the same rotation is a conflict now.
    let entries = ra.log(space).unwrap().entries().to_vec();
    let mut stale = Log::replay(space, entries[..entries.len() - 1].to_vec()).unwrap();
    let dup = stale.sign(&alice.keys, Action::Rotate { epoch: 1 }).unwrap();
    stale.apply(dup.clone()).unwrap();
    let dup = KeyPayload::Member(dup).to_bytes().unwrap();
    assert_eq!(refused(server.post_keys(tenant, alice.account, space, vec![dup]).await), ErrorKind::Conflict);

    // Alice hands the admin role to Carol; the server mirrors it.
    let hand = ra.set_role_events(space, carol.keys.identity_public(), ROLE_ADMIN, &[1, 2]).unwrap();
    post_and_apply(&server, tenant, &alice, space, &mut all, hand).await;
    let m = server.store().membership(tenant, space, carol.account).await.unwrap().unwrap();
    assert_eq!((m.role, m.state), (ROLE_ADMIN, MemberState::Active));

    // Deleting: only an admin's own signed entry.
    let not_member = KeyPayload::Member(ra.log(space).unwrap().sign(&bob.keys, Action::Delete).unwrap());
    let not_member = not_member.to_bytes().unwrap();
    assert_eq!(
        refused(server.delete_private_space(tenant, bob.account, space, not_member).await),
        ErrorKind::Forbidden,
        "bob isn't a member any more"
    );
    let by_alice = ra.delete_event(space).unwrap();
    assert_eq!(
        refused(server.delete_private_space(tenant, carol.account, space, by_alice).await),
        ErrorKind::Forbidden,
        "signed by another account"
    );
    let entry = rc.delete_event(space).unwrap();
    let erased = server.delete_private_space(tenant, carol.account, space, entry.clone()).await.unwrap();
    assert!(erased.members.iter().all(|m| m.state == MemberState::Removed));
    assert!(erased.deliveries.iter().any(|(a, _)| *a == alice.account), "members see the signed delete");
    assert_eq!(server.store().space(tenant, space).await.unwrap(), None, "erased");
    assert_eq!(server.store().membership_log(tenant, space).await.unwrap(), Vec::<Vec<u8>>::new());
    assert!(server.delete_private_space(tenant, carol.account, space, entry).await.is_err(), "gone");

    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: lock everything, then the space hears of it
async fn an_account_moves_to_a_new_identity_only_from_the_pinned_one() {
    use teisync_crypto::identity::IdentityChange;
    use teisync_crypto::wrap::Recipient;
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store_a = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let ring_a = StoreKeyring::open(&mut store_a, alice.keys.clone()).unwrap();

    // Bob's two devices (the one he keeps, and a lost one), and a recovery envelope.
    let bob_keys = Arc::new(AccountKeys::generate().unwrap());
    let bob = AccountId::new_random();
    let mut store_b = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let ring_b = StoreKeyring::open(&mut store_b, bob_keys.clone()).unwrap();
    let (phone, lost) = (store_b.device_id(), DeviceId::new_random());
    for (d, c) in
        [(phone, ring_b.cert(1)), (lost, bob_keys.certify(lost, &DeviceKeys::generate().unwrap().public(), 1))]
    {
        assert_eq!(c.account, bob_keys.identity_public());
        server.register_device(tenant, bob, Some(d), &c.to_bytes().unwrap()).await.unwrap();
    }
    server.register_card(tenant, bob, &ring_b.card().unwrap().to_bytes().unwrap()).await.unwrap();
    let code = teisync_crypto::recovery::RecoveryCode::generate().unwrap();
    let env = teisync_crypto::recovery::Envelope::seal(&bob_keys, &code).unwrap().to_bytes().unwrap();
    server.set_recovery(tenant, bob, "code", &env).await.unwrap();

    let space = SpaceId::new_v7(1);
    server.create_private_space(tenant, alice.account, space, "notes").await.unwrap();
    let w_bob = Who { account: bob, keys: bob_keys.clone() };
    post_and_apply(
        &server,
        tenant,
        &alice,
        space,
        &mut [(&ring_a, &mut store_a)],
        ring_a.create_events(space, 1).unwrap(),
    )
    .await;
    let add = ring_a.add_events(space, &ring_b.card().unwrap(), ROLE_WRITER).unwrap();
    post_and_apply(&server, tenant, &alice, space, &mut [(&ring_a, &mut store_a)], add).await;
    let page = server
        .store()
        .key_events_after(tenant, space, bob, Seq::ZERO, teisync_storage::Limit::page(1000))
        .await
        .unwrap();
    for e in page.events {
        ring_b.receive(&mut store_b, space, e.seq, &e.payload).unwrap();
    }
    assert_eq!(ring_b.current(space).unwrap().epoch, 0);

    // A change that doesn't start at the pinned identity, or a card of another identity, is refused.
    let new = AccountKeys::generate().unwrap();
    let stranger = AccountKeys::generate().unwrap();
    let card = AccountCard::new(&new).unwrap().to_bytes().unwrap();
    let foreign = IdentityChange::new(&stranger, &new, &[], 1).unwrap().to_bytes().unwrap();
    assert_eq!(refused(server.change_identity(tenant, bob, phone, &foreign, &card).await), ErrorKind::Forbidden);
    let change = IdentityChange::new(&bob_keys, &new, &[], 1).unwrap();
    let wrong_card = AccountCard::new(&stranger).unwrap().to_bytes().unwrap();
    let bytes = change.to_bytes().unwrap();
    assert_eq!(refused(server.change_identity(tenant, bob, phone, &bytes, &wrong_card).await), ErrorKind::Invalid);
    assert_eq!(server.identity_change(tenant, bob).await.unwrap(), None);

    // The real one: the lost device goes, the envelope goes, the card is the new identity's.
    assert_eq!(server.change_identity(tenant, bob, phone, &bytes, &card).await.unwrap(), vec![lost]);
    assert_eq!(server.identity_change(tenant, bob).await.unwrap(), Some(bytes.clone()));
    assert_eq!(server.recovery(tenant, bob, "code").await.unwrap(), None);
    assert_eq!(server.account_card(tenant, bob).await.unwrap(), Some(card.clone()));
    assert_eq!(refused(server.change_identity(tenant, bob, phone, &bytes, &card).await), ErrorKind::Forbidden, "once");
    let p = DeviceKeys::generate().unwrap().public();
    let keep = IdentityChange::new(&bob_keys, &new, &[(lost, Recipient { boxk: p.boxk, pq: p.pq })], 2).unwrap();
    assert_eq!(
        refused(server.change_identity(tenant, bob, phone, &keep.to_bytes().unwrap(), &card).await),
        ErrorKind::Forbidden,
        "a replay from the old identity"
    );

    // The space hears of it: the keyring moves, and its Repin goes through only along the change the server took.
    ring_b.adopt_identity(&mut store_b, &new, change.link()).unwrap();
    let new = Arc::new(new);
    let ring_b = StoreKeyring::open(&mut store_b, new.clone()).unwrap();
    let rekey = ring_b.rekey_events(space).unwrap().unwrap();
    // A chain the server never took (a second key the old root made) is refused.
    let other = AccountKeys::generate().unwrap();
    let mut log_b = ring_b.log(space).unwrap();
    let forged = log_b
        .sign(
            &other,
            Action::Repin {
                chain: vec![teisync_crypto::identity::IdentityLink::new(&bob_keys, &other, 3).unwrap()],
                boxk: other.box_public(),
            },
        )
        .unwrap();
    log_b.apply(forged.clone()).unwrap();
    let forged = KeyPayload::Member(forged).to_bytes().unwrap();
    // Signed by an identity no account has: not Bob's, and no relay either.
    assert_eq!(refused(server.post_keys(tenant, bob, space, vec![forged]).await), ErrorKind::Invalid);
    let posted =
        post_and_apply(&server, tenant, &w_bob, space, &mut [(&ring_a, &mut store_a), (&ring_b, &mut store_b)], rekey)
            .await;
    assert_eq!(posted.members, vec![], "the same account: no membership change to mirror");
    let moved: Vec<_> = ring_a.identity_changes(space).into_iter().map(|m| (m.old, m.new, m.signed)).collect();
    assert_eq!(moved, vec![(bob_keys.identity_public(), new.identity_public(), true)]);
    assert_eq!(ring_a.current(space).unwrap().epoch, 1);
    assert_eq!(ring_b.current(space).unwrap().secret(), ring_a.current(space).unwrap().secret());
    let m = server.store().membership(tenant, space, bob).await.unwrap().unwrap();
    assert_eq!((m.role, m.state), (ROLE_WRITER, MemberState::Active));
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: start fresh, the notice, an admin re-adds the account
async fn an_account_starts_fresh_on_its_sign_in_and_members_only_hear_of_it() {
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let bob = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store_a = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let ring_a = StoreKeyring::open(&mut store_a, alice.keys.clone()).unwrap();
    let code = teisync_crypto::recovery::RecoveryCode::generate().unwrap();
    let env = teisync_crypto::recovery::Envelope::seal(&bob.keys, &code).unwrap().to_bytes().unwrap();
    server.set_recovery(tenant, bob.account, "code", &env).await.unwrap();

    let space = SpaceId::new_v7(1);
    server.create_private_space(tenant, alice.account, space, "notes").await.unwrap();
    let mut rings = [(&ring_a, &mut store_a)];
    post_and_apply(&server, tenant, &alice, space, &mut rings, ring_a.create_events(space, 1).unwrap()).await;
    let bob_card = AccountCard::new(&bob.keys).unwrap();
    let add = ring_a.add_events(space, &bob_card, ROLE_WRITER).unwrap();
    post_and_apply(&server, tenant, &alice, space, &mut rings, add).await;

    // Refused: an account with no keys, a card that doesn't verify, the current identity again.
    let fresh = AccountKeys::generate().unwrap();
    let card = AccountCard::new(&fresh).unwrap().to_bytes().unwrap();
    let nobody = AccountId::new_random();
    assert_eq!(refused(server.reset_identity(tenant, nobody, &card).await), ErrorKind::NotFound);
    assert_eq!(refused(server.reset_identity(tenant, bob.account, &card[1..]).await), ErrorKind::Invalid);
    let same = bob_card.to_bytes().unwrap();
    assert_eq!(refused(server.reset_identity(tenant, bob.account, &same).await), ErrorKind::Conflict);

    // Bob starts fresh: devices and recovery gone, the new card served, a notice in the space for Alice.
    let reset = server.reset_identity(tenant, bob.account, &card).await.unwrap();
    assert_eq!(reset.revoked.len(), 1, "his one device");
    assert_eq!(server.recovery(tenant, bob.account, "code").await.unwrap(), None);
    assert_eq!(server.account_card(tenant, bob.account).await.unwrap(), Some(card.clone()));
    assert_eq!(server.identity_change(tenant, bob.account).await.unwrap(), None, "no grant for any device");
    assert_eq!(reset.posted.len(), 1);
    let posted = &reset.posted[0];
    assert!(posted.deliveries.iter().any(|(a, _)| *a == alice.account));
    let page = server
        .store()
        .key_events_after(tenant, space, alice.account, Seq::ZERO, teisync_storage::Limit::page(1000))
        .await
        .unwrap();
    let notice = page.events.last().unwrap();
    assert!(ring_a.receive(&mut store_a, space, notice.seq, &notice.payload).unwrap());
    assert!(!ring_a.receive(&mut store_a, space, Seq(notice.seq.0 + 1), &notice.payload).unwrap(), "once");
    let moved: Vec<_> = ring_a.identity_changes(space).into_iter().map(|m| (m.old, m.new, m.signed, m.card)).collect();
    assert_eq!(moved, vec![(bob.keys.identity_public(), fresh.identity_public(), false, Some(card.clone()))]);
    assert!(ring_a.log(space).unwrap().member(&bob.keys.identity_public()).is_some(), "the log is unchanged");

    // Alice confirms with Bob and re-adds him: the old identity still finds his account, so her removal mirrors.
    let w_alice = Who { account: alice.account, keys: alice.keys.clone() };
    let mut rings = [(&ring_a, &mut store_a)];
    let remove = ring_a.remove_events(space, bob.keys.identity_public()).unwrap();
    post_and_apply(&server, tenant, &w_alice, space, &mut rings, remove).await;
    let add = ring_a.add_events(space, &AccountCard::from_bytes(&card).unwrap(), ROLE_WRITER).unwrap();
    post_and_apply(&server, tenant, &w_alice, space, &mut rings, add).await;
    let log = ring_a.log(space).unwrap();
    assert!(log.member(&bob.keys.identity_public()).is_none());
    assert_eq!(log.member(&fresh.identity_public()).unwrap().role, ROLE_WRITER);
    let m = server.store().membership(tenant, space, bob.account).await.unwrap().unwrap();
    assert_eq!((m.role, m.state), (ROLE_WRITER, MemberState::Active));
}

/// A private space goes under a parent, and follows it, only on entries the parent's own log backs, and only with the
/// key the parent's members need.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: attach, join, follow, detach
async fn a_private_space_follows_its_parent() {
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let (mut who, mut stores, mut rings) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..3 {
        let w = register(&server, tenant, AccountKeys::generate().unwrap()).await;
        let mut s = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
        rings.push(StoreKeyring::open(&mut s, w.keys.clone()).unwrap());
        stores.push(s);
        who.push(w);
    }
    let [family, bike, other] = [1, 2, 3].map(SpaceId::new_v7);
    let mut seqs = std::collections::HashMap::new();
    // Posts as `i` and, when the server takes it, has every ring of `to` read it.
    macro_rules! post {
        ($i:expr, $space:expr, $events:expr, $to:expr) => {{
            let events: Vec<Vec<u8>> = $events;
            let posted = server.post_keys(tenant, who[$i].account, $space, events.clone()).await.unwrap();
            let at = seqs.entry($space).or_insert(0);
            for e in &events {
                *at += 1;
                for r in $to {
                    rings[r].receive(&mut stores[r], $space, Seq(*at), e).unwrap();
                }
            }
            posted
        }};
    }
    for (owner, space) in [(0, family), (0, bike), (1, other)] {
        server.create_private_space(tenant, who[owner].account, space, "notes").await.unwrap();
        post!(owner, space, rings[owner].create_events(space, 1).unwrap(), [0, 1, 2]);
    }
    let add = |ring: &StoreKeyring, w: &Who, role| ring.add_events(family, &AccountCard::new(&w.keys).unwrap(), role);
    post!(0, family, add(&rings[0], &who[1], 3).unwrap(), [0, 1, 2]);

    // Ben reads the family and may not write there, so he can't put his space under it.
    let attach = rings[1].attach_events(other, family).unwrap();
    assert_eq!(refused(server.post_keys(tenant, who[1].account, other, attach).await), ErrorKind::Forbidden);
    let attach = rings[0].attach_events(bike, family).unwrap();
    let alone = vec![attach[0].clone()];
    assert_eq!(refused(server.post_keys(tenant, who[0].account, bike, alone).await), ErrorKind::Invalid, "no key");
    let posted = post!(0, bike, attach, [0, 1]);
    assert_eq!(posted.moved, Some(None));
    assert_eq!(server.store().space(tenant, bike).await.unwrap().unwrap().parent, Some(family));
    assert_eq!(
        server.store().membership(tenant, bike, who[1].account).await.unwrap().map(|m| (m.role, m.state)),
        Some((3, MemberState::Active))
    );
    assert!(seqs_for(&posted, who[1].account).len() > 1, "ben's devices hear of it at once");
    assert_eq!(seqs_for(&posted, who[2].account), []);
    let left =
        server.delete_private_space(tenant, who[0].account, family, rings[0].delete_event(family).unwrap()).await;
    assert_eq!(refused(left), ErrorKind::Conflict, "a family with bikes stays");

    // The family starts an epoch: an entry from before it is stale, one by a stranger is refused, Ben's is taken.
    post!(0, family, add(&rings[0], &who[2], 2).unwrap(), [0, 1, 2]);
    let gone = who[2].keys.identity_public();
    post!(0, family, rings[0].remove_events(family, gone).unwrap(), [0, 1]);
    let log = rings[1].log(bike).unwrap();
    for (i, parent_epoch, want) in [(1, 0, ErrorKind::Conflict), (2, 1, ErrorKind::Forbidden)] {
        let entry = log.sign(&who[i].keys, Action::Follow { epoch: 1, parent_epoch }).unwrap();
        let entry = vec![KeyPayload::Member(entry).to_bytes().unwrap()];
        assert_eq!(refused(server.post_keys(tenant, who[i].account, bike, entry).await), want);
    }
    let follow = rings[1].rotate_events(bike).unwrap().unwrap();
    assert_eq!(
        refused(server.post_keys(tenant, who[1].account, bike, vec![follow[0].clone()]).await),
        ErrorKind::Invalid
    );
    post!(1, bike, follow, [0, 1]);
    assert_eq!(rings[0].current(bike).unwrap().secret(), rings[1].current(bike).unwrap().secret());

    // Out of the family: Ben hears why, and is out.
    let posted = post!(0, bike, rings[0].detach_events(bike).unwrap(), [0, 1]);
    assert_eq!(posted.moved, Some(Some(family)));
    assert_ne!(seqs_for(&posted, who[1].account), []);
    assert!(server.store().membership(tenant, bike, who[1].account).await.unwrap().is_none());
    assert!(rings[1].current(bike).is_none() && rings[0].current(bike).is_some());
}

/// After a restore the server lacks entries a member's device verified: any active member posts them back, whoever
/// signed them, and the wraps addressed to it. Each is checked as the first time (signature, chain, rights, the next
/// index only); a wrap to someone else, or a relay by a non-member, is refused.
#[tokio::test]
async fn members_relay_entries_others_signed_and_their_own_wraps() {
    let path = std::env::temp_dir().join(format!("teisync-relay-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let tenant = TenantId::new_random();
    let (alice, bob, carol, dan) = (
        register(&server, tenant, AccountKeys::generate().unwrap()).await,
        register(&server, tenant, AccountKeys::generate().unwrap()).await,
        register(&server, tenant, AccountKeys::generate().unwrap()).await,
        register(&server, tenant, AccountKeys::generate().unwrap()).await,
    );
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut sa = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let mut sc = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ra = StoreKeyring::open(&mut sa, alice.keys.clone()).unwrap();
    let rc = StoreKeyring::open(&mut sc, carol.keys.clone()).unwrap();
    let space = SpaceId::new_v7(9);
    server.create_private_space(tenant, alice.account, space, "notes").await.unwrap();
    let mut all = [(&ra, &mut sa), (&rc, &mut sc)];
    let created = ra.create_events(space, 1).unwrap();
    post_and_apply(&server, tenant, &alice, space, &mut all, created).await;
    for who in [&bob, &carol] {
        let add = ra.add_events(space, &AccountCard::new(&who.keys).unwrap(), ROLE_WRITER).unwrap();
        post_and_apply(&server, tenant, &alice, space, &mut all, add).await;
    }
    // Alice removes Bob, which starts epoch 1; the server loses it (built here, never posted).
    let remove = ra.remove_events(space, bob.keys.identity_public()).unwrap();
    let (entries, wraps): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
        remove.iter().cloned().partition(|e| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_))));
    let to = |who: &Who| {
        wraps
            .iter()
            .find(|w| matches!(KeyPayload::from_bytes(w), Ok(KeyPayload::Epoch(w)) if w.to() == who.keys.identity_public()))
            .cloned()
            .unwrap()
    };

    // Not by a non-member, not out of order, and not a wrap to someone else.
    assert_eq!(refused(server.post_keys(tenant, dan.account, space, entries.clone()).await), ErrorKind::Forbidden);
    assert_eq!(
        refused(server.post_keys(tenant, carol.account, space, entries[1..].to_vec()).await),
        ErrorKind::Invalid
    );
    let mut first = entries.clone();
    first.push(to(&alice));
    assert_eq!(refused(server.post_keys(tenant, carol.account, space, first).await), ErrorKind::Forbidden);

    // Carol relays Alice's entries, then her own wrap: the server mirrors the removal, and her key goes to her.
    let posted = server.post_keys(tenant, carol.account, space, entries.clone()).await.unwrap();
    assert_eq!(posted.seqs.len(), entries.len());
    let m = server.store().membership(tenant, space, bob.account).await.unwrap().unwrap();
    assert_eq!(m.state, MemberState::Removed, "the relayed removal is mirrored");
    let mine = server.post_keys(tenant, carol.account, space, vec![to(&carol)]).await.unwrap();
    assert_eq!(seqs_for(&mine, carol.account).len(), 1);
    assert!(seqs_for(&mine, alice.account).iter().all(|(_, _, empty)| *empty), "Carol's key is hers");
    // A member device's certificate is relayed too, for an account the log names only.
    let cert = |who: &Who| {
        let c = who.keys.certify(DeviceId::new_random(), &DeviceKeys::generate().unwrap().public(), 1);
        KeyPayload::Device(c).to_bytes().unwrap()
    };
    server.post_keys(tenant, carol.account, space, vec![cert(&alice)]).await.unwrap();
    assert_eq!(refused(server.post_keys(tenant, carol.account, space, vec![cert(&dan)]).await), ErrorKind::Forbidden);
    // Again, at the same place: the index moved on.
    assert_eq!(refused(server.post_keys(tenant, carol.account, space, entries).await), ErrorKind::Conflict);
    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// After a restore the server may have lost an account's addition to a space: for 14 days it answers a key pull of an
/// account it doesn't know there with `not_found`. One it knows to be out hears `forbidden`, as everyone does later.
#[tokio::test]
async fn a_key_pull_after_a_restore_tells_an_unknown_account_from_a_removed_one() {
    const DAY: u64 = 86_400_000;
    let path = std::env::temp_dir().join(format!("teisync-keys-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let now = Arc::new(AtomicU64::new(100 * DAY));
    let server = Server::new(Arc::new(store), None, Arc::new(Wall(now.clone())));
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let bob = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let carol = register(&server, tenant, AccountKeys::generate().unwrap()).await;
    let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
    let mut store_a = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let ring = StoreKeyring::open(&mut store_a, alice.keys.clone()).unwrap();
    let space = SpaceId::new_v7(1);
    assert!(server.create_private_space(tenant, alice.account, space, "notes").await.unwrap());
    let mut seq = 0;
    for step in 0..3 {
        let events = match step {
            0 => ring.create_events(space, 1),
            1 => ring.add_events(space, &AccountCard::new(&bob.keys).unwrap(), ROLE_WRITER),
            _ => ring.remove_events(space, bob.keys.identity_public()),
        };
        let events = events.unwrap();
        server.post_keys(tenant, alice.account, space, events.clone()).await.unwrap();
        for e in &events {
            seq += 1;
            ring.receive(&mut store_a, space, Seq(seq), e).unwrap();
        }
    }
    let hello = |device| Outgoing::Hello { device, schema: 0, cursors: vec![], account: None };
    let (sb, _) = server.hello(tenant, bob.account, &hello(DeviceId::new_random())).await.unwrap();
    let (sc, _) = server.hello(tenant, carol.account, &hello(DeviceId::new_random())).await.unwrap();
    // A family with two bikes: Bob is out of it, Carol is invited. A club that is deleted, and a boat that leaves it.
    let [family, bike, club, boat, van] = [10, 11, 12, 13, 14].map(SpaceId::new_v7);
    let member = |who: &Who, state| Member { account: who.account, role: ROLE_WRITER, state };
    for (id, parent, members) in [
        (family, None, vec![member(&bob, MemberState::Removed), member(&carol, MemberState::Invited)]),
        (bike, Some(family), vec![]),
        (club, None, vec![member(&bob, MemberState::Active)]),
        (boat, Some(club), vec![]),
        (van, Some(club), vec![]),
    ] {
        let new = NewSpace {
            id,
            kind: "notes".into(),
            mode: SpaceMode::Private,
            parent,
            created_ms: 0,
            members,
            account: None,
            capped: false,
        };
        server.store().create_space(tenant, new).await.unwrap();
    }
    let detach = SpaceUpdate { parent: ParentUpdate::Detach, ..SpaceUpdate::default() };
    server.store().update_space(tenant, van, detach).await.unwrap();
    server.store().space_delete(tenant, club, vec![]).await.unwrap();
    // Bob was removed, Carol isn't known in the space; a space the server doesn't have says no more than one it has.
    let answers = async || {
        [
            refused(server.pull_keys(&sb, space, Seq::ZERO).await),
            refused(server.pull_keys(&sc, space, Seq::ZERO).await),
            refused(server.pull_keys(&sc, SpaceId::new_v7(9), Seq::ZERO).await),
        ]
    };
    let (out, unknown) = (ErrorKind::Forbidden, ErrorKind::NotFound);
    assert_eq!(answers().await, [out, out, out], "never restored");
    server.store().new_epoch(i64::try_from(100 * DAY).unwrap()).await.unwrap();
    assert_eq!(answers().await, [out, unknown, unknown]);
    // The server knows who lost a child with its parent, a space that was deleted (its children too), and a child that
    // left its parent; an invitation to the parent may have been accepted since the backup.
    for (space, bobs) in [(bike, out), (club, out), (boat, out), (van, out), (SpaceId::new_v7(9), unknown)] {
        assert_eq!(refused(server.pull_keys(&sb, space, Seq::ZERO).await), bobs, "{space}");
        assert_eq!(refused(server.pull_keys(&sc, space, Seq::ZERO).await), unknown, "{space}");
    }
    now.store(114 * DAY, Ordering::Relaxed);
    assert_eq!(answers().await, [out, unknown, unknown], "14 days");
    now.store(114 * DAY + 1, Ordering::Relaxed);
    assert_eq!(answers().await, [out, out, out]);
    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
