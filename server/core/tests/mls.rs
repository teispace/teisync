//! MLS spaces (#186): what the server takes of the MLS key events and the switch, without reading MLS.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Incoming, Outgoing};
use teisync_crypto::delivery::{AccountCard, KeyPayload, SignedWrap};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, EpochKey};
use teisync_crypto::membership::{Action, GroupKeys, Log};
use teisync_crypto::mls::{
    MAX_MLS_BATCH_BYTES, MAX_MLS_EVENT_BYTES, MAX_MLS_TREE_BYTES, MLS_TREES_KEPT, MlsEvent, MlsKind,
};
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{AccountId, DeviceId, ErrorKind, Seq, SpaceId, SystemClock, TenantId};
use teisync_server_core::{CoreError, KeyPosted, MAX_KEY_BATCH_BYTES, MAX_KEY_EVENT_BYTES, MAX_KEY_EVENTS, Server};
use teisync_storage::{KeyEventKind, MemberState, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const MLS: GroupKeys = GroupKeys::Mls { suite: 0x0003 };

struct Who {
    account: AccountId,
    keys: AccountKeys,
}

async fn register(server: &Server<SqliteStore>, tenant: TenantId) -> Who {
    let keys = AccountKeys::generate().unwrap();
    let account = AccountId::new_random();
    let cert = keys.certify(DeviceId::new_random(), &DeviceKeys::generate().unwrap().public(), 1);
    server.register_device(tenant, account, None, &cert.to_bytes().unwrap()).await.unwrap();
    server.register_card(tenant, account, &AccountCard::new(&keys).unwrap().to_bytes().unwrap()).await.unwrap();
    Who { account, keys }
}

fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>) -> ErrorKind {
    match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refusal expected: {other:?}"),
    }
}

/// A space's log as the test's devices keep it, and the server it posts to.
struct Fixture {
    server: Server<SqliteStore>,
    tenant: TenantId,
    space: SpaceId,
    log: Log,
}

impl Fixture {
    /// Signs `action` as `who` on a copy of the log, for a batch: the copy moves on, `self.log` only once posted.
    fn entry(log: &mut Log, who: &Who, action: Action) -> Vec<u8> {
        let e = log.sign(&who.keys, action).unwrap();
        log.apply(e.clone()).unwrap();
        KeyPayload::Member(e).to_bytes().unwrap()
    }

    fn mls(&self, who: &Who, epoch: u32, kind: MlsKind, len: usize) -> Vec<u8> {
        KeyPayload::Mls(MlsEvent::new(&who.keys, self.space, epoch, kind, vec![7; len]).unwrap()).to_bytes().unwrap()
    }

    fn commit(&self, who: &Who, epoch: u32) -> Vec<u8> {
        self.mls(who, epoch, MlsKind::Commit { external: false, prev: None }, 2000)
    }

    fn wrap(&self, by: &Who, to: &Who, epoch: u32) -> Vec<u8> {
        let key = EpochKey::generate(self.space, epoch).unwrap();
        let to_r = Recipient::hybrid(to.keys.box_public(), to.keys.pq_public().clone());
        KeyPayload::Epoch(SignedWrap::new(&by.keys, &key, to.keys.identity_public(), &to_r).unwrap())
            .to_bytes()
            .unwrap()
    }

    /// Posts a batch whose entries were signed on `log`; on success the space's log is `log`.
    async fn post(&mut self, who: &Who, log: Log, events: Vec<Vec<u8>>) -> Result<KeyPosted, CoreError> {
        let r = self.server.post_keys(self.tenant, who.account, self.space, events).await;
        if r.is_ok() {
            self.log = log;
        }
        r
    }
}

fn payloads_for(posted: &KeyPosted, account: AccountId) -> usize {
    posted.deliveries.iter().find(|(a, _)| *a == account).map_or(0, |(_, m)| {
        m.iter().filter(|i| matches!(i, Incoming::KeyEvent { payload, .. } if !payload.is_empty())).count()
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: switch, commits, welcomes, a phase-1 rotation, an external join, back
async fn the_server_takes_mls_events_only_as_the_log_allows() {
    let path = std::env::temp_dir().join(format!("teisync-mls-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    // Pull pages of 16 KiB at most, so MLS events page by bytes.
    let config = teisync_server_core::Config { pull_bytes: 16 * 1024, ..teisync_server_core::Config::default() };
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock)).with_config(config);
    let tenant = TenantId::new_random();
    let alice = register(&server, tenant).await;
    let bob = register(&server, tenant).await;
    let carol = register(&server, tenant).await;
    let space = SpaceId::new_v7(1);
    assert!(server.create_private_space(tenant, alice.account, space, "club").await.unwrap());
    let log = Log::genesis(space, &alice.keys).unwrap();
    let mut s = Fixture { server, tenant, space, log: Log::replay(space, []).unwrap() };
    let genesis = KeyPayload::Member(log.entries()[0].clone()).to_bytes().unwrap();
    s.post(&alice, log, vec![genesis]).await.unwrap();

    // A phase-1 space with Bob in it, at epoch 1.
    let mut log = s.log.clone();
    let add = Action::Add { account: bob.keys.identity_public(), boxk: bob.keys.box_public(), role: 2 };
    let batch =
        vec![Fixture::entry(&mut log, &alice, add), Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 1 })];
    s.post(&alice, log, batch).await.unwrap();
    // MLS events in a phase-1 space are refused.
    let early = s.commit(&alice, 1);
    assert_eq!(refused(s.post(&alice, s.log.clone(), vec![early]).await), ErrorKind::Invalid);

    // The switch comes with its rotation and the first epoch's commit (wraps alone don't make the group).
    let mut log = s.log.clone();
    let set = Fixture::entry(&mut log, &alice, Action::SetGroupKeys { keys: MLS });
    assert_eq!(refused(s.post(&alice, log.clone(), vec![set.clone()]).await), ErrorKind::Invalid);
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 2 });
    let alone = vec![set.clone(), rotate.clone()];
    assert_eq!(refused(s.post(&alice, log.clone(), alone).await), ErrorKind::Invalid);
    let wraps = vec![set.clone(), rotate.clone(), s.wrap(&alice, &alice, 2), s.wrap(&alice, &bob, 2)];
    assert_eq!(refused(s.post(&alice, log.clone(), wraps).await), ErrorKind::Invalid);
    let twice = vec![set.clone(), rotate.clone(), s.commit(&alice, 2), s.commit(&alice, 2)];
    assert_eq!(refused(s.post(&alice, log.clone(), twice).await), ErrorKind::Invalid, "one commit per epoch");
    // A commit over the 3 KiB other events are held to is fine, up to the MLS limit.
    let huge = s.mls(&alice, 2, MlsKind::Commit { external: false, prev: None }, MAX_MLS_EVENT_BYTES);
    let too_big = vec![set.clone(), rotate.clone(), huge];
    assert_eq!(refused(s.post(&alice, log.clone(), too_big).await), ErrorKind::TooLarge);
    let switch = vec![
        set,
        rotate,
        s.commit(&alice, 2),
        s.mls(&alice, 2, MlsKind::Welcome { to: None }, 3000),
        s.mls(&alice, 2, MlsKind::GroupInfo, 500),
    ];
    let posted = s.post(&alice, log, switch).await.unwrap();
    assert_eq!((payloads_for(&posted, alice.account), payloads_for(&posted, bob.account)), (5, 5));
    assert_eq!(s.log.group_keys(), MLS);

    // Bob, a member that isn't an admin, commits to the epoch he starts; not to one Alice started, and not without
    // his rotation.
    let alices = s.commit(&bob, 2);
    assert_eq!(refused(s.post(&bob, s.log.clone(), vec![alices]).await), ErrorKind::Forbidden);
    let mut log = s.log.clone();
    let rotate = Fixture::entry(&mut log, &bob, Action::Rotate { epoch: 3 });
    assert_eq!(refused(s.post(&bob, log.clone(), vec![rotate.clone()]).await), ErrorKind::Invalid, "no commit");
    let wrapped = vec![rotate.clone(), s.wrap(&bob, &alice, 3), s.wrap(&bob, &bob, 3)];
    assert_eq!(refused(s.post(&bob, log.clone(), wrapped).await), ErrorKind::Forbidden, "members don't wrap here");
    s.post(&bob, log, vec![rotate, s.commit(&bob, 3), s.mls(&bob, 3, MlsKind::GroupInfo, 500)]).await.unwrap();
    // A commit signed by someone other than the epoch's rotator, or for an epoch already committed.
    let late = s.commit(&alice, 3);
    assert_eq!(refused(s.post(&alice, s.log.clone(), vec![late]).await), ErrorKind::Forbidden);
    let again = s.commit(&bob, 3);
    assert_eq!(refused(s.post(&bob, s.log.clone(), vec![again]).await), ErrorKind::Invalid);
    // Group info only for the newest epoch.
    let mut log = s.log.clone();
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 4 });
    let stale = s.mls(&bob, 3, MlsKind::GroupInfo, 500);
    // Bob relays Alice's rotation and commit (as after a restore lost them, design §6.5): checked as hers.
    s.post(&bob, log, vec![rotate, s.commit(&alice, 4)]).await.unwrap();
    assert_eq!(refused(s.post(&bob, s.log.clone(), vec![stale]).await), ErrorKind::Invalid);

    // An admin's phase-1 rotation of the MLS space: its key wrapped to every member, no commit (not both).
    let mut log = s.log.clone();
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 5 });
    let both = vec![rotate.clone(), s.commit(&alice, 5), s.wrap(&alice, &alice, 5), s.wrap(&alice, &bob, 5)];
    assert_eq!(refused(s.post(&alice, log.clone(), both).await), ErrorKind::Invalid);
    s.post(&alice, log, vec![rotate, s.wrap(&alice, &alice, 5), s.wrap(&alice, &bob, 5)]).await.unwrap();

    // A welcome goes to an account the log names, and only to it, with its epoch's commit, once per account.
    let to_carol =
        |s: &Fixture, epoch| s.mls(&alice, epoch, MlsKind::Welcome { to: Some(carol.keys.identity_public()) }, 900);
    let mut log = s.log.clone();
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 6 });
    let stranger = vec![rotate, s.commit(&alice, 6), to_carol(&s, 6)];
    assert_eq!(refused(s.post(&alice, log, stranger).await), ErrorKind::Invalid);
    let mut log = s.log.clone();
    let invite = Action::Invite { account: carol.keys.identity_public(), boxk: carol.keys.box_public(), role: 2 };
    let invite = Fixture::entry(&mut log, &alice, invite);
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 6 });
    let twice = vec![invite.clone(), rotate.clone(), s.commit(&alice, 6), to_carol(&s, 6), to_carol(&s, 6)];
    assert_eq!(refused(s.post(&alice, log.clone(), twice).await), ErrorKind::Invalid, "one welcome per account");
    let no_commit = vec![invite.clone(), rotate.clone(), to_carol(&s, 6), s.commit(&alice, 6)];
    assert_eq!(refused(s.post(&alice, log.clone(), no_commit).await), ErrorKind::Invalid, "welcomes come with commits");
    let infos = vec![
        invite.clone(),
        rotate.clone(),
        s.commit(&alice, 6),
        s.mls(&alice, 6, MlsKind::GroupInfo, 500),
        s.mls(&alice, 6, MlsKind::GroupInfo, 500),
    ];
    assert_eq!(refused(s.post(&alice, log.clone(), infos).await), ErrorKind::Invalid, "one group info per epoch");
    let batch = vec![invite, rotate, s.commit(&alice, 6), to_carol(&s, 6), s.mls(&alice, 6, MlsKind::GroupInfo, 500)];
    let posted = s.post(&alice, log, batch).await.unwrap();
    assert_eq!((payloads_for(&posted, carol.account), payloads_for(&posted, bob.account)), (5, 4));
    let late = s.mls(&alice, 6, MlsKind::GroupInfo, 500);
    assert_eq!(refused(s.post(&alice, s.log.clone(), vec![late]).await), ErrorKind::Invalid, "no second group info");

    // Carol joins by an external commit once she accepted, in one batch; not before.
    let ext = |s: &Fixture, epoch| s.mls(&carol, epoch, MlsKind::Commit { external: true, prev: None }, 2000);
    let mut log = s.log.clone();
    let mut early = log.clone();
    let not_yet = early.sign(&carol.keys, Action::Rotate { epoch: 7 }).unwrap();
    assert!(early.apply(not_yet.clone()).is_err(), "an invitee doesn't start epochs");
    let not_yet = vec![KeyPayload::Member(not_yet).to_bytes().unwrap(), ext(&s, 7)];
    assert_eq!(refused(s.post(&carol, log.clone(), not_yet).await), ErrorKind::Forbidden);
    let accept = Fixture::entry(&mut log, &carol, Action::Accept);
    let rotate = Fixture::entry(&mut log, &carol, Action::Rotate { epoch: 7 });
    let join = vec![accept, rotate, ext(&s, 7), s.mls(&carol, 7, MlsKind::GroupInfo, 500)];
    s.post(&carol, log, join).await.unwrap();
    let m = s.server.store().membership(tenant, space, carol.account).await.unwrap().unwrap();
    assert_eq!(m.state, MemberState::Active);
    let info = s.server.store().key_event_last(tenant, space, KeyEventKind::MlsGroupInfo, None).await.unwrap();
    assert_eq!(info.map(|i| (i.epoch, i.kind)), Some((7, KeyEventKind::MlsGroupInfo)), "the newest group info");

    // Switching back is a phase-1 rotation: an admin's, with its wraps; MLS events stop there.
    let mut log = s.log.clone();
    let set = Fixture::entry(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Hpke });
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 8 });
    let wraps: Vec<_> = [&alice, &bob, &carol].iter().map(|to| s.wrap(&alice, to, 8)).collect();
    s.post(&alice, log, [vec![set, rotate], wraps].concat()).await.unwrap();
    assert_eq!(s.log.group_keys(), GroupKeys::Hpke);
    let after = s.mls(&alice, 8, MlsKind::GroupInfo, 500);
    assert_eq!(refused(s.post(&alice, s.log.clone(), vec![after]).await), ErrorKind::Invalid);

    // Sizes, before anything is read: only an MLS event may be over 3 KiB, and a post has a total.
    let big = |tag: u8, len: usize| [vec![tag], vec![0; len - 1]].concat();
    let not_mls = vec![big(0, MAX_KEY_EVENT_BYTES + 1)];
    assert_eq!(refused(s.post(&alice, s.log.clone(), not_mls).await), ErrorKind::TooLarge);
    let mls_tagged = vec![big(7, MAX_KEY_EVENT_BYTES + 1)];
    assert_eq!(refused(s.post(&alice, s.log.clone(), mls_tagged).await), ErrorKind::Invalid, "read, then refused");
    let too_much_mls = vec![big(7, MAX_MLS_EVENT_BYTES); MAX_MLS_BATCH_BYTES / MAX_MLS_EVENT_BYTES + 1];
    assert_eq!(refused(s.post(&alice, s.log.clone(), too_much_mls).await), ErrorKind::TooLarge);
    let mut too_much = vec![big(0, MAX_KEY_EVENT_BYTES); MAX_KEY_EVENTS - 4];
    too_much.extend(vec![big(7, MAX_MLS_EVENT_BYTES); 4]);
    assert!(too_much.iter().map(Vec::len).sum::<usize>() > MAX_KEY_BATCH_BYTES);
    assert_eq!(refused(s.post(&alice, s.log.clone(), too_much).await), ErrorKind::TooLarge);

    // Pulls page by bytes as well as rows: the 60 KiB event goes alone, then the rest.
    let mut log = s.log.clone();
    let set = Fixture::entry(&mut log, &alice, Action::SetGroupKeys { keys: MLS });
    let rotate = Fixture::entry(&mut log, &alice, Action::Rotate { epoch: 9 });
    let commit = s.mls(&alice, 9, MlsKind::Commit { external: false, prev: None }, 60 * 1024);
    let posted =
        s.post(&alice, log, vec![set, rotate, commit, s.mls(&alice, 9, MlsKind::GroupInfo, 500)]).await.unwrap();
    let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 0, cursors: vec![], account: None };
    let (session, _) = s.server.hello(tenant, alice.account, &hello).await.unwrap();
    let mut after = posted.seqs[1];
    let mut pages = Vec::new();
    loop {
        let pulled = s.server.pull_keys(&session, space, after).await.unwrap();
        let events: Vec<_> = pulled
            .iter()
            .filter_map(|i| match i {
                Incoming::KeyEvent { seq, payload, .. } => Some((seq.0, payload.len())),
                _ => None,
            })
            .collect();
        let more = pulled.iter().any(|i| matches!(i, Incoming::KeyPoke { .. }));
        after = events.last().map_or(after, |(seq, _)| Seq(*seq));
        pages.push(events.iter().filter(|(_, len)| *len > 0).count());
        if !more {
            break;
        }
    }
    assert_eq!(pages, [1, 1], "the commit alone, then the group info");
    let _ = std::fs::remove_file(&path);
}

/// A server on a fresh store, a tenant, and the store's path to remove.
async fn server() -> (Server<SqliteStore>, TenantId, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("teisync-mls-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    (Server::new(Arc::new(store), None, Arc::new(Wall)), TenantId::new_random(), path)
}

/// How far the tests' wall clock runs ahead of the system's (key packages are capped in a time window).
static AHEAD_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The system's clock, plus [`AHEAD_MS`]. It only moves forward, so tests that share it don't mind.
struct Wall;

impl teisync_foundation::Clock for Wall {
    fn now_ms(&self) -> u64 {
        SystemClock.now_ms() + AHEAD_MS.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Alice's private space with Bob in it, at phase-1 epoch 1.
async fn club(server: Server<SqliteStore>, tenant: TenantId, alice: &Who, bob: &Who) -> Fixture {
    let space = SpaceId::new_v7(1);
    assert!(server.create_private_space(tenant, alice.account, space, "club").await.unwrap());
    let log = Log::genesis(space, &alice.keys).unwrap();
    let mut s = Fixture { server, tenant, space, log: Log::replay(space, []).unwrap() };
    let genesis = KeyPayload::Member(log.entries()[0].clone()).to_bytes().unwrap();
    s.post(alice, log, vec![genesis]).await.unwrap();
    let mut log = s.log.clone();
    let add = Action::Add { account: bob.keys.identity_public(), boxk: bob.keys.box_public(), role: 2 };
    let batch =
        vec![Fixture::entry(&mut log, alice, add), Fixture::entry(&mut log, alice, Action::Rotate { epoch: 1 })];
    s.post(alice, log, batch).await.unwrap();
    s
}

/// Switches the space to MLS at `epoch`, by Alice (an admin), with the first epoch's commit.
async fn switch(s: &mut Fixture, alice: &Who, epoch: u32) {
    let mut log = s.log.clone();
    let set = Fixture::entry(&mut log, alice, Action::SetGroupKeys { keys: MLS });
    let rotate = Fixture::entry(&mut log, alice, Action::Rotate { epoch });
    let batch = vec![set, rotate, s.commit(alice, epoch), s.mls(alice, epoch, MlsKind::GroupInfo, 500)];
    s.post(alice, log, batch).await.unwrap();
}

/// Key packages (#186): a member's, in a phase-1 space and an MLS space, for everyone; one per account in a post;
/// never from an invitee or an account the log doesn't name.
#[tokio::test]
async fn members_post_key_packages() {
    let (server, tenant, path) = server().await;
    let alice = register(&server, tenant).await;
    let bob = register(&server, tenant).await;
    let carol = register(&server, tenant).await;
    let dave = register(&server, tenant).await;
    let mut s = club(server, tenant, &alice, &bob).await;
    let package = |s: &Fixture, who: &Who, epoch| s.mls(who, epoch, MlsKind::KeyPackage, 1500);

    // In a phase-1 space, before any switch: stored, and delivered to every member.
    let posted = s.post(&bob, s.log.clone(), vec![package(&s, &bob, 1)]).await.unwrap();
    assert_eq!((payloads_for(&posted, alice.account), payloads_for(&posted, bob.account)), (1, 1));
    let last = s.server.store().key_event_last(tenant, s.space, KeyEventKind::MlsKeyPackage, None).await.unwrap();
    assert_eq!(last.map(|e| (e.seq, e.epoch)), Some((posted.seqs[0], 1)));
    // One per account in a post, and never relayed (a copy could be posted again and again).
    let twice = vec![package(&s, &bob, 1), package(&s, &bob, 1)];
    assert_eq!(refused(s.post(&bob, s.log.clone(), twice).await), ErrorKind::Invalid);
    let relayed = vec![package(&s, &alice, 1)];
    assert_eq!(refused(s.post(&bob, s.log.clone(), relayed).await), ErrorKind::Forbidden);
    // Not for a future epoch, and not from an account the log doesn't name: its own post, or relayed.
    let future = vec![package(&s, &bob, 2)];
    assert_eq!(refused(s.post(&bob, s.log.clone(), future).await), ErrorKind::Invalid);
    let stranger = vec![package(&s, &dave, 1)];
    assert_eq!(refused(s.post(&dave, s.log.clone(), stranger.clone()).await), ErrorKind::Forbidden);
    assert_eq!(refused(s.post(&bob, s.log.clone(), stranger).await), ErrorKind::Forbidden, "relayed");

    // Not from an invitee (it can't be added before it accepts).
    let mut log = s.log.clone();
    let invite = Action::Invite { account: carol.keys.identity_public(), boxk: carol.keys.box_public(), role: 2 };
    let invite = Fixture::entry(&mut log, &alice, invite);
    s.post(&alice, log, vec![invite]).await.unwrap();
    assert!(s.post(&carol, s.log.clone(), vec![package(&s, &carol, 1)]).await.is_err());

    // In an MLS space, from a member that didn't start the epoch.
    switch(&mut s, &alice, 2).await;
    let posted = s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await.unwrap();
    assert_eq!(payloads_for(&posted, alice.account), 1);
    // At most `KEY_PACKAGES_PER_DEVICE` per active device of the account (Bob has one, and posted two) in the window:
    // a burst past it is refused, but a device that posts again later (its package expired, or no commit took it) can,
    // window after window, for as long as the space lives.
    for _ in 2..teisync_server_core::KEY_PACKAGES_PER_DEVICE {
        s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await.unwrap();
    }
    assert_eq!(refused(s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await), ErrorKind::Quota);
    let window = u64::try_from(teisync_server_core::KEY_PACKAGE_WINDOW_MS).unwrap();
    for _ in 0..5 {
        AHEAD_MS.fetch_add(window + 1, std::sync::atomic::Ordering::Relaxed);
        s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await.unwrap();
    }
    // Within one window the cap holds again.
    for _ in 1..teisync_server_core::KEY_PACKAGES_PER_DEVICE {
        s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await.unwrap();
    }
    assert_eq!(refused(s.post(&bob, s.log.clone(), vec![package(&s, &bob, 2)]).await), ErrorKind::Quota);
    let _ = std::fs::remove_file(&path);
}

async fn put(s: &Fixture, who: &Who, epoch: u32, tree: Vec<u8>) -> Result<(), CoreError> {
    s.server.post_mls_tree(s.tenant, who.account, s.space, epoch, tree).await
}

async fn get(s: &Fixture, who: &Who, epoch: u32) -> Result<Option<Vec<u8>>, CoreError> {
    s.server.mls_tree(s.tenant, who.account, s.space, epoch).await
}

/// Ratchet trees (#186): the epoch's committer stores its tree, for an MLS epoch the log reached, up to the size
/// limit; members and invitees read it; the newest `MLS_TREES_KEPT` epochs' trees are kept.
#[tokio::test]
async fn the_committer_stores_the_ratchet_tree() {
    let (server, tenant, path) = server().await;
    let alice = register(&server, tenant).await;
    let bob = register(&server, tenant).await;
    let carol = register(&server, tenant).await;
    let dave = register(&server, tenant).await;
    let mut s = club(server, tenant, &alice, &bob).await;

    // Not for a phase-1 epoch.
    assert_eq!(refused(put(&s, &alice, 1, vec![1; 100]).await), ErrorKind::Invalid);
    switch(&mut s, &alice, 2).await;
    put(&s, &alice, 2, vec![2; 100]).await.unwrap();
    put(&s, &alice, 2, vec![3; 100]).await.unwrap();
    assert_eq!(get(&s, &bob, 2).await.unwrap(), Some(vec![3; 100]), "a member reads the newest put");
    assert_eq!(get(&s, &bob, 1).await.unwrap(), None);
    // Only the epoch's rotator, for an epoch the log reached, 1 byte to the limit.
    assert_eq!(refused(put(&s, &bob, 2, vec![1; 100]).await), ErrorKind::Forbidden, "not the rotator");
    assert_eq!(refused(put(&s, &alice, 3, vec![1; 100]).await), ErrorKind::Invalid, "a future epoch");
    assert_eq!(refused(put(&s, &alice, 2, vec![]).await), ErrorKind::Invalid, "empty");
    let over = vec![0; MAX_MLS_TREE_BYTES + 1];
    assert_eq!(refused(put(&s, &alice, 2, over).await), ErrorKind::TooLarge);
    put(&s, &alice, 2, vec![4; MAX_MLS_TREE_BYTES]).await.unwrap();
    assert_eq!(get(&s, &bob, 2).await.unwrap().map(|t| t.len()), Some(MAX_MLS_TREE_BYTES));
    // An account outside the space doesn't read it; an invitee does.
    assert_eq!(refused(get(&s, &carol, 2).await), ErrorKind::Forbidden);
    let mut log = s.log.clone();
    let invite = Action::Invite { account: dave.keys.identity_public(), boxk: dave.keys.box_public(), role: 2 };
    let invite = Fixture::entry(&mut log, &alice, invite);
    s.post(&alice, log, vec![invite]).await.unwrap();
    assert!(get(&s, &dave, 2).await.unwrap().is_some());
    assert_eq!(refused(put(&s, &dave, 2, vec![1; 10]).await), ErrorKind::Forbidden);

    // Bob commits to the epoch he starts and stores its tree. The newest `MLS_TREES_KEPT` epochs' trees stay.
    for epoch in 3..=2 + MLS_TREES_KEPT {
        let who = if epoch == 3 { &bob } else { &alice };
        let mut log = s.log.clone();
        let rotate = Fixture::entry(&mut log, who, Action::Rotate { epoch });
        s.post(who, log, vec![rotate, s.commit(who, epoch)]).await.unwrap();
        put(&s, who, epoch, vec![u8::try_from(epoch).unwrap(); 10]).await.unwrap();
    }
    assert_eq!(get(&s, &alice, 2).await.unwrap(), None, "older than the newest {MLS_TREES_KEPT}");
    assert_eq!(get(&s, &alice, 3).await.unwrap(), Some(vec![3; 10]), "Bob's");
    assert_eq!(get(&s, &alice, 2 + MLS_TREES_KEPT).await.unwrap(), Some(vec![18; 10]));
    let _ = std::fs::remove_file(&path);
}

/// Revoked devices in the log (#186): an account publishes only devices the server revoked for it, and only in an MLS
/// space; a relayed entry is held to the same check.
#[tokio::test]
async fn an_account_publishes_only_devices_it_revoked() {
    let (server, tenant, path) = server().await;
    let alice = register(&server, tenant).await;
    let bob = register(&server, tenant).await;
    let (phone, tablet) = (DeviceId::new_random(), DeviceId::new_random());
    for d in [phone, tablet] {
        let cert = bob.keys.certify(d, &DeviceKeys::generate().unwrap().public(), 1);
        server.register_device(tenant, bob.account, None, &cert.to_bytes().unwrap()).await.unwrap();
    }
    assert!(server.revoke_device(tenant, bob.account, phone).await.unwrap());
    let mut s = club(server, tenant, &alice, &bob).await;
    let revoke = |devices: Vec<DeviceId>| Action::RevokeDevices { devices };

    // Not in a phase-1 space (the log refuses it).
    let mut log = s.log.clone();
    assert!(log.apply(log.sign(&bob.keys, revoke(vec![phone])).unwrap()).is_err());
    switch(&mut s, &alice, 2).await;

    // Not a device the account still has: a revoked device that can still sign in can't put the others out.
    let mut log = s.log.clone();
    let active = vec![Fixture::entry(&mut log, &bob, revoke(vec![phone, tablet]))];
    assert_eq!(refused(s.post(&bob, log, active.clone()).await), ErrorKind::Forbidden);
    // Nor relayed by another member (signed with a stolen root key, say): the same check, for the signer's account.
    assert_eq!(refused(s.post(&alice, s.log.clone(), active).await), ErrorKind::Forbidden, "relayed");
    // Nor a device the server never knew for the account: only devices it revoked.
    let mut log = s.log.clone();
    let unknown = vec![Fixture::entry(&mut log, &bob, revoke(vec![DeviceId::new_random()]))];
    assert_eq!(refused(s.post(&bob, log, unknown).await), ErrorKind::Forbidden);
    // The revoked one, with the commit that takes it out: the log owes that epoch.
    let mut log = s.log.clone();
    let entry = Fixture::entry(&mut log, &bob, revoke(vec![phone]));
    assert!(log.pending_rotation());
    let batch = vec![entry.clone(), Fixture::entry(&mut log, &bob, Action::Rotate { epoch: 3 }), s.commit(&bob, 3)];
    s.post(&bob, log, batch).await.unwrap();
    assert!(s.log.device_revoked(&bob.keys.identity_public(), phone));
    // A relay of it (a restore lost it) goes by the log alone, at its index: here the log moved on.
    assert_eq!(refused(s.post(&alice, s.log.clone(), vec![entry]).await), ErrorKind::Conflict);
    let _ = std::fs::remove_file(&path);
}
