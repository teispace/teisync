//! Devices sync through the real server on SQLite, with every message as frame bytes: readable spaces, and
//! private spaces whose changes the server only ever holds sealed.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{
    Action, Envelope, Event, Incoming, MemoryKeyring, Outgoing, PushOutcome, SyncEngine, SyncStatus, seal,
};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, EpochKey};
use teisync_foundation::{AccountId, Clock, CollectionId, ErrorKind, Seq, SpaceId, TenantId, Value};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, ROLE_READER, ROLE_WRITER, Server, Session};
use teisync_storage::{Limit, Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::{KeyringUpdate, Store};
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec, decode_frame, encode_frame};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
"#;

/// [`SCHEMA`] plus rides that own a track (design §9b). Series live only in the log, so this schema turns
/// retention off.
const SERIES: &str = r#"
[collections.ride]
id = 2
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 3
kind = "append"
parent = "ride"
"#;

#[derive(Clone)]
struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct TempDb(std::path::PathBuf);
impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

struct Device {
    account: AccountId,
    store: Store,
    engine: SyncEngine,
    client: ClientCodec,
    server: ServerCodec,
    session: Option<Session>,
    online: bool,
    inbox: Vec<Vec<u8>>,
    /// Its database may fail; whether it did.
    fault: Option<bool>,
    /// Every message the device decoded, in order.
    received: Vec<Incoming>,
}

impl Device {
    /// What the engine does with `ev`. A database that failed drops the connection, as the SDK's driver does.
    fn handle(&mut self, now: u64, ev: Event) -> Vec<Action> {
        match self.engine.handle(&mut self.store, now, ev) {
            Err(teisync_store::StoreError::Db(_)) if self.fault.is_some() => {
                self.fault = Some(true);
                self.engine.store_failed();
                self.engine.handle(&mut self.store, now, Event::Disconnected).unwrap();
                (self.online, self.session) = (false, None);
                self.inbox.clear();
                vec![]
            }
            acts => acts.unwrap(),
        }
    }
}

struct World {
    _db: TempDb,
    tenant: TenantId,
    server: Server<SqliteStore>,
    devs: Vec<Device>,
    clock: Arc<AtomicU64>,
    accounts: HashMap<AccountId, AccountKeys>,
}

impl World {
    async fn new(accounts: &[AccountId]) -> Self {
        Self::with_schema(accounts, SCHEMA).await
    }

    async fn with_schema(accounts: &[AccountId], schema: &str) -> Self {
        let clock = Arc::new(AtomicU64::new(10_000));
        let db = TempDb(std::env::temp_dir().join(format!("teisync-core-{}.db", uuid::Uuid::new_v4())));
        let store = SqliteStore::open(&db.0).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(Wall(clock.clone())));
        let devs = accounts
            .iter()
            .enumerate()
            .map(|(i, a)| Device {
                account: *a,
                store: Store::open_in_memory(schema.clone(), Arc::new(Wall(clock.clone()))).unwrap(),
                engine: SyncEngine::new(i as u64 + 1),
                client: ClientCodec::new("token", "test/1"),
                server: ServerCodec::new(),
                session: None,
                online: true,
                inbox: vec![],
                fault: None,
                received: vec![],
            })
            .collect();
        Self { _db: db, tenant: TenantId::new_random(), server, devs, clock, accounts: HashMap::new() }
    }

    /// Makes `space` private: every device gets signing keys (registered with the server) and a keyring that
    /// knows every device; those marked in `with_key` also get the epoch key.
    /// Makes `space` private for every device: device keys certified by their account and registered with the
    /// server, and the epoch key on the devices `with_key` names.
    async fn private(&mut self, space: SpaceId, key: &EpochKey, with_key: &[bool]) -> Vec<Arc<MemoryKeyring>> {
        self.private_spaces(&[(space, key)], with_key).await
    }

    /// [`World::private`] for several spaces.
    async fn private_spaces(&mut self, spaces: &[(SpaceId, &EpochKey)], with_key: &[bool]) -> Vec<Arc<MemoryKeyring>> {
        let keys: Vec<_> = self.devs.iter().map(|_| Arc::new(DeviceKeys::generate().unwrap())).collect();
        let rings: Vec<_> = keys.iter().map(|k| Arc::new(MemoryKeyring::new(Some(k.clone())))).collect();
        for (i, ring) in rings.iter().enumerate() {
            for (space, key) in spaces {
                ring.set_private(*space);
                if with_key[i] {
                    ring.add_epoch((*key).clone());
                }
                for (d, k) in self.devs.iter().zip(&keys) {
                    ring.add_device(*space, d.store.device_id(), k.public().sign);
                }
            }
            let (id, account) = (self.devs[i].store.device_id(), self.devs[i].account);
            let cert = self.accounts.entry(account).or_insert_with(|| AccountKeys::generate().unwrap()).certify(
                id,
                &keys[i].public(),
                1,
            );
            let cert = cert.to_bytes().unwrap();
            self.server.register_device(self.tenant, account, Some(id), &cert).await.unwrap();
            self.devs[i].engine = SyncEngine::new(i as u64 + 1).with_keyring(ring.clone());
            // As a device's own keyring does: the store has who certified each device, the author of its writes.
            let device = Some((id, keys[i].public().sign.0, self.accounts[&account].identity_public().0));
            for (space, _) in spaces {
                for d in &mut self.devs {
                    let update = KeyringUpdate { private: true, device, ..KeyringUpdate::default() };
                    d.store.keyring_update(*space, &update).unwrap();
                }
            }
        }
        rings
    }

    /// The author of device `i`'s writes in `space`.
    fn author(&self, i: usize, space: SpaceId) -> teisync_store::Author {
        let d = &self.devs[i];
        if d.store.space_is_private(space).unwrap() {
            teisync_store::Author::Identity(self.accounts[&d.account].identity_public().0)
        } else {
            teisync_store::Author::Account(d.account)
        }
    }

    /// Every change body the server stored for `space`.
    async fn stored_bodies(&self, space: SpaceId) -> Vec<Vec<u8>> {
        let limit = Limit { rows: 1000, bytes: 1 << 24 };
        let page = self.server.store().changes_after(self.tenant, space, Seq::ZERO, limit).await.unwrap();
        page.changes.into_iter().map(|c| c.body).collect()
    }

    async fn space(&self, mode: SpaceMode, members: Vec<Member>) -> SpaceId {
        let id = SpaceId::new_v7(1);
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: "test".into(),
            mode,
            parent: None,
            created_ms: 1,
            members,
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        id
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    /// Sends one client message from device `i` through the server; replies go to `i`, pokes to the others.
    async fn send(&mut self, i: usize, msg: Outgoing) {
        let bytes = encode_frame(&self.devs[i].client.encode(msg).unwrap());
        let frame = self.devs[i].server.decode(decode_frame(&bytes).unwrap()).unwrap().unwrap();
        let (replies, pushed) = match frame {
            ClientFrame::Hello { msg, .. } => {
                let (session, out) = self.server.hello(self.tenant, self.devs[i].account, &msg).await.unwrap();
                self.devs[i].session = Some(session);
                (out, None)
            }
            ClientFrame::Msg(m) => {
                let session = self.devs[i].session.clone().unwrap();
                match self.server.handle(&session, m).await {
                    Ok(r) => r,
                    Err(e) => (
                        vec![Incoming::Error {
                            kind: e.kind(),
                            message: e.to_string(),
                            about: None,
                            retry_after_ms: 0,
                        }],
                        None,
                    ),
                }
            }
        };
        let epoch = self.server.store().backend_epoch().await.unwrap().0;
        for r in replies {
            let f = self.devs[i].server.encode(r, epoch).unwrap();
            self.devs[i].inbox.push(encode_frame(&f));
        }
        // The bus: a poke to every other live device in the space.
        if let Some(p) = pushed.filter(|p| !p.accepted.is_empty()) {
            for j in 0..self.devs.len() {
                let d = &mut self.devs[j];
                if j != i && d.online && d.session.as_ref().is_some_and(|s| s.spaces.contains(&p.space)) {
                    let f = d.server.encode(Incoming::Poke { space: p.space, seq: p.head }, epoch).unwrap();
                    d.inbox.push(encode_frame(&f));
                }
            }
        }
    }

    async fn run(&mut self, i: usize, acts: Vec<Action>) {
        let mut queue = acts;
        while !queue.is_empty() {
            for a in std::mem::take(&mut queue) {
                let now = self.now();
                let d = &mut self.devs[i];
                match a {
                    Action::Connect if d.online => {
                        queue.extend(d.handle(now, Event::Connected));
                    }
                    Action::Send(msg) if d.online => self.send(i, msg).await,
                    _ => {}
                }
            }
        }
    }

    async fn act(&mut self, i: usize, ev: Event) {
        let now = self.now();
        let acts = self.devs[i].handle(now, ev);
        self.run(i, acts).await;
        self.settle().await;
    }

    async fn settle(&mut self) {
        for _ in 0..200 {
            let mut busy = false;
            for i in 0..self.devs.len() {
                for bytes in std::mem::take(&mut self.devs[i].inbox) {
                    busy = true;
                    let now = self.now();
                    let d = &mut self.devs[i];
                    let Some(msg) = d.client.decode(decode_frame(&bytes).unwrap()).unwrap() else { continue };
                    d.received.push(msg.clone());
                    let acts = d.handle(now, Event::Received(msg));
                    if d.fault == Some(true) {
                        break;
                    }
                    self.run(i, acts).await;
                }
            }
            if !busy {
                return;
            }
        }
        panic!("did not settle");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_meet_through_the_server() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    assert_eq!(w.devs[0].engine.status(), SyncStatus::Live);

    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("hi"));

    // Both go offline and edit, then come back.
    for d in &mut w.devs {
        d.online = false;
        let now = 20_000;
        d.engine.handle(&mut d.store, now, Event::Disconnected).unwrap();
        d.session = None;
    }
    w.clock.store(30_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.add("note", note, "stars", 2)).unwrap();
    w.clock.store(31_000, Ordering::Relaxed);
    w.devs[1]
        .store
        .write(space, |x| {
            x.add("note", note, "stars", 3)?;
            x.set("note", note, "body", "hello")
        })
        .unwrap();
    w.clock.store(40_000, Ordering::Relaxed);
    for i in 0..2 {
        w.devs[i].online = true;
        w.devs[i].server = ServerCodec::new();
        w.act(i, Event::Tick).await;
    }
    w.act(0, Event::Tick).await;
    for d in &w.devs {
        let row = d.store.get(space, "note", note).unwrap().unwrap();
        assert_eq!((row.get("stars"), row.get("body")), (Value::I64(5), Value::from("hello")));
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![]);
    }

    // The server's materialised record agrees.
    let page = w
        .server
        .store()
        .snapshot_page(w.tenant, space, teisync_foundation::CollectionId(1), None, Limit::page(10))
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    let head = w.server.store().space_head(w.tenant, space).await.unwrap().seq;
    assert_eq!(head, Seq(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_and_strangers_are_refused() {
    let (writer, reader, stranger) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let mut w = World::new(&[writer, reader, stranger]).await;
    let space = w
        .space(
            SpaceMode::Readable,
            vec![
                Member { account: writer, role: ROLE_ADMIN, state: MemberState::Active },
                Member { account: reader, role: ROLE_READER, state: MemberState::Active },
            ],
        )
        .await;
    for i in 0..3 {
        w.act(i, Event::Start).await;
    }
    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "a".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert!(w.devs[1].store.get(space, "note", note).unwrap().is_some(), "the reader reads");

    // The reader's write is refused for good: it lands in couldn't-sync, and a retry gets the same answer.
    w.devs[1].store.write(space, |x| x.set("note", note, "body", "b")).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.pending(space, 10).unwrap(), vec![]);
    assert_eq!(w.devs[1].store.couldnt_sync().unwrap().len(), 1);
    assert_eq!(w.devs[0].store.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("a"));

    // A stranger can't pull.
    let s = w.devs[2].session.clone().unwrap();
    assert_eq!(s.spaces, vec![]);
    let err = w.server.pull(&s, space, Seq::ZERO).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden);

    // Retrying an answered push gets the same answers.
    let cs = w.devs[0].store.write(space, |x| x.set("note", note, "body", "c")).unwrap().1.unwrap();
    let change = w.devs[0].store.pending(space, 10).unwrap();
    assert_eq!(change.len(), 1);
    let session = w.devs[0].session.clone().unwrap();
    let change: Vec<Envelope> = change.into_iter().map(Envelope::Plain).collect();
    let first = w.server.push(&session, space, change.clone()).await.unwrap();
    let again = w.server.push(&session, space, change).await.unwrap();
    let Incoming::PushResult { results, .. } = again.reply else { panic!() };
    assert_eq!(results, vec![(cs, PushOutcome::Duplicate(first.head))]);
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

async fn offline_edits(w: &mut World, space: SpaceId, note: teisync_foundation::RecordId) {
    for d in &mut w.devs {
        d.online = false;
        d.engine.handle(&mut d.store, 20_000, Event::Disconnected).unwrap();
        d.session = None;
    }
    w.clock.store(30_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.add("note", note, "stars", 2)).unwrap();
    w.clock.store(31_000, Ordering::Relaxed);
    w.devs[1]
        .store
        .write(space, |x| {
            x.add("note", note, "stars", 3)?;
            x.set("note", note, "body", "MIDNIGHT-MEETING-PLACE")
        })
        .unwrap();
    w.clock.store(40_000, Ordering::Relaxed);
    for i in 0..2 {
        w.devs[i].online = true;
        w.devs[i].server = ServerCodec::new();
        w.act(i, Event::Tick).await;
    }
    w.act(0, Event::Tick).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_space_converges_and_the_server_holds_ciphertext_only() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;

    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "SECRET-NOTE-BODY".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("SECRET-NOTE-BODY"));

    offline_edits(&mut w, space, note).await;
    for d in &w.devs {
        let row = d.store.get(space, "note", note).unwrap().unwrap();
        assert_eq!((row.get("stars"), row.get("body")), (Value::I64(5), Value::from("MIDNIGHT-MEETING-PLACE")));
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![]);
        assert_eq!(d.store.quarantined().unwrap(), vec![]);
    }

    // The server ordered three sealed changes, never saw the values and materialised nothing.
    let bodies = w.stored_bodies(space).await;
    assert_eq!(bodies.len(), 3);
    for b in &bodies {
        assert!(!contains(b, "SECRET-NOTE-BODY") && !contains(b, "MIDNIGHT-MEETING-PLACE"));
        assert!(postcard::from_bytes::<teisync_crypto::sealed::SealedChange>(b).is_ok());
    }
    let page = w
        .server
        .store()
        .snapshot_page(w.tenant, space, teisync_foundation::CollectionId(1), None, Limit::page(10))
        .await
        .unwrap();
    assert_eq!(page.records.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_without_the_key_quarantines_and_catches_up_when_it_arrives() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    let key = EpochKey::generate(space, 1).unwrap();
    let rings = w.private(space, &key, &[true, false]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;

    // Device 1 can't open device 0's changes: they wait in quarantine and the stream goes on.
    let (a, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "a".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    let (b, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "b".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].engine.status(), SyncStatus::Live);
    assert!(w.devs[1].store.get(space, "note", a).unwrap().is_none());
    assert_eq!(w.devs[1].store.quarantined().unwrap().len(), 2);
    assert_eq!(w.devs[1].store.applied_seq(space).unwrap(), Seq(2));

    // Nor can it seal: its own write stays pending.
    let (c, _) = w.devs[1].store.write(space, |x| x.create("note", [("body", "c".into())])).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.pending(space, 10).unwrap().len(), 1);

    // The key arrives: the quarantine opens and the pending write goes up.
    rings[1].add_epoch(key);
    w.act(1, Event::KeysChanged).await;
    assert_eq!(w.devs[1].store.quarantined().unwrap(), vec![]);
    assert_eq!(w.devs[1].store.pending(space, 10).unwrap(), vec![]);
    for (d, n) in [(1, a), (1, b), (0, c)] {
        assert!(w.devs[d].store.get(space, "note", n).unwrap().is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_space_takes_changes_only_from_the_roles_its_kind_lets_write() {
    // The `test` kind lets admins and an app role (4) write, not writers: members' devices would refuse a writer's
    // change, so the server does, and the default policy lets role 4 through.
    let (admin, editor, writer) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let schema = format!("{SCHEMA}\n[spaces.test]\nwrite_roles = [1, 4]");
    let mut w = World::with_schema(&[admin, editor, writer], &schema).await;
    let space = w
        .space(
            SpaceMode::Private,
            vec![
                Member { account: admin, role: ROLE_ADMIN, state: MemberState::Active },
                Member { account: editor, role: 4, state: MemberState::Active },
                Member { account: writer, role: ROLE_WRITER, state: MemberState::Active },
            ],
        )
        .await;
    let rings = w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true, true]).await;
    for i in 0..3 {
        w.act(i, Event::Start).await;
    }
    let schema = Schema::from_toml(SCHEMA).unwrap();
    let outcome = |p: teisync_server_core::Pushed| {
        let Incoming::PushResult { results, .. } = p.reply else { panic!() };
        results[0].1.clone()
    };
    for (i, accepted) in [(0, true), (1, true), (2, false)] {
        w.devs[i].store.write(space, |x| x.create("note", [("body", "x".into())])).unwrap();
        let cs = w.devs[i].store.pending(space, 1).unwrap().remove(0);
        let session = w.devs[i].session.clone().unwrap();
        let sealed = seal(cs, rings[i].as_ref(), &schema).unwrap();
        let got = outcome(w.server.push(&session, space, vec![sealed]).await.unwrap());
        if accepted {
            assert!(matches!(got, PushOutcome::Accepted(_)), "{got:?}");
        } else {
            assert!(
                matches!(got, PushOutcome::Rejected { kind: ErrorKind::Forbidden, retryable: false, .. }),
                "{got:?}"
            );
        }
    }
}

/// A device that holds a private space's key may push before the server has registered it (both run side by side when
/// it starts): its sealed changes wait, in order, and are taken once it is registered. Its other spaces sync on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_push_before_the_registration_waits_for_it() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account]).await;
    let member = |role| vec![Member { account, role, state: MemberState::Active }];
    let space = w.space(SpaceMode::Private, member(ROLE_ADMIN)).await;
    let readable = w.space(SpaceMode::Readable, member(ROLE_ADMIN)).await;
    let (keys, me) = (Arc::new(DeviceKeys::generate().unwrap()), AccountKeys::generate().unwrap());
    let ring = Arc::new(MemoryKeyring::new(Some(keys.clone())));
    ring.set_private(space);
    ring.add_epoch(EpochKey::generate(space, 1).unwrap());
    let id = w.devs[0].store.device_id();
    ring.add_device(space, id, keys.public().sign);
    w.devs[0].engine = SyncEngine::new(1).with_keyring(ring.clone());
    w.act(0, Event::Start).await;

    for body in ["first", "second"] {
        w.devs[0].store.write(space, |x| x.create("note", [("body", body.into())])).unwrap();
    }
    w.act(0, Event::LocalWrite(space)).await;
    w.devs[0].store.write(readable, |x| x.create("note", [("body", "plain".into())])).unwrap();
    w.act(0, Event::LocalWrite(readable)).await;
    let answer = w.devs[0].received.iter().find_map(|m| match m {
        Incoming::PushResult { space: s, results } if *s == space => Some(results.clone()),
        _ => None,
    });
    for (_, o) in answer.unwrap() {
        assert!(matches!(o, PushOutcome::Rejected { kind: ErrorKind::Retry, retryable: true, .. }), "{o:?}");
    }
    assert_eq!(w.devs[0].store.couldnt_sync().unwrap().len(), 0);
    assert_eq!(w.devs[0].store.pending(space, 10).unwrap().len(), 2);
    assert_eq!(w.devs[0].store.pending(readable, 10).unwrap().len(), 0, "a readable space doesn't wait");

    // Not where a sealed change never belongs.
    ring.add_epoch(EpochKey::generate(readable, 1).unwrap());
    w.devs[0].store.write(readable, |x| x.create("note", [("body", "y".into())])).unwrap();
    let (session, schema) = (w.devs[0].session.clone().unwrap(), Schema::from_toml(SCHEMA).unwrap());
    let wrong = seal(w.devs[0].store.pending(readable, 1).unwrap().remove(0), ring.as_ref(), &schema).unwrap();
    let out = w.server.push(&session, readable, vec![wrong]).await.unwrap();
    let Incoming::PushResult { results, .. } = out.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, .. }));

    let cert = me.certify(id, &keys.public(), 1).to_bytes().unwrap();
    w.server.register_device(w.tenant, account, Some(id), &cert).await.unwrap();
    w.clock.fetch_add(2_500, Ordering::Relaxed);
    w.act(0, Event::Tick).await;
    assert_eq!(w.devs[0].store.pending(space, 10).unwrap(), vec![]);
    assert_eq!(w.devs[0].store.couldnt_sync().unwrap().len(), 0);
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq, Seq(2));
}

/// A device that was removed gets a refusal, not a wait: also on a connection from before it was registered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_devices_sealed_push_is_refused_for_good() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account]).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let before = w.devs[0].session.clone().unwrap();
    assert_eq!(before.sign_key, None);
    let rings = w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true]).await;
    let id = w.devs[0].store.device_id();
    assert!(w.server.revoke_device(w.tenant, account, id).await.unwrap());

    w.devs[0].store.write(space, |x| x.create("note", [("body", "late".into())])).unwrap();
    let cs = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let sealed = seal(cs, rings[0].as_ref(), &Schema::from_toml(SCHEMA).unwrap()).unwrap();
    let out = w.server.push(&before, space, vec![sealed]).await.unwrap();
    let Incoming::PushResult { results, .. } = out.reply else { panic!() };
    let PushOutcome::Rejected { kind, message, retryable } = &results[0].1 else { panic!("{results:?}") };
    assert_eq!((*kind, message.as_str(), *retryable), (ErrorKind::Forbidden, "this device was removed", false));
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq, Seq(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tampered_or_misplaced_envelopes_are_refused() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let member = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
    let space = w.space(SpaceMode::Private, member()).await;
    let readable = w.space(SpaceMode::Readable, member()).await;
    let rings = w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    let session = w.devs[0].session.clone().unwrap();
    let schema = Schema::from_toml(SCHEMA).unwrap();
    let refused = |p: teisync_server_core::Pushed| {
        let Incoming::PushResult { results, .. } = p.reply else { panic!() };
        assert!(
            matches!(results[0].1, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, .. }),
            "{results:?}"
        );
    };

    // The server refuses a sealed change whose ciphertext was changed after signing.
    w.devs[0].store.write(space, |x| x.create("note", [("body", "x".into())])).unwrap();
    let cs = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let Envelope::Sealed(mut bad) = seal(cs.clone(), rings[0].as_ref(), &schema).unwrap() else { panic!() };
    bad.ciphertext[0] ^= 1;
    refused(w.server.push(&session, space, vec![Envelope::Sealed(bad)]).await.unwrap());

    // A plain change in a private space, and a sealed one in a readable space.
    let mut plain = cs.clone();
    plain.device_seq = teisync_foundation::DeviceSeq(2);
    plain.change_id = teisync_foundation::ChangeId::new_random();
    refused(w.server.push(&session, space, vec![Envelope::Plain(plain)]).await.unwrap());
    rings[0].add_epoch(EpochKey::generate(readable, 1).unwrap());
    w.devs[0].store.write(readable, |x| x.create("note", [("body", "y".into())])).unwrap();
    let other = w.devs[0].store.pending(readable, 1).unwrap().remove(0);
    refused(w.server.push(&session, readable, vec![seal(other, rings[0].as_ref(), &schema).unwrap()]).await.unwrap());

    // A receiving device refuses a tampered change the server let through, and the stream goes on.
    let Envelope::Sealed(mut bad) = seal(cs, rings[0].as_ref(), &schema).unwrap() else { panic!() };
    bad.ciphertext[0] ^= 1;
    let have = w.devs[1].store.applied_seq(space).unwrap();
    let next = Seq(have.0 + 1);
    let run = Incoming::Changes { space, after: have, changes: vec![(next, Envelope::Sealed(bad))] };
    w.act(1, Event::Received(run)).await;
    let q = w.devs[1].store.quarantined().unwrap();
    assert_eq!(q.len(), 1);
    assert!(q[0].reason.contains("signature"), "{}", q[0].reason);
    assert_eq!(w.devs[1].store.applied_seq(space).unwrap(), next);
    assert_eq!(w.devs[1].engine.status(), SyncStatus::Live);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_past_the_limit_takes_what_fits_and_the_rest_comes_again() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account]).await;
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let config = teisync_server_core::Config { max_push_changes: 3, ..teisync_server_core::Config::default() };
    w.server = Server::new(w.server.store().clone(), Some(schema), Arc::new(Wall(w.clock.clone()))).with_config(config);
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;

    // Five changes in one push: three go in, two are refused for now, in order.
    for i in 0..5 {
        w.devs[0].store.write(space, |x| x.create("note", [("body", i.to_string().into())])).unwrap();
    }
    let session = w.devs[0].session.clone().unwrap();
    let changes: Vec<Envelope> = w.devs[0].store.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    let p = w.server.push(&session, space, changes.clone()).await.unwrap();
    assert_eq!(p.head, Seq(3));
    let Incoming::PushResult { results, .. } = p.reply else { panic!() };
    let ids: Vec<_> = changes.iter().map(Envelope::change_id).collect();
    assert_eq!(results.iter().map(|(c, _)| *c).collect::<Vec<_>>(), ids);
    assert!(results[..3].iter().all(|(_, o)| matches!(o, PushOutcome::Accepted(_))), "{results:?}");
    assert!(
        results[3..]
            .iter()
            .all(|(_, o)| matches!(o, PushOutcome::Rejected { kind: ErrorKind::Quota, retryable: true, .. })),
        "{results:?}"
    );

    // The device's own engine gets the same answer: the server took part of the batch, so the rest goes up again
    // at once, without a pause.
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[0].store.pending(space, 10).unwrap(), vec![]);
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq, Seq(5));
}

/// What a push may read cuts a device's batch, and its engine sends the rest at once. A change of too many ops goes to
/// the changes that couldn't sync, with the reason: it isn't sent again, and the ones around it are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_gets_past_the_limits_of_a_push() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account]).await;
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut config = teisync_server_core::Config { max_push_stored_bytes: 5_000, ..Default::default() };
    config.limits.max_change_ops = 10;
    w.server = Server::new(w.server.store().clone(), Some(schema), Arc::new(Wall(w.clock.clone()))).with_config(config);
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let notes: Vec<_> = (0..12)
        .map(|_| w.devs[0].store.write(space, |x| x.create("note", [("body", "x".repeat(1_000).into())])).unwrap().0)
        .collect();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq, Seq(12));

    // Each edit touches a note of 1,000 bytes: four fit a push. The sixth has too many ops.
    for (i, &note) in notes.iter().enumerate() {
        let edited = if i == 5 { &notes[..11] } else { &[note] };
        let write = |x: &mut teisync_store::Writer<'_>| {
            edited.iter().try_for_each(|n| x.set("note", *n, "body", format!("edit {i}")))
        };
        w.devs[0].store.write(space, write).unwrap();
    }
    w.act(0, Event::LocalWrite(space)).await;
    let d = &w.devs[0];
    assert_eq!(d.store.pending(space, 100).unwrap(), vec![]);
    let refused = d.store.couldnt_sync().unwrap();
    let why = "a change of 11 ops; the limit is 10 (write fewer records at a time)";
    assert_eq!((refused.len(), refused[0].1.as_str(), refused[0].2.as_str()), (1, "too_large", why));
    // What it wrote is gone from the device, and every other edit is in.
    for (i, &note) in notes.iter().enumerate() {
        let body = d.store.get(space, "note", note).unwrap().unwrap().get("body");
        let want = if i == 5 { "x".repeat(1_000) } else { format!("edit {i}") };
        assert_eq!(body, want.into(), "note {i}");
    }
    // One entry in the log for each, the refused one too: nothing was sent twice.
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq, Seq(12 + 11));
    let pushes = d.received.iter().filter(|m| matches!(m, Incoming::PushResult { .. })).count();
    assert_eq!(pushes, 1 + 3, "the creates, then the edits a few at a time");
}

/// Records that point strict refs at each other (design §4.2) and take more than one change to move: the server
/// takes every change, so all of them live in the target with their refs, and none is lost to both spaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_of_several_changes_keeps_strict_refs() {
    const N: usize = teisync_merge::MAX_CHANGE_OPS + 50;
    let schema = "version = 1\n[collections.note]\nid = 1\n\
                  fields = { next = { tag = 1, type = \"ref<note>\", strict = true } }\n";
    // The first points at the last; each points at the next; and those with the last pointing back at the first,
    // which no order of whole records satisfies.
    for (name, refs) in [
        ("one", vec![(0, N - 1)]),
        ("chain", (1..N).map(|i| (i - 1, i)).collect()),
        ("ring", (0..N).map(|i| (i, (i + 1) % N)).collect()),
    ] {
        let account = AccountId::new_random();
        let mut w = World::with_schema(&[account], schema).await;
        let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
        let (from, to) = (w.space(SpaceMode::Readable, admin()).await, w.space(SpaceMode::Readable, admin()).await);
        w.act(0, Event::Start).await;
        let ids: Vec<_> = (0..N as u64).map(teisync_foundation::RecordId::new_v7).collect();
        let s = &mut w.devs[0].store;
        for ids in ids.chunks(5_000) {
            s.write(from, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, []))).unwrap();
        }
        for refs in refs.chunks(5_000) {
            let point = |x: &mut teisync_store::Writer<'_>, at: usize, to: usize| {
                x.set("note", ids[at], "next", Value::Uuid(*ids[to].as_bytes()))
            };
            s.write(from, |x| refs.iter().try_for_each(|(at, to)| point(x, *at, *to))).unwrap();
        }
        w.act(0, Event::LocalWrite(from)).await;

        let records: Vec<_> =
            ids.iter().map(|id| teisync_store::RecordRef { collection: "note".into(), id: *id }).collect();
        assert_eq!(w.devs[0].store.move_records(from, to, &records).unwrap(), N);
        w.act(0, Event::LocalWrite(to)).await;
        w.act(0, Event::LocalWrite(from)).await;
        let s = &w.devs[0].store;
        let refused: Vec<_> = s.couldnt_sync().unwrap().into_iter().map(|(_, code, why)| (code, why)).collect();
        assert_eq!(refused, [], "{name}");
        assert_eq!((s.pending(from, 10).unwrap(), s.pending(to, 10).unwrap()), (vec![], vec![]), "{name}");
        let live = |space| s.list(space, "note", false).unwrap();
        assert_eq!((live(from).len(), live(to).len()), (0, N), "{name}");
        let next: HashMap<_, _> = live(to).iter().map(|r| (r.id, r.get("next"))).collect();
        for (at, to) in refs {
            assert_eq!(next[&ids[at]], Value::Uuid(*ids[to].as_bytes()), "{name}: note {at}");
        }
    }
}

/// An import of more records than one of its changes holds, whose strict refs point at a record of a later one: the
/// server takes them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_of_several_changes_keeps_strict_refs() {
    let schema = "version = 1\n[collections.note]\nid = 1\n\
                  fields = { next = { tag = 1, type = \"ref<note>\", strict = true } }\n";
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account], schema).await;
    let admin = vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
    let into = w.space(SpaceMode::Readable, admin).await;
    w.act(0, Event::Start).await;
    let s = &mut w.devs[0].store;
    let guest = s.create_local_space("guest").unwrap();
    let ids: Vec<_> = (1..=150).map(teisync_foundation::RecordId::new_v7).collect();
    let last = || [("next", Value::Uuid(*ids[149].as_bytes()))];
    s.write(guest, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, last()))).unwrap();
    assert_eq!(s.import_local(guest, into).unwrap().records, 150);
    w.act(0, Event::LocalWrite(into)).await;
    let s = &w.devs[0].store;
    assert_eq!((s.couldnt_sync().unwrap(), s.pending(into, 10).unwrap()), (vec![], vec![]));
    assert_eq!(s.list(into, "note", false).unwrap().len(), 150);
}

/// A strict ref to a record that is redirected (design §4.3) counts when the record its redirects lead to is live. In a
/// move or an import of several changes, what makes that one live, or a redirect that leads to a live one, goes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_changes_keep_strict_refs_through_redirects() {
    let schema = "version = 1\n[collections.note]\nid = 1\n\
                  fields = { next = { tag = 1, type = \"ref<note>\", strict = true } }\n";
    for (import, restored) in [(false, true), (false, false), (true, false)] {
        let account = AccountId::new_random();
        let mut w = World::with_schema(&[account], schema).await;
        let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
        let (team, to) = (w.space(SpaceMode::Readable, admin()).await, w.space(SpaceMode::Readable, admin()).await);
        w.act(0, Event::Start).await;
        let s = &mut w.devs[0].store;
        let from = if import { s.create_local_space("guest").unwrap() } else { team };
        let n = if import { 150 } else { teisync_merge::MAX_CHANGE_OPS + 50 };
        let [live, trashed, pointed] = [1, 2, 3].map(teisync_foundation::RecordId::new_v7);
        let ids: Vec<_> = (0..n as u64).map(|i| teisync_foundation::RecordId::new_v7(10 + i)).collect();
        // The target has a record redirected to one in Trash.
        s.write(to, |x| {
            [live, trashed, pointed].iter().try_for_each(|id| x.create_with_id("note", *id, []))?;
            x.redirect("note", pointed, trashed)?;
            x.delete("note", trashed)
        })
        .unwrap();
        if restored {
            // It is in Trash too, and the move restores both.
            s.write(to, |x| x.delete("note", pointed)).unwrap();
            s.write(from, |x| [trashed, pointed].iter().try_for_each(|id| x.create_with_id("note", *id, []))).unwrap();
        } else {
            // The source redirects it to a live one.
            s.write(from, |x| {
                x.create_with_id("note", pointed, [])?;
                x.redirect("note", pointed, live)
            })
            .unwrap();
        }
        let next = || [("next", Value::Uuid(*pointed.as_bytes()))];
        for ids in ids.chunks(5_000) {
            s.write(from, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, next()))).unwrap();
        }
        w.act(0, Event::LocalWrite(to)).await;
        w.act(0, Event::LocalWrite(team)).await;

        let s = &mut w.devs[0].store;
        if import {
            assert_eq!(s.import_local(from, to).unwrap().records, n + 1);
        } else {
            let mut records = vec![pointed];
            records.extend(&ids);
            records.extend(restored.then_some(trashed));
            let records: Vec<_> =
                records.into_iter().map(|id| teisync_store::RecordRef { collection: "note".into(), id }).collect();
            assert_eq!(s.move_records(from, to, &records).unwrap(), records.len());
        }
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        let refused: Vec<_> = s.couldnt_sync().unwrap().into_iter().map(|(_, code, why)| (code, why)).collect();
        assert_eq!(refused, [], "import {import}, restored {restored}");
        assert_eq!(s.pending(to, 10).unwrap(), vec![]);
        for id in &ids {
            let row = s.get(to, "note", *id).unwrap().unwrap();
            assert_eq!((row.deleted, row.get("next")), (false, Value::Uuid(*pointed.as_bytes())));
        }
    }
}

/// Notes with a strict ref to another note and a text, which a device writes in small changes of its own.
const LINKED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, next = { tag = 2, type = "ref<note>", strict = true }, more = { tag = 3, type = "text" } }
"#;

/// Writes `n` notes with `bytes` of text each, one change per note, each pointing at the one after it.
fn linked_notes(s: &mut Store, space: SpaceId, n: usize, bytes: usize) -> Vec<teisync_foundation::RecordId> {
    let ids: Vec<_> = (0..n as u64).map(teisync_foundation::RecordId::new_v7).collect();
    for (i, id) in ids.iter().enumerate().rev() {
        let next = ids.get(i + 1).map_or(Value::Null, |to| Value::Uuid(*to.as_bytes()));
        s.write(space, |x| x.create_with_id("note", *id, [("body", "x".repeat(bytes).into()), ("next", next)]))
            .unwrap();
    }
    ids
}

fn note_refs(ids: &[teisync_foundation::RecordId]) -> Vec<teisync_store::RecordRef> {
    ids.iter().map(|id| teisync_store::RecordRef { collection: "note".into(), id: *id }).collect()
}

fn refusals(s: &Store) -> Vec<(String, String)> {
    s.couldnt_sync().unwrap().into_iter().map(|(_, code, why)| (code, why)).collect()
}

/// A world with one device, live, and two spaces of its account.
async fn two_spaces(schema: &str, mode: SpaceMode, max_change_bytes: Option<usize>) -> (World, SpaceId, SpaceId) {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account], schema).await;
    if let Some(n) = max_change_bytes {
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let mut config = teisync_server_core::Config::default();
        config.limits.max_change_bytes = n;
        w.server =
            Server::new(w.server.store().clone(), Some(schema), Arc::new(Wall(w.clock.clone()))).with_config(config);
    }
    let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
    let (from, to) = (w.space(SpaceMode::Readable, admin()).await, w.space(mode, admin()).await);
    if mode == SpaceMode::Private {
        w.private(to, &EpochKey::generate(to, 1).unwrap(), &[true]).await;
    }
    w.act(0, Event::Start).await;
    (w, from, to)
}

/// A move in chunks follows redirects as the server does (design §4.3): the record a strict ref leads to goes in the
/// same chunk or an earlier one, and a ref that leads to no live record is left out, whatever the record it names is
/// itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_chunks_of_a_move_follow_redirects() {
    let note = |id| teisync_store::RecordRef { collection: "note".into(), id };
    for case in
        ["both restored", "redirected here", "leads to one in Trash", "leads to a live one", "leads to one left behind"]
    {
        let (mut w, from, to) = two_spaces(LINKED, SpaceMode::Readable, None).await;
        let s = &mut w.devs[0].store;
        let [live, trashed, pointed] = [1, 2, 3].map(teisync_foundation::RecordId::new_v7);
        let ids: Vec<_> = (10..260).map(teisync_foundation::RecordId::new_v7).collect();
        // The record they point at is redirected in the target, to one in Trash there or a live one.
        let (leads_to, gone) = match case {
            "leads to one in Trash" => (trashed, vec![trashed]),
            "leads to a live one" => (live, vec![pointed]),
            "leads to one left behind" => (pointed, vec![]),
            "redirected here" => (trashed, vec![trashed, pointed, live]),
            _ => (trashed, vec![trashed, pointed]),
        };
        let mut held = vec![pointed];
        held.extend((leads_to != pointed).then_some(leads_to));
        held.extend((case == "redirected here").then_some(live));
        s.write(to, |x| {
            held.iter().try_for_each(|id| x.create_with_id("note", *id, []))?;
            x.redirect("note", pointed, if leads_to == pointed { live } else { leads_to })?;
            gone.iter().try_for_each(|id| x.delete("note", *id))
        })
        .unwrap();
        // What the first notes need comes last, or stays behind.
        let mut records = vec![pointed];
        records.extend(&ids);
        match case {
            "both restored" => records.push(trashed),
            "redirected here" => records.push(live),
            _ => records = ids.clone(),
        }
        s.write(from, |x| {
            [live, trashed, pointed].iter().try_for_each(|id| x.create_with_id("note", *id, []))?;
            if case == "redirected here" {
                x.redirect("note", pointed, live)?;
            }
            let next = || [("next", Value::Uuid(*pointed.as_bytes()))];
            ids.iter().try_for_each(|id| x.create_with_id("note", *id, next()))
        })
        .unwrap();
        w.act(0, Event::LocalWrite(to)).await;
        w.act(0, Event::LocalWrite(from)).await;

        let s = &mut w.devs[0].store;
        let records: Vec<_> = records.into_iter().map(note).collect();
        let chunks = s.move_chunks(from, to, &records).unwrap();
        assert!(chunks.len() > 1);
        for chunk in chunks {
            s.copy_records(from, to, &chunk).unwrap();
        }
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        assert_eq!((refusals(s), s.pending(to, 10).unwrap()), (vec![], vec![]), "{case}");
        let want = if case == "leads to one in Trash" { Value::Null } else { Value::Uuid(*pointed.as_bytes()) };
        for id in &ids {
            assert_eq!(s.get(to, "note", *id).unwrap().unwrap().get("next"), want, "{case}");
        }
    }
}

/// Notes that are too much for one change together, though each came in one of its own (the limit is 1 MiB a
/// change): moved or imported, they go as several, in a readable space and sealed in a private one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_or_an_import_of_large_records_fits_the_byte_limit() {
    for mode in [SpaceMode::Readable, SpaceMode::Private] {
        for import in [false, true] {
            let (mut w, from, to) = two_spaces(LINKED, mode, None).await;
            let s = &mut w.devs[0].store;
            let (n, bytes) = if import { (100, 12 << 10) } else { (200, 6 << 10) };
            let ids = if import {
                let guest = s.create_local_space("guest").unwrap();
                let ids = linked_notes(s, guest, n, bytes);
                assert_eq!(s.import_local(guest, to).unwrap().records, n);
                ids
            } else {
                let ids = linked_notes(s, from, n, bytes);
                assert_eq!(s.copy_records(from, to, &note_refs(&ids)).unwrap(), n);
                ids
            };
            w.act(0, Event::LocalWrite(to)).await;
            let s = &w.devs[0].store;
            assert_eq!(refusals(s), [], "{mode:?}, import {import}");
            assert_eq!(s.pending(to, 10).unwrap(), vec![]);
            for (i, id) in ids.iter().enumerate() {
                let next = ids.get(i + 1).map_or(Value::Null, |to| Value::Uuid(*to.as_bytes()));
                assert_eq!(s.get(to, "note", *id).unwrap().unwrap().get("next"), next, "note {i}");
            }
        }
    }
}

/// A sealed change whose header is as large as it gets, naming the months of a thousand records, still fits when the
/// body fills its part.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_part_leaves_room_for_its_header() {
    const MONTH: u64 = 31 * 24 * 3_600_000;
    // Loading by recency makes the header name months.
    let schema = LINKED
        .replace("id = 1\n", "id = 1\nload = { instant_within = \"30d\", by = \"at\" }\n")
        .replace("fields = { ", "fields = { at = { tag = 4, type = \"i64\" }, ");
    let (mut w, from, to) = two_spaces(&schema, SpaceMode::Private, None).await;
    let s = &mut w.devs[0].store;
    let ids: Vec<_> = (0..1_500).map(|n| teisync_foundation::RecordId::new_v7(n * MONTH)).collect();
    let body = || Value::from("x".repeat(960));
    for ids in ids.chunks(500) {
        s.write(from, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, [("body", body())]))).unwrap();
    }
    s.copy_records(from, to, &note_refs(&ids)).unwrap();
    let parts: Vec<usize> = s.pending(to, 10).unwrap().iter().map(|cs| cs.ops.len()).collect();
    assert!(parts.len() == 2 && parts[0] <= teisync_merge::MAX_MONTHS, "{parts:?}");
    w.act(0, Event::LocalWrite(to)).await;
    assert_eq!(refusals(&w.devs[0].store), []);
    let bodies = w.stored_bodies(to).await;
    assert_eq!(bodies.len(), 2, "each part went as it was written");
    assert!(bodies[0].len() > 15 << 16, "{} bytes", bodies[0].len());
    let sealed: teisync_crypto::sealed::SealedChange = postcard::from_bytes(&bodies[0]).unwrap();
    assert!(sealed.header.ext.values().any(|b| b.len() > 17_000), "it names the months");
}

/// A record that grew past what one change takes goes alone: the server refuses only that one, which stays where it
/// was and is listed with `too_large`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_too_large_for_a_change_stays_and_the_others_go() {
    for import in [false, true] {
        let (mut w, team, to) = two_spaces(LINKED, SpaceMode::Readable, None).await;
        let s = &mut w.devs[0].store;
        let from = if import { s.create_local_space("guest").unwrap() } else { team };
        let ids = linked_notes(s, from, 5, 600 << 10);
        // The first (nothing points at it) gets as much again in another field.
        s.write(from, |x| x.set("note", ids[0], "more", "y".repeat(600 << 10))).unwrap();
        if import {
            s.import_local(from, to).unwrap();
        } else {
            s.copy_records(from, to, &note_refs(&ids)).unwrap();
        }
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        let refused = s.couldnt_sync().unwrap();
        assert_eq!(refused.iter().map(|(_, code, _)| code.as_str()).collect::<Vec<_>>(), ["too_large"]);
        assert_eq!(refused[0].0.ops.iter().filter_map(teisync_merge::Op::record).collect::<Vec<_>>(), [ids[0]]);
        assert_eq!(s.list(to, "note", false).unwrap().len(), 4, "import {import}");
        assert_eq!(s.list(from, "note", false).unwrap().len(), 5, "import {import}");
    }
}

/// A change an app built before the byte limit counted was refused whole, after the app was updated or against a
/// server with a smaller limit: its records go again in smaller changes, and one whose strict ref waited for them
/// goes again after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_the_server_finds_too_large_goes_again_in_smaller_ones() {
    for (mode, limit) in
        [(SpaceMode::Readable, None), (SpaceMode::Private, None), (SpaceMode::Readable, Some(64 << 10))]
    {
        let (mut w, _, to) = two_spaces(LINKED, mode, limit).await;
        let s = &mut w.devs[0].store;
        let ids: Vec<_> = (0..101).map(teisync_foundation::RecordId::new_v7).collect();
        // As such an app wrote an import: a hundred records in a change, whatever their size.
        for part in ids.chunks(100) {
            s.write(to, |x| {
                x.mutation(teisync_store::IMPORT_MUTATION, 1, Value::Null);
                part.iter().try_for_each(|id| {
                    let next = if *id == ids[100] { Value::Uuid(*ids[7].as_bytes()) } else { Value::Null };
                    x.create_with_id("note", *id, [("body", "x".repeat(12 << 10).into()), ("next", next)])
                })
            })
            .unwrap();
        }
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        assert_eq!(refusals(s), [], "{mode:?}, {limit:?}");
        assert_eq!(s.pending(to, 10).unwrap(), vec![]);
        assert_eq!(s.list(to, "note", false).unwrap().len(), 101);
        let head = w.server.store().space_head(w.tenant, to).await.unwrap().seq;
        assert!(head.0 >= 3, "{head:?}");
    }
}

/// An app from before this wrote a move's copies in one change too large to send, with null for a strict ref to a
/// record of the next one, and was updated before it had sent them. Going on, the move ends with every record in the
/// target as its author's, refs and all, on other devices too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_an_older_app_left_unsent_is_finished() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account], LINKED).await;
    let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
    let (from, to) = (w.space(SpaceMode::Readable, admin()).await, w.space(SpaceMode::Readable, admin()).await);
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    w.devs[0].online = false;
    let s = &mut w.devs[0].store;
    let ids = linked_notes(s, from, 201, 6 << 10);
    s.write(to, |x| {
        x.mutation(teisync_store::LEAVE_MUTATION, 1, Value::from(to.to_string()));
        ids[..200].iter().enumerate().try_for_each(|(i, id)| {
            let next = if i == 199 { Value::Null } else { Value::Uuid(*ids[i + 1].as_bytes()) };
            x.create_with_id("note", *id, [("body", "x".repeat(6 << 10).into()), ("next", next)])
        })
    })
    .unwrap();
    let me = teisync_store::Author::Account(account);
    // Twice, as an app that calls again.
    for _ in 0..2 {
        let s = &mut w.devs[0].store;
        let own = s.records_created_by(from, me).unwrap();
        assert_eq!(own.len(), 201);
        for chunk in s.move_chunks(from, to, &own).unwrap() {
            s.copy_records(from, to, &chunk).unwrap();
        }
        s.finish_moved(from, to, me).unwrap();
        if !w.devs[0].online {
            w.devs[0].online = true;
            w.act(0, Event::Start).await;
        }
        w.act(0, Event::LocalWrite(from)).await;
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        assert_eq!(s.pending(to, 10).unwrap(), vec![]);
        assert_eq!((s.refused_copies(from, to).unwrap(), refusals(s)), (0, vec![]));
    }
    for d in &w.devs {
        let rows: HashMap<_, _> = d.store.list(to, "note", false).unwrap().into_iter().map(|r| (r.id, r)).collect();
        assert_eq!(rows.len(), 201);
        for (i, id) in ids.iter().enumerate() {
            let next = ids.get(i + 1).map_or(Value::Null, |to| Value::Uuid(*to.as_bytes()));
            let row = &rows[id];
            assert_eq!((row.get("next"), row.get("body")), (next, "x".repeat(6 << 10).into()), "note {i}");
            assert!(row.created.is_some(), "note {i} was created");
        }
    }
}

fn points_at(id: teisync_foundation::RecordId) -> Value {
    Value::Uuid(*id.as_bytes())
}

fn kib(c: &str, n: usize) -> Value {
    c.repeat(n << 10).into()
}

fn body(s: &Store, space: SpaceId, id: teisync_foundation::RecordId) -> Value {
    s.get(space, "note", id).unwrap().unwrap().get("body")
}

fn next(s: &Store, space: SpaceId, id: teisync_foundation::RecordId) -> Value {
    s.get(space, "note", id).unwrap().unwrap().get("next")
}

impl World {
    fn disconnect(&mut self, i: usize) {
        let now = self.now();
        let d = &mut self.devs[i];
        d.online = false;
        d.engine.handle(&mut d.store, now, Event::Disconnected).unwrap();
        d.session = None;
        d.inbox.clear();
    }

    async fn reconnect(&mut self, i: usize) {
        self.devs[i].online = true;
        self.devs[i].server = ServerCodec::new();
        self.later(60_000);
        self.act(i, Event::Tick).await;
    }

    fn later(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::Relaxed);
    }

    /// Two live devices of one account, and two readable spaces of it.
    async fn two_devices(schema: &str) -> (Self, SpaceId, SpaceId) {
        let account = AccountId::new_random();
        let mut w = Self::with_schema(&[account, account], schema).await;
        let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
        let (from, to) = (w.space(SpaceMode::Readable, admin()).await, w.space(SpaceMode::Readable, admin()).await);
        w.act(0, Event::Start).await;
        w.act(1, Event::Start).await;
        let named: Vec<_> = w.devs.iter().map(|d| (d.store.device_id(), account)).collect();
        for d in &mut w.devs {
            d.store.set_authors(from, &named, &[]).unwrap();
            d.store.set_authors(to, &named, &[]).unwrap();
        }
        (w, from, to)
    }

    /// The copies of a move, as `Client::leave_with` makes them; `between` runs after each chunk, where the store's
    /// lock is let go of.
    fn copy(&mut self, i: usize, from: SpaceId, to: SpaceId, mut between: impl FnMut(&mut Store, usize)) {
        let me = self.author(i, from);
        let s = &mut self.devs[i].store;
        let records = s.records_created_by(from, me).unwrap();
        for (n, chunk) in s.move_chunks(from, to, &records).unwrap().into_iter().enumerate() {
            s.copy_records(from, to, &chunk).unwrap();
            between(s, n);
        }
        s.finish_moved(from, to, me).unwrap();
    }

    /// The other half, once the server has the copies: how many records it marked, and how many changes it refused.
    async fn mark(&mut self, i: usize, from: SpaceId, to: SpaceId) -> (usize, usize) {
        self.act(i, Event::LocalWrite(to)).await;
        let me = self.author(i, from);
        let s = &mut self.devs[i].store;
        assert_eq!(s.pending(to, 1).unwrap(), []);
        let refused = s.refused_copies(from, to).unwrap();
        if refused > 0 {
            return (0, refused);
        }
        let mut n = 0;
        for chunk in s.records_created_by(from, me).unwrap().chunks(teisync_store::LEAVE_CHUNK) {
            n += s.mark_moved_of(from, to, me, chunk).unwrap();
        }
        self.act(i, Event::LocalWrite(from)).await;
        let s = &self.devs[i].store;
        (n, s.refused_copies(from, to).unwrap() + s.refused_marks(from, to).unwrap())
    }
}

/// What the app writes in the source after a record's copy was made (while the copy waits for the server, or between
/// two chunks) keeps the record there until a later round has brought it over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_edited_during_its_move_is_copied_again_before_it_leaves() {
    let (mut w, from, to) = two_spaces(LINKED, SpaceMode::Readable, None).await;
    let ids = linked_notes(&mut w.devs[0].store, from, 401, 10);
    w.act(0, Event::LocalWrite(from)).await;
    let (holder, target) = (ids[400], ids[30]);
    w.later(100);
    w.copy(0, from, to, |s, n| {
        if n == 0 {
            assert!(s.get(to, "note", holder).unwrap().is_some(), "copied in the first chunk");
            s.write(from, |x| x.set("note", holder, "next", points_at(target))).unwrap();
        }
    });
    w.later(100);
    let s = &mut w.devs[0].store;
    s.write(from, |x| x.set("note", ids[0], "body", "edited")).unwrap();
    let (late, _) = s.write(from, |x| x.create("note", [("body", "made late".into())])).unwrap();
    s.write(from, |x| x.set("note", ids[1], "next", points_at(late))).unwrap();

    assert_eq!(w.mark(0, from, to).await, (398, 0), "all but the three edited and the new one");
    w.copy(0, from, to, |_, _| ());
    assert_eq!(w.mark(0, from, to).await, (4, 0));
    let s = &w.devs[0].store;
    assert_eq!(s.list(from, "note", false).unwrap().len(), 0);
    assert_eq!((body(s, to, ids[0]), body(s, to, late)), ("edited".into(), "made late".into()));
    assert_eq!((next(s, to, holder), next(s, to, ids[1])), (points_at(target), points_at(late)));

    // An editor still open on a record that has left: what it saves there comes along too.
    let me = teisync_store::Author::Account(w.devs[0].account);
    w.later(100);
    let s = &mut w.devs[0].store;
    assert_eq!(s.left_to_move(from, to, me).unwrap(), 0);
    s.write(from, |x| x.set("note", ids[2], "body", "saved after it left")).unwrap();
    assert_eq!(s.left_to_move(from, to, me).unwrap(), 1);
    w.copy(0, from, to, |_, _| ());
    assert_eq!(w.mark(0, from, to).await, (0, 0));
    let s = &w.devs[0].store;
    assert_eq!((s.left_to_move(from, to, me).unwrap(), body(s, to, ids[2])), (0, "saved after it left".into()));
}

/// What anyone does to a copy while the move goes on stays: what they count and collect there, what they take away, and
/// that they put it in Trash. What the source counts and collects meanwhile comes along, once, whichever device of the
/// account goes on with the move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_done_to_a_copy_during_its_move_stays() {
    for (by, mover) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        let (mut w, from, to) = World::two_devices(TALLIED).await;
        let ids: Vec<_> = (0..4).map(teisync_foundation::RecordId::new_v7).collect();
        let (note, binned, back, still) = (ids[0], ids[1], ids[2], ids[3]);
        let s = &mut w.devs[0].store;
        s.write(from, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, [("likes", 3.into())]))).unwrap();
        s.write(from, |x| {
            for tag in ["kept", "gone here", "gone there"] {
                x.set_add("note", note, "tags", tag)?;
                x.map_set_add("note", note, "marks", "a", tag)?;
            }
            x.map_add("note", note, "votes", "a", 4)
        })
        .unwrap();
        w.act(0, Event::LocalWrite(from)).await;
        w.copy(0, from, to, |_, _| ());
        w.act(0, Event::LocalWrite(to)).await;

        w.later(100);
        let s = &mut w.devs[by].store;
        s.write(to, |x| {
            x.add("note", note, "likes", 5)?;
            x.map_add("note", note, "votes", "a", 6)?;
            x.map_add("note", note, "votes", "b", 1)?;
            x.set_add("note", note, "tags", "new there")?;
            x.set_remove("note", note, "tags", "gone there")?;
            x.map_set_remove("note", note, "marks", "a", "gone there")?;
            x.delete("note", binned)?;
            x.delete("note", back)
        })
        .unwrap();
        w.act(by, Event::LocalWrite(to)).await;
        w.later(100);
        let s = &mut w.devs[by].store;
        s.write(from, |x| {
            x.add("note", note, "likes", -1)?;
            x.map_add("note", note, "votes", "c", 2)?;
            x.set_add("note", note, "tags", "new here")?;
            x.set_remove("note", note, "tags", "gone here")?;
            x.map_set_remove("note", note, "marks", "a", "gone here")?;
            x.set("note", back, "body", "edited since")
        })
        .unwrap();
        w.act(by, Event::LocalWrite(from)).await;

        w.later(100);
        // Left as it was in the source: it goes, and its copy stays in Trash.
        assert_eq!(w.mark(mover, from, to).await, (2, 0), "by {by}, moved by {mover}");
        for _ in 0..3 {
            w.later(100);
            w.copy(mover, from, to, |_, _| ());
            assert_eq!(w.mark(mover, from, to).await.1, 0);
        }
        for d in &w.devs {
            let row = |id| d.store.get(to, "note", id).unwrap().unwrap();
            let set = |l: &[&str]| l.iter().map(|t| (*t).to_owned()).collect::<BTreeSet<_>>();
            let want = Tallies {
                likes: 7,
                tags: set(&["kept", "new here", "new there"]),
                votes: [("a", 10), ("b", 1), ("c", 2)].map(|(k, n)| (k.to_owned(), n)).into(),
                marks: [("a".to_owned(), set(&["kept"]))].into(),
            };
            assert_eq!(Tallies::of(&row(note)), want, "by {by}, moved by {mover}");
            assert_eq!([note, binned, back, still].map(|id| row(id).deleted), [false, true, false, false]);
            assert_eq!(body(&d.store, to, back), "edited since".into());
            assert_eq!(d.store.list(from, "note", false).unwrap(), vec![]);
        }
    }
}

/// Copies that point at each other, both put in Trash before their records left: they leave, and what points at one
/// comes over without that ref.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_leave_whose_copies_went_to_trash() {
    let (mut w, from, to) = two_spaces(LINKED, SpaceMode::Readable, None).await;
    let s = &mut w.devs[0].store;
    let ids = linked_notes(s, from, 2, 1);
    s.write(from, |x| x.set("note", ids[1], "next", points_at(ids[0]))).unwrap();
    w.act(0, Event::LocalWrite(from)).await;
    w.copy(0, from, to, |_, _| ());
    w.act(0, Event::LocalWrite(to)).await;
    w.later(100);
    let s = &mut w.devs[0].store;
    s.write(to, |x| ids.iter().try_for_each(|id| x.delete("note", *id))).unwrap();
    let (late, _) = s.write(from, |x| x.create("note", [("next", points_at(ids[0]))])).unwrap();
    w.copy(0, from, to, |_, _| ());
    assert_eq!(w.mark(0, from, to).await, (3, 0));
    let s = &w.devs[0].store;
    assert_eq!(refusals(s), vec![]);
    assert_eq!(s.list(from, "note", false).unwrap(), vec![]);
    assert_eq!(s.list(to, "note", false).unwrap().iter().map(|r| r.id).collect::<Vec<_>>(), vec![late]);
    assert_eq!(next(s, to, late), Value::Null);
}

/// Notes the app wrote under an imported one, each under the one before, while the import waited: when its parts go
/// again (they are too large, or point at each other), the whole chain goes again behind them, and nothing is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_written_under_a_waiting_part_comes_along() {
    for (kib, limit, chain) in [(0, None, 3), (4, Some(64 << 10), 3), (4, Some(64 << 10), 40), (4, Some(12 << 10), 10)]
    {
        let (mut w, _, to) = two_spaces(LINKED, SpaceMode::Readable, limit).await;
        let ids: Vec<_> = (0..200).map(teisync_foundation::RecordId::new_v7).collect();
        let s = &mut w.devs[0].store;
        for part in [0..100, 100..200] {
            s.write(to, |x| {
                x.mutation(teisync_store::IMPORT_MUTATION, 1, Value::Null);
                part.clone().try_for_each(|i| {
                    // Small ones point at a note of the other part, and it back.
                    let next = if kib == 0 { points_at(ids[(i + 100) % 200]) } else { Value::Null };
                    x.create_with_id("note", ids[i], [("body", self::kib("x", kib)), ("next", next)])
                })
            })
            .unwrap();
        }
        let mut typed = vec![ids[3]];
        for _ in 0..chain {
            let under = points_at(typed[typed.len() - 1]);
            typed.push(s.write(to, |x| x.create("note", [("body", "typed".into()), ("next", under)])).unwrap().0);
        }
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        assert_eq!((refusals(s), s.pending(to, 1).unwrap()), (vec![], vec![]), "{kib} KiB, limit {limit:?}, {chain}");
        assert_eq!(s.list(to, "note", false).unwrap().len(), 200 + chain);
        for under in typed.windows(2) {
            assert_eq!(next(s, to, under[1]), points_at(under[0]));
        }
    }
}

/// Parts of an import as the released app wrote them, 100 records a change whatever their refs, that point at each
/// other: they go again together, in an order the server takes, and not over and over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parts_that_point_at_each_other_go_again_together() {
    // A field a later write can't stand in for goes with its record, so those records go in one change.
    let fixed = LINKED.replace("strict = true", "strict = true, merge = \"immutable\"");
    // Two parts, then a circle through all of them, then each pointing at the next.
    let at: [fn(usize) -> Option<usize>; 3] = [
        |i| [(50, 150), (150, 50)].iter().find(|(a, _)| *a == i).map(|(_, b)| *b),
        |i| Some((i + 100) % 1_000),
        |i| Some(i + 100).filter(|i| *i < 1_000),
    ];
    for (schema, at, n) in
        [LINKED, &fixed].into_iter().flat_map(|s| [(s, at[0], 200), (s, at[1], 1_000), (s, at[2], 1_000)])
    {
        let (mut w, _, to) = two_spaces(schema, SpaceMode::Readable, None).await;
        let ids: Vec<_> = (0..n as u64).map(teisync_foundation::RecordId::new_v7).collect();
        let s = &mut w.devs[0].store;
        for part in (0..n).collect::<Vec<_>>().chunks(100) {
            s.write(to, |x| {
                x.mutation(teisync_store::IMPORT_MUTATION, 1, Value::Null);
                part.iter().try_for_each(|&i| {
                    let next = at(i).map_or(Value::Null, |to| points_at(ids[to]));
                    x.create_with_id("note", ids[i], [("body", "a guest's".into()), ("next", next)])
                })
            })
            .unwrap();
        }
        // What the app wrote on one since goes after it.
        s.write(to, |x| x.set("note", ids[7], "body", "edited")).unwrap();
        w.act(0, Event::LocalWrite(to)).await;
        let s = &mut w.devs[0].store;
        assert_eq!((s.pending(to, 1).unwrap(), refusals(s)), (vec![], vec![]));
        for (i, id) in ids.iter().enumerate() {
            let want = at(i).map_or(Value::Null, |to| points_at(ids[to]));
            assert_eq!(next(s, to, *id), want, "note {i}");
        }
        assert_eq!(body(s, to, ids[7]), "edited".into());
        s.write(to, |x| x.set("note", ids[8], "body", "last")).unwrap();
        let used = s.pending(to, 1).unwrap()[0].device_seq.0;
        assert!(used <= 40, "{n} notes took {used} changes");
    }
}

/// Another device of the account moved the same records and edited them there, while this one was offline with an older
/// build's change that is too large: written again in parts, it brings nothing back that they changed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_written_again_leaves_later_edits_of_other_devices_alone() {
    let (mut w, from, to) = World::two_devices(LINKED).await;
    let ids = linked_notes(&mut w.devs[0].store, from, 150, 8 << 10);
    w.act(0, Event::LocalWrite(from)).await;
    assert_eq!(w.devs[1].store.list(from, "note", false).unwrap().len(), 150);
    w.disconnect(0);
    w.devs[0]
        .store
        .write(to, |x| {
            x.mutation(teisync_store::LEAVE_MUTATION, 1, Value::from(to.to_string()));
            ids.iter().enumerate().try_for_each(|(i, id)| {
                let next = ids.get(i + 1).map_or(Value::Null, |t| points_at(*t));
                x.create_with_id("note", *id, [("body", kib("x", 8)), ("next", next)])
            })
        })
        .unwrap();
    w.later(60_000);
    w.copy(1, from, to, |_, _| ());
    assert_eq!(w.mark(1, from, to).await, (150, 0));
    w.later(60_000);
    w.devs[1]
        .store
        .write(to, |x| {
            x.set("note", ids[3], "body", "their later edit")?;
            x.set("note", ids[4], "next", Value::Null)?;
            // Nothing points at the first one.
            x.delete("note", ids[0])
        })
        .unwrap();
    w.act(1, Event::LocalWrite(to)).await;
    w.reconnect(0).await;
    for i in [0, 1, 0, 1] {
        w.later(60_000);
        w.act(i, Event::Tick).await;
    }
    for d in &w.devs {
        let s = &d.store;
        assert_eq!((refusals(s), s.pending(to, 10).unwrap()), (vec![], vec![]));
        assert_eq!(body(s, to, ids[3]), "their later edit".into());
        assert_eq!(next(s, to, ids[4]), Value::Null);
        assert!(s.get(to, "note", ids[0]).unwrap().unwrap().deleted, "still in Trash");
        assert_eq!((body(s, to, ids[6]), next(s, to, ids[6])), (kib("x", 8), points_at(ids[7])));
    }
}

/// A part goes again whatever became of its records meanwhile: edits of copies made before, too large together for a
/// server with a small limit, and an older build's change of which the person edited one record in the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_with_records_edited_since_goes_again_too() {
    for import in [false, true] {
        let (mut w, team, to) = two_spaces(LINKED, SpaceMode::Readable, Some(64 << 10)).await;
        let from = if import { w.devs[0].store.create_local_space("guest").unwrap() } else { team };
        let ids = linked_notes(&mut w.devs[0].store, from, 20, 10);
        w.act(0, Event::LocalWrite(from)).await;
        for round in 0..2 {
            if round == 1 {
                w.later(1000);
                for id in &ids {
                    w.devs[0].store.write(from, |x| x.set("note", *id, "body", kib("n", 8))).unwrap();
                }
                w.devs[0].store.write(from, |x| x.create("note", [("body", "new".into())])).unwrap();
                w.act(0, Event::LocalWrite(from)).await;
            }
            if import {
                w.devs[0].store.import_local(from, to).unwrap();
            } else {
                w.copy(0, from, to, |_, _| ());
            }
            w.act(0, Event::LocalWrite(to)).await;
            assert_eq!(refusals(&w.devs[0].store), [], "import {import}, round {round}");
        }
        let s = &w.devs[0].store;
        assert!(ids.iter().all(|id| body(s, to, *id) == kib("n", 8)), "import {import}");
        assert_eq!(s.list(to, "note", false).unwrap().len(), 21);
    }

    for mutation in [teisync_store::IMPORT_MUTATION, teisync_store::LEAVE_MUTATION] {
        let (mut w, _, to) = two_spaces(LINKED, SpaceMode::Readable, None).await;
        let s = &mut w.devs[0].store;
        let ids: Vec<_> = (0..100).map(teisync_foundation::RecordId::new_v7).collect();
        s.write(to, |x| {
            x.mutation(mutation, 1, Value::Null);
            ids.iter().try_for_each(|id| x.create_with_id("note", *id, [("body", kib("x", 12))]))
        })
        .unwrap();
        s.write(to, |x| x.set("note", ids[0], "more", "hi")).unwrap();
        // A note of the person's own that points at one of them, by a mutation of the app.
        let (own, _) = s
            .write(to, |x| {
                x.mutation("note.link", 3, Value::from("args"));
                x.create("note", [("body", kib("x", 12)), ("next", points_at(ids[99]))])
            })
            .unwrap();
        w.act(0, Event::LocalWrite(to)).await;
        let s = &w.devs[0].store;
        assert_eq!((refusals(s), s.pending(to, 10).unwrap()), (vec![], vec![]));
        assert_eq!(next(s, to, own), points_at(ids[99]));
        let call = w.stored_bodies(to).await.iter().find_map(|b| {
            let cs: teisync_merge::ChangeSet = postcard::from_bytes(b).unwrap();
            cs.mutation.filter(|m| m.name == "note.link")
        });
        assert_eq!(call.map(|m| (m.version, m.args)), Some((3, Value::from("args"))));
        let rows = s.list(to, "note", false).unwrap();
        assert_eq!(rows.len(), 101);
        assert!(rows.iter().all(|r| r.created.is_some() && r.get("body") == kib("x", 12)));
        assert_eq!(s.get(to, "note", ids[0]).unwrap().unwrap().get("more"), "hi".into());
    }
}

/// Records whose strict refs form a circle larger than a server with a small limit takes in one change: all of them
/// arrive, with their values, refs and author.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_circle_too_large_for_a_small_limit_arrives_whole() {
    for (limit, n, size) in [(128, 4, 50), (128, 8, 50), (64, 40, 20)] {
        for import in [false, true] {
            let (mut w, team, to) = two_spaces(LINKED, SpaceMode::Readable, Some(limit << 10)).await;
            let s = &mut w.devs[0].store;
            let from = if import { s.create_local_space("guest").unwrap() } else { team };
            let ids: Vec<_> = (0..n as u64).map(teisync_foundation::RecordId::new_v7).collect();
            s.write(from, |x| ids.iter().try_for_each(|id| x.create_with_id("note", *id, []))).unwrap();
            for (i, id) in ids.iter().enumerate() {
                s.write(from, |x| {
                    x.set("note", *id, "body", kib("c", size))?;
                    x.set("note", *id, "next", points_at(ids[(i + 1) % n]))
                })
                .unwrap();
            }
            w.act(0, Event::LocalWrite(from)).await;
            if import {
                w.devs[0].store.import_local(from, to).unwrap();
            } else {
                w.copy(0, from, to, |_, _| ());
            }
            w.act(0, Event::LocalWrite(to)).await;
            let s = &w.devs[0].store;
            let case = format!("import {import}, {n} of {size} KiB, limit {limit} KiB");
            assert_eq!((refusals(s), s.pending(to, 10).unwrap()), (vec![], vec![]), "{case}");
            for (i, id) in ids.iter().enumerate() {
                let row = s.get(to, "note", *id).unwrap().unwrap();
                assert!(row.created.is_some(), "{case}: note {i} was created");
                assert_eq!(
                    (row.get("body"), row.get("next")),
                    (kib("c", size), points_at(ids[(i + 1) % n])),
                    "{case}: note {i}"
                );
            }
        }
    }
}

/// A move gives back a strict ref an older build cleared in the copy, but not one cleared there since on another
/// device, which this one hasn't heard of yet: neither for records that left the source nor for those still in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ref_cleared_on_another_device_stays_cleared() {
    for (cleared, moved) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut w, from, to) = World::two_devices(LINKED).await;
        let ids = linked_notes(&mut w.devs[0].store, from, 2, 10);
        w.act(0, Event::LocalWrite(from)).await;
        for id in &ids {
            let s = &mut w.devs[0].store;
            s.write(to, |x| {
                x.mutation(teisync_store::LEAVE_MUTATION, 1, Value::from(to.to_string()));
                x.create_with_id("note", *id, [("body", "x".into()), ("next", Value::Null)])
            })
            .unwrap();
            if moved {
                assert_eq!(s.mark_moved(from, to, &note_refs(&[*id])).unwrap(), 1);
            }
            w.act(0, Event::LocalWrite(to)).await;
            w.act(0, Event::LocalWrite(from)).await;
        }
        w.act(1, Event::Tick).await;
        w.later(60_000);
        w.disconnect(0);
        if cleared {
            w.devs[1].store.write(to, |x| x.set("note", ids[0], "next", Value::Null)).unwrap();
            w.act(1, Event::LocalWrite(to)).await;
        }
        w.later(60_000);
        w.copy(0, from, to, |_, _| ());
        let s = &w.devs[0].store;
        assert_eq!(next(s, to, ids[0]), points_at(ids[1]), "given back as far as this device knows");
        w.reconnect(0).await;
        w.act(1, Event::Tick).await;
        for d in &w.devs {
            let want = if cleared { Value::Null } else { points_at(ids[1]) };
            assert_eq!(next(&d.store, to, ids[0]), want, "cleared {cleared}, moved {moved}");
            assert_eq!((refusals(&d.store), d.store.pending(to, 10).unwrap()), (vec![], vec![]));
        }
    }
}

/// A small random generator: the same moves for a seed every time.
struct Rand(u64);

impl Rand {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// [`LINKED`] with a field of every kind that adds up rather than being replaced.
const TALLIED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, next = { tag = 2, type = "ref<note>", strict = true }, more = { tag = 3, type = "text" }, likes = { tag = 4, type = "i64", merge = "counter" }, tags = { tag = 5, type = "set<text>", merge = "set" }, votes = { tag = 6, type = "map<i64>", merge = "map<counter>" }, marks = { tag = 7, type = "map<set<text>>", merge = "map<set>" } }
"#;

/// What a note of [`TALLIED`] has counted and collected.
#[derive(Clone, PartialEq, Debug, Default)]
struct Tallies {
    likes: i64,
    tags: BTreeSet<String>,
    votes: BTreeMap<String, i64>,
    marks: BTreeMap<String, BTreeSet<String>>,
}

impl Tallies {
    /// Those `row` shows; one that is zero or empty is left out.
    fn of(row: &teisync_store::Row) -> Self {
        let map = |field| match row.get(field) {
            Value::Map(m) => m,
            _ => BTreeMap::new(),
        };
        let int = |v: &Value| if let Value::I64(n) = v { *n } else { 0 };
        let texts = |v: &Value| match v {
            Value::List(l) => {
                l.iter().map(|v| if let Value::Text(t) = v { t.clone() } else { String::new() }).collect()
            }
            _ => BTreeSet::new(),
        };
        Self {
            likes: int(&row.get("likes")),
            tags: texts(&row.get("tags")),
            votes: map("votes").iter().map(|(k, v)| (k.clone(), int(v))).collect(),
            marks: map("marks").iter().map(|(k, v)| (k.clone(), texts(v))).collect(),
        }
        .tidy()
    }

    fn tidy(mut self) -> Self {
        self.votes.retain(|_, n| *n != 0);
        self.marks.retain(|_, m| !m.is_empty());
        self
    }
}

/// An element of a note: the note, the key of `marks` it is under (`None`: it is one of `tags`), and its name.
type Elem = (usize, Option<&'static str>, String);

struct Gone {
    space: SpaceId,
    elem: Elem,
}

/// A random move ([`random_moves_keep_every_records_newest_values`]): the first device moves the records, both write in
/// both spaces meanwhile. What each note's newest write left it with, wherever it was made.
struct RandomMove {
    w: World,
    rand: Rand,
    from: SpaceId,
    to: SpaceId,
    db: std::path::PathBuf,
    rings: Vec<Arc<MemoryKeyring>>,
    ids: Vec<teisync_foundation::RecordId>,
    text: Vec<String>,
    next: Vec<Option<usize>>,
    more: Vec<Option<String>>,
    tallies: Vec<Tallies>,
    /// Those put in Trash in the target, and not written in the source since.
    trashed: Vec<bool>,
    /// How many elements were added, each under a name of its own.
    elems: usize,
    /// A space the notes may have been in before the move.
    third: SpaceId,
    /// Elements taken away, which may be added again in the space they were taken away in.
    gone: Vec<Gone>,
    /// Those taken away on a copy: what the source does to them after that isn't told apart from the copy's own.
    off: BTreeSet<Elem>,
    /// Those added again on a copy, which stay there whatever the source does.
    back: BTreeSet<Elem>,
    /// Notes with a copy this device knows nothing about. It gets the source's counts and the elements it lacks, as from
    /// older builds, so nobody writes on it, or takes an element out in the source.
    unknown: Vec<bool>,
    /// The device that does the moving. The second does while the first is away.
    lead: usize,
    /// Notes the first device counted on in the source, or took an element out of, before it went away, and the source
    /// didn't hear of it in time: a count may be lowered again then, and the element stay.
    loose: BTreeSet<usize>,
    /// The most KiB of text.
    kib: usize,
}

impl Drop for RandomMove {
    fn drop(&mut self) {
        for i in 0..2 {
            drop(TempDb(self.path(i)));
        }
    }
}

impl RandomMove {
    async fn new(seed: u64) -> Self {
        let mut rand = Rand(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let private = rand.one_in(3);
        let limit = [None, None, Some(256 << 10), Some(128 << 10)][rand.below(4)].filter(|_| !private);
        let account = AccountId::new_random();
        let mut w = World::with_schema(&[account, account], TALLIED).await;
        if let Some(n) = limit {
            let mut config = teisync_server_core::Config::default();
            config.limits.max_change_bytes = n;
            let schema = Arc::new(Schema::from_toml(TALLIED).unwrap());
            w.server = Server::new(w.server.store().clone(), Some(schema), Arc::new(Wall(w.clock.clone())))
                .with_config(config);
        }
        let mode = if private { SpaceMode::Private } else { SpaceMode::Readable };
        let admin = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
        let (from, to) = (w.space(mode, admin()).await, w.space(mode, admin()).await);
        let third = w.space(mode, admin()).await;
        let n = 20 + rand.below(300);
        let kib = [0, 0, 2, 8, 30][rand.below(5)].min(if n > 150 { 4 } else { 30 });
        let mut m = Self {
            w,
            from,
            to,
            db: std::env::temp_dir().join(format!("teisync-moves-{}", uuid::Uuid::new_v4())),
            rings: vec![],
            ids: (0..n as u64).map(teisync_foundation::RecordId::new_v7).collect(),
            text: vec![String::new(); n],
            next: vec![None; n],
            more: vec![None; n],
            tallies: vec![Tallies::default(); n],
            trashed: vec![false; n],
            elems: 0,
            third,
            gone: vec![],
            off: BTreeSet::new(),
            back: BTreeSet::new(),
            unknown: vec![false; n],
            lead: 0,
            loose: BTreeSet::new(),
            kib,
            rand,
        };
        for i in 0..2 {
            m.w.devs[i].store = m.open(i);
        }
        if private {
            let keys = [from, to, third].map(|space| (space, EpochKey::generate(space, 1).unwrap()));
            m.rings = m.w.private_spaces(&keys.each_ref().map(|(space, key)| (*space, key)), &[true, true]).await;
        }
        let named: Vec<_> = m.w.devs.iter().map(|d| (d.store.device_id(), account)).collect();
        for i in 0..2 {
            for space in [from, to, third] {
                m.w.devs[i].store.set_authors(space, &named, &[]).unwrap();
            }
            m.w.act(i, Event::Start).await;
        }
        for i in 0..n {
            m.text[i] = m.words("first");
            let body = m.text[i].clone();
            m.write(0, from, |x, ids| x.create_with_id("note", ids[i], [("body", body.into())]));
            if m.rand.one_in(2) {
                m.tally(0, from, i);
            }
        }
        for i in 0..n {
            if !m.rand.one_in(3) {
                m.point(0, from, i);
            }
        }
        m.sync().await;
        m
    }

    fn path(&self, i: usize) -> std::path::PathBuf {
        self.db.with_extension(i.to_string())
    }

    fn open(&self, i: usize) -> Store {
        let schema = Arc::new(Schema::from_toml(TALLIED).unwrap());
        Store::open(self.path(i), schema, Arc::new(Wall(self.w.clock.clone()))).unwrap()
    }

    /// The app was killed and starts again.
    async fn restart(&mut self, i: usize) {
        self.w.disconnect(i);
        // Closed before it is opened again.
        let schema = self.w.devs[i].store.shared_schema();
        self.w.devs[i].store = Store::open_in_memory(schema, Arc::new(Wall(self.w.clock.clone()))).unwrap();
        self.w.devs[i].store = self.open(i);
        let engine = SyncEngine::new(i as u64 + 1);
        self.w.devs[i].engine = match self.rings.get(i) {
            Some(ring) => engine.with_keyring(ring.clone()),
            None => engine,
        };
        self.w.devs[i].online = true;
        self.w.devs[i].server = ServerCodec::new();
        self.w.act(i, Event::Start).await;
    }

    async fn sync(&mut self) {
        for i in [0, 1, 0, 1] {
            self.w.later(60_000);
            if !self.w.devs[i].online {
                self.w.reconnect(i).await;
            }
            for space in [self.from, self.to, self.third] {
                self.w.act(i, Event::LocalWrite(space)).await;
                self.w.act(i, Event::CatchUp(space)).await;
            }
        }
    }

    fn words(&mut self, what: &str) -> String {
        format!("{what} {}", "x".repeat(self.rand.below(self.kib + 1) << 10))
    }

    fn write(
        &mut self,
        i: usize,
        space: SpaceId,
        f: impl FnOnce(
            &mut teisync_store::Writer<'_>,
            &[teisync_foundation::RecordId],
        ) -> Result<(), teisync_store::StoreError>,
    ) {
        // Every write is newer than those before it, on either device.
        self.w.later(1);
        let ids = &self.ids;
        self.w.devs[i].store.write(space, |x| f(x, ids)).unwrap();
    }

    fn live(&self, i: usize, space: SpaceId, n: usize) -> bool {
        self.w.devs[i].store.get(space, "note", self.ids[n]).unwrap().is_some_and(|r| !r.deleted)
    }

    /// Whether nothing ever points at a note, so it may go to Trash.
    fn apart(n: usize) -> bool {
        n.is_multiple_of(7)
    }

    /// Before the move the notes go to the target, on to a third space and back to the source, and are counted on in
    /// each. Either device takes them, now and then from where the other has yet to write their tombstones.
    async fn trip(&mut self) {
        let me = self.w.author(0, self.from);
        let mut late: Option<(usize, SpaceId, SpaceId)> = None;
        for (a, b) in [(self.from, self.to), (self.to, self.third), (self.third, self.from)] {
            for _ in 0..self.rand.below(2 * self.ids.len()) {
                let n = self.rand.below(self.ids.len());
                self.tally(0, a, n);
            }
            self.sync().await;
            let i = late.map_or_else(|| self.rand.below(2), |(other, ..)| 1 - other);
            let leaves = b != self.from && late.is_none() && self.rand.one_in(2);
            for _ in 0..3 {
                self.w.later(1);
                self.w.copy(i, a, b, |_, _| ());
                self.w.later(1);
                if !leaves {
                    assert_eq!(self.w.mark(i, a, b).await.1, 0);
                }
            }
            if leaves {
                late = Some((i, a, b));
            } else {
                assert_eq!(self.w.devs[i].store.left_to_move(a, b, me).unwrap(), 0);
                if let Some((i, a, b)) = late.take() {
                    self.w.later(1);
                    assert_eq!(self.w.mark(i, a, b).await.1, 0);
                    assert_eq!(self.w.devs[i].store.left_to_move(a, b, me).unwrap(), 0);
                }
            }
            self.sync().await;
        }
        (self.gone, self.off, self.back) = Default::default();
    }

    /// The first device copies what it just wrote, and its connection ends between the copies and those writes. The
    /// second, which has read both logs, goes on with the move until the first is back.
    async fn hand_over(&mut self) {
        use teisync_merge::Op::{MapSetAdd, SetAdd};

        let (from, to) = (self.from, self.to);
        self.sync().await;
        for _ in 0..self.rand.below(20) {
            let n = self.rand.below(self.ids.len());
            if self.live(0, from, n) {
                self.trashed[n] = false;
                self.tally(0, from, n);
            }
        }
        self.w.later(1);
        self.w.copy(0, from, to, |_, _| ());
        self.w.act(0, Event::LocalWrite(to)).await;
        let s = &self.w.devs[0].store;
        let (sent, unheard) = (s.pending(to, 1).unwrap().is_empty(), s.pending(from, 1_000).unwrap());
        if !sent || s.refused_copies(from, to).unwrap() > 0 {
            return;
        }
        let counts = unheard.iter().flat_map(|cs| &cs.ops).filter(|op| !matches!(op, SetAdd { .. } | MapSetAdd { .. }));
        let loose: BTreeSet<_> = counts.filter_map(teisync_merge::Op::record).collect();
        self.loose.extend((0..self.ids.len()).filter(|n| loose.contains(&self.ids[*n])));
        self.w.disconnect(0);
        self.lead = 1;
        for _ in 0..=self.rand.below(3) {
            self.w.act(1, Event::CatchUp(from)).await;
            self.w.act(1, Event::CatchUp(to)).await;
            self.round().await;
        }
        self.lead = 0;
        self.sync().await;
    }

    /// The app writes a few notes in the target, the first under note `n` and each under the one before.
    fn chain(&mut self, n: usize) {
        let mut under = n;
        for _ in 0..=self.rand.below(4) {
            let at = self.ids.len();
            self.ids.push(teisync_foundation::RecordId::new_v7(10_000 + at as u64));
            let text = self.words("typed");
            self.text.push(text.clone());
            self.next.push(Some(under));
            self.more.push(None);
            self.tallies.push(Tallies::default());
            self.trashed.push(false);
            self.unknown.push(false);
            self.write(0, self.to, |x, ids| {
                x.create_with_id("note", ids[at], [("body", text.into()), ("next", points_at(ids[under]))])
            });
            if !Self::apart(at) {
                under = at;
            }
        }
    }

    /// Adds an element again that was taken away. Both devices know of that, so the add comes after it.
    async fn again(&mut self, i: usize) {
        if self.gone.is_empty() {
            return;
        }
        let Gone { space, elem } = self.gone.swap_remove(self.rand.below(self.gone.len()));
        for d in 0..2 {
            self.w.act(d, Event::LocalWrite(space)).await;
        }
        let (n, key, name) = elem.clone();
        for d in 0..2 {
            let row = self.w.devs[d].store.get(space, "note", self.ids[n]).unwrap();
            let Some(has) = row.filter(|r| !r.deleted).map(|r| Tallies::of(&r)) else { return };
            if key.map_or(Some(&has.tags), |k| has.marks.get(k)).is_some_and(|m| m.contains(&name)) {
                return;
            }
        }
        let t = &mut self.tallies[n];
        key.map_or(&mut t.tags, |k| t.marks.entry(k.into()).or_default()).insert(name.clone());
        if space == self.from {
            self.trashed[n] = false;
        } else {
            self.back.insert(elem);
        }
        self.write(i, space, |x, ids| match key {
            None => x.set_add("note", ids[n], "tags", name),
            Some(key) => x.map_set_add("note", ids[n], "marks", key, name),
        });
        self.w.act(i, Event::LocalWrite(space)).await;
    }

    /// An element of note `n` shown in `space` was taken away there.
    fn took(&mut self, space: SpaceId, elem: Elem) {
        if space == self.to {
            self.gone.retain(|g| g.elem != elem);
            self.off.insert(elem.clone());
        }
        if space == self.to || !self.off.contains(&elem) {
            self.gone.push(Gone { space, elem });
        }
    }

    /// Counts something on a note, or adds or takes away an element that shows there.
    fn tally(&mut self, i: usize, space: SpaceId, n: usize) {
        let shown = Tallies::of(&self.w.devs[i].store.get(space, "note", self.ids[n]).unwrap().unwrap());
        let (key, delta) = (["a", "b"][self.rand.below(2)], [-2, 1, 3][self.rand.below(3)]);
        self.elems += 1;
        let new = format!("e{}", self.elems);
        let kind = self.rand.below(6);
        let t = &mut self.tallies[n];
        let marks = t.marks.entry(key.into()).or_default();
        match kind {
            0 => {
                t.likes += delta;
                self.write(i, space, |x, ids| x.add("note", ids[n], "likes", delta));
            }
            1 => {
                *t.votes.entry(key.into()).or_default() += delta;
                self.write(i, space, |x, ids| x.map_add("note", ids[n], "votes", key, delta));
            }
            2 => {
                t.tags.insert(new.clone());
                self.write(i, space, |x, ids| x.set_add("note", ids[n], "tags", new));
            }
            3 => {
                marks.insert(new.clone());
                self.write(i, space, |x, ids| x.map_set_add("note", ids[n], "marks", key, new));
            }
            4 => {
                let Some(old) = shown.tags.first().filter(|_| !self.unknown[n]) else { return };
                let elem = (n, None, old.clone());
                if space == self.from && self.back.contains(&elem) {
                    return;
                }
                t.tags.remove(old);
                self.took(space, elem);
                self.write(i, space, |x, ids| x.set_remove("note", ids[n], "tags", old.clone()));
            }
            _ => {
                let Some(old) = shown.marks.get(key).and_then(BTreeSet::first).filter(|_| !self.unknown[n]) else {
                    return;
                };
                let elem = (n, Some(key), old.clone());
                if space == self.from && self.back.contains(&elem) {
                    return;
                }
                marks.remove(old);
                self.took(space, elem);
                self.write(i, space, |x, ids| x.map_set_remove("note", ids[n], "marks", key, old.clone()));
            }
        }
    }

    /// Points a note at another that is live beside it, or at none.
    fn point(&mut self, i: usize, space: SpaceId, n: usize) {
        let at = Some(self.rand.below(self.ids.len()))
            .filter(|at| *at != n && !Self::apart(*at) && self.live(i, space, *at));
        self.next[n] = at;
        self.write(i, space, |x, ids| x.set("note", ids[n], "next", at.map_or(Value::Null, |at| points_at(ids[at]))));
    }

    /// A few writes of either device in either space, some while offline; now and then a copy goes to Trash. Those of
    /// the second in the source are made online: an edit from before a copy that arrives after it is a later write's
    /// loss, as any two offline writes are. So is what it puts in Trash.
    async fn edit(&mut self) {
        for _ in 0..self.rand.below(6) {
            let (i, n) = (self.lead.max(self.rand.below(2)), self.rand.below(self.ids.len()));
            let from = self.rand.one_in(2);
            let space = if from { self.from } else { self.to };
            let online = self.w.devs[0].online && self.w.devs[1].online;
            if from && i == 1 && self.lead == 0 && !(online && self.live(0, space, n)) {
                continue;
            }
            if online && self.rand.one_in(4) {
                self.again(i).await;
            }
            if !from && i == 0 && self.live(0, space, n) && !Self::apart(n) && self.rand.one_in(8) {
                self.chain(n);
                continue;
            }
            if !from && self.unknown[n] {
                continue;
            }
            let mut told = from;
            if self.live(i, space, n) {
                if from {
                    self.trashed[n] = false;
                }
                match self.rand.below(8) {
                    0 => self.point(i, space, n),
                    3..=5 => self.tally(i, space, n),
                    6 if !from && Self::apart(n) && (i == 0 || online) => {
                        self.trashed[n] = true;
                        self.write(i, space, |x, ids| x.delete("note", ids[n]));
                        told = true;
                    }
                    1 => {
                        self.more[n] = Some(self.words("more"));
                        let more = self.more[n].clone().map(Value::from).unwrap_or_default();
                        self.write(i, space, |x, ids| x.set("note", ids[n], "more", more));
                    }
                    _ => {
                        self.text[n] = self.words("edited");
                        let body = Value::from(self.text[n].clone());
                        self.write(i, space, |x, ids| x.set("note", ids[n], "body", body));
                    }
                }
            } else if from
                && i == 0
                && self.w.devs[0].store.get(space, "note", self.ids[n]).unwrap().is_some()
                && self.live(0, self.to, n)
                && self.rand.one_in(4)
            {
                // An editor still open on a note that has left.
                self.text[n] = self.words("late");
                let body = Value::from(self.text[n].clone());
                self.write(0, space, |x, ids| x.set("note", ids[n], "body", body));
            }
            if self.w.devs[i].online && (i == 1 && told || self.rand.one_in(2)) {
                self.w.act(i, Event::LocalWrite(space)).await;
            }
        }
    }

    /// An older build's copies, unsent: records in the order they were made, up to 200 in a change whatever their size,
    /// with null for a ref to one of a later change.
    fn old_parts(&mut self) {
        let to = self.to;
        let n = self.ids.len();
        for part in (0..n).collect::<Vec<_>>().chunks(200).take(1 + self.rand.below(2)) {
            let (text, next, tallies) = (self.text.clone(), self.next.clone(), self.tallies.clone());
            let last = part[part.len() - 1];
            self.write(0, to, |x, ids| {
                x.mutation(teisync_store::LEAVE_MUTATION, 1, Value::from(to.to_string()));
                part.iter().try_for_each(|&i| {
                    let next = next[i].filter(|t| *t <= last).map_or(Value::Null, |t| points_at(ids[t]));
                    let texts = |t: &BTreeSet<String>| Value::List(t.iter().cloned().map(Value::from).collect());
                    let Tallies { likes, tags, votes, marks } = tallies[i].clone().tidy();
                    let votes = Value::Map(votes.into_iter().map(|(k, n)| (k, n.into())).collect());
                    let marks = Value::Map(marks.iter().map(|(k, m)| (k.clone(), texts(m))).collect());
                    let fields = [
                        ("body", text[i].clone().into()),
                        ("next", next),
                        ("likes", likes.into()),
                        ("tags", texts(&tags)),
                        ("votes", votes),
                        ("marks", marks),
                    ];
                    x.create_with_id("note", ids[i], fields)
                })
            });
            // An older build didn't keep what its copies brought.
            if self.rand.one_in(2) {
                self.database(0).execute_batch("DELETE FROM _ts_brought").unwrap();
                self.unknown[..=last].fill(true);
            }
        }
    }

    /// Another connection to a device's database.
    fn database(&self, i: usize) -> rusqlite::Connection {
        rusqlite::Connection::open(self.path(i)).unwrap()
    }

    /// The first device connects, and its database fails for good at some write, if it gets that far. What failed is
    /// made good when it connects again.
    async fn reconnect_and_fail(&mut self) {
        let db = self.database(0);
        let names = |sql: &str| -> Vec<String> {
            db.prepare(sql).unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        let left = self.rand.below(120);
        db.execute_batch(&format!("CREATE TABLE fault (n); INSERT INTO fault VALUES ({left})")).unwrap();
        for table in names("SELECT name FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 4) = '_ts_'") {
            for what in ["INSERT", "UPDATE", "DELETE"] {
                db.execute_batch(&format!(
                    "CREATE TRIGGER fault_{what}_{table} BEFORE {what} ON {table} BEGIN \
                     UPDATE fault SET n = n - 1; SELECT RAISE(ABORT, 'no more') FROM fault WHERE n < 0; END"
                ))
                .unwrap();
            }
        }
        self.w.devs[0].fault = Some(false);
        self.w.reconnect(0).await;
        self.w.devs[0].fault = None;
        for name in names("SELECT name FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, 6) = 'fault_'") {
            db.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        db.execute_batch("DROP TABLE fault").unwrap();
    }

    /// Notes the app imported into the target before it was updated, unsent: in the order they were made, 100 in a
    /// change whatever their size, with refs to one another across the changes.
    fn old_import(&mut self) {
        let (to, first, n) = (self.to, self.ids.len(), 100 + self.rand.below(200));
        self.ids.extend((0..n as u64).map(|i| teisync_foundation::RecordId::new_v7(1_000 + i)));
        for i in first..first + n {
            let text = self.words("guest");
            self.text.push(text);
            let at = Some(first + self.rand.below(n)).filter(|at| *at != i && !Self::apart(*at));
            self.next.push(at);
            self.more.push(None);
            self.tallies.push(Tallies { likes: self.rand.below(3) as i64, ..Tallies::default() });
            self.trashed.push(false);
            self.unknown.push(false);
        }
        for part in (first..first + n).collect::<Vec<_>>().chunks(100) {
            let (text, next, tallies) = (self.text.clone(), self.next.clone(), self.tallies.clone());
            self.write(0, to, |x, ids| {
                x.mutation(teisync_store::IMPORT_MUTATION, 1, Value::Null);
                part.iter().try_for_each(|&i| {
                    let next = next[i].map_or(Value::Null, |t| points_at(ids[t]));
                    let likes = tallies[i].likes.into();
                    x.create_with_id(
                        "note",
                        ids[i],
                        [("body", text[i].clone().into()), ("next", next), ("likes", likes)],
                    )
                })
            });
        }
    }

    /// One round of `Client::leave_with` on the device that leads, with writes and stops in between. Whether nothing is
    /// left.
    async fn round(&mut self) -> bool {
        let (from, to, lead) = (self.from, self.to, self.lead);
        let me = self.w.author(lead, self.from);
        let records = self.w.devs[lead].store.records_created_by(from, me).unwrap();
        for chunk in self.w.devs[lead].store.move_chunks(from, to, &records).unwrap() {
            self.w.later(1);
            self.w.devs[lead].store.copy_records(from, to, &chunk).unwrap();
            if self.rand.one_in(3) {
                self.edit().await;
            }
            if self.rand.one_in(8) {
                return false;
            }
        }
        self.w.later(1);
        self.w.devs[lead].store.finish_moved(from, to, me).unwrap();
        if self.rand.one_in(3) {
            self.edit().await;
        }
        if !self.w.devs[lead].online {
            return false;
        }
        self.w.act(lead, Event::LocalWrite(to)).await;
        self.w.act(lead, Event::CatchUp(to)).await;
        let s = &self.w.devs[lead].store;
        if s.refused_copies(from, to).unwrap() > 0 || !s.pending(to, 1).unwrap().is_empty() {
            return false;
        }
        for chunk in records.chunks(teisync_store::LEAVE_CHUNK) {
            self.w.later(1);
            self.w.devs[lead].store.mark_moved_of(from, to, me, chunk).unwrap();
            if self.rand.one_in(3) {
                self.edit().await;
            }
        }
        self.w.act(lead, Event::LocalWrite(from)).await;
        self.w.act(lead, Event::CatchUp(from)).await;
        let s = &self.w.devs[lead].store;
        let refused = s.refused_copies(from, to).unwrap() + s.refused_marks(from, to).unwrap();
        s.left_to_move(from, to, me).unwrap() + refused == 0
    }

    /// What is wrong at the end, for each device.
    fn wrong(&self) -> Vec<String> {
        let mut wrong = vec![];
        for (d, dev) in self.w.devs.iter().enumerate() {
            let left = dev.store.list(self.from, "note", false).unwrap().len();
            if left > 0 {
                wrong.push(format!("device {d}: {left} left behind"));
            }
            for (i, id) in self.ids.iter().enumerate() {
                let Some(row) = dev.store.get(self.to, "note", *id).unwrap().filter(|r| !r.deleted) else {
                    if !self.trashed[i] {
                        wrong.push(format!("device {d}: note {i} is missing"));
                    }
                    continue;
                };
                if self.trashed[i] {
                    wrong.push(format!("device {d}: note {i} came out of Trash"));
                    continue;
                }
                let (got, want) = (Tallies::of(&row), self.tallies[i].clone().tidy());
                if got != want && !self.loose.contains(&i) {
                    wrong.push(format!("device {d}: note {i} has {got:?}, not {want:?}"));
                }
                let same = [
                    ("body", self.text[i].clone().into()),
                    ("next", self.next[i].map_or(Value::Null, |t| points_at(self.ids[t]))),
                    ("more", self.more[i].clone().map(Value::from).unwrap_or_default()),
                ];
                wrong.extend(
                    same.iter()
                        .filter(|(field, want)| row.get(field) != *want)
                        .map(|(field, _)| format!("device {d}: {field} of note {i}")),
                );
                if row.created.is_none() {
                    wrong.push(format!("device {d}: note {i} has no author"));
                }
            }
            wrong.extend(refusals(&dev.store).into_iter().map(|r| format!("device {d}: {r:?}")));
        }
        wrong
    }
}

/// Random moves: two devices of the account write in both spaces at every step, an older build's changes wait in the
/// outbox (copies it may know nothing about, or an import whose refs cross them) with what the app wrote under them, or
/// the notes went round by a third space before, devices go offline and are restarted, the move stops halfway and
/// goes on, now and then by the other device; with the default limit and lower ones, readable and private. In the end every record is live in the target
/// alone, or in Trash there if it was put there last, with the newest of what was written to it anywhere and everything
/// counted and collected once. `MOVE_SEEDS=1-500` runs others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_moves_keep_every_records_newest_values() {
    let seeds = std::env::var("MOVE_SEEDS").unwrap_or("1-12".into());
    let (first, last) = seeds.split_once('-').unwrap();
    let mut bad = vec![];
    for seed in first.parse::<u64>().unwrap()..=last.parse().unwrap() {
        let mut m = RandomMove::new(seed).await;
        let trip = m.rand.one_in(4);
        if trip {
            m.trip().await;
        } else if m.rand.one_in(2) {
            m.w.disconnect(0);
            m.old_parts();
        }
        if m.rand.one_in(3) {
            m.w.disconnect(0);
            m.old_import();
        }
        if !m.w.devs[0].online && m.rand.one_in(2) {
            let n = m.rand.below(m.ids.len());
            if !RandomMove::apart(n) && m.live(0, m.to, n) {
                m.chain(n);
            }
        }
        for _ in 0..12 {
            m.edit().await;
            // (The other device knows nothing of what a record had that came back.)
            if !trip && m.rand.one_in(8) {
                m.hand_over().await;
            }
            let i = m.rand.below(2);
            match m.rand.below(6) {
                0 => m.restart(i).await,
                1 if m.w.devs[i].online => m.w.disconnect(i),
                _ if i == 0 && !m.w.devs[0].online && m.rand.one_in(2) => m.reconnect_and_fail().await,
                _ if !m.w.devs[i].online => m.w.reconnect(i).await,
                _ => {}
            }
            // `leave_with` copies nothing before the device is connected and has read both logs.
            if m.w.devs[0].online {
                m.w.act(0, Event::CatchUp(m.from)).await;
                m.w.act(0, Event::CatchUp(m.to)).await;
                m.round().await;
            }
        }
        m.sync().await;
        let mut done = false;
        for _ in 0..40 {
            if m.round().await {
                done = true;
                m.sync().await;
                let me = m.w.author(0, m.from);
                if m.w.devs[0].store.left_to_move(m.from, m.to, me).unwrap() == 0 {
                    break;
                }
            }
            m.sync().await;
        }
        let wrong = m.wrong();
        if !done || !wrong.is_empty() {
            bad.push(format!("seed {seed}: done {done}, {} wrong: {:?}", wrong.len(), &wrong[..wrong.len().min(5)]));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Notes whose title and body are one merge group (design §4.2).
const GROUPED: &str = r#"
version = 1
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text", merge_group = "g" }, body = { tag = 2, type = "text", merge_group = "g" }, more = { tag = 3, type = "text" }, next = { tag = 4, type = "ref<note>", strict = true } }
"#;

/// Brings notes from a local space of one device into a synced space, twice: created there, then with their edits.
struct Brought {
    w: World,
    db: TempDb,
    from: SpaceId,
    to: SpaceId,
    import: bool,
}

impl Brought {
    /// Not yet live. An `old` app doesn't know the merge group, so its edits stamp a title without its body.
    async fn new(mode: SpaceMode, import: bool, old: bool) -> Self {
        let account = AccountId::new_random();
        let mut w = World::with_schema(&[account], GROUPED).await;
        let db = TempDb(std::env::temp_dir().join(format!("teisync-core-{}.db", uuid::Uuid::new_v4())));
        let schema = if old { GROUPED.replace(", merge_group = \"g\"", "") } else { GROUPED.to_owned() };
        w.devs[0].store = Self::open(&w, &db, &schema);
        let to = w.space(mode, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
        if mode == SpaceMode::Private {
            w.private(to, &EpochKey::generate(to, 1).unwrap(), &[true]).await;
        }
        let from = w.devs[0].store.create_local_space("guest").unwrap();
        Self { w, db, from, to, import }
    }

    fn open(w: &World, db: &TempDb, schema: &str) -> Store {
        Store::open(&db.0, Arc::new(Schema::from_toml(schema).unwrap()), Arc::new(Wall(w.clock.clone()))).unwrap()
    }

    /// The app is updated to one that knows the merge group.
    fn update(&mut self) {
        self.w.devs[0].store = Self::open(&self.w, &self.db, GROUPED);
    }

    fn write(&mut self, f: impl Fn(&mut teisync_store::Writer<'_>) -> Result<(), teisync_store::StoreError>) {
        self.w.clock.fetch_add(1, Ordering::Relaxed);
        self.w.devs[0].store.write(self.from, f).unwrap();
    }

    /// The first time, which leaves the notes live in the local space as well.
    fn create(&mut self, ids: &[teisync_foundation::RecordId]) {
        let s = &mut self.w.devs[0].store;
        if self.import {
            s.import_local(self.from, self.to).unwrap();
        } else {
            s.copy_records(self.from, self.to, &note_refs(ids)).unwrap();
        }
    }

    /// Brings the edits, and syncs. No change may hold part of a merge group.
    async fn edit(&mut self, ids: &[teisync_foundation::RecordId]) {
        let s = &mut self.w.devs[0].store;
        if self.import {
            s.import_local(self.from, self.to).unwrap();
        } else {
            assert_eq!(s.move_records(self.from, self.to, &note_refs(ids)).unwrap(), ids.len());
        }
        for cs in s.pending(self.to, 10_000).unwrap() {
            let mut of: HashMap<_, usize> = HashMap::new();
            for op in &cs.ops {
                if let teisync_merge::Op::Set { rec, tag, .. } = op
                    && tag.0 < 3
                {
                    *of.entry(*rec).or_default() += 1;
                }
            }
            assert!(of.values().all(|n| *n == 2), "{of:?}");
        }
        self.w.act(0, Event::Start).await;
        self.w.act(0, Event::LocalWrite(self.to)).await;
        assert_eq!(self.w.devs[0].store.pending(self.to, 10).unwrap(), vec![]);
    }

    fn get(&self, space: SpaceId, id: teisync_foundation::RecordId) -> [Value; 4] {
        let row = self.w.devs[0].store.get(space, "note", id).unwrap().unwrap();
        ["title", "body", "more", "next"].map(|f| row.get(f))
    }
}

/// Edits of notes the target has: the title and the body of a note go in one change, and a part counts both, whichever
/// of them it is that the target lacks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_group_goes_in_one_change() {
    let mut lost = Vec::new();
    for (n, title, body, old) in [
        (100, 100, 12_000, false),
        (100, 6_000, 6_000, false),
        (3, 300_000, 300_000, false),
        // The title alone is newer than the target's: the body goes with the target's value.
        (100, 100, 12_000, true),
        (3, 300_000, 300_000, true),
    ] {
        for mode in [SpaceMode::Readable, SpaceMode::Private] {
            for import in [false, true] {
                let mut b = Brought::new(mode, import, old).await;
                let ids: Vec<_> = (0..n).map(teisync_foundation::RecordId::new_v7).collect();
                let (was, is, body) = ("x".repeat(title), "y".repeat(title), "b".repeat(body));
                for id in &ids {
                    let fields = || [("title", was.as_str().into()), ("body", body.as_str().into())];
                    b.write(|x| x.create_with_id("note", *id, fields()));
                }
                b.create(&ids);
                for id in &ids {
                    b.write(|x| x.set("note", *id, "title", is.as_str()));
                }
                b.update();
                b.edit(&ids).await;
                let want = [is.as_str().into(), body.as_str().into(), Value::Null, Value::Null];
                let left = ids.iter().filter(|id| b.get(b.to, **id) != want).count();
                let refused = refusals(&b.w.devs[0].store);
                if left > 0 || !refused.is_empty() {
                    lost.push(format!(
                        "{n} of {title} + {}, old {old}, {mode:?}, import {import}: {left} lost, {refused:?}",
                        body.len()
                    ));
                }
            }
        }
    }
    assert!(lost.is_empty(), "{}", lost.join("\n"));
}

/// A merge group too large for a change is refused by itself, and as a whole: the note keeps what it had in the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_group_too_large_for_a_change_is_refused_alone() {
    for mode in [SpaceMode::Readable, SpaceMode::Private] {
        for import in [false, true] {
            let mut b = Brought::new(mode, import, false).await;
            let ids: Vec<_> = (0..5).map(teisync_foundation::RecordId::new_v7).collect();
            let fields = |of: &str, n: usize| [("title", of.repeat(n).into()), ("body", of.repeat(n).into())];
            for id in &ids {
                b.write(|x| x.create_with_id("note", *id, fields("x", 10)));
            }
            b.create(&ids);
            for id in &ids {
                let n = if *id == ids[2] { 600 << 10 } else { 1_000 };
                b.write(|x| fields("y", n).into_iter().try_for_each(|(f, v)| x.set("note", *id, f, v)));
            }
            b.edit(&ids).await;
            let refused = b.w.devs[0].store.couldnt_sync().unwrap();
            assert_eq!(refused.len(), 1, "{mode:?}, import {import}");
            assert_eq!(refused[0].1, "too_large");
            assert!(refused[0].0.ops.iter().all(|op| op.record() == Some(ids[2])));
            for id in &ids {
                let want = if *id == ids[2] { "x".repeat(10) } else { "y".repeat(1_000) };
                let want = Value::from(want.as_str());
                assert_eq!(b.get(b.to, *id), [want.clone(), want, Value::Null, Value::Null]);
            }
        }
    }
}

/// Notes of random sizes, some of them in the target already and edited since, by an app that knows the merge group or
/// one that doesn't: no change is too large, and every field arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_edits_fit_the_byte_limit() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % n as u64).unwrap()
    };
    let mut refused = Vec::new();
    for round in 0..24 {
        let mode = [SpaceMode::Readable, SpaceMode::Private][round % 2];
        let mut b = Brought::new(mode, round % 4 < 2, below(2) == 0).await;
        let scale = [2_000, 20_000, 200_000][round % 3];
        let n = 3_000_000 / scale;
        let ids: Vec<_> = (0..n as u64).map(teisync_foundation::RecordId::new_v7).collect();
        let held = n * 2 / 3;
        // A text of a random size, small as often as not.
        let mut text =
            |c: &str| Value::from(c.repeat(1 + if below(2) == 0 { below(50) } else { below(scale) }).as_str());
        for (i, id) in ids.iter().enumerate() {
            if i == held {
                b.create(&ids[..held]);
            }
            let next = ids.get(i.wrapping_sub(1)).map_or(Value::Null, |to| Value::Uuid(*to.as_bytes()));
            let fields = [("title", text("a")), ("body", text("b")), ("more", text("c")), ("next", next)];
            b.write(|x| x.create_with_id("note", *id, fields.clone()));
        }
        for (i, id) in ids.iter().enumerate() {
            if i == n / 3 {
                b.update();
            }
            let (field, value) = (["title", "body", "more"][i % 3], text("d"));
            b.write(|x| x.set("note", *id, field, value.clone()));
        }
        let want: Vec<_> = ids.iter().map(|id| b.get(b.from, *id)).collect();
        b.edit(&ids).await;
        let codes = refusals(&b.w.devs[0].store);
        if codes.is_empty() {
            for (id, want) in ids.iter().zip(want) {
                assert_eq!(b.get(b.to, *id), want, "round {round}");
            }
        } else {
            refused.push((round, codes));
        }
    }
    assert!(refused.is_empty(), "{refused:?}");
}

/// A 1 Hz GPS track from second `t0`: time (ms), latitude and longitude (degrees × 10⁷), altitude (cm) and speed
/// (cm/s), with a little noise, as a phone records a ride.
fn track(t0: i64, n: i64) -> teisync_foundation::Points {
    let mut noise = 0x9e37_79b9_u32.wrapping_mul(t0 as u32 + 1);
    let mut next = move |span: i64| {
        noise ^= noise << 13;
        noise ^= noise >> 17;
        noise ^= noise << 5;
        i64::from(noise % (2 * span as u32 + 1)) - span
    };
    let values = (t0..t0 + n)
        .flat_map(|t| {
            [
                t * 1000,
                277_000_000 + t * 95 + next(3),
                853_000_000 - t * 61 + next(3),
                140_000 + next(40),
                1_400 + next(80),
            ]
        })
        .collect();
    teisync_foundation::Points::new(5, values).unwrap()
}

const TRACK: teisync_foundation::CollectionId = teisync_foundation::CollectionId(3);

/// Records a two-hour ride at 1 Hz on device 0 in five-minute chunks, then syncs it.
async fn record_ride(w: &mut World, space: SpaceId) -> teisync_foundation::RecordId {
    let (ride, _) = w.devs[0].store.write(space, |x| x.create("ride", [("name", "Hills".into())])).unwrap();
    for chunk in 0..24 {
        w.devs[0].store.write(space, |x| x.append_series("track", ride, &track(chunk * 300, 300))).unwrap();
    }
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[0].store.pending(space, 100).unwrap(), vec![]);
    ride
}

fn series_keys(
    s: &Store,
    space: SpaceId,
    ride: teisync_foundation::RecordId,
    range: teisync_store::SeriesRange,
) -> Vec<i64> {
    let r = s.read_series(space, "track", ride, range).unwrap();
    r.parts.iter().flat_map(|p| p.points.keys().collect::<Vec<_>>()).collect()
}

/// Two hours of track points sync to a second device, read back by range, and leave everywhere with their ride: the
/// server drops their changes from its log, frees their bytes and refuses a chunk written offline afterwards.
async fn a_ride_track_syncs_reads_by_range_and_goes_with_its_ride(mode: SpaceMode) {
    use teisync_store::SeriesRange;
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account], &format!("{SCHEMA}{SERIES}")).await;
    let space = w.space(mode, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    if mode == SpaceMode::Private {
        w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true]).await;
    }
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    let ride = record_ride(&mut w, space).await;
    let (tenant, store) = (w.tenant, w.server.store().clone());
    let series = teisync_storage::SeriesKey { coll: TRACK, parent: ride };
    assert_eq!(store.series_chunks(tenant, space, series, None, 100).await.unwrap().len(), 24);
    let full = store.space(tenant, space).await.unwrap().unwrap().bytes;
    // Chunks live only in the log, so the server can't answer for this space from records (no retention).
    assert!(!w.server.keeps_records(&store.space(tenant, space).await.unwrap().unwrap()));

    // The second device reads minute 30 to 35, and pages through the whole track 1000 points at a time.
    let r = SeriesRange { from: Some(1_800_000), to: Some(2_100_000), limit: 0 };
    assert_eq!(series_keys(&w.devs[1].store, space, ride, r), (1800..2100).map(|t| t * 1000).collect::<Vec<_>>());
    let (mut from, mut pages, mut total) = (None, 0, 0);
    loop {
        let page =
            w.devs[1].store.read_series(space, "track", ride, SeriesRange { from, to: None, limit: 1000 }).unwrap();
        pages += 1;
        total += page.len();
        let last = page.parts.last().unwrap().points.keys().last().unwrap();
        if !page.more {
            break;
        }
        from = Some(last + 1);
    }
    assert_eq!((pages, total), (8, 7200));
    let first = w.devs[1].store.read_series(space, "track", ride, SeriesRange { limit: 1, ..SeriesRange::default() });
    assert_eq!(first.unwrap().parts[0].points.rows().next().unwrap(), track(0, 1).values());

    // The server reads the same points from its log, for readable and server spaces; a private space's are sealed.
    let on_server = |from, to, limit| {
        let range = teisync_server_core::SeriesRange { from, to, limit };
        w.server.read_series(tenant, space, series, range)
    };
    if mode == SpaceMode::Private {
        assert_eq!(on_server(None, None, 0).await.unwrap_err().kind(), ErrorKind::Forbidden);
    } else {
        let read = on_server(Some(1_800_000), Some(2_100_000), 0).await.unwrap();
        let device = w.devs[1].store.read_series(space, "track", ride, r).unwrap();
        assert_eq!(
            read.parts.iter().map(|p| (p.seq, &p.points)).collect::<Vec<_>>(),
            vec![(7, &device.parts[0].points)]
        );
        assert!(!read.more);
        let (mut from, mut pages, mut keys) = (None, 0, Vec::new());
        loop {
            let page = on_server(from, None, 1000).await.unwrap();
            pages += 1;
            keys.extend(page.parts.iter().flat_map(|p| p.points.keys()));
            if !page.more {
                break;
            }
            from = keys.last().map(|k| k + 1);
        }
        assert_eq!(pages, 8);
        assert_eq!(keys, (0..7200).map(|t| t * 1000).collect::<Vec<_>>());
        let one = on_server(Some(1500), Some(2500), 0).await.unwrap();
        assert_eq!(
            (one.parts.len(), one.parts[0].seq, one.parts[0].points.values()),
            (1, 1, track(0, 3).rows().nth(2).unwrap())
        );
        assert_eq!(on_server(Some(5), Some(5), 0).await.unwrap().parts, []);
    }

    // Device 1 goes offline and writes one more chunk; device 0 deletes the ride meanwhile.
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, 10_000, Event::Disconnected).unwrap();
    d.session = None;
    d.store.write(space, |x| x.append_series("track", ride, &track(7200, 60))).unwrap();
    w.devs[0].store.write(space, |x| x.delete("ride", ride)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(store.series_chunks(tenant, space, series, None, 100).await.unwrap(), []);
    if mode != SpaceMode::Private {
        let range = teisync_server_core::SeriesRange::default();
        assert_eq!(w.server.read_series(tenant, space, series, range).await.unwrap().parts, []);
    }
    let left = store.space(tenant, space).await.unwrap().unwrap().bytes;
    assert!(left * 10 < full, "the track's bytes left the count: {left} of {full}");
    // Only the ride's create and delete are left in the log.
    assert_eq!(w.stored_bodies(space).await.len(), 2);

    // Back online, device 1's chunk is refused (its series is gone) and leaves the device too.
    w.clock.store(40_000, Ordering::Relaxed);
    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    for d in &w.devs {
        assert_eq!(series_keys(&d.store, space, ride, SeriesRange::default()), Vec::<i64>::new());
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![]);
    }
    assert_eq!(store.series_chunks(tenant, space, series, None, 100).await.unwrap(), []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ride_track_in_a_readable_space() {
    a_ride_track_syncs_reads_by_range_and_goes_with_its_ride(SpaceMode::Readable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ride_track_in_a_private_space() {
    a_ride_track_syncs_reads_by_range_and_goes_with_its_ride(SpaceMode::Private).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_checks_series_ops() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account], &format!("{SCHEMA}{SERIES}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let session = w.devs[0].session.clone().unwrap();
    let (ride, _) = w.devs[0].store.write(space, |x| x.create("ride", [("name", "a".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    w.devs[0].store.write(space, |x| x.append_series("track", ride, &track(0, 10))).unwrap();
    let good = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let push = |cs: teisync_merge::ChangeSet| w.server.push(&session, space, vec![Envelope::Plain(cs)]);
    let outcome = |p: teisync_server_core::Pushed| {
        let Incoming::PushResult { results, .. } = p.reply else { panic!() };
        results.into_iter().next().unwrap().1
    };
    let invalid =
        |o: PushOutcome| matches!(o, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, .. });
    let mut n = 1;
    let mut variant = |f: &dyn Fn(&mut teisync_merge::ChangeSet)| {
        n += 1;
        let mut cs = good.clone();
        cs.change_id = teisync_foundation::ChangeId::new_random();
        cs.device_seq = teisync_foundation::DeviceSeq(n);
        f(&mut cs);
        cs
    };
    let damaged = variant(&|cs| {
        if let teisync_merge::Op::Append { series: Some(c), .. } = &mut cs.ops[0] {
            c.points.truncate(4);
        }
    });
    assert!(invalid(outcome(push(damaged).await.unwrap())));
    let mixed =
        variant(&|cs| cs.ops.push(teisync_merge::Op::Delete { coll: teisync_foundation::CollectionId(2), rec: ride }));
    assert!(invalid(outcome(push(mixed).await.unwrap())));
    let zero = variant(&|cs| {
        if let teisync_merge::Op::Append { series: Some(c), .. } = &mut cs.ops[0] {
            c.seq = 0;
        }
    });
    assert!(invalid(outcome(push(zero).await.unwrap())));
    let wrong = variant(&|cs| {
        cs.ops = vec![teisync_merge::Op::DeleteSeries { coll: teisync_foundation::CollectionId(1), parent: ride }];
    });
    assert!(invalid(outcome(push(wrong).await.unwrap())));
    let items = variant(&|cs| {
        if let teisync_merge::Op::Append { series, items, .. } = &mut cs.ops[0] {
            *series = None;
            items.push(Value::I64(1));
        }
    });
    assert!(invalid(outcome(push(items).await.unwrap())));
    // A delete and a late chunk of the same series in one push: the chunk is refused as not found.
    let delete = variant(&|cs| cs.ops = vec![teisync_merge::Op::DeleteSeries { coll: TRACK, parent: ride }]);
    let late = variant(&|_| {});
    let p = w.server.push(&session, space, vec![Envelope::Plain(delete), Envelope::Plain(late)]).await.unwrap();
    let Incoming::PushResult { results, .. } = p.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Accepted(_)), "{results:?}");
    assert!(matches!(results[1].1, PushOutcome::Rejected { kind: ErrorKind::NotFound, .. }), "{results:?}");
    // The server's own writes are held to the same rule.
    let ops = good.ops.clone();
    assert!(matches!(
        w.server.write_as_server(w.tenant, space, ops).await,
        Err(teisync_server_core::CoreError::Refused(ErrorKind::NotFound, _))
    ));
    // The server materialised the ride and nothing of its track.
    let page = w.server.store().snapshot_page(w.tenant, space, TRACK, None, Limit::page(10)).await.unwrap();
    assert_eq!(page.records.len(), 0);
}

/// The app's backend appends a chunk to a ride's track (#122): numbered one past the last chunk, also when the
/// device wrote several in one change, read back with the device's, refused without a parent, for a private space
/// and once the series is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_appends_a_chunk_to_a_series() {
    use teisync_server_core::{CoreError, SeriesRange};
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account], &format!("{SCHEMA}{SERIES}")).await;
    let members = || vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }];
    let space = w.space(SpaceMode::Readable, members()).await;
    w.act(0, Event::Start).await;
    let (ride, _) = w.devs[0].store.write(space, |x| x.create("ride", [("name", "Hills".into())])).unwrap();
    w.devs[0].store.write(space, |x| x.append_series("track", ride, &track(0, 60))).unwrap();
    w.devs[0]
        .store
        .write(space, |x| {
            x.append_series("track", ride, &track(60, 60))?;
            x.append_series("track", ride, &track(120, 60))
        })
        .unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[0].store.pending(space, 10).unwrap(), vec![]);

    let (tenant, series) = (w.tenant, teisync_storage::SeriesKey { coll: TRACK, parent: ride });
    let appended = w.server.append_series(tenant, space, series, &track(180, 60)).await.unwrap();
    assert_eq!(appended.seq, 4);
    assert_eq!(appended.pushed.head, appended.change);
    let read = w.server.read_series(tenant, space, series, SeriesRange::default()).await.unwrap();
    assert_eq!(read.parts.iter().map(|p| p.seq).collect::<Vec<_>>(), [1, 2, 3, 4]);
    let last = &read.parts[3];
    assert_eq!((last.id, last.change, &last.points), (appended.id, appended.change, &track(180, 60)));
    // The next append takes the next number.
    let again = w.server.append_series(tenant, space, series, &track(240, 60)).await.unwrap();
    assert_eq!(again.seq, 5);
    // A series with no chunks starts at 1.
    let (second, _) = w.devs[0].store.write(space, |x| x.create("ride", [("name", "Coast".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    let other = teisync_storage::SeriesKey { coll: TRACK, parent: second };
    assert_eq!(w.server.append_series(tenant, space, other, &track(0, 1)).await.unwrap().seq, 1);

    let refused = |r: Result<teisync_server_core::SeriesAppended, CoreError>| match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("not refused: {other:?}"),
    };
    // A parent that doesn't exist, a table collection, a private space, an unknown space.
    let orphan = teisync_storage::SeriesKey { coll: TRACK, parent: teisync_foundation::RecordId::new_v7(1) };
    assert_eq!(refused(w.server.append_series(tenant, space, orphan, &track(0, 1)).await), ErrorKind::NotFound);
    let table = teisync_storage::SeriesKey { coll: teisync_foundation::CollectionId(2), parent: ride };
    assert_eq!(refused(w.server.append_series(tenant, space, table, &track(0, 1)).await), ErrorKind::Invalid);
    let sealed = w.space(SpaceMode::Private, members()).await;
    assert_eq!(refused(w.server.append_series(tenant, sealed, series, &track(0, 1)).await), ErrorKind::Forbidden);
    let nowhere = SpaceId::new_v7(1);
    assert_eq!(refused(w.server.append_series(tenant, nowhere, series, &track(0, 1)).await), ErrorKind::NotFound);
    // A deleted series takes no more chunks.
    w.devs[0].store.write(space, |x| x.delete_series("track", ride)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(refused(w.server.append_series(tenant, space, series, &track(300, 60)).await), ErrorKind::NotFound);
}

/// Past the history window the server drops the log (§6.5): a device that was offline below the new floor, and a
/// brand-new one, bootstrap from the space's records, page by page. The offline device keeps and pushes what it
/// wrote, deletes stay deleted, and everyone converges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn devices_behind_the_floor_bootstrap_from_the_snapshot_and_keep_their_outbox() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account, account]).await;
    // Two records a page, so the snapshot takes several.
    let schema = w.server.schema().cloned();
    let config = teisync_server_core::Config { pull_rows: 2, ..teisync_server_core::Config::default() };
    w.server = Server::new(w.server.store().clone(), schema, Arc::new(Wall(w.clock.clone()))).with_config(config);
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    let mut notes = Vec::new();
    for i in 0..5 {
        let (n, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", format!("n{i}").into())])).unwrap();
        notes.push(n);
    }
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.get(space, "note", notes[4]).unwrap().unwrap().get("body"), Value::from("n4"));

    // Device 1 goes offline and writes: an edit and a new note.
    let now = w.now();
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, now, Event::Disconnected).unwrap();
    d.session = None;
    w.clock.store(20_000, Ordering::Relaxed);
    w.devs[1].store.write(space, |x| x.set("note", notes[0], "body", "offline edit")).unwrap();
    let (mine, _) = w.devs[1].store.write(space, |x| x.create("note", [("body", "offline new".into())])).unwrap();

    // Meanwhile device 0 deletes one, edits one and adds more.
    w.clock.store(21_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.delete("note", notes[1])).unwrap();
    w.devs[0].store.write(space, |x| x.set("note", notes[2], "body", "edited")).unwrap();
    for i in 5..8 {
        let (n, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", format!("n{i}").into())])).unwrap();
        notes.push(n);
    }
    w.act(0, Event::LocalWrite(space)).await;

    // The window passes: everything stamped before now goes.
    w.clock.store(100_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    let dropped = w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap();
    assert_eq!(dropped, 10);
    let head = w.server.store().space_head(w.tenant, space).await.unwrap();
    assert_eq!((head.seq, head.floor), (Seq(10), Seq(11)));
    // A second pass has nothing left to drop; private spaces are never compacted.
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap(), 0);
    let private = teisync_storage::SpaceInfo { mode: SpaceMode::Private, ..info };
    assert!(!w.server.keeps_records(&private));

    // Device 1 returns, and device 2 starts fresh.
    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    w.act(2, Event::Start).await;
    w.act(0, Event::Tick).await;

    for (i, d) in w.devs.iter().enumerate() {
        let body = |n| d.store.get(space, "note", n).unwrap().map(|r| r.get("body"));
        assert_eq!(body(notes[0]), Some(Value::from("offline edit")), "device {i}");
        let trash: Vec<_> = d.store.list(space, "note", true).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(trash, vec![notes[1]], "device {i}: deleted stays deleted");
        assert_eq!(d.store.list(space, "note", false).unwrap().len(), 8, "device {i}");
        assert_eq!(body(notes[2]), Some(Value::from("edited")), "device {i}");
        assert_eq!(body(notes[7]), Some(Value::from("n7")), "device {i}");
        assert_eq!(body(mine), Some(Value::from("offline new")), "device {i}");
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![], "device {i}");
        assert_eq!(d.store.applied_seq(space).unwrap(), Seq(12), "device {i}");
    }
}

/// A `sync = false` collection stays on devices (#169): the server refuses an op on one, from a device that writes
/// it anyway (an old or broken client).
#[tokio::test]
async fn the_server_refuses_ops_on_a_collection_that_does_not_sync() {
    let account = AccountId::new_random();
    let local = "[collections.capture]\nid = 9\nsync = false\nfields = { peripheral = { tag = 1, type = \"text\" } }\n";
    let mut w = World::with_schema(&[account], &format!("{SCHEMA}{local}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let session = w.devs[0].session.clone().unwrap();
    w.devs[0].store.write(space, |x| x.create("note", [("body", "a".into())])).unwrap();
    let mut cs = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let teisync_merge::Op::Create { rec, .. } = cs.ops[0].clone() else { panic!("a create") };
    cs.ops = vec![teisync_merge::Op::Create {
        coll: teisync_foundation::CollectionId(9),
        rec,
        fields: vec![(teisync_foundation::FieldTag(1), Value::from("ble-42"))],
    }];
    let p = w.server.push(&session, space, vec![Envelope::Plain(cs)]).await.unwrap();
    let Incoming::PushResult { results, .. } = p.reply else { panic!() };
    assert!(
        matches!(&results[0].1, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, message }
            if message.contains("sync = false")),
        "{results:?}"
    );
}

/// [`SCHEMA`] plus a kv collection that keeps only each member's last-known position for a day (design §5).
const LATEST: &str = r#"
[collections.position]
id = 5
kind = "kv"
log = "latest"
ttl_ms = 86400000
"#;

/// A change that writes a kv collection keeping only its latest entries writes one key of it and nothing else
/// (#263); one that does is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_checks_writes_to_a_latest_kv_collection() {
    use teisync_merge::Op;
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account], &format!("{SCHEMA}{LATEST}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let session = w.devs[0].session.clone().unwrap();
    w.devs[0].store.write(space, |x| x.kv_put("position", b"ana", "27.7,85.3", None)).unwrap();
    let good = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let push = |cs: teisync_merge::ChangeSet| w.server.push(&session, space, vec![Envelope::Plain(cs)]);
    let outcome = |p: teisync_server_core::Pushed| {
        let Incoming::PushResult { results, .. } = p.reply else { panic!() };
        results.into_iter().next().unwrap().1
    };
    let mut n = 0;
    let mut variant = |f: &dyn Fn(&mut teisync_merge::ChangeSet)| {
        n += 1;
        let mut cs = good.clone();
        cs.change_id = teisync_foundation::ChangeId::new_random();
        cs.device_seq = teisync_foundation::DeviceSeq(n);
        f(&mut cs);
        cs
    };
    let refused = |o: PushOutcome| {
        matches!(o, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, ref message }
            if message.contains("one key per change"))
    };
    let two_keys = variant(&|cs| {
        cs.ops.push(Op::KvPut { coll: CollectionId(5), key: b"bo".to_vec(), value: Value::I64(1), expires_at: None });
    });
    assert!(refused(outcome(push(two_keys).await.unwrap())));
    let with_a_note = variant(&|cs| {
        let rec = teisync_foundation::RecordId::new_v7(1);
        cs.ops.push(Op::Create { coll: CollectionId(1), rec, fields: vec![] });
    });
    assert!(refused(outcome(push(with_a_note).await.unwrap())));
    let one_key = variant(&|_| {});
    assert!(matches!(outcome(push(one_key).await.unwrap()), PushOutcome::Accepted(_)));
}

/// The server keeps one change per key of a latest kv collection (#263): a device that opens the space later reads
/// each key's latest value from one change, and the change leaves the log once its `ttl_ms` has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_latest_kv_collection_keeps_one_change_per_key() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account, account], &format!("{SCHEMA}{LATEST}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    for at in ["27.70,85.30", "27.71,85.31", "27.72,85.32"] {
        w.devs[0].store.write(space, |x| x.kv_put("position", b"ana", at, None)).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }
    w.devs[1].store.write(space, |x| x.kv_put("position", b"bo", "27.60,85.20", None)).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.kv_get(space, "position", b"ana").unwrap(), Some(Value::from("27.72,85.32")));
    // Device 1 goes offline before the note.
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, 10_000, Event::Disconnected).unwrap();
    d.session = None;
    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.stored_bodies(space).await.len(), 3, "one change per key, and the note");
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    let sizes: u64 = w.stored_bodies(space).await.iter().map(|b| b.len() as u64).sum();
    assert_eq!(info.bytes, sizes, "dropped changes leave the space's byte count");

    // A device that opens the space now reads the latest of each key.
    w.act(2, Event::Start).await;
    let d = &w.devs[2].store;
    assert_eq!(d.kv_get(space, "position", b"ana").unwrap(), Some(Value::from("27.72,85.32")));
    assert_eq!(d.kv_get(space, "position", b"bo").unwrap(), Some(Value::from("27.60,85.20")));

    // A day on, the entries lapse: devices hide them and the server drops their changes.
    w.clock.store(10_000 + 86_400_000, Ordering::Relaxed);
    assert_eq!(w.devs[2].store.kv_get(space, "position", b"ana").unwrap(), None);
    assert_eq!(w.server.expire_kv(w.tenant, &info, w.now(), 100).await.unwrap(), 2);
    assert_eq!(w.stored_bodies(space).await.len(), 1, "the note stays");
    assert_eq!(w.server.expire_kv(w.tenant, &info, w.now(), 100).await.unwrap(), 0);

    // Device 1 comes back past the dropped changes and catches up to the head.
    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    let d = &w.devs[1].store;
    assert!(d.get(space, "note", note).unwrap().is_some());
    assert_eq!(d.applied_seq(space).unwrap(), w.server.store().space_head(w.tenant, space).await.unwrap().seq);
    assert_eq!(d.kv_get(space, "position", b"bo").unwrap(), None);
}

/// In a private space the server keeps one sealed change per key too (#263), by the key blinded in the header: it
/// never sees the key or the value, and a device opening the space reads each key's latest value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_latest_kv_collection_keeps_one_sealed_change_per_key() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account, account], &format!("{SCHEMA}{LATEST}")).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true, true]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    for at in ["SECRET-70", "SECRET-71", "SECRET-72"] {
        w.devs[0].store.write(space, |x| x.kv_put("position", b"ana-key", at, None)).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }
    w.devs[1].store.write(space, |x| x.kv_put("position", b"bo-key", "SECRET-60", None)).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    let bodies = w.stored_bodies(space).await;
    assert_eq!(bodies.len(), 3, "one sealed change per key, and the note");
    for b in &bodies {
        assert!(!contains(b, "SECRET") && !contains(b, "ana-key") && !contains(b, "bo-key"));
    }

    w.act(2, Event::Start).await;
    let d = &w.devs[2].store;
    assert_eq!(d.kv_get(space, "position", b"ana-key").unwrap(), Some(Value::from("SECRET-72")));
    assert_eq!(d.kv_get(space, "position", b"bo-key").unwrap(), Some(Value::from("SECRET-60")));
    assert_eq!(d.quarantined().unwrap(), vec![]);

    // The entries lapse a day on, there too.
    w.clock.store(10_000 + 86_400_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.expire_kv(w.tenant, &info, w.now(), 100).await.unwrap(), 2);
    assert_eq!(w.stored_bodies(space).await.len(), 1);
}

/// [`LATEST`] plus a latest kv collection whose entries live until replaced.
const FLAGS: &str = r#"
[collections.flags]
id = 6
kind = "kv"
log = "latest"
"#;

/// Spaces with latest kv collections keep a bounded log (#299): past the history window the server drops the log but
/// keeps each key's change, and a device that was offline below the new floor, and a brand-new one, bootstrap and
/// read the same kv values as a device that never fell behind. An entry whose change lapsed and left goes, a deleted
/// one stays deleted, and what the offline device wrote stays and is pushed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn devices_behind_the_floor_read_the_same_latest_kv_entries() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account, account], &format!("{SCHEMA}{LATEST}{FLAGS}")).await;
    // One key a page, so the snapshot takes several.
    let schema = w.server.schema().cloned();
    let config = teisync_server_core::Config { pull_rows: 1, ..teisync_server_core::Config::default() };
    w.server = Server::new(w.server.store().clone(), schema, Arc::new(Wall(w.clock.clone()))).with_config(config);
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert!(w.server.keeps_records(&info), "latest kv collections don't turn snapshots off");
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    for (coll, key, v) in [("position", "ana", "a1"), ("position", "bo", "b1"), ("flags", "theme", "dark")] {
        w.devs[0].store.write(space, |x| x.kv_put(coll, key.as_bytes(), v, None)).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }
    w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[1].store.kv_get(space, "flags", b"theme").unwrap(), Some(Value::from("dark")));

    // Device 1 goes offline and writes a flag.
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, 10_000, Event::Disconnected).unwrap();
    d.session = None;
    w.devs[1].store.write(space, |x| x.kv_put("flags", b"offline", "yes", None)).unwrap();
    // Meanwhile device 0 moves ana, deletes the theme and writes more notes.
    w.clock.store(20_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.kv_put("position", b"ana", "a2", None)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    w.devs[0].store.write(space, |x| x.kv_del("flags", b"theme")).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    for i in 0..3 {
        w.devs[0].store.write(space, |x| x.create("note", [("body", format!("n{i}").into())])).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }

    // A day on, bo's entry lapses and its change leaves; then the history window drops the rest of the log, all
    // but the changes the keys keep.
    w.clock.store(10_000 + 86_400_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.expire_kv(w.tenant, &info, w.now(), 100).await.unwrap(), 1);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap(), 4, "the notes go");
    let head = w.server.store().space_head(w.tenant, space).await.unwrap();
    assert_eq!(head.floor, head.seq.next());

    // Device 1 returns, and device 2 starts fresh.
    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    w.act(2, Event::Start).await;
    w.act(0, Event::Tick).await;

    let head = w.server.store().space_head(w.tenant, space).await.unwrap().seq;
    let read = |d: &Store, coll: &str, key: &str| d.kv_get(space, coll, key.as_bytes()).unwrap();
    for (i, d) in w.devs.iter().enumerate() {
        let d = &d.store;
        assert_eq!(read(d, "position", "ana"), Some(Value::from("a2")), "device {i}");
        assert_eq!(read(d, "position", "bo"), None, "device {i}: lapsed");
        assert_eq!(read(d, "flags", "theme"), None, "device {i}: deleted stays deleted");
        assert_eq!(read(d, "flags", "offline"), Some(Value::from("yes")), "device {i}: the offline write");
        assert_eq!(d.list(space, "note", false).unwrap().len(), 4, "device {i}");
        assert_eq!(d.pending(space, 10).unwrap(), vec![], "device {i}");
        assert_eq!(d.applied_seq(space).unwrap(), head, "device {i}");
    }
    // The export reads the kept changes below the floor too.
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    let mut export = w.server.export_lines(w.tenant, info.clone()).unwrap();
    let mut lines = Vec::new();
    while let Some(page) = export.next(&mut |_| serde_json::Value::Null).await.unwrap() {
        lines.extend(page);
    }
    assert_eq!(export.counts().kv, 2, "ana and the offline flag: {}", String::from_utf8_lossy(&lines));
    assert!(contains(&lines, "a2") && contains(&lines, "yes"));
    // A schema with a kv collection that keeps its history still keeps the log whole.
    let history = "[collections.prefs]\nid = 7\nkind = \"kv\"\n";
    let schema = Arc::new(teisync_schema::Schema::from_toml(&format!("{SCHEMA}{LATEST}{history}")).unwrap());
    let server = Server::new(w.server.store().clone(), Some(schema), Arc::new(Wall(w.clock.clone())));
    assert!(!server.keeps_records(&info));
}

/// A kv collection that kept its history and becomes `log = "latest"` (#309): the changes written before the switch
/// have no index, so the retention pass indexes them before it drops the log. A device that falls behind the floor
/// and a new one read every key, the ones last written before the switch too, as the devices that stayed do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kv_collection_switched_to_latest_keeps_its_older_keys_past_the_floor() {
    let account = AccountId::new_random();
    let history = "[collections.position]\nid = 5\nkind = \"kv\"\n";
    let mut w = World::with_schema(&[account, account, account], &format!("{SCHEMA}{history}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    // Before the switch: ana twice, bo once.
    for (key, v) in [("ana", "a1"), ("ana", "a2"), ("bo", "b1")] {
        w.devs[0].store.write(space, |x| x.kv_put("position", key.as_bytes(), v, None)).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, 10_000, Event::Disconnected).unwrap();
    d.session = None;

    // The server now has the collection as latest (no TTL); cy is written after the switch.
    let latest = Arc::new(
        Schema::from_toml(&format!("{SCHEMA}{}", "[collections.position]\nid = 5\nkind = \"kv\"\nlog = \"latest\"\n"))
            .unwrap(),
    );
    w.server = Server::new(w.server.store().clone(), Some(latest), Arc::new(Wall(w.clock.clone())));
    w.clock.store(20_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.kv_put("position", b"cy", "c1", None)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;

    // The window passes everything: the pass indexes ana's newest change and bo's, and keeps them.
    w.clock.store(100_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap(), 2, "ana's older change and the note");
    let head = w.server.store().space_head(w.tenant, space).await.unwrap();
    assert_eq!(head.floor, head.seq.next());

    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    w.act(2, Event::Start).await;
    for (i, d) in w.devs.iter().enumerate() {
        let read = |key: &str| d.store.kv_get(space, "position", key.as_bytes()).unwrap();
        assert_eq!(read("ana"), Some(Value::from("a2")), "device {i}");
        assert_eq!(read("bo"), Some(Value::from("b1")), "device {i}: last written before the switch");
        assert_eq!(read("cy"), Some(Value::from("c1")), "device {i}");
    }
    // Devices 1 and 2 came through the snapshot.
    for i in [1, 2] {
        assert_eq!(w.devs[i].store.applied_seq(space).unwrap(), head.seq, "device {i}");
    }
}

/// Private spaces have no floor yet (their member-built sealed snapshot comes later), but their snapshot pages
/// carry latest kv entries the same way (#299): as the sealed change each key keeps, which the device opens like a
/// pulled change. Here a device that was offline takes such a page: it reads the newest value, drops the entry no
/// page named, and quarantines nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_opens_sealed_kv_changes_in_a_snapshot_page() {
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account], &format!("{SCHEMA}{LATEST}")).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    for (key, at) in [("ana", "SECRET-1"), ("bo", "SECRET-2")] {
        w.devs[0].store.write(space, |x| x.kv_put("position", key.as_bytes(), at, None)).unwrap();
        w.act(0, Event::LocalWrite(space)).await;
    }
    assert_eq!(w.devs[1].store.kv_get(space, "position", b"bo").unwrap(), Some(Value::from("SECRET-2")));
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, 10_000, Event::Disconnected).unwrap();
    d.session = None;
    let seen = w.server.store().space_head(w.tenant, space).await.unwrap().seq;
    w.devs[0].store.write(space, |x| x.kv_put("position", b"ana", "SECRET-3", None)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;

    // A page naming ana's sealed change only, as the server holds it.
    let session = w.devs[0].session.clone().unwrap();
    let mut pulled = w.server.pull(&session, space, seen).await.unwrap();
    let Some(Incoming::Changes { changes, .. }) = pulled.drain(..).next() else { panic!() };
    assert!(changes.iter().all(|(_, e)| matches!(e, Envelope::Sealed(_))));
    let upto = changes.last().unwrap().0;
    let start = teisync_client::SnapshotPos::START;
    let page = Incoming::Snapshot { space, upto, after: start, next: start, records: vec![], kv: changes, more: false };
    let d = &mut w.devs[1];
    d.engine.handle(&mut d.store, 10_000, Event::Received(page)).unwrap();
    assert_eq!(d.store.kv_get(space, "position", b"ana").unwrap(), Some(Value::from("SECRET-3")));
    assert_eq!(d.store.kv_get(space, "position", b"bo").unwrap(), None, "no page named it");
    assert_eq!(d.store.quarantined().unwrap(), vec![]);
    assert_eq!(d.store.applied_seq(space).unwrap(), upto);
}

/// Notes leave Trash a day after they are deleted (design §6.5).
const RETAINED: &str = r#"
version = 1
[collections.note]
id = 1
retention_days = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
"#;

/// A record deleted for its collection's `retention_days` expires: it leaves the records (so a device that
/// bootstraps never gets it), the log keeps the delete for devices behind, and an edit a device made offline meanwhile
/// is refused for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleted_records_expire_from_trash() {
    const DAY: u64 = 24 * 60 * 60 * 1000;
    let account = AccountId::new_random();
    let mut w = World::with_schema(&[account, account, account], RETAINED).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    let (gone, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "secret".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    let (kept, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "kept".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    assert!(w.devs[1].store.get(space, "note", gone).unwrap().is_some());

    // Device 1 goes offline and edits the note that device 0 then deletes.
    let now = w.now();
    let d = &mut w.devs[1];
    d.online = false;
    d.engine.handle(&mut d.store, now, Event::Disconnected).unwrap();
    d.session = None;
    w.devs[1].store.write(space, |x| x.set("note", gone, "body", "offline edit")).unwrap();
    w.clock.store(20_000, Ordering::Relaxed);
    w.devs[0].store.write(space, |x| x.delete("note", gone)).unwrap();
    w.act(0, Event::LocalWrite(space)).await;

    // Not a day yet: nothing expires.
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.expire_trash(w.tenant, &info, w.now(), 100).await.unwrap(), 0);
    w.clock.store(21_000 + DAY, Ordering::Relaxed);
    assert_eq!(w.server.expire_trash(w.tenant, &info, w.now(), 100).await.unwrap(), 1);
    assert_eq!(w.server.expire_trash(w.tenant, &info, w.now(), 100).await.unwrap(), 0, "once");
    let left =
        w.server.store().snapshot_page(w.tenant, space, CollectionId(1), None, Limit::page(10)).await.unwrap().records;
    assert_eq!(left.iter().map(|r| r.key.rec).collect::<Vec<_>>(), vec![kept]);
    assert_eq!(w.stored_bodies(space).await.len(), 3, "the log is left alone");

    // Device 1 returns: its edit is refused for good, and it learns of the delete. Device 2 starts fresh.
    w.devs[1].online = true;
    w.devs[1].server = ServerCodec::new();
    w.act(1, Event::Tick).await;
    w.act(2, Event::Start).await;
    assert!(!w.stored_bodies(space).await.iter().any(|b| contains(b, "offline edit")));
    for (i, d) in w.devs.iter().enumerate() {
        let live: Vec<_> = d.store.list(space, "note", false).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(live, vec![kept], "device {i}");
        assert_eq!(d.store.pending(space, 10).unwrap(), vec![], "device {i}");
    }

    // The server can't write it back either.
    let set = teisync_merge::Op::Set {
        coll: CollectionId(1),
        rec: gone,
        tag: teisync_foundation::FieldTag(1),
        value: Value::from("again"),
    };
    let refused = w.server.write_as_server(w.tenant, space, vec![set]).await;
    assert!(
        matches!(&refused, Err(teisync_server_core::CoreError::Refused(ErrorKind::NotFound, _))),
        "{:?}",
        refused.err()
    );
    // A delete agrees with what happened, so it goes through.
    let delete = teisync_merge::Op::Delete { coll: CollectionId(1), rec: gone };
    w.server.write_as_server(w.tenant, space, vec![delete]).await.unwrap();
}

/// A `local = true` field stays on devices too: an op on one, or a create that carries one, is refused.
#[tokio::test]
async fn the_server_refuses_local_fields() {
    let account = AccountId::new_random();
    let memo = "[collections.memo]\nid = 9\nfields = { text = { tag = 1, type = \"text\" }, \
                cursor = { tag = 2, type = \"i64\", local = true } }\n";
    let mut w = World::with_schema(&[account], &format!("{SCHEMA}{memo}")).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let session = w.devs[0].session.clone().unwrap();
    let (rec, _) = w.devs[0].store.write(space, |x| x.create("memo", [("text", "a".into())])).unwrap();
    let good = w.devs[0].store.pending(space, 1).unwrap().remove(0);
    let coll = teisync_foundation::CollectionId(9);
    let cursor = teisync_foundation::FieldTag(2);
    for (n, ops) in [
        vec![teisync_merge::Op::Set { coll, rec, tag: cursor, value: Value::I64(3) }],
        vec![teisync_merge::Op::Create { coll, rec, fields: vec![(cursor, Value::I64(3))] }],
    ]
    .into_iter()
    .enumerate()
    {
        let cs = teisync_merge::ChangeSet {
            change_id: teisync_foundation::ChangeId::new_random(),
            device_seq: teisync_foundation::DeviceSeq(n as u64 + 1),
            ops,
            ..good.clone()
        };
        let p = w.server.push(&session, space, vec![Envelope::Plain(cs)]).await.unwrap();
        let Incoming::PushResult { results, .. } = p.reply else { panic!() };
        assert!(
            matches!(&results[0].1, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, message }
                if message.contains("local = true")),
            "{results:?}"
        );
    }
}

/// Asks the server about the devices device `i` doesn't know the account of, as the SDK does over HTTP.
async fn name_authors(w: &mut World, i: usize) {
    for (space, asked) in w.devs[i].store.unknown_authors().unwrap() {
        let listed = w.server.read_authors(w.tenant, space, w.devs[i].account, None, 1000).await.unwrap();
        let named: Vec<_> = listed.iter().map(|a| (a.device, a.account)).collect();
        w.devs[i].store.set_authors(space, &named, &asked).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story: write, name, read, forge
async fn records_name_their_authors_across_devices_and_accounts() {
    use teisync_server_core::{CoreError, Reader, RecordsQuery, server_device};
    use teisync_store::Author;

    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let mut w = World::new(&[alice, alice, bob]).await;
    let members = vec![
        Member { account: alice, role: ROLE_WRITER, state: MemberState::Active },
        Member { account: bob, role: ROLE_WRITER, state: MemberState::Active },
    ];
    let space = w.space(SpaceMode::Readable, members).await;
    for i in 0..3 {
        w.act(i, Event::Start).await;
    }

    // Alice's phone creates a note; Bob edits it.
    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;
    w.devs[2].store.write(space, |x| x.set("note", note, "body", "bob's")).unwrap();
    w.act(2, Event::LocalWrite(space)).await;
    let row = |w: &World, i: usize| w.devs[i].store.get(space, "note", note).unwrap().unwrap();
    let (phone, laptop, bobs) = (w.devs[0].store.device_id(), w.devs[1].store.device_id(), w.devs[2].store.device_id());

    // A device names its own writes at once, and others' once the server has named their devices.
    assert_eq!((row(&w, 2).created_by, row(&w, 2).updated_by), (None, Some(Author::Account(bob))));
    let mut both = vec![phone, bobs];
    both.sort();
    assert_eq!(w.devs[1].store.unknown_authors().unwrap(), vec![(space, both)]);
    for i in 0..3 {
        name_authors(&mut w, i).await;
        assert_eq!(w.devs[i].store.unknown_authors().unwrap(), vec![], "device {i}");
        let r = row(&w, i);
        assert_eq!((r.created_by, r.updated_by), (Some(Author::Account(alice)), Some(Author::Account(bob))), "{i}");
    }

    // The last writer is the newest stamp's account, whichever of the account's devices wrote it.
    w.clock.store(20_000, Ordering::Relaxed);
    w.devs[1].store.write(space, |x| x.add("note", note, "stars", 2)).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    assert_eq!(w.devs[2].store.unknown_authors().unwrap(), vec![(space, vec![laptop])]);
    name_authors(&mut w, 2).await;
    let r = row(&w, 2);
    assert_eq!((r.created_by, r.updated_by), (Some(Author::Account(alice)), Some(Author::Account(alice))));
    assert_eq!(r.get("body"), Value::from("bob's"), "the body Bob set still stands");

    // The read API names them, as account ids.
    let query = RecordsQuery { collection: "note", after: None, limit: 10, deleted: false };
    let page = w.server.read_records(w.tenant, space, Reader::Backend, query).await.unwrap();
    assert_eq!((page.records[0].created_by, page.records[0].updated_by), (Some(alice), Some(alice)));
    let j = page.json(&Schema::from_toml(SCHEMA).unwrap());
    assert_eq!(
        (&j["records"][0]["created_by"], &j["records"][0]["updated_by"]),
        (&alice.to_string().into(), &alice.to_string().into())
    );
    let listed = w.server.read_authors(w.tenant, space, bob, None, 2).await.unwrap();
    assert_eq!(listed.len(), 2);
    let rest = w.server.read_authors(w.tenant, space, bob, Some(listed[1].device), 2).await.unwrap();
    assert_eq!(rest.len(), 1);
    assert!(matches!(
        w.server.read_authors(w.tenant, space, AccountId::new_random(), None, 10).await,
        Err(CoreError::Refused(ErrorKind::Forbidden, _))
    ));

    // Bob can't write under Alice's phone's id, nor as the server's own device: his changes would carry their names.
    w.devs[0].store.write(space, |x| x.set("note", note, "body", "forged")).unwrap();
    let forged: Vec<Envelope> = w.devs[0].store.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    for device in [phone, server_device(w.tenant)] {
        let hello = Outgoing::Hello { device, schema: 1, cursors: vec![], account: None };
        let (session, _) = w.server.hello(w.tenant, bob, &hello).await.unwrap();
        let mut changes = forged.clone();
        if device != phone {
            let Envelope::Plain(cs) = &mut changes[0] else { unreachable!() };
            cs.device_id = device;
            cs.device_seq = teisync_foundation::DeviceSeq(1);
        }
        let pushed = w.server.push(&session, space, changes).await.unwrap();
        let Incoming::PushResult { results, .. } = pushed.reply else { panic!("{:?}", pushed.reply) };
        assert!(
            matches!(&results[0].1, PushOutcome::Rejected { kind: ErrorKind::Forbidden, .. }),
            "{device}: {results:?}"
        );
    }
    let page = w.server.read_records(w.tenant, space, Reader::Backend, query).await.unwrap();
    assert_eq!(page.records[0].record.get(teisync_foundation::FieldTag(1)), Some(Value::from("bob's")));
}

/// Pushes `changes` as `account` from `device`, and returns the outcome of the first.
async fn push_as(
    w: &World,
    account: AccountId,
    device: teisync_foundation::DeviceId,
    space: SpaceId,
    changes: Vec<teisync_merge::ChangeSet>,
) -> PushOutcome {
    let hello = Outgoing::Hello { device, schema: 1, cursors: vec![], account: None };
    let (session, _) = w.server.hello(w.tenant, account, &hello).await.unwrap();
    let pushed = w.server.push(&session, space, changes.into_iter().map(Envelope::Plain).collect()).await.unwrap();
    let Incoming::PushResult { results, .. } = pushed.reply else { panic!("{:?}", pushed.reply) };
    results[0].1.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_id_stays_with_its_account() {
    use teisync_foundation::{DeviceId, DeviceSeq};
    use teisync_storage::{BatchEntry, CommitBatch, NewChange, SpaceWrite};

    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let mut w = World::new(&[alice, bob]).await;
    let both = || {
        vec![
            Member { account: alice, role: ROLE_WRITER, state: MemberState::Active },
            Member { account: bob, role: ROLE_WRITER, state: MemberState::Active },
        ]
    };
    let (one, two) = (w.space(SpaceMode::Readable, both()).await, w.space(SpaceMode::Readable, both()).await);
    w.act(0, Event::Start).await;
    let phone = w.devs[0].store.device_id();
    w.devs[0].store.write(one, |x| x.create("note", [("body", "alice".into())])).unwrap();
    w.act(0, Event::LocalWrite(one)).await;
    let forbidden = |o: &PushOutcome| matches!(o, PushOutcome::Rejected { kind: ErrorKind::Forbidden, .. });

    // Bob takes Alice's phone's id in a space it never wrote in: refused, it writes for Alice in another.
    let (_, _) = w.devs[1].store.write(two, |x| x.create("note", [("body", "bob".into())])).unwrap();
    let mut forged = w.devs[1].store.pending(two, 1).unwrap();
    forged[0].device_id = phone;
    forged[0].device_seq = DeviceSeq(1);
    assert!(forbidden(&push_as(&w, bob, phone, two, forged.clone()).await));

    // A device that wrote before the server kept authors has no binding: whoever uses its id isn't named by it, so
    // nobody becomes the author of its records, and its changes still go through.
    let old = DeviceId::new_random();
    let mut cs = forged[0].clone();
    cs.device_id = old;
    cs.change_id = teisync_foundation::ChangeId::new_random();
    let first = NewChange {
        change_id: cs.change_id,
        device_id: old,
        device_seq: DeviceSeq(1),
        hlc: cs.hlc,
        body: postcard::to_stdvec(&cs).unwrap(),
        series: None,
        kv: None,
        months: Vec::new(),
    };
    let wr = w.server.store().begin_write(w.tenant, two).await.unwrap();
    wr.commit(CommitBatch { entries: vec![BatchEntry::Accept(first)], ..CommitBatch::default() }).await.unwrap();
    let mut next = cs.clone();
    next.change_id = teisync_foundation::ChangeId::new_random();
    next.device_seq = DeviceSeq(2);
    assert!(matches!(push_as(&w, bob, old, two, vec![next]).await, PushOutcome::Accepted(_)));
    assert_eq!(w.server.read_authors(w.tenant, two, bob, None, 10).await.unwrap(), vec![]);

    // An erased account's device stays taken: its id names no account, for good.
    w.server.store().account_erase(w.tenant, alice, format!("account:{alice}"), true, vec![]).await.unwrap();
    let mut again = forged;
    again[0].space_id = one;
    again[0].device_seq = DeviceSeq(2);
    assert!(forbidden(&push_as(&w, bob, phone, one, again).await));
    assert_eq!(w.server.read_authors(w.tenant, one, bob, None, 10).await.unwrap(), vec![]);
}

/// [`SCHEMA`] plus a workshop's service entries, signed by the device that writes them (design §7.8).
const SIGNED: &str = r#"
[collections.service]
id = 4
signed = true
fields = { work = { tag = 1, type = "text" }, km = { tag = 2, type = "i64" }, sig = { tag = 9, type = "bytes", signature = true } }
"#;

/// The signature check of a service entry on device `i`.
fn service_signature(
    w: &World,
    i: usize,
    space: SpaceId,
    id: teisync_foundation::RecordId,
) -> teisync_client::signed::SignatureCheck {
    let store = &w.devs[i].store;
    let rec = store.record_state(space, "service", id).unwrap().unwrap();
    teisync_client::signed::check(store.schema().collection("service").unwrap(), &rec)
}

/// Signed records (#168): a workshop's service entry still verifies, naming the workshop's device and account
/// identity, after the bike's owner moves it to the space the bike goes to and the server compacts that space, on a
/// device of the buyer that bootstraps from the snapshot. A later edit shows as edited; a tampered signature, or one
/// copied from another record, fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_record_verifies_after_a_move_and_compaction() {
    use teisync_client::signed::{DeviceSigner, SignatureStatus};
    use teisync_foundation::FieldTag;
    use teisync_merge::FieldState;

    let (shop, owner, buyer) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let mut w = World::with_schema(&[shop, owner, buyer], &format!("{SCHEMA}{SIGNED}")).await;
    let members = |accounts: &[AccountId]| {
        accounts.iter().map(|a| Member { account: *a, role: ROLE_ADMIN, state: MemberState::Active }).collect()
    };
    let bike = w.space(SpaceMode::Readable, members(&[shop, owner])).await;
    let sold = w.space(SpaceMode::Readable, members(&[owner, buyer])).await;

    // The workshop's device signs with its own key, certified by the workshop's account.
    let shop_keys = AccountKeys::generate().unwrap();
    let device = Arc::new(DeviceKeys::generate().unwrap());
    let shop_device = w.devs[0].store.device_id();
    let cert = shop_keys.certify(shop_device, &device.public(), 1);
    w.devs[0].store.set_record_signer(Some(Arc::new(DeviceSigner::new(device.clone(), cert))));
    w.act(0, Event::Start).await;
    w.act(1, Event::Start).await;
    let (entry, _) = w.devs[0]
        .store
        .write(bike, |x| x.create("service", [("work", "new chain".into()), ("km", 1200.into())]))
        .unwrap();
    w.act(0, Event::LocalWrite(bike)).await;

    let at_owner = service_signature(&w, 1, bike, entry);
    assert_eq!(at_owner.status, SignatureStatus::Intact);
    assert!(at_owner.verifies());
    let signer = at_owner.signer.unwrap();
    assert_eq!((signer.device, signer.identity), (shop_device, shop_keys.identity_public()));
    assert_eq!(signer.device_key, device.sign_public());
    assert_eq!(at_owner.signed, vec![(FieldTag(1), Value::from("new chain")), (FieldTag(2), Value::from(1200))]);

    // The bike is sold: its owner moves the entry to the space the buyer shares, then the window passes.
    let moved = w.devs[1]
        .store
        .move_records(bike, sold, &[teisync_store::RecordRef { collection: "service".into(), id: entry }])
        .unwrap();
    assert_eq!(moved, 1);
    w.act(1, Event::LocalWrite(sold)).await;
    w.act(1, Event::LocalWrite(bike)).await;
    w.clock.store(100_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, sold).await.unwrap().unwrap();
    assert_eq!(w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap(), 1, "the move's create goes");

    // The buyer's device reads the space from the snapshot, and the entry still verifies there.
    w.act(2, Event::Start).await;
    assert_eq!(service_signature(&w, 2, sold, entry), at_owner);

    // An edit after the signature: the signed values stand, and the record no longer verifies as signed.
    w.devs[2].store.write(sold, |x| x.set("service", entry, "km", 900)).unwrap();
    let edited = service_signature(&w, 2, sold, entry);
    assert_eq!(edited.status, SignatureStatus::Edited);
    assert!(!edited.verifies());
    assert_eq!((edited.edited.clone(), edited.signed.clone()), (vec![FieldTag(2)], at_owner.signed.clone()));
    assert_eq!(edited.signer, at_owner.signer);

    // A tampered signature, or one taken from another record, fails.
    let rec = w.devs[1].store.record_state(sold, "service", entry).unwrap().unwrap();
    let service = w.devs[1].store.schema().collection("service").unwrap().clone();
    let Some(FieldState::Register { value: teisync_foundation::Value::Bytes(bundle), stamp }) =
        rec.fields.get(&FieldTag(9)).cloned()
    else {
        panic!("no signature");
    };
    let with = |bytes: Vec<u8>| {
        let mut r = rec.clone();
        r.fields.insert(FieldTag(9), FieldState::Register { value: Value::Bytes(bytes), stamp });
        teisync_client::signed::check(&service, &r)
    };
    let mut flipped = bundle.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert_eq!(with(flipped).status, SignatureStatus::Invalid, "the signature's last byte");
    let mut other = rec.clone();
    other.id = teisync_foundation::RecordId::new_v7(1);
    let copied = teisync_client::signed::check(&service, &other);
    assert_eq!((copied.status, copied.problem), (SignatureStatus::Invalid, Some("signed for another record")));
    assert!(with(bundle.clone()).verifies());
    // Only the create writes the signature: a write stamped before it (a modified client winning the `immutable`
    // merge) that takes the signature away, or puts the same one back, fails too.
    let early = teisync_foundation::Stamp::new(teisync_foundation::Hlc::new(1, 0), stamp.device);
    for value in [Value::Null, Value::Bytes(bundle)] {
        let mut r = rec.clone();
        r.fields.insert(FieldTag(9), FieldState::Register { value, stamp: early });
        let removed = teisync_client::signed::check(&service, &r);
        assert_eq!(
            (removed.status, removed.problem),
            (SignatureStatus::Invalid, Some("the signature wasn't written by the record's create"))
        );
    }
}

/// An op from a newer build (design §14.1 G2/G3): `OpMsg` field 99, which this build doesn't declare, holding a
/// message of its own (a collection, a record and a value), as raw protobuf.
fn future_op(rec: teisync_foundation::RecordId) -> Vec<u8> {
    let mut inner = vec![0x08, 0x01, 0x12, 0x10];
    inner.extend_from_slice(rec.as_bytes());
    inner.extend_from_slice(&[0x18, 0xac, 0x02]);
    let mut op = vec![0x9a, 0x06, u8::try_from(inner.len()).unwrap()];
    op.extend(inner);
    op
}

/// A newer device's change, as it comes off the wire: a note's create and a counter add around an op this build
/// doesn't know. Returns the change and its bytes.
fn change_with_a_future_op(
    space: SpaceId,
    device: teisync_foundation::DeviceId,
    now: u64,
) -> (teisync_merge::ChangeSet, Vec<u8>) {
    use prost::Message;
    use teisync_foundation::{ChangeId, DeviceSeq, FieldTag, Hlc, RecordId};
    use teisync_merge::{ChangeSet, Op};
    use teisync_proto::pb::{ChangeSetMsg, OpMsg};
    let (coll, rec) = (CollectionId(1), RecordId::new_v7(now));
    let known = ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: DeviceSeq(1),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(now, 0),
        schema: 1,
        mutation: None,
        ops: vec![
            Op::Create { coll, rec, fields: vec![(FieldTag(1), "from a newer device".into())] },
            Op::Add { coll, rec, tag: FieldTag(2), delta: 2 },
        ],
    };
    let mut msg = ChangeSetMsg::try_from(known).unwrap();
    msg.ops.insert(1, OpMsg::decode(future_op(rec).as_slice()).unwrap());
    let wire = msg.encode_to_vec();
    let cs = teisync_merge::ChangeSet::try_from(ChangeSetMsg::decode(wire.as_slice()).unwrap()).unwrap();
    assert_eq!(cs.ops[1], Op::Unknown { bytes: future_op(rec) });
    (cs, wire)
}

fn encoded(cs: &teisync_merge::ChangeSet) -> Vec<u8> {
    use prost::Message;
    teisync_proto::pb::ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec()
}

/// The plain changes device `i` received with id `change`, as the wire carries them.
fn received_plain(w: &World, i: usize, change: teisync_foundation::ChangeId) -> Vec<Vec<u8>> {
    w.devs[i]
        .received
        .iter()
        .filter_map(|m| match m {
            Incoming::Changes { changes, .. } => Some(changes),
            _ => None,
        })
        .flatten()
        .filter_map(|(_, e)| match e {
            Envelope::Plain(c) if c.change_id == change => Some(encoded(c)),
            _ => None,
        })
        .collect()
}

/// A change in the log that carries an op this build doesn't know (a newer server took it, before a rolling
/// upgrade reached this one) reaches devices byte for byte; they apply its known ops and skip the other (design
/// §14.1 G2/G3).
async fn an_unknown_op_in_the_log_passes_through(mode: SpaceMode) {
    use teisync_storage::{BatchEntry, CommitBatch, NewChange, SpaceWrite};
    let account = AccountId::new_random();
    let mut w = World::new(&[account]).await;
    let space = w.space(mode, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    let newer = teisync_foundation::DeviceId::new_random();
    let (cs, wire) = change_with_a_future_op(space, newer, w.now());
    let teisync_merge::Op::Create { rec, .. } = cs.ops[0].clone() else { panic!("a create") };
    let logged = NewChange {
        change_id: cs.change_id,
        device_id: newer,
        device_seq: cs.device_seq,
        hlc: cs.hlc,
        body: postcard::to_stdvec(&cs).unwrap(),
        series: None,
        kv: None,
        months: Vec::new(),
    };
    let wr = w.server.store().begin_write(w.tenant, space).await.unwrap();
    wr.commit(CommitBatch { entries: vec![BatchEntry::Accept(logged)], ..CommitBatch::default() }).await.unwrap();

    w.act(0, Event::Start).await;
    let row = w.devs[0].store.get(space, "note", rec).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("stars")), (Value::from("from a newer device"), Value::I64(2)));
    assert_eq!(received_plain(&w, 0, cs.change_id), vec![wire]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_op_in_a_readable_space_log_passes_through() {
    an_unknown_op_in_the_log_passes_through(SpaceMode::Readable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_op_in_a_server_space_log_passes_through() {
    an_unknown_op_in_the_log_passes_through(SpaceMode::Server).await;
}

/// A server can't check an op it doesn't know, nor fold it into the records its snapshots serve: a plain push
/// carrying one waits (refused for now, retryable) for an upgraded server, and holds back what comes after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_with_an_unknown_op_waits_for_an_upgraded_server() {
    let account = AccountId::new_random();
    let w = World::new(&[account]).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    let newer = teisync_foundation::DeviceId::new_random();
    let (cs, _) = change_with_a_future_op(space, newer, w.now());
    let outcome = push_as(&w, account, newer, space, vec![cs.clone()]).await;
    assert!(
        matches!(&outcome, PushOutcome::Rejected { kind: ErrorKind::Unsupported, retryable: true, .. }),
        "{outcome:?}"
    );
    assert!(w.stored_bodies(space).await.is_empty(), "nothing is logged");
    // The same writes without it go through, in the place it held.
    let mut known = cs;
    known.change_id = teisync_foundation::ChangeId::new_random();
    known.ops.retain(|op| !op.is_unknown());
    let outcome = push_as(&w, account, newer, space, vec![known]).await;
    assert!(matches!(outcome, PushOutcome::Accepted(_)), "{outcome:?}");
}

/// In a private space the server holds sealed changes it can't read: a newer device's change carrying an op this
/// build doesn't know is taken, and another member opens it byte for byte, applies its known ops and skips the
/// other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_op_passes_through_a_private_space() {
    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let space =
        w.space(SpaceMode::Private, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    let rings = w.private(space, &EpochKey::generate(space, 1).unwrap(), &[true, true]).await;
    w.act(0, Event::Start).await;
    let writer = w.devs[0].store.device_id();
    let (cs, wire) = change_with_a_future_op(space, writer, w.now());
    let teisync_merge::Op::Create { rec, .. } = cs.ops[0].clone() else { panic!("a create") };
    let schema = w.server.schema().cloned().unwrap();
    let sealed = seal(cs.clone(), rings[0].as_ref(), &schema).unwrap();
    let session = w.devs[0].session.clone().unwrap();
    let p = w.server.push(&session, space, vec![sealed]).await.unwrap();
    let Incoming::PushResult { results, .. } = p.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Accepted(_)), "{results:?}");

    w.act(1, Event::Start).await;
    let row = w.devs[1].store.get(space, "note", rec).unwrap().unwrap();
    assert_eq!((row.get("body"), row.get("stars")), (Value::from("from a newer device"), Value::I64(2)));
    assert_eq!(w.devs[1].store.quarantined().unwrap(), vec![]);
    let opened: Vec<Vec<u8>> = w.devs[1]
        .received
        .iter()
        .filter_map(|m| match m {
            Incoming::Changes { changes, .. } => Some(changes),
            _ => None,
        })
        .flatten()
        .filter_map(|(_, e)| teisync_client::open(space, e, rings[1].as_ref(), &[ROLE_ADMIN]).ok())
        .filter(|c| c.change_id == cs.change_id)
        .map(|c| encoded(&c))
        .collect();
    assert_eq!(opened, vec![wire]);
}

/// A field state this build doesn't know (a newer server's, after a rolling upgrade) reaches a device in a
/// snapshot page byte for byte, and the server keeps it while it folds later writes into the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_field_state_passes_through_a_snapshot_page() {
    use prost::Message;
    use teisync_foundation::FieldTag;
    use teisync_merge::{FieldState, Record};
    use teisync_proto::pb::RecordMsg;
    use teisync_storage::{CommitBatch, RecordUpsert, SpaceWrite};

    let account = AccountId::new_random();
    let mut w = World::new(&[account, account]).await;
    let space =
        w.space(SpaceMode::Readable, vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }]).await;
    w.act(0, Event::Start).await;
    let (note, _) = w.devs[0].store.write(space, |x| x.create("note", [("body", "hi".into())])).unwrap();
    w.act(0, Event::LocalWrite(space)).await;

    // FieldStateMsg field 99, which this build doesn't declare, on a field this schema doesn't have either.
    let state = vec![0x9a, 0x06, 0x04, 0x08, 0x07, 0x10, 0x01];
    let stored = |w: &World| {
        let (store, tenant) = (w.server.store().clone(), w.tenant);
        async move {
            let page = store.snapshot_page(tenant, space, CollectionId(1), None, Limit::page(10)).await.unwrap();
            (page.records[0].key, postcard::from_bytes::<Record>(&page.records[0].body).unwrap())
        }
    };
    let (key, mut rec) = stored(&w).await;
    rec.fields.insert(FieldTag(9), FieldState::Unknown(state.clone()));
    let body = postcard::to_stdvec(&rec).unwrap();
    let wr = w.server.store().begin_write(w.tenant, space).await.unwrap();
    wr.commit(CommitBatch {
        records: vec![RecordUpsert { key, deleted: false, body, redirect_to: None }],
        ..CommitBatch::default()
    })
    .await
    .unwrap();
    let wire = RecordMsg::from(rec.clone()).encode_to_vec();
    let decoded = Record::try_from(RecordMsg::decode(wire.as_slice()).unwrap()).unwrap();
    assert_eq!(decoded.fields.get(&FieldTag(9)), Some(&FieldState::Unknown(state.clone())));

    // The log passes its window, so a new device starts from the snapshot.
    w.clock.store(100_000, Ordering::Relaxed);
    let info = w.server.store().space(w.tenant, space).await.unwrap().unwrap();
    assert_eq!(w.server.compact(w.tenant, &info, w.now(), 1000).await.unwrap(), 1);
    w.act(1, Event::Start).await;
    assert_eq!(w.devs[1].store.get(space, "note", note).unwrap().unwrap().get("body"), Value::from("hi"));
    let got: Vec<Vec<u8>> = w.devs[1]
        .received
        .iter()
        .filter_map(|m| match m {
            Incoming::Snapshot { records, .. } => Some(records),
            _ => None,
        })
        .flatten()
        .filter(|r| r.id == note)
        .map(|r| RecordMsg::from(r.clone()).encode_to_vec())
        .collect();
    assert_eq!(got, vec![wire]);

    // A later write: the server folds it in and keeps the state it doesn't know.
    w.devs[1].store.write(space, |x| x.set("note", note, "body", "edited")).unwrap();
    w.act(1, Event::LocalWrite(space)).await;
    let (_, after) = stored(&w).await;
    assert_eq!(after.get(FieldTag(1)), Some(Value::from("edited")));
    assert_eq!(after.fields.get(&FieldTag(9)), Some(&FieldState::Unknown(state)));
}
