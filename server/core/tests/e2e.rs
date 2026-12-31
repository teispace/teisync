//! Devices sync through the real server on SQLite, with every message as frame bytes: readable spaces, and
//! private spaces whose changes the server only ever holds sealed.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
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
use teisync_store::Store;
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
    /// Every message the device decoded, in order.
    received: Vec<Incoming>,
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
        let keys: Vec<_> = self.devs.iter().map(|_| Arc::new(DeviceKeys::generate().unwrap())).collect();
        let rings: Vec<_> = keys.iter().map(|k| Arc::new(MemoryKeyring::new(Some(k.clone())))).collect();
        for (i, ring) in rings.iter().enumerate() {
            ring.set_private(space);
            if with_key[i] {
                ring.add_epoch(key.clone());
            }
            for (d, k) in self.devs.iter().zip(&keys) {
                ring.add_device(space, d.store.device_id(), k.public().sign);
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
        }
        rings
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
                        queue.extend(d.engine.handle(&mut d.store, now, Event::Connected).unwrap());
                    }
                    Action::Send(msg) if d.online => self.send(i, msg).await,
                    _ => {}
                }
            }
        }
    }

    async fn act(&mut self, i: usize, ev: Event) {
        let now = self.now();
        let d = &mut self.devs[i];
        let acts = d.engine.handle(&mut d.store, now, ev).unwrap();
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
                    let acts = d.engine.handle(&mut d.store, now, Event::Received(msg)).unwrap();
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

/// A device that holds a private space's key may push before the server has registered it (both run side by side when it
/// starts): its sealed changes wait, in order, and are taken once it is registered. Its other spaces sync on.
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
