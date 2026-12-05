//! Two devices sync through the real server on SQLite, with every message as frame bytes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Action, Event, Incoming, Outgoing, PushOutcome, SyncEngine, SyncStatus};
use teisync_foundation::{AccountId, Clock, ErrorKind, Seq, SpaceId, TenantId, Value};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, ROLE_READER, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec, decode_frame, encode_frame};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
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
}

struct World {
    _db: TempDb,
    tenant: TenantId,
    server: Server<SqliteStore>,
    devs: Vec<Device>,
    clock: Arc<AtomicU64>,
}

impl World {
    async fn new(accounts: &[AccountId]) -> Self {
        let clock = Arc::new(AtomicU64::new(10_000));
        let db = TempDb(std::env::temp_dir().join(format!("teisync-core-{}.db", uuid::Uuid::new_v4())));
        let store = SqliteStore::open(&db.0).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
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
            })
            .collect();
        Self { _db: db, tenant: TenantId::new_random(), server, devs, clock }
    }

    async fn space(&self, mode: SpaceMode, members: Vec<Member>) -> SpaceId {
        let id = SpaceId::new_v7(1);
        let ns = NewSpace { id, kind: "test".into(), mode, parent: None, created_ms: 1, members };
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
                    Err(e) => (vec![Incoming::Error { kind: e.kind(), message: e.to_string() }], None),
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
    let page =
        w.server.store().snapshot_page(w.tenant, space, teisync_foundation::CollectionId(1), None, 10).await.unwrap();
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
    let first = w.server.push(&session, space, change.clone()).await.unwrap();
    let again = w.server.push(&session, space, change).await.unwrap();
    let Incoming::PushResult { results, .. } = again.reply else { panic!() };
    assert_eq!(results, vec![(cs, PushOutcome::Duplicate(first.head))]);
}
