//! Per-connection bounds over real WebSockets: a device that doesn't read is closed for `slow` instead of growing
//! the server's memory, and live subscriptions per connection are capped.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_client::{About, Action, Event, Incoming, Outgoing, SnapshotPos, SyncEngine};
use teisync_foundation::{
    AccountId, BucketPos, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq,
    SystemClock, TenantId,
};
use teisync_gateway::{Bounds, Gateway, router};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, ReadBy, Server};
use teisync_storage::{
    BatchEntry, CommitBatch, Member, MemberState, NewChange, NewSpace, RecordKey, RecordUpsert, SpaceMode, SpaceUpdate,
    SpaceWrite, SyncStore,
};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;
use teisync_wire::ClientCodec;
use teisync_wire::{decode_frame, encode_frame};
use tokio_tungstenite::tungstenite::Message;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[spaces.team]
sync = "rules"
[streams.all]
collection = "note"
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str, exp_s: u64) -> String {
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": exp_s, "iat": exp_s - 3600 });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

struct Fixture {
    gw: Arc<Gateway<SqliteStore, TenantAuthenticator, MemoryBus>>,
    tenant: TenantId,
    space: SpaceId,
    schema: Arc<Schema>,
    url: String,
    token: String,
    path: PathBuf,
    http: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.http.abort();
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn fixture(bounds: Bounds) -> Fixture {
    fixture_of("notes", bounds, teisync_server_core::Config::default()).await
}

/// One with a space of `kind`: `team` syncs by rules, `notes` in full.
async fn fixture_of(kind: &str, bounds: Bounds, config: teisync_server_core::Config) -> Fixture {
    ranked_fixture(kind, bounds, config, None).await
}

/// [`fixture_of`] with an app's backend that ranks windows.
async fn ranked_fixture(
    kind: &str,
    bounds: Bounds,
    config: teisync_server_core::Config,
    ranker: Option<Arc<Ranker>>,
) -> Fixture {
    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Server::new(Arc::new(store), Some(schema.clone()), clock.clone()).with_config(config);
    let server = Arc::new(match ranker {
        Some(ranker) => server.with_window_provider(ranker),
        None => server,
    });
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let account = account_id(tenant, ISS, "rider-1");
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: kind.into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
    };
    server.store().create_space(tenant, ns).await.unwrap();
    let gw =
        Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock.clone()).with_bounds(bounds));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
    let http = tokio::spawn({
        let gw = gw.clone();
        async move {
            let _ = axum::serve(listener, router(gw)).await;
        }
    });
    let token = token("rider-1", clock.now_ms() / 1000 + 3600);
    Fixture { gw, tenant, space, schema, url, token, path, http }
}

/// An app's backend that ranks the stream `ranked` in this space; asked for `slow`, it says after a while that there is
/// none.
#[derive(Default)]
struct Ranker(std::sync::OnceLock<SpaceId>);

impl teisync_server_core::WindowProvider for Ranker {
    fn ranks(&self, stream: &str) -> bool {
        stream == "ranked"
    }

    fn window<'a>(&'a self, ask: teisync_server_core::WindowAsk<'a>) -> teisync_server_core::Provided<'a> {
        Box::pin(async move {
            if ask.params.contains_key("slow") {
                tokio::time::sleep(Duration::from_millis(600)).await;
                return Ok(None);
            }
            Ok(Some(teisync_server_core::ProvidedWindow {
                space: *self.0.get().unwrap(),
                ids: Vec::new(),
                next_cursor: Vec::new(),
            }))
        })
    }
}

type Raw = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A raw device: connects and says hello, nothing else.
async fn raw(f: &Fixture) -> (Raw, ClientCodec) {
    raw_as(f, DeviceId::new_random()).await
}

async fn raw_as(f: &Fixture, device: DeviceId) -> (Raw, ClientCodec) {
    let (mut ws, _) = tokio_tungstenite::connect_async(&f.url).await.unwrap();
    let mut codec = ClientCodec::new(f.token.clone(), "test/1");
    send(&mut ws, &mut codec, Outgoing::Hello { device, schema: 1, cursors: Vec::new(), account: None }).await;
    (ws, codec)
}

async fn send(ws: &mut Raw, codec: &mut ClientCodec, msg: Outgoing) {
    let frame = encode_frame(&codec.encode(msg).unwrap());
    ws.send(Message::Binary(frame.into())).await.unwrap();
}

/// The next message from the server, or `None` when the socket ended.
async fn next(ws: &mut Raw, codec: &mut ClientCodec) -> Option<Incoming> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap()? {
            Ok(Message::Binary(b)) => {
                if let Some(m) = codec.decode(decode_frame(&b).unwrap()).unwrap() {
                    return Some(m);
                }
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// Text that doesn't compress, so frames stay large on the wire.
fn noise(bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + 36);
    while s.len() < bytes {
        s.push_str(&uuid::Uuid::new_v4().simple().to_string());
    }
    s
}

/// Pull requests the slow device sends, each answered with a page of about half a MiB.
const PULLS: usize = 80;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_does_not_read_is_closed_as_slow() {
    let slow_send = Duration::from_millis(300);
    let f = fixture(Bounds { send_frames: 16, send_bytes: 256 << 10, slow_send, ..Bounds::default() }).await;

    // About 2 MB of notes in the space.
    let writer = Client::open(Config::new(f.schema.clone()).token(f.token.clone()), WsTransport::new(&f.url)).unwrap();
    writer.start();
    for _ in 0..400 {
        writer.write(f.space, |w| w.create("note", [("body", noise(5000).into())])).unwrap();
    }
    let mut status = writer.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    for _ in 0..500 {
        if writer.read(|s| s.pending_spaces().map(|p| p.len())).unwrap() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        writer.read(|s| s.pending_spaces().map(|p| p.len())).unwrap(),
        0,
        "the writer's notes reached the server"
    );

    // A device asks for the whole space again and again, and never reads the answers: some 40 MB of pages, more
    // than any socket buffers.
    let (mut ws, mut codec) = raw(&f).await;
    for _ in 0..PULLS {
        send(&mut ws, &mut codec, Outgoing::Pull { space: f.space, after: Seq::ZERO }).await;
    }
    let slow = || teisync_telemetry::metrics().encode().contains("teisync_connections_closed_total{reason=\"slow\"}");
    let reads = f.gw.server.reads();
    let mut most = 0;
    for _ in 0..500 {
        most = most.max(reads.held());
        if slow() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(slow(), "the server never gave up on a device that doesn't read");

    // And dropped its socket (the 1013 close frame can't reach a device that doesn't read): writing to it fails.
    let mut dropped = false;
    for _ in 0..50 {
        if ws.send(Message::Ping(vec![1].into())).await.is_err() {
            dropped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(dropped, "the slow device's socket is still open");
    assert!(most > 0, "pages the device doesn't take are counted");
    assert_eq!(held(&f).await, 0, "and nothing once it is gone");

    // A device that reads keeps working.
    let (mut ws, mut codec) = raw(&f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    send(&mut ws, &mut codec, Outgoing::Pull { space: f.space, after: Seq::ZERO }).await;
    loop {
        match next(&mut ws, &mut codec).await {
            Some(Incoming::Changes { changes, .. }) => {
                assert_ne!(changes.len(), 0);
                break;
            }
            Some(_) => {}
            None => panic!("a reading device was closed"),
        }
    }
    drop(writer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_subscriptions_per_connection_are_capped() {
    let f = fixture(Bounds { max_subscriptions: 2, ..Bounds::default() }).await;
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[]).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    let subscribe = |id| Outgoing::Subscribe {
        id,
        stream: "feed".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    let mut answers = Vec::new();
    for id in 1..=3 {
        send(&mut ws, &mut codec, subscribe(id)).await;
        loop {
            if let m @ (Incoming::Window { .. } | Incoming::StreamError { .. }) =
                next(&mut ws, &mut codec).await.unwrap()
            {
                answers.push(m);
                break;
            }
        }
    }
    assert!(matches!(answers[0], Incoming::Window { id: 1, .. }));
    assert!(matches!(answers[1], Incoming::Window { id: 2, .. }));
    assert!(
        matches!(answers[2], Incoming::StreamError { id: 3, kind: ErrorKind::Quota, .. }),
        "the third live subscription is refused: {:?}",
        answers[2]
    );
    // Asking again for one it holds is not a new subscription; ending one makes room.
    send(&mut ws, &mut codec, subscribe(2)).await;
    send(&mut ws, &mut codec, Outgoing::Unsubscribe { id: 1 }).await;
    send(&mut ws, &mut codec, subscribe(3)).await;
    let mut ids = Vec::new();
    while ids.len() < 2 {
        match next(&mut ws, &mut codec).await.unwrap() {
            Incoming::Window { id, .. } => ids.push(id),
            Incoming::StreamError { id, kind, .. } => panic!("subscription {id} refused: {kind:?}"),
            _ => {}
        }
    }
    assert_eq!(ids, vec![2, 3]);
}

/// What reads hold, once it is nothing or 2 s went by.
async fn held(f: &Fixture) -> u64 {
    for _ in 0..100 {
        if f.gw.server.reads().held() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f.gw.server.reads().held()
}

/// The next error, which names a time to come back: 5 to 15 s.
async fn refusal(ws: &mut Raw, codec: &mut ClientCodec) -> (ErrorKind, Option<About>) {
    loop {
        if let Incoming::Error { kind, about, retry_after_ms, .. } = next(ws, codec).await.unwrap() {
            assert!((5_000..15_000).contains(&retry_after_ms), "{retry_after_ms}");
            return (kind, about);
        }
    }
}

/// A connection goes on while its windows wait for memory, asked for or published again: they come once there is some, but
/// for one the device let go of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_wait_for_memory_beside_the_connection() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_secs(3);
    let f = fixture_of("notes", Bounds { max_subscriptions: 3, ..Bounds::default() }, config).await;
    let mut version = f.gw.publish_window(f.tenant, "feed", "", f.space, &[]).await.unwrap();
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let take = async || f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    let subscribe = |id| Outgoing::Subscribe {
        id,
        stream: "feed".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    // Answered at once, before any window.
    let pinged = async |ws: &mut Raw, codec: &mut ClientCodec| {
        send(ws, codec, Outgoing::Ping).await;
        let asked = tokio::time::Instant::now();
        loop {
            match next(ws, codec).await.unwrap() {
                Incoming::Pong { .. } => break,
                m => assert!(!matches!(m, Incoming::Window { .. } | Incoming::Error { .. }), "{m:?}"),
            }
        }
        assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
    };
    let (mut ws, mut codec) = raw(&f).await;
    pinged(&mut ws, &mut codec).await;

    let mut taken = take().await;
    for id in [1, 2, 3, 2] {
        send(&mut ws, &mut codec, subscribe(id)).await;
    }
    // Those that wait count, too.
    send(&mut ws, &mut codec, subscribe(4)).await;
    assert!(matches!(answer(&mut ws, &mut codec).await, Incoming::StreamError { id: 4, kind: ErrorKind::Quota, .. }));
    send(&mut ws, &mut codec, Outgoing::Unsubscribe { id: 3 }).await;
    for _ in 0..2 {
        pinged(&mut ws, &mut codec).await;
        drop(taken);
        let mut got = Vec::new();
        for _ in 0..2 {
            let Incoming::Window { id, list_version, .. } = answer(&mut ws, &mut codec).await else {
                panic!("refused")
            };
            assert_eq!(list_version, version);
            got.push(id);
        }
        got.sort_unstable();
        assert_eq!(got, [1, 2]);
        // Nothing else comes.
        pinged(&mut ws, &mut codec).await;
        assert_eq!(held(&f).await, 0);
        taken = take().await;
        version = f.gw.publish_window(f.tenant, "feed", "", f.space, &[]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // A connection that ends gives its places up.
    drop(ws);
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(taken);
    assert_eq!(held(&f).await, 0);
}

/// The ask for `stream` with `params` as subscription `id`.
fn ask(id: u64, stream: &str, params: &[&str]) -> Outgoing {
    let params = params.iter().map(|p| ((*p).to_owned(), teisync::Value::from("x"))).collect();
    let (have, have_filter, positions) = (Vec::new(), Vec::new(), Vec::new());
    Outgoing::Subscribe { id, stream: stream.into(), params, have, have_filter, positions }
}

/// Waits until the connection has answered all it was sent.
async fn settled(ws: &mut Raw, codec: &mut ClientCodec) {
    send(ws, codec, Outgoing::Ping).await;
    while !matches!(next(ws, codec).await.unwrap(), Incoming::Pong { .. }) {}
}

/// Windows and pulls of one account's devices wait for memory that holds one window at a time: whatever is granted
/// first, each device gets all of it soon after there is some.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_windows_room_never_waits_for_a_pull_that_needs_it() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.account_bytes = teisync_server_core::WINDOW_ROOM;
    config.limits.reads.wait = Duration::from_secs(4);
    let f = fixture_of("notes", Bounds::default(), config).await;
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[]).await.unwrap();
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let mut devices = Vec::new();
    for _ in 0..2 {
        let (mut ws, mut codec) = raw(&f).await;
        settled(&mut ws, &mut codec).await;
        devices.push((ws, codec));
    }
    let taken = f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    for (ws, codec) in &mut devices {
        for id in 1..=3 {
            send(ws, codec, ask(id, "feed", &[])).await;
        }
        send(ws, codec, Outgoing::Pull { space: f.space, after: Seq::ZERO }).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(taken);
    let start = tokio::time::Instant::now();
    for (ws, codec) in &mut devices {
        let (mut windows, mut pulled) = (0, false);
        while windows < 3 || !pulled {
            match next(ws, codec).await.unwrap() {
                Incoming::Window { .. } => windows += 1,
                Incoming::Changes { .. } => pulled = true,
                m => assert!(!matches!(m, Incoming::Error { .. }), "{m:?} after {:?}", start.elapsed()),
            }
        }
    }
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    assert_eq!(held(&f).await, 0);
}

/// An account's ten devices follow four feeds in six spaces. The app publishes the feeds and writes to every space at
/// once: all of it reaches every device, and none loses its connection, in the memory reads have by default. (The rounds
/// follow each other faster than an account may pull for long, so that rate is off.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accounts_devices_stay_connected_through_a_burst() {
    const DEVICES: usize = 10;
    const FEEDS: usize = 4;
    const SPACES: u64 = 6;
    const NOTES: u64 = 5;
    let mut config = teisync_server_core::Config::default();
    config.limits.pull.account = teisync_server_core::Rate::OFF;
    let f = fixture_of("notes", Bounds::default(), config).await;
    let account = account_id(f.tenant, ISS, "rider-1");
    let mut spaces = vec![f.space];
    for n in 1..SPACES {
        let ns = NewSpace {
            account: None,
            capped: false,
            id: SpaceId::new_v7(100 + n),
            kind: "notes".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
        };
        spaces.push(ns.id);
        f.gw.server.store().create_space(f.tenant, ns).await.unwrap();
    }
    let publish = async || {
        futures_util::future::join_all((0..FEEDS).map(|n| {
            let (f, space) = (&f, spaces[n]);
            async move { f.gw.publish_window(f.tenant, &format!("feed{n}"), "", space, &[]).await.unwrap() }
        }))
        .await
    };
    publish().await;
    let mut devices = Vec::new();
    for _ in 0..DEVICES {
        let c = Client::open(Config::new(f.schema.clone()).token(f.token.clone()), WsTransport::new(&f.url)).unwrap();
        let ids: Vec<u64> = (0..FEEDS).map(|n| c.subscribe(&format!("feed{n}"), &BTreeMap::new()).unwrap()).collect();
        c.start();
        devices.push((c, ids));
    }
    let all = async |is: &dyn Fn(&Client, &[u64]) -> bool| {
        let start = tokio::time::Instant::now();
        while !devices.iter().all(|(c, ids)| is(c, ids)) {
            assert!(start.elapsed() < Duration::from_secs(60), "not every device has it");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        start.elapsed()
    };
    let has = |c: &Client, id: &u64| c.window(*id).unwrap().is_some_and(|w| w.updated_ms > 0);
    all(&|c, ids| *c.status().borrow() == SyncStatus::Live && ids.iter().all(|id| has(c, id))).await;

    let lost = Arc::new(std::sync::Mutex::new(Vec::new()));
    let watches: Vec<_> = devices
        .iter()
        .map(|(c, _)| {
            let (c, mut status, lost) = (c.clone(), c.status(), lost.clone());
            tokio::spawn(async move {
                if status.wait_for(|s| *s != SyncStatus::Live).await.is_ok() {
                    lost.lock().unwrap().push(c.sync_info().unwrap().last_error);
                }
            })
        })
        .collect();
    for round in 0..3 {
        let writes = futures_util::future::join_all(spaces.iter().map(|&space| {
            let f = &f;
            async move {
                for _ in 0..NOTES {
                    let create = Op::Create {
                        coll: CollectionId(1),
                        rec: RecordId::new_v7(f.gw.clock.now_ms()),
                        fields: vec![(FieldTag(1), noise(20_000).into())],
                    };
                    let pushed = f.gw.server.write_as_server(f.tenant, space, vec![create]).await.unwrap();
                    f.gw.publish(f.tenant, pushed).await;
                }
            }
        }));
        futures_util::future::join(publish(), writes).await;
        let notes = usize::try_from((round + 1) * NOTES).unwrap();
        let took =
            all(&|c, _| spaces.iter().all(|s| c.read(|r| r.list(*s, "note", false)).unwrap().len() == notes)).await;
        let lost = lost.lock().unwrap();
        assert!(lost.is_empty(), "{} connections lost, all caught up after {took:?}: {lost:?}", lost.len());
    }
    for w in watches {
        w.abort();
    }
}

/// An id asked for something else while its window waits for memory stands for that from then on: first a rule stream that
/// couldn't be read at once, then a window the app's backend ranks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_that_waits_goes_when_its_id_is_asked_for_something_else() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_millis(500);
    let f = ranked_fixture("team", Bounds::default(), config, Some(Arc::default())).await;
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[]).await.unwrap();
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let (mut ws, mut codec) = raw(&f).await;
    settled(&mut ws, &mut codec).await;

    let taken = f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    send(&mut ws, &mut codec, ask(1, "feed", &[])).await;
    send(&mut ws, &mut codec, ask(1, "all", &[])).await;
    settled(&mut ws, &mut codec).await;
    drop(taken);
    loop {
        match next(&mut ws, &mut codec).await.unwrap() {
            Incoming::StreamStatus { id: 1, .. } => break,
            m => assert!(!matches!(m, Incoming::Window { .. } | Incoming::StreamError { .. }), "{m:?}"),
        }
    }

    let taken = f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    send(&mut ws, &mut codec, ask(2, "feed", &[])).await;
    send(&mut ws, &mut codec, ask(2, "ranked", &["slow"])).await;
    settled(&mut ws, &mut codec).await;
    drop(taken);
    let m = answer(&mut ws, &mut codec).await;
    assert!(matches!(m, Incoming::StreamError { id: 2, kind: ErrorKind::NotFound, .. }), "{m:?}");
}

/// The app's backend answers a subscription's first ask after its id was asked for another list: only the second's
/// comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_ranking_is_not_taken_for_another_asks() {
    let config = teisync_server_core::Config::default();
    let ranker = Arc::new(Ranker::default());
    let f = ranked_fixture("notes", Bounds::default(), config, Some(ranker.clone())).await;
    ranker.0.set(f.space).unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    settled(&mut ws, &mut codec).await;
    send(&mut ws, &mut codec, ask(1, "ranked", &["slow"])).await;
    settled(&mut ws, &mut codec).await;
    send(&mut ws, &mut codec, ask(1, "ranked", &[])).await;
    let m = answer(&mut ws, &mut codec).await;
    assert!(matches!(m, Incoming::Window { id: 1, .. }), "the first ask's: {m:?}");
}

/// With its account's memory for reads taken, a device's requests are refused with a time to come back, about the pull
/// or the connection. A live update it can't be sent is tried again, and closes the connection when memory stays taken.
/// With memory free, all is as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_no_memory_free_is_told_when_to_come_back() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_millis(200);
    let bounds = Bounds { window_wait: Duration::from_secs(5), ..Bounds::default() };
    let f = fixture_of("notes", bounds, config).await;
    let (coll, rec) = (teisync_foundation::CollectionId(1), teisync_foundation::RecordId::new_v7(1));
    let op = teisync_merge::Op::Create { coll, rec, fields: vec![(teisync_foundation::FieldTag(1), "x".into())] };
    f.gw.server.write_as_server(f.tenant, f.space, vec![op]).await.unwrap();
    let key = teisync_storage::RecordKey { coll, rec };
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[key]).await.unwrap();
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let take = async || f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    let subscribe = |id| Outgoing::Subscribe {
        id,
        stream: "feed".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    let (mut ws, mut codec) = raw(&f).await;
    send(&mut ws, &mut codec, subscribe(1)).await;
    assert!(matches!(answer(&mut ws, &mut codec).await, Incoming::Window { .. }));
    assert_eq!(held(&f).await, 0);

    let taken = take().await;
    send(&mut ws, &mut codec, Outgoing::Pull { space: f.space, after: Seq::ZERO }).await;
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, Some(About::Pull(f.space))));
    // The device asks for a window once: that goes on waiting.
    send(&mut ws, &mut codec, subscribe(2)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(taken);
    assert!(matches!(answer(&mut ws, &mut codec).await, Incoming::Window { id: 2, .. }));

    // The windows it follows are published again, and there is no memory to read them for a while.
    let taken = take().await;
    let version = f.gw.publish_window(f.tenant, "feed", "", f.space, &[key]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(taken);
    for _ in 0..2 {
        let got = answer(&mut ws, &mut codec).await;
        assert!(matches!(got, Incoming::Window { list_version, .. } if list_version == version), "{got:?}");
    }
    // Now for longer than a window waits.
    let taken = take().await;
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[key]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, None));
    while next(&mut ws, &mut codec).await.is_some() {}

    // A new connection gets its welcome, is refused its catch-up, and closes too.
    let (mut ws, mut codec) = raw(&f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, None));
    assert_eq!(next(&mut ws, &mut codec).await, None);
    drop(taken);
    assert_eq!(held(&f).await, 0);
}

/// A device whose catch-up waits for memory: its account's is all taken, by the room returned.
async fn waiting(f: &Fixture, device: DeviceId) -> (Raw, ClientCodec, teisync_server_core::ReadRoom) {
    notes(f, 1..3, 10).await;
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let taken = f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    let (mut ws, mut codec) = raw_as(f, device).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    (ws, codec, taken)
}

/// A device removed while its catch-up is on the way gets no more of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_during_its_catch_up_gets_no_more_of_it() {
    let f = fixture(Bounds::default()).await;
    let device = DeviceId::new_random();
    let account = account_id(f.tenant, ISS, "rider-1");
    let store = f.gw.server.store();
    store.device_register(f.tenant, account, [1; 32], device, [2; 32], Vec::new(), 1, Vec::new()).await.unwrap();
    let (mut ws, mut codec, taken) = waiting(&f, device).await;
    store.device_revoke(f.tenant, account, device, 2, Vec::new()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    drop(taken);
    let next = next(&mut ws, &mut codec).await;
    assert!(matches!(next, Some(Incoming::DeviceRevoked { .. })), "{next:?}");
}

/// A server that shuts down says so to a device whose catch-up waits, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_that_waits_ends_when_the_server_shuts_down() {
    let f = fixture(Bounds::default()).await;
    let (mut ws, mut codec, _taken) = waiting(&f, DeviceId::new_random()).await;
    f.gw.drain.start();
    let next = next(&mut ws, &mut codec).await;
    assert!(matches!(next, Some(Incoming::Error { kind: ErrorKind::Retry, .. })), "{next:?}");
}

/// An ask of all notes on a connection that caught up, made with its account's memory all taken by the room returned.
async fn stream_waiting(f: &Fixture, device: DeviceId) -> (Raw, ClientCodec, teisync_server_core::ReadRoom) {
    notes(f, 1..3, 10).await;
    let (mut ws, mut codec) = raw_as(f, device).await;
    send(&mut ws, &mut codec, Outgoing::Ping).await;
    while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::Pong { .. }) {}
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let taken = f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    let ask = Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    send(&mut ws, &mut codec, ask).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    (ws, codec, taken)
}

/// A device removed while a stream it asked for waits gets nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_while_a_stream_waits_gets_none_of_it() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    let device = DeviceId::new_random();
    let account = account_id(f.tenant, ISS, "rider-1");
    let store = f.gw.server.store();
    store.device_register(f.tenant, account, [1; 32], device, [2; 32], Vec::new(), 1, Vec::new()).await.unwrap();
    let (mut ws, mut codec, taken) = stream_waiting(&f, device).await;
    store.device_revoke(f.tenant, account, device, 2, Vec::new()).await.unwrap();
    drop(taken);
    let next = next(&mut ws, &mut codec).await;
    assert!(matches!(next, Some(Incoming::DeviceRevoked { .. })), "{next:?}");
}

/// So does an account removed from the space: the stream is read again without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removed_while_a_stream_waits_gets_none_of_it() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    let (mut ws, mut codec, taken) = stream_waiting(&f, DeviceId::new_random()).await;
    let left = Member { account: account_id(f.tenant, ISS, "rider-1"), role: ROLE_ADMIN, state: MemberState::Removed };
    let update = SpaceUpdate { members: vec![left], ..SpaceUpdate::default() };
    f.gw.server.store().update_space(f.tenant, f.space, update).await.unwrap();
    drop(taken);
    let next = next(&mut ws, &mut codec).await;
    assert!(matches!(&next, Some(Incoming::StreamStatus { buckets, .. }) if buckets.is_empty()), "{next:?}");
}

/// A stream that waits ends with its connection: when the server shuts down, and when the token expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_waits_ends_with_its_connection() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    let (mut ws, mut codec, _taken) = stream_waiting(&f, DeviceId::new_random()).await;
    f.gw.drain.start();
    let last = next(&mut ws, &mut codec).await;
    assert!(matches!(last, Some(Incoming::Error { kind: ErrorKind::Retry, .. })), "{last:?}");

    let mut f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    f.token = token("rider-1", SystemClock.now_ms() / 1000 + 4);
    let (mut ws, mut codec, _taken) = stream_waiting(&f, DeviceId::new_random()).await;
    let last = next(&mut ws, &mut codec).await;
    assert!(matches!(last, Some(Incoming::Error { kind: ErrorKind::Unauthorized, .. })), "{last:?}");
}

/// So does a catch-up when the token expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_that_waits_ends_when_the_token_expires() {
    let mut f = fixture(Bounds::default()).await;
    f.token = token("rider-1", SystemClock.now_ms() / 1000 + 3);
    let (mut ws, mut codec, _taken) = waiting(&f, DeviceId::new_random()).await;
    let next = next(&mut ws, &mut codec).await;
    assert!(matches!(next, Some(Incoming::Error { kind: ErrorKind::Unauthorized, .. })), "{next:?}");
}

/// A page of the catch-up that can't be read ends the connection with a time to come back: the device has its `Welcome`
/// already, so its own waits start from the shortest each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_that_fails_says_when_to_come_back() {
    use teisync_storage::{BatchEntry, CommitBatch, NewChange, SpaceWrite as _};
    let f = fixture(Bounds::default()).await;
    let broken = NewChange {
        change_id: teisync_foundation::ChangeId::new_random(),
        device_id: DeviceId::new_random(),
        device_seq: teisync_foundation::DeviceSeq(1),
        hlc: teisync_foundation::Hlc::new(1, 0),
        body: vec![0xff; 9],
        series: None,
        kv: None,
        months: Vec::new(),
    };
    let write = f.gw.server.store().begin_write(f.tenant, f.space).await.unwrap();
    write.commit(CommitBatch { entries: vec![BatchEntry::Accept(broken)], ..CommitBatch::default() }).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Corrupt, None));
    assert_eq!(next(&mut ws, &mut codec).await, None);
}

/// One change with notes numbered `ns`, each with a body of `bytes`.
async fn notes(f: &Fixture, ns: std::ops::Range<u64>, bytes: usize) -> Vec<RecordKey> {
    let coll = CollectionId(1);
    let keys: Vec<RecordKey> = ns.map(|n| RecordKey { coll, rec: RecordId::new_v7(n) }).collect();
    let create = |k: &RecordKey| Op::Create { coll, rec: k.rec, fields: vec![(FieldTag(1), "x".repeat(bytes).into())] };
    f.gw.server.write_as_server(f.tenant, f.space, keys.iter().map(create).collect()).await.unwrap();
    keys
}

/// The next window or refusal of a subscription.
async fn answer(ws: &mut Raw, codec: &mut ClientCodec) -> Incoming {
    loop {
        if let m @ (Incoming::Window { .. } | Incoming::StreamError { .. }) = next(ws, codec).await.unwrap() {
            return m;
        }
    }
}

/// A window too large for a frame is refused and followed all the same: a smaller one published next arrives, with only
/// the records the device lacks, whether the first answer was refused or a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_refused_as_too_large_is_followed() {
    let f = fixture(Bounds::default()).await;
    let mut keys = Vec::new();
    for n in 1..=24 {
        keys.extend(notes(&f, n..n + 1, 900 << 10).await);
    }
    let publish = async |keys: &[RecordKey]| {
        f.gw.publish_window(f.tenant, "feed", "", f.space, keys).await.unwrap();
    };
    let sent = |m: Incoming| match m {
        Incoming::Window { ids, records, .. } => (ids.len(), records.len()),
        m => panic!("{m:?}"),
    };
    let refused = |m: Incoming| matches!(m, Incoming::StreamError { id: 1, kind: ErrorKind::TooLarge, .. });

    publish(&keys).await;
    let (mut ws, mut codec) = raw(&f).await;
    let subscribe = Outgoing::Subscribe {
        id: 1,
        stream: "feed".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    send(&mut ws, &mut codec, subscribe.clone()).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    publish(&keys[..2]).await;
    assert_eq!(sent(answer(&mut ws, &mut codec).await), (2, 2));
    // Refused later: it keeps the two, and isn't sent them again.
    publish(&keys[2..]).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    publish(&keys[..3]).await;
    assert_eq!(sent(answer(&mut ws, &mut codec).await), (3, 1));
    // Refused when the device asks, saying what it holds (nothing): that is what counts from then on.
    publish(&keys).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    send(&mut ws, &mut codec, subscribe).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    publish(&keys[..3]).await;
    assert_eq!(sent(answer(&mut ws, &mut codec).await), (3, 3));
}

/// A device's connection driven by hand: its store and engine, and what it has yet to send.
struct Device {
    store: Store,
    engine: SyncEngine,
    ws: Raw,
    codec: ClientCodec,
    unsent: Vec<Outgoing>,
}

impl Device {
    fn step(&mut self, event: Event) {
        let acts = self.engine.handle(&mut self.store, SystemClock.now_ms(), event).unwrap();
        self.unsent.extend(acts.into_iter().filter_map(|a| if let Action::Send(m) = a { Some(m) } else { None }));
    }

    async fn flush(&mut self) {
        for m in std::mem::take(&mut self.unsent) {
            send(&mut self.ws, &mut self.codec, m).await;
        }
    }

    /// Takes messages up to the next answer to its subscription, and returns that; what it asks for then is unsent.
    async fn answer(&mut self) -> Incoming {
        loop {
            self.flush().await;
            let m = next(&mut self.ws, &mut self.codec).await.unwrap();
            self.step(Event::Received(m.clone()));
            if matches!(m, Incoming::Window { .. } | Incoming::StreamError { .. }) {
                return m;
            }
        }
    }
}

/// The filter a device names its records with claims one it lacks. It asks again by exact fingerprints; when the app
/// has published a window too large to send by then, the next one that fits brings the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_the_filter_hid_comes_after_a_refused_window() {
    // The device reads the space through the window only.
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    let held = notes(&f, 1..41, 10).await;
    let others = notes(&f, 41..2041, 10).await;
    let mut large = Vec::new();
    for n in 2041..2061 {
        large.extend(notes(&f, n..n + 1, 900 << 10).await);
    }
    let publish = async |keys: &[RecordKey]| {
        f.gw.publish_window(f.tenant, "feed", "", f.space, keys).await.unwrap();
    };
    publish(&held).await;

    let store = Store::open_in_memory(f.schema.clone(), Arc::new(SystemClock)).unwrap();
    let (ws, _) = tokio_tungstenite::connect_async(&f.url).await.unwrap();
    let codec = ClientCodec::new(f.token.clone(), "test/1");
    let mut d = Device { store, engine: SyncEngine::new(1), ws, codec, unsent: Vec::new() };
    let id = d.store.subscribe("feed", &BTreeMap::new()).unwrap();
    d.step(Event::Start);
    d.step(Event::Connected);
    assert!(matches!(d.answer().await, Incoming::Window { records, .. } if records.len() == held.len()));

    // One of the others that the filter of those forty claims.
    let sub = d.store.subscriptions().unwrap().remove(0);
    let filter = teisync_foundation::Bloom::from_bytes(&sub.have(false).1).unwrap();
    let rows = f.gw.server.store().records(f.tenant, f.space, &others).await.unwrap();
    let hidden = others.iter().zip(rows).find(|(_, row)| {
        let row = row.as_ref().unwrap();
        filter.contains(teisync_foundation::fingerprint(&row.body))
    });
    let hidden = *hidden.unwrap().0;
    let with_it: Vec<RecordKey> = held.iter().copied().chain([hidden]).collect();
    let has = |d: &Device| d.store.get(f.space, "note", hidden.rec).unwrap().is_some();

    // It is offline while the window gains the record, and asks with the filter when it is back.
    d.step(Event::Stop);
    publish(&with_it).await;
    d.ws = tokio_tungstenite::connect_async(&f.url).await.unwrap().0;
    d.codec = ClientCodec::new(f.token.clone(), "test/1");
    d.unsent.clear();
    d.step(Event::Start);
    d.step(Event::Connected);
    assert!(matches!(d.answer().await, Incoming::Window { records, .. } if records.is_empty()));
    assert!(!has(&d));
    let asks_exactly = |m: &Outgoing| matches!(m, Outgoing::Subscribe { id: i, have_filter, .. } if *i == id && have_filter.is_empty());
    assert!(d.unsent.iter().any(asks_exactly));

    // The app publishes a window too large before that ask is sent.
    publish(&large).await;
    assert!(matches!(
        next(&mut d.ws, &mut d.codec).await,
        Some(Incoming::StreamError { kind: ErrorKind::TooLarge, .. })
    ));
    assert!(matches!(d.answer().await, Incoming::StreamError { kind: ErrorKind::TooLarge, .. }));
    publish(&with_it).await;
    assert!(matches!(d.answer().await, Incoming::Window { .. }));
    assert!(has(&d));
}

/// A large bucket reaches a device that asked once, a few pages at a time: each row once and in order, with other
/// requests answered in between. Asked for again meanwhile, also from the start, it goes on from where it was sent to:
/// only that answer's pages come twice, and nothing the device has is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_bucket_is_sent_in_turns_and_whole() {
    #[derive(Clone, Copy, PartialEq)]
    enum Again {
        No,
        FromEarlier,
        FromTheStart,
    }
    const NOTES: usize = 400;
    let config = teisync_server_core::Config { pull_rows: 1, ..Default::default() };
    let f = fixture_of("team", Bounds::default(), config).await;
    let mut want: Vec<_> = notes(&f, 1..NOTES as u64 + 1, 10).await.iter().map(|k| k.rec).collect();
    for again in [Again::No, Again::FromEarlier, Again::FromTheStart] {
        let (mut ws, mut codec) = raw(&f).await;
        let subscribe = |positions| Outgoing::Subscribe {
            id: 1,
            stream: "all".into(),
            params: BTreeMap::new(),
            have: Vec::new(),
            have_filter: Vec::new(),
            positions,
        };
        send(&mut ws, &mut codec, subscribe(vec![])).await;
        send(&mut ws, &mut codec, Outgoing::Ping).await;
        let (mut have, mut early) = (BucketPos::START, None);
        let (mut got, mut pong, mut asked, mut resets) = (Vec::new(), None, false, 0);
        loop {
            match next(&mut ws, &mut codec).await.unwrap() {
                Incoming::Rows { space, bucket, after, upto, records, more, reset, .. } => {
                    if reset {
                        (have, resets) = (BucketPos::START, resets + 1);
                        got.clear();
                    }
                    assert!(after <= have, "no hole");
                    have = have.max(upto);
                    got.extend(records.iter().map(|r| r.id));
                    early.get_or_insert((space, bucket, upto));
                    if again != Again::No && !asked && got.len() == NOTES / 2 {
                        let from = early.filter(|_| again == Again::FromEarlier);
                        send(&mut ws, &mut codec, subscribe(from.into_iter().collect())).await;
                        asked = true;
                    }
                    if !more {
                        break;
                    }
                }
                Incoming::Pong { .. } => pong = Some(got.len()),
                _ => {}
            }
        }
        assert!(pong.unwrap() < NOTES, "answered in between");
        assert_eq!((got.len(), resets), (NOTES + if again == Again::No { 0 } else { 4 }, 0));
        got.sort_unstable();
        got.dedup();
        want.sort_unstable();
        assert_eq!(got, want);
    }
}

/// A bucket written all the time doesn't hold back the others: they are read in turn, and every row of both comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_bucket_leaves_the_others_their_turn() {
    let config = teisync_server_core::Config { pull_rows: 1, ..Default::default() };
    let f = fixture_of("team", Bounds::default(), config).await;
    let (mut ws, mut codec) = raw(&f).await;
    let other = SpaceId::new_v7(2);
    let member = Member { account: account_id(f.tenant, ISS, "rider-1"), role: ROLE_ADMIN, state: MemberState::Active };
    let ns = NewSpace {
        account: None,
        capped: false,
        id: other,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![member],
    };
    f.gw.server.store().create_space(f.tenant, ns).await.unwrap();
    drop((ws.close(None).await, codec));
    (ws, codec) = raw(&f).await;
    let subscribe = Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    // 300 rows in one bucket and 40 in the other.
    let fill = async |space: SpaceId, ns: std::ops::Range<u64>| {
        let create = |n| Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(n), fields: vec![] };
        f.gw.server.write_as_server(f.tenant, space, ns.map(create).collect()).await.unwrap();
    };
    fill(f.space, 1..301).await;
    fill(other, 1001..1041).await;
    send(&mut ws, &mut codec, subscribe).await;
    let (mut busy, mut quiet, mut busy_then) = (0, 0, None);
    while busy < 300 || quiet < 40 {
        if let Incoming::Rows { space, records, .. } = next(&mut ws, &mut codec).await.unwrap() {
            if space == other {
                quiet += records.len();
                if quiet == 40 {
                    busy_then = Some(busy);
                }
            } else {
                busy += records.len();
            }
        }
    }
    assert!(busy_then.unwrap() < 150, "{busy_then:?} rows of the large bucket came before the small one was done");
}

/// A device that asks again before its first answer reached it asks from the start twice. A record deleted in between is
/// in the first answer. The second names it when its first page ends before the delete; otherwise it says that it starts
/// over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_deleted_between_two_asks_from_the_start_goes() {
    for (pull_rows, starts_over) in [(500, 1), (1, 0)] {
        deleted_between_two_asks(pull_rows, starts_over).await;
    }
}

async fn deleted_between_two_asks(pull_rows: u32, starts_over: usize) {
    let config = teisync_server_core::Config { pull_rows, ..Default::default() };
    let f = fixture_of("team", Bounds::default(), config).await;
    let keys = notes(&f, 1..4, 10).await;
    let store = Store::open_in_memory(f.schema.clone(), Arc::new(SystemClock)).unwrap();
    let (ws, _) = tokio_tungstenite::connect_async(&f.url).await.unwrap();
    let codec = ClientCodec::new(f.token.clone(), "test/1");
    let mut d = Device { store, engine: SyncEngine::new(1), ws, codec, unsent: Vec::new() };
    let id = d.store.subscribe("all", &BTreeMap::new()).unwrap();
    d.step(Event::Start);
    d.step(Event::Connected);
    // The answer to the first ask is on its way when the device asks again.
    let mut on_the_way = Vec::new();
    for ask in 0..2 {
        if ask == 1 {
            let delete = Op::Delete { coll: keys[0].coll, rec: keys[0].rec };
            f.gw.server.write_as_server(f.tenant, f.space, vec![delete]).await.unwrap();
            d.step(Event::Subscribed(id));
        }
        d.flush().await;
        loop {
            let m = next(&mut d.ws, &mut d.codec).await.unwrap();
            if matches!(m, Incoming::Welcome { .. }) {
                d.step(Event::Received(m));
                d.flush().await;
                continue;
            }
            let last = matches!(m, Incoming::StreamStatus { id: i, .. } if i == id);
            on_the_way.push(m);
            if last {
                break;
            }
        }
        // The bucket is read once more when it is followed: past, before the record goes.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let resets = on_the_way.iter().filter(|m| matches!(m, Incoming::Rows { reset: true, .. })).count();
    assert_eq!(resets, starts_over);
    for m in on_the_way {
        d.step(Event::Received(m));
    }
    let left = d.store.list(f.space, "note", false).unwrap();
    assert_eq!(left.iter().map(|r| r.id).collect::<Vec<_>>(), [keys[1].rec, keys[2].rec]);
}

/// When a live read of a bucket fails, it is read again a little later, without another write or a new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bucket_that_failed_to_read_is_read_again() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    notes(&f, 1..4, 10).await;
    let (mut ws, mut codec) = raw(&f).await;
    let subscribe = Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    send(&mut ws, &mut codec, subscribe).await;
    while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::StreamStatus { .. }) {}
    // The bucket is read once more when it is followed: past, before the note is written.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A new note the server can't read for now.
    let key = RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(9) };
    let create = Op::Create { coll: key.coll, rec: key.rec, fields: vec![] };
    let pushed = f.gw.server.write_as_server(f.tenant, f.space, vec![create]).await.unwrap();
    let store = f.gw.server.store();
    let body = store.records(f.tenant, f.space, &[key]).await.unwrap().remove(0).unwrap().body;
    let device = DeviceId::new_random();
    let put = async |n: u64, body: Vec<u8>| {
        let change = NewChange {
            change_id: ChangeId::new_random(),
            device_id: device,
            device_seq: DeviceSeq(n),
            hlc: Hlc::new(1, 0),
            body: vec![0],
            series: None,
            kv: None,
            months: Vec::new(),
        };
        let batch = CommitBatch {
            entries: vec![BatchEntry::Accept(change)],
            records: vec![RecordUpsert { key, deleted: false, body, redirect_to: None }],
            ..CommitBatch::default()
        };
        store.begin_write(f.tenant, f.space).await.unwrap().commit(batch).await.unwrap();
    };
    put(1, vec![0xff]).await;
    f.gw.publish(f.tenant, pushed).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    put(2, body).await;
    loop {
        if let Incoming::Rows { records, .. } = next(&mut ws, &mut codec).await.unwrap() {
            assert_eq!(records.iter().map(|r| r.id).collect::<Vec<_>>(), [key.rec]);
            break;
        }
    }
}

/// With no memory free for a while, an ask and a live read of a bucket are answered once there is, on the same
/// connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bucket_waits_for_memory_and_comes() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_millis(200);
    let f = fixture_of("team", Bounds::default(), config).await;
    notes(&f, 1..4, 10).await;
    let account = ReadBy::Account(f.tenant, account_id(f.tenant, ISS, "rider-1"));
    let take = async || f.gw.server.reads().reserve(account, u64::MAX).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    // Its catch-up is over: pings are answered.
    send(&mut ws, &mut codec, Outgoing::Ping).await;
    while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::Pong { .. }) {}
    let rows = async |ws: &mut Raw, codec: &mut ClientCodec| loop {
        match next(ws, codec).await.unwrap() {
            Incoming::Rows { records, .. } if !records.is_empty() => break records.len(),
            m => assert!(!matches!(m, Incoming::Error { .. } | Incoming::StreamError { .. }), "{m:?}"),
        }
    };
    let taken = take().await;
    let ask = Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    send(&mut ws, &mut codec, ask).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(taken);
    assert_eq!(rows(&mut ws, &mut codec).await, 3);
    // The bucket is read once more when it is followed: past, before the next note is written.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let taken = take().await;
    let op = Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(9), fields: vec![] };
    let pushed = f.gw.server.write_as_server(f.tenant, f.space, vec![op]).await.unwrap();
    f.gw.publish(f.tenant, pushed).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(taken);
    assert_eq!(rows(&mut ws, &mut codec).await, 1);
    assert_eq!(held(&f).await, 0);
}

/// A device behind the log gets the records of a space of a few MiB in two pages, the second as large as its link has shown
/// to take; and in one when it starts over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_small_spaces_snapshot_is_two_pages() {
    let f = fixture_of("notes", Bounds::default(), teisync_server_core::Config::default()).await;
    for _ in 0..5 {
        let fields = vec![(FieldTag(1), noise(700 << 10).into())];
        let create = Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(1), fields };
        f.gw.server.write_as_server(f.tenant, f.space, vec![create]).await.unwrap();
    }
    let head = f.gw.server.store().space_head(f.tenant, f.space).await.unwrap().seq;
    f.gw.server.store().prune(f.tenant, f.space, Seq(head.0 + 1)).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    for size in [1, 4, 5] {
        let (upto, next, records, more) = loop {
            if let Incoming::Snapshot { upto, next, records, more, .. } = next(&mut ws, &mut codec).await.unwrap() {
                break (upto, next, records, more);
            }
        };
        assert_eq!((records.len(), more), (size, size == 1));
        let after = if more { next } else { SnapshotPos::START };
        send(&mut ws, &mut codec, Outgoing::PullSnapshot { space: f.space, upto, after }).await;
    }
}

/// A link of `rate` bytes a second between a device and the server at `url`, which counts the connections made; its own
/// URL.
async fn link(url: &str, rate: u32) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const PIECE: u32 = 16 << 10;
    let server: std::net::SocketAddr = url.trim_start_matches("ws://").split('/').next().unwrap().parse().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mine = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let made = count.clone();
    tokio::spawn(async move {
        while let Ok((device, _)) = listener.accept().await {
            made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(PIECE).unwrap();
                let (mut from_server, mut to_server) = socket.connect(server).await.unwrap().into_split();
                let (mut from_device, mut to_device) = device.into_split();
                let up = tokio::io::copy(&mut from_device, &mut to_server);
                let down = async {
                    let mut piece = vec![0; PIECE as usize];
                    loop {
                        let n = from_server.read(&mut piece).await.unwrap_or(0);
                        if n == 0 || to_device.write_all(&piece[..n]).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1).mul_f64(n as f64 / f64::from(rate))).await;
                    }
                };
                tokio::select! {
                    _ = up => {}
                    () = down => {}
                }
            });
        }
    });
    (mine, count)
}

/// How long a new device takes to have a space of `notes` notes of 500 KiB whose log is gone, over a link of `rate` bytes a
/// second, and how many connections it needs.
async fn bootstrap_over(rate: u32, notes: u64, slow_send: Duration) -> (Duration, usize) {
    let f = fixture(Bounds { slow_send, ..Bounds::default() }).await;
    for _ in 0..notes {
        let fields = vec![(FieldTag(1), noise(500 << 10).into())];
        let create = Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(1), fields };
        f.gw.server.write_as_server(f.tenant, f.space, vec![create]).await.unwrap();
    }
    f.gw.server.store().prune(f.tenant, f.space, Seq(notes + 1)).await.unwrap();
    let (url, made) = link(&f.url, rate).await;
    let c = Client::open(Config::new(f.schema.clone()).token(f.token.clone()), WsTransport::new(&url)).unwrap();
    let start = tokio::time::Instant::now();
    c.start();
    while c.read(|r| r.list(f.space, "note", false)).unwrap().len() as u64 != notes {
        assert!(start.elapsed() < Duration::from_secs(120), "it never has the space whole");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    (start.elapsed(), made.load(std::sync::atomic::Ordering::Relaxed))
}

/// A space's snapshot comes in pages a slow link takes in time, and in large ones over a fast one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshots_pages_fit_the_devices_link() {
    // 8 MiB, half of that compressed, in 4 s, of which each message may take 2.
    let (took, connections) = bootstrap_over(1 << 20, 16, Duration::from_secs(2)).await;
    assert_eq!(connections, 1, "after {took:?}");
}

/// A subscription that ends while a read of it waits to be tried again (its space was left) takes that read with it: the
/// connection rests, and the other subscriptions' reads are tried again as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subscription_that_ends_leaves_no_read_to_try_again() {
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_millis(100);
    let f = fixture_of("team", Bounds::default(), config).await;
    let account = account_id(f.tenant, ISS, "rider-1");
    let member = |state| Member { account, role: ROLE_ADMIN, state };
    let stays = SpaceId::new_v7(2);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: stays,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![member(MemberState::Active)],
    };
    f.gw.server.store().create_space(f.tenant, ns).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    for (id, space) in [(1, f.space), (2, stays)] {
        let ask = Outgoing::Subscribe {
            id,
            stream: "all".into(),
            params: BTreeMap::from([("space".to_owned(), teisync::Value::from(space.to_string()))]),
            have: Vec::new(),
            have_filter: Vec::new(),
            positions: Vec::new(),
        };
        send(&mut ws, &mut codec, ask).await;
        while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::StreamStatus { .. }) {}
    }
    // The buckets are read once more when they are followed: past, before anything is written.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let write = async |space, n| {
        let op = Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(n), fields: vec![] };
        let pushed = f.gw.server.write_as_server(f.tenant, space, vec![op]).await.unwrap();
        f.gw.publish(f.tenant, pushed).await;
    };

    // The first space's read fails, and the account leaves that space before it is tried again.
    let taken = f.gw.server.reads().reserve(ReadBy::Account(f.tenant, account), u64::MAX).await.unwrap();
    write(f.space, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let left = [member(MemberState::Removed)];
    let update = SpaceUpdate { members: left.to_vec(), ..SpaceUpdate::default() };
    f.gw.server.store().update_space(f.tenant, f.space, update).await.unwrap();
    f.gw.publish_members(f.tenant, f.space, &left).await;
    while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::StreamError { id: 1, .. }) {}
    // Then the other one's fails.
    write(stays, 2).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    drop(taken);
    loop {
        if let Incoming::Rows { id: 2, records, .. } = next(&mut ws, &mut codec).await.unwrap() {
            assert_eq!(records.len(), 1);
            break;
        }
    }
}

/// An id asked for another stream or parameters stands for those from then on, live updates and tries again included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_id_stands_for_what_it_was_last_asked_for() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    let member = Member { account: account_id(f.tenant, ISS, "rider-1"), role: ROLE_ADMIN, state: MemberState::Active };
    let second = SpaceId::new_v7(2);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: second,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![member],
    };
    f.gw.server.store().create_space(f.tenant, ns).await.unwrap();
    let (mut ws, mut codec) = raw(&f).await;
    let one = BTreeMap::from([("space".to_owned(), teisync::Value::from(f.space.to_string()))]);
    for (params, spaces) in [(one, 1), (BTreeMap::new(), 2)] {
        let (stream, have, have_filter, positions) = ("all".into(), Vec::new(), Vec::new(), Vec::new());
        send(&mut ws, &mut codec, Outgoing::Subscribe { id: 1, stream, params, have, have_filter, positions }).await;
        loop {
            if let Incoming::StreamStatus { buckets, .. } = next(&mut ws, &mut codec).await.unwrap() {
                assert_eq!(buckets.len(), spaces);
                break;
            }
        }
    }
    let op = Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(1), fields: vec![] };
    let pushed = f.gw.server.write_as_server(f.tenant, second, vec![op]).await.unwrap();
    f.gw.publish(f.tenant, pushed).await;
    while !matches!(next(&mut ws, &mut codec).await.unwrap(), Incoming::Rows { space, records, .. }
        if space == second && records.len() == 1)
    {}
}

/// An ask of many buckets that runs out of memory again and again goes on after the pages it sent each time: no row
/// comes twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_cut_short_twice_goes_on_after_its_pages() {
    const SPACES: u64 = 40;
    let mut config = teisync_server_core::Config { pull_rows: 1, ..Default::default() };
    config.limits.reads.wait = Duration::from_millis(100);
    let f = fixture_of("team", Bounds::default(), config).await;
    let account = account_id(f.tenant, ISS, "rider-1");
    for n in 1..=SPACES {
        let space = SpaceId::new_v7(100 + n);
        let ns = NewSpace {
            account: None,
            capped: false,
            id: space,
            kind: "team".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
        };
        f.gw.server.store().create_space(f.tenant, ns).await.unwrap();
        let create = |m| Op::Create { coll: CollectionId(1), rec: RecordId::new_v7(1000 * n + m), fields: vec![] };
        f.gw.server.write_as_server(f.tenant, space, (0..3).map(create).collect()).await.unwrap();
    }
    // The server may have sent every page before this takes the memory again: then once more, from another device.
    for _ in 0..20 {
        let (got, cuts) = ask_cut_short(&f, account).await;
        let once: BTreeSet<_> = got.iter().collect();
        assert_eq!((got.len(), once.len() as u64), (once.len(), 3 * SPACES), "after {cuts} cuts");
        if cuts == 2 {
            return;
        }
    }
    panic!("no ask was cut short twice");
}

/// The rows an ask of everything gets from a new device, whose account has no memory left for a while at the first ones,
/// and again at the first ones after the pause that makes; and how many such pauses there were.
async fn ask_cut_short(f: &Fixture, account: AccountId) -> (Vec<RecordId>, u32) {
    let (mut ws, mut codec) = raw(f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    let ask = Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    send(&mut ws, &mut codec, ask).await;
    let (mut got, mut cuts, mut gone, mut last) = (Vec::new(), 0, false, std::time::Instant::now());
    loop {
        let m = next(&mut ws, &mut codec).await.unwrap();
        // The server paused since the memory was gone (pages it had sent before come first): a cut.
        let paused = gone && last.elapsed() > Duration::from_millis(500);
        gone &= !paused;
        cuts += u32::from(paused);
        last = std::time::Instant::now();
        match m {
            Incoming::Rows { records, reset, .. } => {
                assert!(!reset);
                got.extend(records.iter().map(|r| r.id));
                if cuts < 2 && (got.len() == 1 || paused) {
                    let taken = f.gw.server.reads().reserve(ReadBy::Account(f.tenant, account), u64::MAX).await;
                    if let Ok(taken) = taken {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        drop(taken);
                        gone = true;
                    }
                    last = std::time::Instant::now();
                }
            }
            Incoming::StreamStatus { .. } => break,
            m => assert!(!matches!(m, Incoming::Error { .. } | Incoming::StreamError { .. }), "{m:?}"),
        }
    }
    (got, cuts)
}

/// A first ask the server can't answer for now is answered a little later, on the same connection, and so is one that
/// comes again: from where the device said it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ask_that_failed_is_answered_later() {
    let f = fixture_of("team", Bounds::default(), teisync_server_core::Config::default()).await;
    notes(&f, 1..4, 10).await;
    let (mut ws, mut codec) = raw(&f).await;
    let ask = || Outgoing::Subscribe {
        id: 1,
        stream: "all".into(),
        params: BTreeMap::new(),
        have: Vec::new(),
        have_filter: Vec::new(),
        positions: Vec::new(),
    };
    let db = rusqlite::Connection::open(&f.path).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    for _ in 0..2 {
        db.execute_batch("ALTER TABLE bucket_rows RENAME TO away").unwrap();
        send(&mut ws, &mut codec, ask()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        db.execute_batch("ALTER TABLE away RENAME TO bucket_rows").unwrap();
        let mut got = 0;
        loop {
            match next(&mut ws, &mut codec).await.unwrap() {
                Incoming::Rows { after, records, .. } => {
                    assert!(after.is_start());
                    got += records.len();
                }
                Incoming::StreamStatus { .. } => break,
                m => assert!(!matches!(m, Incoming::StreamError { .. }), "{m:?}"),
            }
        }
        assert_eq!(got, 3);
        // The bucket is read once more when it is followed.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}
