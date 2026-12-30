//! Per-connection bounds over real WebSockets: a device that doesn't read is closed for `slow` instead of growing
//! the server's memory, and live subscriptions per connection are capped.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_client::{About, Incoming, Outgoing};
use teisync_foundation::{Clock, DeviceId, ErrorKind, Seq, SystemClock, TenantId};
use teisync_gateway::{Bounds, Gateway, router};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, ReadBy, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_wire::ClientCodec;
use teisync_wire::{decode_frame, encode_frame};
use tokio_tungstenite::tungstenite::Message;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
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
    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // A read with no memory free is refused soon.
    let mut config = teisync_server_core::Config::default();
    config.limits.reads.wait = Duration::from_millis(200);
    let server = Server::new(Arc::new(store), Some(schema.clone()), clock.clone()).with_config(config);
    let server = Arc::new(server);
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let account = account_id(tenant, ISS, "rider-1");
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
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

type Raw = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A raw device: connects and says hello, nothing else.
async fn raw(f: &Fixture) -> (Raw, ClientCodec) {
    let (mut ws, _) = tokio_tungstenite::connect_async(&f.url).await.unwrap();
    let mut codec = ClientCodec::new(f.token.clone(), "test/1");
    send(
        &mut ws,
        &mut codec,
        Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: Vec::new(), account: None },
    )
    .await;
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

/// With its account's memory for reads taken, a device's requests are refused with a time to come back, about the pull
/// or the connection; a live update it can't be sent closes the connection. With memory free, all is as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_no_memory_free_is_told_when_to_come_back() {
    let f = fixture(Bounds::default()).await;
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
    let refusal = async |ws: &mut Raw, codec: &mut ClientCodec| loop {
        if let Incoming::Error { kind, about, retry_after_ms, .. } = next(ws, codec).await.unwrap() {
            return (kind, about, retry_after_ms);
        }
    };

    let (mut ws, mut codec) = raw(&f).await;
    send(&mut ws, &mut codec, subscribe(1)).await;
    assert!(matches!(answer(&mut ws, &mut codec).await, Incoming::Window { .. }));
    assert_eq!(held(&f).await, 0);

    let taken = take().await;
    send(&mut ws, &mut codec, Outgoing::Pull { space: f.space, after: Seq::ZERO }).await;
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, Some(About::Pull(f.space)), 5000));
    send(&mut ws, &mut codec, subscribe(2)).await;
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, None, 5000));
    drop(taken);
    send(&mut ws, &mut codec, subscribe(2)).await;
    assert!(matches!(answer(&mut ws, &mut codec).await, Incoming::Window { id: 2, .. }));

    // The window it follows is published again, and there is no memory to read it.
    let taken = take().await;
    f.gw.publish_window(f.tenant, "feed", "", f.space, &[key]).await.unwrap();
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, None, 5000));
    while next(&mut ws, &mut codec).await.is_some() {}

    // A new connection gets its welcome, is refused its catch-up, and closes too.
    let (mut ws, mut codec) = raw(&f).await;
    assert!(matches!(next(&mut ws, &mut codec).await, Some(Incoming::Welcome { .. })));
    assert_eq!(refusal(&mut ws, &mut codec).await, (ErrorKind::Quota, None, 5000));
    assert_eq!(next(&mut ws, &mut codec).await, None);
    drop(taken);
    assert_eq!(held(&f).await, 0);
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
    let coll = teisync_foundation::CollectionId(1);
    let mut keys = Vec::new();
    for n in 1..=24 {
        let rec = teisync_foundation::RecordId::new_v7(n);
        let fields = vec![(teisync_foundation::FieldTag(1), "x".repeat(900 << 10).into())];
        let op = teisync_merge::Op::Create { coll, rec, fields };
        f.gw.server.write_as_server(f.tenant, f.space, vec![op]).await.unwrap();
        keys.push(teisync_storage::RecordKey { coll, rec });
    }
    let publish = async |keys: &[teisync_storage::RecordKey]| {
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
    // Refused later, and again when the device asks: it keeps the two, and isn't sent them again.
    publish(&keys[2..]).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    send(&mut ws, &mut codec, subscribe).await;
    assert!(refused(answer(&mut ws, &mut codec).await));
    publish(&keys[..3]).await;
    assert_eq!(sent(answer(&mut ws, &mut codec).await), (3, 1));
}
