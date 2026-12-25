//! Two clients sync through the real server logic over in-process links.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use teisync::{
    AccountId, BoxFuture, Client, Config, Link, PendingTarget, Schema, Seq, SpaceId, SyncStatus, Transport, Value,
};
use teisync_client::Incoming;
use teisync_foundation::{SystemClock, TenantId};
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_wire::{ClientFrame, ServerCodec, decode_frame, encode_frame};
use tokio::sync::broadcast;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

static NEXT: AtomicUsize = AtomicUsize::new(1);

/// Each connect starts a server session task; a push pokes every other session.
struct Loopback {
    server: Arc<Server<SqliteStore>>,
    tenant: TenantId,
    account: AccountId,
    pokes: broadcast::Sender<(usize, SpaceId, Seq)>,
}

impl Transport for Loopback {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async move {
            let (link, mut far) = Link::pair(64);
            let (server, tenant, account, pokes) = (self.server.clone(), self.tenant, self.account, self.pokes.clone());
            let me = NEXT.fetch_add(1, Ordering::Relaxed);
            let mut inbox = pokes.subscribe();
            tokio::spawn(async move {
                let mut codec = ServerCodec::new();
                let mut session = None;
                let epoch = server.store().backend_epoch().await.unwrap().0;
                loop {
                    let replies = tokio::select! {
                        f = far.rx.recv() => {
                            let Some(bytes) = f else { break };
                            match codec.decode(decode_frame(&bytes).unwrap()).unwrap() {
                                Some(ClientFrame::Hello { msg, .. }) => {
                                    let (s, out) = server.hello(tenant, account, &msg).await.unwrap();
                                    session = Some(s);
                                    out
                                }
                                Some(ClientFrame::Msg(m)) => {
                                    let (out, pushed) = server.handle(session.as_ref().unwrap(), m).await.unwrap();
                                    if let Some(p) = pushed.filter(|p| !p.accepted.is_empty()) {
                                        let _ = pokes.send((me, p.space, p.head));
                                    }
                                    out
                                }
                                None => vec![],
                            }
                        }
                        p = inbox.recv() => match p {
                            Ok((from, space, seq)) if from != me && session.is_some() => vec![Incoming::Poke { space, seq }],
                            Ok(_) => vec![],
                            Err(_) => break,
                        },
                    };
                    for r in replies {
                        if far.tx.send(encode_frame(&codec.encode(r, epoch).unwrap())).await.is_err() {
                            return;
                        }
                    }
                }
            });
            Ok(link)
        })
    }
}

async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_sync_through_the_server() {
    let path = std::env::temp_dir().join(format!("teisync-sdk-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)));
    let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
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
    let (pokes, _) = broadcast::channel(64);
    let transport = || Loopback { server: server.clone(), tenant, account, pokes: pokes.clone() };

    let a = Client::open(Config::new(schema.clone()).token("t"), transport()).unwrap();
    let b = Client::open(Config::new(schema.clone()).token("t"), transport()).unwrap();
    let mut changes = b.changes();
    a.start();
    b.start();
    a.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();
    b.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();

    let (note, _) = a.write(space, |w| w.create("note", [("body", "hi".into())])).unwrap();
    eventually(|| b.read(|s| s.get(space, "note", note)).unwrap().is_some()).await;
    assert_eq!(b.read(|s| s.get(space, "note", note)).unwrap().unwrap().get("body"), Value::from("hi"));
    assert!(changes.try_recv().is_ok(), "b heard about the change");

    // b edits while stopped; the edit syncs once b starts again.
    b.stop();
    b.status().wait_for(|s| *s == SyncStatus::Stopped).await.unwrap();
    b.write(space, |w| w.set("note", note, "body", "hello")).unwrap();
    b.start();
    eventually(|| a.read(|s| s.get(space, "note", note)).unwrap().unwrap().get("body") == Value::from("hello")).await;
    eventually(|| b.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;

    drop((a, b));
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_space_takes_writes_before_the_first_connection() {
    let path = std::env::temp_dir().join(format!("teisync-sdk-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let core = teisync_server_core::Config {
        personal_space: Some(teisync_server_core::PersonalSpace { kind: "personal".into(), mode: SpaceMode::Readable }),
        ..teisync_server_core::Config::default()
    };
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)).with_config(core));
    let tenant = TenantId::new_random();
    let account = AccountId::derived(tenant, "https://auth.example", "user-1");
    let (pokes, _) = broadcast::channel(64);
    let transport = || Loopback { server: server.clone(), tenant, account, pokes: pokes.clone() };

    // A new install writes before it has ever reached the server.
    let mine = SpaceId::personal(tenant, account);
    let a = Client::open(Config::new(schema.clone()).token("t"), transport()).unwrap();
    let (note, _) = a.write(mine, |w| w.create("note", [("body", "offline first".into())])).unwrap();

    // The first handshake creates the space; the write lands, and a second device reads it.
    a.start();
    eventually(|| a.read(|s| s.pending(mine, 10)).unwrap().is_empty()).await;
    let b = Client::open(Config::new(schema.clone()).token("t"), transport()).unwrap();
    b.start();
    eventually(|| b.read(|s| s.get(mine, "note", note)).unwrap().is_some()).await;
    let spaces = server.store().account_spaces(tenant, account).await.unwrap();
    assert_eq!(spaces.len(), 1, "one personal space, however many devices: {spaces:?}");

    drop((a, b));
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_flushes_lists_discards_and_wipes() {
    let path = std::env::temp_dir().join(format!("teisync-sdk-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)));
    let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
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
    let (pokes, _) = broadcast::channel(64);
    let transport = || Loopback { server: server.clone(), tenant, account, pokes: pokes.clone() };
    let db = std::env::temp_dir().join(format!("teisync-device-{}.db", uuid::Uuid::new_v4()));
    let a = Client::open(Config::new(schema.clone()).token("t").path(&db), transport()).unwrap();

    // Three changes written offline: a flush can't move them, and the summary says what they are.
    let mut notes = Vec::new();
    for body in ["one", "two", "three"] {
        notes.push(a.write(space, |w| w.create("note", [("body", body.into())])).unwrap());
    }
    let left = a.flush(Duration::from_millis(100)).await.unwrap();
    assert_eq!((left.changes, left.uploads), (3, 0));
    let summary = a.pending_summary().unwrap();
    assert_eq!(summary.len(), 3, "3 changes not synced");
    assert_eq!(summary[1].touches[0].collection, "note");
    assert_eq!(summary[1].touches[0].target, PendingTarget::Record(notes[1].0));

    // The person discards the second; the others sync once a flush runs with sync on.
    a.discard_pending(&[summary[1].change_id]).unwrap();
    assert!(a.read(|s| s.get(space, "note", notes[1].0)).unwrap().is_none());
    a.start();
    let left = a.flush(Duration::from_secs(10)).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(a.pending_summary().unwrap(), vec![]);
    // A timeout too long to add to the clock is no deadline, not a panic.
    assert!(a.flush(Duration::MAX).await.unwrap().is_empty());
    let b = Client::open(Config::new(schema.clone()).token("t"), transport()).unwrap();
    b.start();
    eventually(|| b.read(|s| s.get(space, "note", notes[2].0)).unwrap().is_some()).await;
    assert!(b.read(|s| s.get(space, "note", notes[0].0)).unwrap().is_some());
    assert!(b.read(|s| s.get(space, "note", notes[1].0)).unwrap().is_none(), "the discarded change never left");

    // A wipe leaves nothing on the device.
    a.wipe().unwrap();
    assert!(!db.exists());
    assert!(a.read(|s| s.get(space, "note", notes[0].0)).unwrap().is_none());
    assert!(a.unsynced().unwrap().is_empty());

    drop((a, b));
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// `wss://` needs a TLS crypto provider; connecting to a closed local port must fail as a network error, not a
/// provider panic or "no process-level CryptoProvider".
#[tokio::test]
async fn wss_has_a_crypto_provider() {
    let r = teisync::WsTransport::new("wss://127.0.0.1:9/v1/sync").connect().await;
    let msg = r.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(!msg.contains("CryptoProvider"), "{msg}");
}

/// A transport that never connects.
struct Offline;

impl Transport for Offline {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "offline")) })
    }
}

/// A store key needs a SQLite with a codec; the bundled one has none, so the open fails closed (`unsupported`)
/// instead of writing the database in the clear, and the config's debug form never shows the key.
#[tokio::test]
async fn a_store_key_without_a_codec_fails_closed() {
    let path = std::env::temp_dir().join(format!("teisync-sdk-{}.db", uuid::Uuid::new_v4()));
    let config = Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap())).path(&path).store_key([0xc3; 32]);
    assert!(!format!("{config:?}").to_lowercase().contains("c3c3"));
    let err = Client::open(config, Offline).unwrap_err();
    assert_eq!(err.kind(), teisync::ErrorKind::Unsupported, "{err}");
    let _ = std::fs::remove_file(&path);
}

/// Signed records (#168, design §7.8): with an account the client signs what it creates in a `signed` collection,
/// and anyone holding the record checks it; without keys such a create is refused, and an edit shows as edited.
#[tokio::test]
async fn a_client_signs_its_creates_in_a_signed_collection() {
    const SIGNED: &str = r#"
version = 1
[collections.service]
id = 1
signed = true
fields = { work = { tag = 1, type = "text" }, km = { tag = 2, type = "i64" }, sig = { tag = 9, type = "bytes", signature = true } }
"#;
    let schema = Arc::new(Schema::from_toml(SIGNED).unwrap());
    let space = SpaceId::new_v7(1);
    let fields = || [("work", Value::from("new chain")), ("km", Value::from(1200))];

    let plain = Client::open(Config::new(schema.clone()), Offline).unwrap();
    let err = plain.write(space, |w| w.create("service", fields())).unwrap_err();
    assert_eq!(err.kind(), teisync::ErrorKind::Invalid, "{err}");

    let keys = Arc::new(teisync::keys::AccountKeys::generate().unwrap());
    let shop = Client::open(Config::new(schema).account(keys.clone()), Offline).unwrap();
    let (id, _) = shop.write(space, |w| w.create("service", fields())).unwrap();
    let sig = shop.verify_record(space, "service", id).unwrap().unwrap();
    assert!(sig.verifies(), "{sig:?}");
    assert_eq!(sig.identity, Some(keys.identity_public()));
    assert_eq!(sig.device, Some(shop.read(|s| Ok(s.device_id())).unwrap()));
    assert_eq!(sig.signed.get("km"), Some(&Value::from(1200)));

    shop.write(space, |w| w.set("service", id, "km", 900)).unwrap();
    let sig = shop.verify_record(space, "service", id).unwrap().unwrap();
    assert_eq!((sig.status, sig.edited), (teisync::SignatureStatus::Edited, vec!["km".to_owned()]));
    assert_eq!(shop.verify_record(space, "service", teisync::RecordId::new_v7(1)).unwrap(), None);
}
