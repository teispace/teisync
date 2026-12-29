//! The SDK's memory stays bounded when the connection or the app stops reading.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use teisync::{
    AccountId, BoxFuture, Client, Config, EVENT_BUFFER, Link, Schema, SpaceGrant, SpaceId, SpaceMode, SpaceStatus,
    SyncStatus, Transport, Value,
};
use teisync_client::{Incoming, Outgoing};
use teisync_wire::{ClientFrame, ServerCodec, decode_frame, encode_frame};
use tokio::sync::{Notify, broadcast};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// A server that answers `Hello`, then reads nothing until `open` is notified; it counts what arrives after.
struct Stalled {
    space: SpaceId,
    open: Arc<Notify>,
    ephemerals: Arc<AtomicUsize>,
}

impl Transport for Stalled {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async move {
            let (link, mut far) = Link::pair(1);
            let (space, open, ephemerals) = (self.space, self.open.clone(), self.ephemerals.clone());
            tokio::spawn(async move {
                let mut codec = ServerCodec::new();
                let Some(hello) = far.rx.recv().await else { return };
                assert!(matches!(
                    codec.decode(decode_frame(&hello).unwrap()).unwrap(),
                    Some(ClientFrame::Hello { .. })
                ));
                let grant = SpaceGrant {
                    space,
                    kind: "notes".into(),
                    mode: SpaceMode::Readable,
                    status: SpaceStatus::Active,
                    role: 1,
                    parent: None,
                };
                let welcome = Incoming::Welcome {
                    server_ms: 1,
                    account: AccountId::new_random(),
                    spaces: vec![grant],
                    feed: None,
                    backend_epoch: [0; 16],
                };
                far.tx.send(encode_frame(&codec.encode(welcome, [0; 16]).unwrap())).await.unwrap();
                open.notified().await;
                while let Some(bytes) = far.rx.recv().await {
                    if let Some(ClientFrame::Msg(Outgoing::Ephemeral { .. })) =
                        codec.decode(decode_frame(&bytes).unwrap()).unwrap()
                    {
                        ephemerals.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            Ok(link)
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_connection_does_not_queue_the_apps_messages() {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let space = SpaceId::new_v7(1);
    let (open, ephemerals) = (Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
    let transport = Stalled { space, open: open.clone(), ephemerals: ephemerals.clone() };
    let client = Client::open(Config::new(schema).token("t"), transport).unwrap();
    client.start();
    tokio::time::timeout(Duration::from_secs(5), client.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // The connection takes nothing; the app sends live location ten thousand times and writes a thousand notes.
    for i in 0..10_000 {
        client.send(space, "location", Value::I64(i), 0);
    }
    for _ in 0..1000 {
        client.write(space, |w| w.create("note", [("body", "x".into())])).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Once it reads again, it gets a handful of messages, not ten thousand: each one replaced the one waiting.
    open.notify_one();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let got = ephemerals.load(Ordering::Relaxed);
    assert!((1..=4).contains(&got), "{got} ephemeral frames");
    assert_eq!(client.read(|s| s.pending(space, 2000)).unwrap().len(), 1000, "the writes wait in the outbox");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_that_does_not_read_lags_instead_of_growing() {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let space = SpaceId::new_v7(1);
    let transport = Stalled { space, open: Arc::new(Notify::new()), ephemerals: Arc::new(AtomicUsize::new(0)) };
    let client = Client::open(Config::new(schema).token("t"), transport).unwrap();
    let mut changes = client.changes();
    for _ in 0..1000 {
        client.write(space, |w| w.create("note", [("body", "x".into())])).unwrap();
    }
    // Only the newest EVENT_BUFFER were kept for it; it hears how many it missed, then reads those.
    let missed = 1000 - EVENT_BUFFER as u64;
    assert_eq!(changes.try_recv().unwrap_err(), broadcast::error::TryRecvError::Lagged(missed));
    let mut kept = 0;
    while changes.try_recv().is_ok() {
        kept += 1;
    }
    assert_eq!(kept, EVENT_BUFFER);
}

/// A server that can't be reached.
struct Unreachable;

impl Transport for Unreachable {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::ErrorKind::ConnectionRefused.into()) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_info_counts_what_waits_and_says_why_sync_stopped() {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let client = Client::open(Config::new(schema).token("t"), Unreachable).unwrap();
    let info = client.sync_info().unwrap();
    assert_eq!((info.status, info.pending, info.couldnt_sync, info.last_error), (SyncStatus::Stopped, 0, 0, None));

    let space = SpaceId::new_v7(1);
    for _ in 0..3 {
        client.write(space, |w| w.create("note", [("body", Value::from("offline"))])).unwrap();
    }
    client.start();
    tokio::time::timeout(Duration::from_secs(5), async {
        // The error is noted a moment before the status turns.
        while client.sync_info().map(|i| i.last_error.is_none() || i.status != SyncStatus::Offline).unwrap() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let info = client.sync_info().unwrap();
    assert_eq!((info.status, info.pending), (SyncStatus::Offline, 3));
    assert_eq!(info.last_error.unwrap().kind, teisync::ErrorKind::Io);
}
