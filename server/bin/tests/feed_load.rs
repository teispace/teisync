//! The account feed through the real server (#183, design §6.3): a device of an account with many spaces reconnects
//! after a few of them moved. Without the feed its `Hello` names a position per space and the server answers with
//! the whole list and a catch-up per space; with it the `Hello` carries one cursor and the `Welcome` lists only the
//! spaces that moved, which the device pulls.
//!
//! `the_feed_lists_only_what_moved` runs in CI with a few spaces. The measurement is ignored by default:
//!
//! ```sh
//! cargo test -p teisync-server --release --test feed_load -- --ignored --nocapture
//! ```
//!
//! Knobs: `TEISYNC_FEED_SPACES` (500), `TEISYNC_FEED_MOVED` (5), `TEISYNC_FEED_RUNS` (5: handshakes measured each
//! way; the median is printed). `docs/benchmarks.md` has the numbers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, clippy::cast_precision_loss)]

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, token};
use futures_util::{SinkExt, StreamExt};
use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, Op};
use teisync_proto::{decode_frame, encode_frame};
use teisync_wire::ClientCodec;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// No margin, so a test needn't wait five minutes for its setup to fall behind the cursor; rate limits well above
/// a device that pulls hundreds of spaces at once.
const EXTRA: &str = "[sync]\nfeed_margin_ms = 0\n\
[limits.push]\nconnection = { per_sec = 50000, burst = 50000 }\ndevice = { per_sec = 50000, burst = 50000 }\n\
account = { per_sec = 50000, burst = 50000 }\ntenant = { per_sec = 50000, burst = 50000 }\n\
[limits.pull]\nconnection = { per_sec = 50000, burst = 50000 }\ndevice = { per_sec = 50000, burst = 50000 }\n\
account = { per_sec = 50000, burst = 50000 }\ntenant = { per_sec = 50000, burst = 50000 }\n\
[limits.connect]\ndevice = { per_sec = 1000, burst = 1000 }\naccount = { per_sec = 1000, burst = 1000 }\n";

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// One sync connection, counting the bytes of the frames each way.
struct Link {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    codec: ClientCodec,
    sent: usize,
    received: usize,
}

impl Link {
    async fn open(addr: &str, subject: &str) -> Self {
        let mut req = format!("ws://{addr}/v1/sync").into_client_request().unwrap();
        req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        Self { ws, codec: ClientCodec::new(token(subject), "teisync-feed-load/1"), sent: 0, received: 0 }
    }

    /// Sends `m`; returns its frame's size.
    async fn send(&mut self, m: Outgoing) -> usize {
        let bytes = encode_frame(&self.codec.encode(m).unwrap());
        let n = bytes.len();
        self.sent += n;
        self.ws.send(Message::Binary(bytes.into())).await.unwrap();
        n
    }

    async fn next(&mut self) -> Incoming {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(30), self.ws.next()).await.unwrap().unwrap().unwrap();
            let Message::Binary(b) = msg else { continue };
            self.received += b.len();
            if let Some(m) = self.codec.decode(decode_frame(&b).unwrap()).unwrap() {
                return m;
            }
        }
    }
}

fn change(space: SpaceId, device: DeviceId, seq: u64) -> Envelope {
    Envelope::Plain(ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: DeviceSeq(seq),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(now_ms(), 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Create {
            coll: CollectionId(1),
            rec: RecordId::new_v7(now_ms()),
            fields: vec![(FieldTag(1), Value::Text(format!("a ride note {seq}")))],
        }],
    })
}

/// A writer's connection: pushes the `seq`th change of its device to each of `spaces`, one at a time.
async fn write(addr: &str, subject: &str, device: DeviceId, spaces: &[SpaceId], seq: u64) {
    let mut link = Link::open(addr, subject).await;
    link.send(Outgoing::Hello { device, schema: 1, cursors: vec![], account: None }).await;
    for &space in spaces {
        link.send(Outgoing::Push { space, changes: vec![change(space, device, seq)], again: 0 }).await;
        loop {
            if let Incoming::PushResult { space: s, results } = link.next().await
                && s == space
            {
                assert!(matches!(results[0].1, PushOutcome::Accepted(_)), "{results:?}");
                break;
            }
        }
    }
}

/// What one reconnect cost.
#[derive(Clone, Copy, Debug)]
struct Cost {
    hello: usize,
    welcome: usize,
    received: usize,
    listed: usize,
    pulls: usize,
    took: Duration,
}

/// A reconnect without the feed: a position per space, the whole list and a catch-up per space.
async fn without_feed(
    addr: &str,
    subject: &str,
    held: &BTreeMap<SpaceId, Seq>,
    heads: &BTreeMap<SpaceId, Seq>,
) -> Cost {
    let mut link = Link::open(addr, subject).await;
    let start = Instant::now();
    let cursors = held.iter().map(|(s, q)| (*s, *q)).collect();
    let hello = link.send(Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors, account: None }).await;
    let Incoming::Welcome { spaces, feed: None, .. } = link.next().await else { panic!("welcome") };
    let welcome = link.received;
    let mut answered = 0;
    let mut have = held.clone();
    while answered < held.len() {
        if let Incoming::Changes { space, after, changes } = link.next().await {
            answered += 1;
            let got = changes.last().map_or(after, |(s, _)| *s);
            have.insert(space, got);
        }
    }
    assert_eq!(&have, heads, "caught up");
    Cost { hello, welcome, received: link.received, listed: spaces.len(), pulls: 0, took: start.elapsed() }
}

/// A reconnect with the feed: one cursor, the spaces that moved with their heads, a pull for each.
async fn with_feed(addr: &str, subject: &str, cursor: &[u8], held: &BTreeMap<SpaceId, Seq>) -> (Cost, Vec<SpaceId>) {
    let mut link = Link::open(addr, subject).await;
    let start = Instant::now();
    let msg =
        Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: vec![], account: Some(cursor.to_vec()) };
    let hello = link.send(msg).await;
    let Incoming::Welcome { spaces, feed: Some(feed), .. } = link.next().await else { panic!("welcome") };
    let welcome = link.received;
    assert!(feed.partial, "the cursor holds");
    let mut behind = BTreeMap::new();
    for (g, (head, _)) in spaces.iter().zip(&feed.heads) {
        let have = held.get(&g.space).copied().unwrap_or(Seq::ZERO);
        if *head > have {
            behind.insert(g.space, *head);
            link.send(Outgoing::Pull { space: g.space, after: have }).await;
        }
    }
    let pulls = behind.len();
    while !behind.is_empty() {
        if let Incoming::Changes { space, after, changes } = link.next().await {
            let got = changes.last().map_or(after, |(s, _)| *s);
            if behind.get(&space).is_some_and(|h| got >= *h) {
                behind.remove(&space);
            }
        }
    }
    let listed: Vec<SpaceId> = spaces.iter().map(|g| g.space).collect();
    let cost = Cost { hello, welcome, received: link.received, listed: listed.len(), pulls, took: start.elapsed() };
    (cost, listed)
}

/// Sets up `n` spaces of one reader account (each with a change by a writer), takes a feed cursor, then moves
/// `moved` of them; returns the server, the reader, its cursor, what it holds, and the heads now.
async fn setup(
    n: usize,
    moved: usize,
) -> (common::Running, String, Vec<u8>, BTreeMap<SpaceId, Seq>, BTreeMap<SpaceId, Seq>, Vec<SpaceId>) {
    let server = common::start_with(SCHEMA, &common::Options { extra: EXTRA, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let (reader, writer) = (common::subject("feed-reader"), common::subject("feed-writer"));
    let mut spaces = Vec::with_capacity(n);
    for _ in 0..n {
        let body = format!(
            r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"{reader}","role":2}},{{"subject":"{writer}","role":2}}]}}"#
        );
        let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
        assert_eq!(status, 201, "{out}");
        let id: serde_json::Value = serde_json::from_str(&out).unwrap();
        spaces.push(id["id"].as_str().unwrap().parse::<SpaceId>().unwrap());
    }
    let device = DeviceId::new_random();
    write(&addr, &writer, device, &spaces, 1).await;
    let held: BTreeMap<SpaceId, Seq> = spaces.iter().map(|s| (*s, Seq(1))).collect();

    // The reader's first handshake with the feed: no cursor, a position per space; it gets the whole list.
    let mut link = Link::open(&addr, &reader).await;
    let cursors = held.iter().map(|(s, q)| (*s, *q)).collect();
    link.send(Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors, account: Some(vec![]) }).await;
    let Incoming::Welcome { spaces: listed, feed: Some(feed), .. } = link.next().await else { panic!("welcome") };
    assert_eq!((listed.len(), feed.partial), (n, false));
    assert!(feed.heads.iter().all(|(h, _)| *h == Seq(1)), "{:?}", feed.heads);
    drop(link);

    // The database's clock moves past the cursor, then a few spaces move.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let moving: Vec<SpaceId> = spaces.iter().step_by((n / moved.max(1)).max(1)).take(moved).copied().collect();
    write(&addr, &writer, device, &moving, 2).await;
    let mut heads = held.clone();
    for s in &moving {
        heads.insert(*s, Seq(2));
    }
    (server, reader, feed.cursor, held, heads, moving)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_feed_lists_only_what_moved() {
    let (server, reader, cursor, held, heads, moving) = setup(20, 2).await;
    let (cost, mut listed) = with_feed(&server.addr, &reader, &cursor, &held).await;
    listed.sort();
    let mut want = moving.clone();
    want.sort();
    assert_eq!(listed, want);
    assert_eq!(cost.pulls, 2);
    let before = without_feed(&server.addr, &reader, &held, &heads).await;
    assert_eq!(before.listed, 20);
    assert!(cost.hello < before.hello, "{cost:?} vs {before:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement: run it on purpose, with --release (see the file's docs)"]
async fn a_device_with_hundreds_of_spaces_reconnects() {
    let sizes: Vec<usize> = std::env::var("TEISYNC_FEED_SPACES")
        .unwrap_or_else(|_| "100,500,1000".into())
        .split(',')
        .map(|n| n.trim().parse().unwrap())
        .collect();
    let moved = env("TEISYNC_FEED_MOVED", 5) as usize;
    let runs = env("TEISYNC_FEED_RUNS", 5).max(1) as usize;
    let kib = |n: usize| n as f64 / 1024.0;
    let mut hellos = Vec::new();
    for n in sizes {
        let started = Instant::now();
        let (server, reader, cursor, held, heads, _) = setup(n, moved).await;
        println!("feed: {n} spaces, {moved} moved, set up in {:.1?}", started.elapsed());
        let (mut before, mut after) = (Vec::new(), Vec::new());
        for _ in 0..runs {
            before.push(without_feed(&server.addr, &reader, &held, &heads).await);
            after.push(with_feed(&server.addr, &reader, &cursor, &held).await.0);
        }
        let median = |v: &mut Vec<Cost>| {
            v.sort_by_key(|c| c.took);
            v[v.len() / 2]
        };
        let (b, a) = (median(&mut before), median(&mut after));
        for (name, c) in [("without the feed", b), ("with the feed   ", a)] {
            println!(
                "  {name}: Hello {} B, Welcome {:.1} KiB ({} spaces listed), {:.1} KiB received in all, {} pulls, \
                 caught up in {:.1?} (median of {runs})",
                c.hello,
                kib(c.welcome),
                c.listed,
                kib(c.received),
                c.pulls,
                c.took
            );
        }
        assert_eq!(a.listed, moved);
        hellos.push(a.hello);
    }
    // One cursor, however many spaces (the sign-in token is most of it).
    assert!(hellos.windows(2).all(|w| w[0] == w[1]), "{hellos:?}");
}
