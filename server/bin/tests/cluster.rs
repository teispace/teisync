//! Several nodes sharing one database and one Valkey bus: what a device on one node sees of what happens on
//! another (writes, ephemeral messages, watchers, a removed device), a node lost mid-push, and Valkey going away and
//! coming back.
//!
//! Two ways to run:
//! - Two `teisync-server` processes started here, when `TEISYNC_TEST_VALKEY` names a Valkey and
//!   `TEISYNC_DATABASE_URL` a database both can share (ci.yml's `postgres` job). The bus goes through a proxy the
//!   test can cut. Without both, these tests do nothing.
//! - `TEISYNC_CLUSTER_ADDRS=host:port,host:port,…` against nodes already up, configured like `common::start` (its
//!   tenant, dev secret and admin token, and this file's schema): the Kubernetes smoke test in
//!   `.github/workflows/kubernetes.yml` points it at two pods and the Service in front of them.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, Running, TENANT, http, token};
use teisync::keys::AccountKeys;
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 10
ttl_ms = 60000
"#;

/// How long a write may take to reach a device on another node: far more than the bus needs, far less than a
/// device's next ping (30 s), so a write that only arrived by a later pull fails the test.
const LIVE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_nodes_share_writes() {
    let Ok(addrs) = std::env::var("TEISYNC_CLUSTER_ADDRS") else { return };
    let addrs: Vec<String> = addrs.split(',').map(str::trim).filter(|a| !a.is_empty()).map(str::to_owned).collect();
    assert!(addrs.len() >= 2, "TEISYNC_CLUSTER_ADDRS names at least two nodes");
    writes_reach_every_node(&addrs).await;
}

/// A space made through the first node's admin API; a device of one account on each node; each device writes, and
/// the backend writes through the last node: every device sees every write, live.
async fn writes_reach_every_node(addrs: &[String]) {
    let user = common::subject("cluster");
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addrs[0], "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let devices: Vec<Client> = addrs
        .iter()
        .map(|a| {
            Client::open(Config::new(schema.clone()).token(token(&user)), WsTransport::new(format!("ws://{a}/v1/sync")))
                .unwrap()
        })
        .collect();
    for d in &devices {
        d.start();
    }
    for (i, d) in devices.iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(30), d.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap_or_else(|_| panic!("the device on {} went live", addrs[i]))
            .unwrap();
    }

    let mut notes: Vec<(RecordId, String)> = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        let body = format!("from the device on node {i}");
        let (note, _) = d.write(space, |w| w.create("note", [("body", body.clone().into())])).unwrap();
        notes.push((note, body));
    }
    let rec = uuid::Uuid::now_v7().to_string();
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"note","id":"{rec}","fields":{{"body":"from the backend"}}}}]}}"#
    );
    let last = &addrs[addrs.len() - 1];
    let (status, body) = http(last, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{body}");
    notes.push((rec.parse().unwrap(), "from the backend".to_owned()));

    for (i, d) in devices.iter().enumerate() {
        for (note, body) in &notes {
            let want = Value::from(body.as_str());
            let seen = within(LIVE, || {
                d.read(|s| s.get(space, "note", *note)).unwrap().is_some_and(|r| r.get("body") == want)
            })
            .await;
            assert!(seen, "the device on {} saw \"{body}\"", addrs[i]);
        }
    }
}

/// Polls `f` until it holds or `limit` passes.
async fn within(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Two nodes on the shared database, their bus through a proxy the test can cut; `None` (the test does nothing)
/// without `TEISYNC_TEST_VALKEY` and `TEISYNC_DATABASE_URL`.
async fn two_nodes() -> Option<(Running, Running, proxy::Proxy)> {
    let valkey = std::env::var("TEISYNC_TEST_VALKEY").ok().filter(|u| !u.is_empty())?;
    std::env::var("TEISYNC_DATABASE_URL").ok().filter(|u| !u.is_empty())?;
    let proxy = proxy::Proxy::start(&valkey).await;
    let env = [("TEISYNC_BUS_URL", proxy.url.as_str())];
    let opts = Options { env: &env, ..Options::default() };
    let a = common::start_with(SCHEMA, &opts).await;
    let b = common::start_with(SCHEMA, &opts).await;
    Some((a, b, proxy))
}

/// A readable space made through `addr`'s admin API, with `members` as writers.
async fn space(addr: &str, members: &[impl AsRef<str>]) -> SpaceId {
    let members: Vec<String> = members.iter().map(|m| format!(r#"{{"subject":"{}","role":2}}"#, m.as_ref())).collect();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{}]}}"#, members.join(","));
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

/// A device of `sub` on the node at `addr`, its store in `dir`, started and live.
async fn device(addr: &str, sub: &str, dir: &std::path::Path, name: &str) -> Client {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).path(dir.join(format!("{name}.db"))).token(token(sub)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    live(&c, addr).await;
    c
}

async fn live(c: &Client, addr: &str) {
    tokio::time::timeout(Duration::from_secs(30), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap_or_else(|_| panic!("the device on {addr} went live"))
        .unwrap();
}

fn body(c: &Client, space: SpaceId, note: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

/// The value of `series` (a name with its labels) in `/metrics` on `metrics`; 0 when absent.
async fn counter(metrics: &str, series: &str) -> f64 {
    let (status, text) = http(metrics, "GET", "/metrics", "", "").await;
    assert_eq!(status, 200);
    text.lines().find_map(|l| l.strip_prefix(series).and_then(|v| v.trim().parse::<f64>().ok())).unwrap_or(0.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_share_writes() {
    let Some((a, b, _proxy)) = two_nodes().await else { return };
    writes_reach_every_node(&[a.addr.clone(), b.addr.clone()]).await;
}

/// Ephemeral messages and watcher counts ride the bus: a watcher on one node counts for a sender on the other,
/// and what the sender says reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ephemeral_messages_and_watchers_cross_nodes() {
    let Some((a, b, _proxy)) = two_nodes().await else { return };
    let (ana, ben) = (common::subject("ana"), common::subject("ben"));
    let group = space(&a.addr, &[&ana, &ben]).await;
    let on_a = device(&a.addr, &ana, &a.dir, "ana").await;
    let on_b = device(&b.addr, &ben, &b.dir, "ben").await;

    let mut heard = on_b.ephemeral();
    on_a.send(group, "location", Value::from("27.70,85.32"), 0);
    let got = tokio::time::timeout(LIVE, heard.recv()).await.expect("ben heard ana across nodes").unwrap();
    assert_eq!((got.space, got.channel.as_str(), got.value), (group, "location", Some(Value::from("27.70,85.32"))));

    assert!(within(LIVE, || on_a.watchers(group, "location") == Some(0)).await, "nobody watches yet");
    let watching = on_b.watch(group, "location");
    assert!(
        within(LIVE, || on_a.watchers(group, "location") == Some(1)).await,
        "ben's watch on the other node counts: {:?}",
        on_a.watchers(group, "location")
    );
    drop(watching);
    assert!(within(LIVE, || on_a.watchers(group, "location") == Some(0)).await, "and stops counting");
}

/// A device of `user` (whose identity is `keys`) on the node at `addr` that registered its key (so it can be
/// removed), and its id.
async fn registered(
    addr: &str,
    user: &str,
    keys: &Arc<AccountKeys>,
    dir: &std::path::Path,
    name: &str,
) -> (Client, teisync::DeviceId) {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema)
            .path(dir.join(format!("{name}.db")))
            .token(token(user))
            .account(keys.clone())
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    live(&c, addr).await;
    let id = c.read(|s| Ok(s.device_id())).unwrap();
    let mut listed = false;
    for _ in 0..250 {
        if c.devices().await.is_ok_and(|d| d.iter().any(|d| d.device == id)) {
            listed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(listed, "the device registered its key");
    (c, id)
}

const REMOVED: &str = r#"teisync_connections_closed_total{reason="removed"}"#;

/// Polls `metrics` until `series` passes `before`.
async fn rises(metrics: &str, series: &str, before: f64, limit: Duration) -> bool {
    let end = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < end {
        if counter(metrics, series).await > before {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    false
}

/// A device removed through one node is closed on the other at once, and stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_on_one_node_is_closed_on_the_other() {
    let Some((a, b, _proxy)) = two_nodes().await else { return };
    let user = common::subject("lost");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let (lost, id) = registered(&b.addr, &user, &keys, &b.dir, "lost").await;
    let before = counter(&b.metrics, REMOVED).await;
    let (status, out) = http(&a.addr, "DELETE", &format!("/v1/devices/{id}"), &token(&user), "").await;
    assert_eq!(status, 204, "{out}");
    assert!(rises(&b.metrics, REMOVED, before, LIVE).await, "node b closed the removed device's connection");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(*lost.status().borrow(), SyncStatus::Live, "and doesn't take it back");
}

/// A device removed while Valkey is away (its signal lost) is closed once Valkey is back, and so is the account's
/// other device, which then reconnects to check where its keys are, as the signal would have had it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_while_valkey_is_away_is_closed_once_it_is_back() {
    let Some((a, b, proxy)) = two_nodes().await else { return };
    let user = common::subject("lost");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let (_lost, id) = registered(&b.addr, &user, &keys, &b.dir, "lost").await;
    let (_kept, _) = registered(&b.addr, &user, &keys, &b.dir, "kept").await;
    let others = r#"teisync_connections_closed_total{reason="devices"}"#;
    let (before, others_before) = (counter(&b.metrics, REMOVED).await, counter(&b.metrics, others).await);
    proxy.cut();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (status, out) = http(&a.addr, "DELETE", &format!("/v1/devices/{id}"), &token(&user), "").await;
    assert_eq!(status, 204, "{out}");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(counter(&b.metrics, REMOVED).await <= before, "the signal was lost with the bus");
    proxy.restore();
    assert!(rises(&b.metrics, REMOVED, before, Duration::from_secs(20)).await, "node b closed it once valkey was back");
    assert!(rises(&b.metrics, others, others_before, LIVE).await, "and sent the account's other device to reconnect");
}

/// Losing a node drops no accepted write, and loses none in flight: a device writes while its node is killed
/// (SIGKILL, no drain), opens again on the other node with the same store, and everything it wrote arrives once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_lost_mid_push_loses_nothing() {
    let Some((a, b, _proxy)) = two_nodes().await else { return };
    let user = common::subject("writer");
    let notes = space(&b.addr, &[&user]).await;
    let dir = b.dir.clone();
    let writer = device(&a.addr, &user, &dir, "writer").await;
    let reader = device(&b.addr, &user, &dir, "reader").await;

    let mut a = Some(a);
    let mut written = Vec::new();
    for i in 0..200 {
        let text = format!("note {i}");
        let (id, _) = writer.write(notes, |w| w.create("note", [("body", text.clone().into())])).unwrap();
        written.push((id, text));
        if i == 100
            && let Some(a) = a.take()
        {
            // The node goes away with pushes in flight.
            drop(a.stop_and_logs().await);
        }
    }
    writer.stop();
    drop(writer);
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let again = Client::open(
        Config::new(schema).path(dir.join("writer.db")).token(token(&user)),
        WsTransport::new(format!("ws://{}/v1/sync", b.addr)),
    )
    .unwrap();
    again.start();
    live(&again, &b.addr).await;

    for (id, text) in &written {
        let want = Value::from(text.as_str());
        assert!(
            within(Duration::from_secs(30), || body(&reader, notes, *id).as_ref() == Some(&want)).await,
            "the reader got \"{text}\""
        );
    }
}

/// Valkey goes away: both nodes stay ready, a device connects and syncs from storage meanwhile, and once Valkey is
/// back every device gets what it missed and live updates cross nodes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_keep_serving_while_valkey_is_away() {
    let Some((a, b, proxy)) = two_nodes().await else { return };
    let (ana, ben) = (common::subject("ana"), common::subject("ben"));
    let notes = space(&a.addr, &[&ana, &ben]).await;
    let on_a = device(&a.addr, &ana, &a.dir, "ana").await;
    let on_b = device(&b.addr, &ana, &b.dir, "ana-b").await;

    proxy.cut();
    for node in [&a, &b] {
        let mut answered = None;
        for _ in 0..100 {
            let (status, _, out) = common::http_full(&node.metrics, "GET", "/readyz", &[], "").await;
            if out.contains(r#""bus":false"#) {
                answered = Some(status);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(answered, Some(200), "{} is ready without the bus, and says the bus is down", node.addr);
    }

    let (missed, _) = on_a.write(notes, |w| w.create("note", [("body", "while valkey was away".into())])).unwrap();
    assert!(
        within(Duration::from_secs(15), || on_a.pending_summary().is_ok_and(|p| p.is_empty())).await,
        "node a accepted the write without the bus"
    );
    // A device of another account connects meanwhile (new topics on node b) and syncs from storage.
    let late = device(&b.addr, &ben, &b.dir, "ben").await;
    let want = Value::from("while valkey was away");
    assert!(
        within(Duration::from_secs(15), || body(&late, notes, missed).as_ref() == Some(&want)).await,
        "a device connecting while valkey is away syncs from storage"
    );

    proxy.restore();
    assert!(
        within(Duration::from_secs(20), || body(&on_b, notes, missed).as_ref() == Some(&want)).await,
        "the device that was live on node b gets what it missed once valkey is back"
    );
    let (after, _) = late.write(notes, |w| w.create("note", [("body", "valkey is back".into())])).unwrap();
    let want = Value::from("valkey is back");
    let mut crossed = false;
    // The nodes reconnect with backoff (up to 5 s); live updates cross again after that.
    for _ in 0..3 {
        if within(LIVE, || body(&on_a, notes, after).as_ref() == Some(&want)).await {
            crossed = true;
            break;
        }
    }
    assert!(crossed, "live updates cross nodes again");
}

/// A TCP proxy in front of Valkey that can drop every connection and refuse new ones, as a partition would.
mod proxy {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    pub(crate) struct Proxy {
        /// The Valkey URL with the proxy's address in place of Valkey's.
        pub(crate) url: String,
        down: Arc<AtomicBool>,
        conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
        accept: JoinHandle<()>,
    }

    impl Proxy {
        pub(crate) async fn start(url: &str) -> Self {
            let (scheme, rest) = url.split_once("://").unwrap();
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let (userinfo, upstream) = authority.rsplit_once('@').unwrap_or(("", authority));
            let upstream = upstream.to_owned();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let at = if userinfo.is_empty() { String::new() } else { format!("{userinfo}@") };
            let slash = if path.is_empty() { String::new() } else { format!("/{path}") };
            let url = format!("{scheme}://{at}{addr}{slash}");
            let down = Arc::new(AtomicBool::new(false));
            let conns: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
            let accept = tokio::spawn({
                let (down, conns) = (down.clone(), conns.clone());
                async move {
                    while let Ok((mut client, _)) = listener.accept().await {
                        if down.load(Ordering::SeqCst) {
                            continue;
                        }
                        let upstream = upstream.clone();
                        conns.lock().unwrap().push(tokio::spawn(async move {
                            if let Ok(mut server) = TcpStream::connect(&upstream).await {
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                            }
                        }));
                    }
                }
            });
            Self { url, down, conns, accept }
        }

        /// Drops every connection and refuses new ones.
        pub(crate) fn cut(&self) {
            self.down.store(true, Ordering::SeqCst);
            for c in self.conns.lock().unwrap().drain(..) {
                c.abort();
            }
        }

        /// Takes connections again.
        pub(crate) fn restore(&self) {
            self.down.store(false, Ordering::SeqCst);
        }
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.accept.abort();
            self.cut();
        }
    }
}
