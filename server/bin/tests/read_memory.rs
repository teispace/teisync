//! What the node holds in memory for reads (design §8.4), through the real binary: an account's slow readers fill its
//! share and nobody else's, requests given up leave nothing behind, a device refused for want of memory comes back and
//! loses nothing, and a series larger than an answer goes out in parts.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{ADMIN, Options, Running, TENANT, http, subject, token};
use prost::Message;
use teisync::{Client, Config, Points, RecordId, Schema, SeriesRange, SpaceId, SyncStatus, Value, WsTransport};
use teisync_proto::pb;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started", else = "lazy" }
fields = { title = { tag = 1, type = "text" }, started = { tag = 2, type = "i64" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
[collections.note]
id = 3
fields = { body = { tag = 1, type = "text" } }
"#;
/// The least the server takes: one large read of an account at a time.
const SMALL: &str =
    "[limits]\nread_memory_bytes = 100663296\naccount_read_memory_bytes = 33554432\nread_wait_ms = 300\n";
const SHARE: u64 = 32 << 20;
/// A page of these is most of 8 MiB.
const NOTES: usize = 9;
const NOTE: usize = 850 << 10;

async fn small(extra: &str) -> Running {
    common::start_with(SCHEMA, &Options { extra: &format!("{SMALL}{extra}"), ..Options::default() }).await
}

async fn create(addr: &str, subjects: &[&str]) -> SpaceId {
    let members: Vec<_> = subjects.iter().map(|s| serde_json::json!({ "subject": s, "role": 2 })).collect();
    let body = serde_json::json!({ "tenant": TENANT, "kind": "k", "mode": "readable", "members": members });
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

async fn write(addr: &str, space: SpaceId, ops: serde_json::Value) {
    let body = serde_json::json!({ "tenant": TENANT, "ops": ops }).to_string();
    let (status, out) = http(addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
}

/// A page of large notes.
async fn notes(addr: &str, space: SpaceId) {
    for n in 0..NOTES {
        let body = format!("{n:03}{}", "x".repeat(NOTE));
        let op = serde_json::json!({ "op": "create", "collection": "note", "id": RecordId::new_v7(n as u64 + 1).to_string(),
            "fields": { "body": body } });
        write(addr, space, serde_json::json!([op])).await;
    }
}

/// The value of the metric that starts with `name` (labels included); 0 when it isn't there.
async fn metric(server: &Running, name: &str) -> u64 {
    let (_, text) = http(&server.metrics, "GET", "/metrics", "", "").await;
    let line = text.lines().find(|l| l.starts_with(name));
    line.map_or(0, |l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap() as u64)
}

async fn held(server: &Running) -> u64 {
    metric(server, "teisync_read_reserved_bytes{pool=\"accounts\"}").await
}

async fn nothing_held(server: &Running) {
    assert!(common::eventually_async(async || held(server).await == 0).await, "{} still held", held(server).await);
}

/// Asks for a page of notes and reads only the status: a client that doesn't take its answer.
async fn slow_reader(addr: &str, space: SpaceId, who: &str) -> (u16, TcpStream) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(8 << 10).unwrap();
    let mut s = socket.connect(addr.parse().unwrap()).await.unwrap();
    let request = format!(
        "GET /v1/spaces/{space}/records/note HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n",
        token(who)
    );
    s.write_all(request.as_bytes()).await.unwrap();
    let mut head = [0; 12];
    s.read_exact(&mut head).await.unwrap();
    (std::str::from_utf8(&head[9..]).unwrap().parse().unwrap(), s)
}

/// Slow readers of `who`, one after another until one is refused: no other page of its reads fits while they are there.
async fn fill(addr: &str, space: SpaceId, who: &str) -> Vec<TcpStream> {
    let mut readers = Vec::new();
    loop {
        match slow_reader(addr, space, who).await {
            (200, reader) => readers.push(reader),
            (status, _) => {
                assert_eq!(status, 429);
                return readers;
            }
        }
    }
}

/// Polls the async check `f` for up to a minute, on a machine as slow as it likes.
async fn in_time(f: impl AsyncFn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(60) {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_readers_fill_their_accounts_share_and_nobody_elses() {
    let server = small("").await;
    let addr = server.addr.clone();
    let (greedy, other) = (subject("greedy"), subject("other"));
    let space = create(&addr, &[&greedy, &other]).await;
    notes(&addr, space).await;

    // Many at once, none of which takes its answer: some get one, the rest are told to come back.
    let asked = (0..30).map(|_| slow_reader(&addr, space, &greedy));
    let mut readers = futures_util::future::join_all(asked).await;
    let answered = readers.iter().filter(|(status, _)| *status == 200).count();
    let refused = readers.iter().filter(|(status, _)| *status == 429).count();
    assert_eq!(answered + refused, 30);
    assert!((1..=4).contains(&answered), "{answered} answers of about 8 MiB fit a share of 32 MiB");
    // However few of them the machine got to in time, the share is full from here on.
    readers.extend(fill(&addr, space, &greedy).await.into_iter().map(|reader| (200, reader)));
    let now = held(&server).await;
    assert!(now > 0 && now <= SHARE, "{now} held");
    assert!(metric(&server, "teisync_read_refused_total{scope=\"account\"}").await > 0);

    // Another account reads, and the backend, and the refusal says when to come back.
    let path = format!("/v1/spaces/{space}/records/note");
    let (status, page) = http(&addr, "GET", &path, &token(&other), "").await;
    assert_eq!(status, 200);
    let page: serde_json::Value = serde_json::from_str(&page).unwrap();
    assert_eq!(page["records"].as_array().unwrap().len(), NOTES);
    let (status, _) =
        http(&addr, "GET", &format!("/v1/admin/spaces/{space}/records/note?tenant={TENANT}"), ADMIN, "").await;
    assert_eq!(status, 200);
    let auth = format!("Bearer {}", token(&greedy));
    let (status, head, body) = common::http_full(&addr, "GET", &path, &[("Authorization", &auth)], "").await;
    assert_eq!(status, 429, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ms = body["retry_after_ms"].as_u64().unwrap();
    assert!(body["kind"] == "quota" && (5_000..15_000).contains(&ms), "{body}");
    assert!(head.to_ascii_lowercase().contains(&format!("retry-after: {}", ms.div_ceil(1000))), "{head}");

    // Once they are gone the account reads again, and nothing stays held.
    drop(readers);
    nothing_held(&server).await;
    assert_eq!(http(&addr, "GET", &path, &token(&greedy), "").await.0, 200);
    nothing_held(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_given_up_leave_nothing_held() {
    let server = small("").await;
    let addr = server.addr.clone();
    let user = subject("impatient");
    let space = create(&addr, &[&user]).await;
    notes(&addr, space).await;
    let waits = |ms: u64| {
        let (addr, user) = (addr.clone(), user.clone());
        async move { tokio::time::timeout(Duration::from_millis(ms), slow_reader(&addr, space, &user)).await.is_ok() }
    };
    futures_util::future::join_all((0..40).map(|n| waits(n * 7))).await;
    nothing_held(&server).await;
    let path = format!("/v1/spaces/{space}/records/note");
    assert_eq!(http(&addr, "GET", &path, &token(&user), "").await.0, 200);

    // Exports hold a page at a time, of the backend's part.
    for format in ["jsonl", "zip"] {
        let path = format!("/v1/admin/spaces/{space}/export?tenant={TENANT}&format={format}");
        let url = format!("http://{addr}{path}");
        let whole = async || {
            let answer = reqwest::Client::new().get(&url).bearer_auth(ADMIN).send().await.unwrap();
            answer.bytes().await.is_ok_and(|b| b.len() > 1000)
        };
        let all = futures_util::future::join_all((0..8).map(|_| whole())).await;
        assert!(all.iter().all(|whole| *whole), "{format}");
    }
    let backend = async || metric(&server, "teisync_read_reserved_bytes{pool=\"backend\"}").await == 0;
    assert!(common::eventually_async(backend).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_refused_comes_back_and_loses_nothing() {
    const SPACES: usize = 6;
    // A page of changes reserves as much as a page of records.
    let server = small("[sync]\npull_bytes = 8388608\n").await;
    let addr = server.addr.clone();
    let user = subject("reader");
    let mut spaces = Vec::new();
    for n in 0..SPACES {
        let space = create(&addr, &[&user]).await;
        let op = serde_json::json!({ "op": "create", "collection": "note", "id": RecordId::new_v7(1).to_string(),
            "fields": { "body": format!("space {n}") } });
        write(&addr, space, serde_json::json!([op])).await;
        spaces.push(space);
    }
    notes(&addr, spaces[0]).await;

    // The account's share is taken by readers that don't take their answers.
    let readers = fill(&addr, spaces[0], &user).await;

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let config = Config::new(schema).token(token(&user)).path(server.dir.join("device.db"));
    let c = Client::open(config, WsTransport::new(format!("ws://{addr}/v1/sync"))).unwrap();
    // Written before it ever connects.
    let body = Value::from("from the device");
    let (mine, _) = c.write(spaces[1], |w| w.create("note", [("body", body.clone())])).unwrap();
    let before = metric(&server, "teisync_read_refused_total{scope=\"account\"}").await;
    let start = Instant::now();
    c.start();
    let refused = async || metric(&server, "teisync_read_refused_total{scope=\"account\"}").await - before;
    assert!(in_time(async || refused().await > 0).await, "the device was never refused");
    // It waits as long as it is asked to (5 s at least) before it tries again.
    assert!(in_time(async || refused().await > 1).await, "the device never tried again");
    let tries = refused().await;
    assert!(tries <= 1 + start.elapsed().as_secs() / 5, "{tries} refusals in {:?}", start.elapsed());

    drop(readers);
    let live = async { c.status().wait_for(|s| *s == SyncStatus::Live).await.map(|_| ()) };
    tokio::time::timeout(Duration::from_secs(30), live).await.unwrap().unwrap();
    let count = |space| c.read(|s| s.list(space, "note", false)).unwrap().len();
    let whole = || count(spaces[0]) == NOTES + 1 && spaces[2..].iter().all(|s| count(*s) == 1);
    assert!(in_time(async || whole()).await, "every space arrives");
    let (_, page) =
        http(&addr, "GET", &format!("/v1/admin/spaces/{}/records/note?tenant={TENANT}", spaces[1]), ADMIN, "").await;
    assert!(page.contains(&mine.to_string()) && page.contains("from the device"), "its own write arrived: {page}");
    nothing_held(&server).await;
}

/// A track of more than an answer holds comes with its ride, in parts of one message whose length goes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_track_larger_than_an_answer_comes_whole() {
    const CHUNKS: i64 = 25;
    const POINTS: i64 = 16_000;
    let server = small("").await;
    let addr = server.addr.clone();
    let user = subject("rider");
    let space = create(&addr, &[&user]).await;
    let now = i64::try_from(teisync_now()).unwrap();
    let (ride, second) = (RecordId::new_v7(1), RecordId::new_v7(2));
    let op = |id: RecordId, days: i64| {
        serde_json::json!({ "op": "create", "collection": "ride", "id": id.to_string(),
            "fields": { "title": "long", "started": now - days * 86_400_000 } })
    };
    write(&addr, space, serde_json::json!([op(ride, 200), op(second, 210)])).await;
    // Numbers that pack badly.
    let wide = |n: i64| {
        let n = (n ^ (n << 31)).wrapping_mul(0x5851_f42d_4c95_7f2d);
        (n ^ (n >> 27)).wrapping_mul(0x14c8_4b1f_2a6d_9e35)
    };
    for chunk in 0..CHUNKS {
        let values: Vec<i64> =
            (chunk * POINTS..(chunk + 1) * POINTS).flat_map(|k| [k, wide(k), wide(k + 7), wide(k + 9)]).collect();
        let body = serde_json::json!({ "tenant": TENANT, "columns": 4, "values": values }).to_string();
        let path = format!("/v1/admin/spaces/{space}/series/track/{ride}");
        let (status, out) = http(&addr, "POST", &path, ADMIN, &body).await;
        assert_eq!(status, 201, "{out}");
    }

    let records = [ride, second].iter().map(|r| pb::RecordKey { coll: 1, id: r.as_bytes().to_vec() }).collect();
    let answer = reqwest::Client::new()
        .post(format!("http://{addr}/v1/spaces/{space}/fetch"))
        .bearer_auth(token(&user))
        .header("content-type", "application/x-protobuf")
        .body(pb::Fetch { records, ..pb::Fetch::default() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    let length = answer.content_length().unwrap();
    assert!(length > 9 << 20, "{length}: more than an answer holds");
    assert!(held(&server).await <= SHARE / 2, "{} held for it", held(&server).await);
    let bytes = answer.bytes().await.unwrap();
    assert_eq!(bytes.len() as u64, length);
    let page = pb::SnapshotPage::decode(bytes).unwrap();
    assert_eq!((page.records.len(), page.has_more), (1, true), "the next ride is for the next answer");
    assert_eq!(page.kv_changes.len(), CHUNKS as usize);
    nothing_held(&server).await;

    // A device takes it all.
    let config = Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap()))
        .token(token(&user))
        .server(format!("http://{addr}"))
        .path(server.dir.join("device.db"));
    let c = Client::open(config, WsTransport::new(format!("ws://{addr}/v1/sync"))).unwrap();
    c.start();
    let listed = || c.evicted(space, "ride", 0).is_ok_and(|e| e.len() == 2);
    assert!(common::eventually(listed).await);
    c.open_record(space, "ride", ride).await.unwrap().unwrap();
    let track = c.read_series(space, "track", ride, SeriesRange::default()).unwrap();
    assert_eq!(track.len(), usize::try_from(CHUNKS * POINTS).unwrap());
    let last: Option<&Points> = track.parts.last().map(|p| &p.points);
    assert_eq!(last.and_then(|p| p.keys().last()), Some(CHUNKS * POINTS - 1));

    // The admin API reads it a page at a time, in order.
    let (mut from, mut seen) = (0, 0);
    loop {
        let path = format!("/v1/admin/spaces/{space}/series/track/{ride}?tenant={TENANT}&from={from}&limit=100000");
        let (status, out) = http(&addr, "GET", &path, ADMIN, "").await;
        assert_eq!(status, 200, "{out}");
        let page: serde_json::Value = serde_json::from_str(&out).unwrap();
        for part in page["parts"].as_array().unwrap() {
            for key in part["values"].as_array().unwrap().iter().step_by(4) {
                assert_eq!(key.as_i64(), Some(seen));
                seen += 1;
            }
        }
        match page["next_from"].as_i64() {
            Some(next) => from = next,
            None => break,
        }
    }
    assert_eq!(seen, CHUNKS * POINTS);
}

fn teisync_now() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
}
