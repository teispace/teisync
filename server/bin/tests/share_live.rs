//! A share link's live part through the real binary (#173): a responder holding only the link's URL follows the
//! rider's live location, sent on the connection and over HTTP; another channel never reaches them, a follower must
//! have opened the link, max opens caps who follows, and a revoke ends the stream at once. The browser reader's own
//! script follows it too when Node is installed.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use common::{ADMIN, Options, TENANT, eventually, http, http_full, token};
use teisync::keys::AccountKeys;
use teisync::{
    Client, Config, EphemeralOut, ErrorKind, LiveEvent, LiveFollow, Schema, ShareContent, ShareOptions, SyncStatus,
    Value, WsTransport, follow_share, read_share,
};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 256
per_second = 20
ttl_ms = 60000
[channels.typing]
max_bytes = 256
per_second = 20
ttl_ms = 5000
"#;

/// Server-issued sessions, so the rider's device can post over HTTP.
const SESSIONS: &str = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
"#;

fn at(lat: f64) -> Value {
    Value::Map([("lat".to_owned(), Value::F64(lat)), ("lon".to_owned(), Value::F64(85.32))].into())
}

/// The next message the follower hears within `wait`, skipping nothing; `None` when none came.
async fn next_message(f: &mut LiveFollow, wait: Duration) -> Option<teisync::LiveMessage> {
    match tokio::time::timeout(wait, f.next()).await {
        Ok(Ok(Some(LiveEvent::Message(m)))) => Some(m),
        Ok(other) => panic!("{other:?}"),
        Err(_) => None,
    }
}

/// Sends positions on the connection until the follower hears one; what it heard.
async fn hear_from(rider: &Client, space: teisync::SpaceId, f: &mut LiveFollow, lat: f64) -> teisync::LiveMessage {
    for _ in 0..20 {
        rider.send(space, "location", at(lat), 0);
        if let Some(m) = next_message(f, Duration::from_millis(500)).await {
            return m;
        }
    }
    panic!("the follower heard nothing");
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The rider: an admin of a private space, signed in with an account, its connection live.
struct Rider {
    server: common::Running,
    client: Client,
    name: String,
    space: teisync::SpaceId,
}

async fn rider() -> Rider {
    let server = common::start_with(SCHEMA, &Options { extra: SESSIONS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let name = common::subject("rider");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let client = Client::open(
        Config::new(schema)
            .path(server.dir.join("rider.db"))
            .token(token(&name))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    client.start();
    tokio::time::timeout(Duration::from_secs(10), client.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let space = client.create_private_space("ride").await.unwrap();
    Rider { server, client, name, space }
}

fn content() -> ShareContent {
    ShareContent {
        content_type: "text/plain".into(),
        title: "Crash alert".into(),
        body: b"rider down near km 12".to_vec(),
    }
}

fn options(max_opens: Option<u32>, live: Option<&str>) -> ShareOptions {
    ShareOptions { ttl: Duration::from_secs(3600), max_opens, pin: None, live: live.map(str::to_owned), files: vec![] }
}

/// Waits for the stream's end, skipping messages; its reason.
async fn ended(f: &mut LiveFollow) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(3), f.next()).await.unwrap().unwrap() {
            Some(LiveEvent::Ended(why)) => return why,
            Some(LiveEvent::Message(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// Runs the reader's own code under Node: opens `url` and follows it until it heard `count` messages. `None`
/// without Node.
fn node_follow(url: &str, count: u32) -> Option<std::process::Child> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let reader = root.join("gateway/src/reader/reader.js");
    let script = root.join("bin/tests/reader/follow.js");
    std::process::Command::new("node")
        .arg(script)
        .arg(reader)
        .arg(url)
        .arg(count.to_string())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_responder_with_only_the_link_follows_the_riders_location_until_revoked() {
    let Rider { server, client: rider, space, .. } = rider().await;
    let addr = server.addr.clone();

    // A channel the schema doesn't declare is refused; a snapshot has nothing to follow.
    let undeclared = rider.create_share(space, &content(), &options(None, Some("nowhere"))).await.unwrap_err();
    assert_eq!(undeclared.kind(), ErrorKind::Invalid, "{undeclared}");
    let snapshot = rider.create_share(space, &content(), &options(None, None)).await.unwrap();
    assert_eq!(follow_share(&snapshot.url, None).await.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(rider.live_shares().unwrap(), vec![]);

    // A responder link: one open, the rider's location live.
    let link = rider.create_share(space, &content(), &options(Some(1), Some("location"))).await.unwrap();
    assert_eq!(rider.live_shares().unwrap().len(), 1);
    let (got, mut follow) = follow_share(&link.url, None).await.unwrap();
    assert_eq!((got, follow.channel()), (content(), "location"));
    assert_eq!(follow.expires_ms(), u64::try_from(link.expires_ms).unwrap());

    // Max opens caps who follows: the one open is spent, so nobody else opens it or follows it.
    assert_eq!(read_share(&link.url, None).await.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(follow_share(&link.url, None).await.unwrap_err().kind(), ErrorKind::NotFound);
    // The link still stands for its follower: its status says so (and not which channel), and another device can
    // still be handed it to feed.
    let path = link.url.split_once('#').unwrap().0.replace(&format!("http://{addr}/s/"), "/v1/shares/");
    let (status, _, said) = http_full(&addr, "GET", &path, &[], "").await;
    assert_eq!(status, 200, "{said}");
    let said: serde_json::Value = serde_json::from_str(&said).unwrap();
    assert_eq!((said["live"].clone(), said["opens_left"].clone()), (serde_json::json!(true), serde_json::json!(0)));
    assert!(!said.to_string().contains("location"), "{said}");
    assert_eq!(rider.add_live_share(space, "location", &link.url).await.unwrap().id, link.id);
    assert_eq!(rider.live_shares().unwrap().len(), 1);
    // Following takes proof of an open: the link's path alone isn't enough.
    let guess = serde_json::json!({ "proof": "00".repeat(32) }).to_string();
    assert_eq!(http_full(&addr, "POST", &format!("{path}/live"), &[], &guess).await.0, 403);
    assert_eq!(http_full(&addr, "POST", &format!("{path}/live"), &[], "{}").await.0, 400);

    // The rider's positions on the connection reach the responder, opened with the link's key alone.
    let m = hear_from(&rider, space, &mut follow, 27.70).await;
    assert_eq!(m.value, serde_json::json!({ "lat": 27.70, "lon": 85.32 }));
    assert_eq!(m.device, rider.read(|s| Ok(s.device_id())).unwrap());
    assert!(m.at_ms > 0 && m.ttl_ms == 60_000);
    // The responder counts as a watcher, so the rider's phone knows someone follows.
    let watched = eventually(|| rider.watchers(space, "location") == Some(1)).await;
    assert!(watched, "{:?}", rider.watchers(space, "location"));

    // A revoke ends the stream at once, and the rider stops sealing for the link.
    rider.revoke_share(space, link.id).await.unwrap();
    let revoked = Instant::now();
    assert_eq!(ended(&mut follow).await, "revoked");
    assert!(revoked.elapsed() < Duration::from_secs(2), "{:?}", revoked.elapsed());
    assert_eq!(rider.live_shares().unwrap(), vec![]);
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_channel_never_reaches_a_follower_and_a_phone_in_a_pocket_reaches_it_over_http() {
    let Rider { server, client: rider, name, space } = rider().await;
    let addr = server.addr.clone();
    let link = rider.create_share(space, &content(), &options(None, Some("location"))).await.unwrap();
    let (_, mut follow) = follow_share(&link.url, None).await.unwrap();
    hear_from(&rider, space, &mut follow, 27.70).await;

    // A session bound to the rider's device, to post over HTTP.
    let device = rider.read(|s| Ok(s.device_id())).unwrap();
    let exchange = serde_json::json!({ "id_token": token(&name), "device": device.to_string() }).to_string();
    let (status, _, session) = http_full(&addr, "POST", "/v1/auth/exchange", &[], &exchange).await;
    assert_eq!(status, 200, "{session}");
    let access =
        serde_json::from_str::<serde_json::Value>(&session).unwrap()["access_token"].as_str().unwrap().to_owned();
    rider.set_token(access.clone());

    // The rider's typing isn't copied, and a copy forged onto that channel (sealed as if for the location, so it
    // would open) isn't relayed. The server can't open a private space's messages; it checks only their size.
    rider.send(space, "typing", Value::from("typing…"), 0);
    let secret = link.url.split_once('#').unwrap().1;
    let raw: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(secret).unwrap().try_into().unwrap();
    let key = teisync_crypto::share::ShareSecret::from_bytes(raw).live_key().unwrap();
    let seq = 1_900_000_000_000u64;
    let forged = key.seal("location", device, seq, br#"{"v":1,"at_ms":1,"value":"secret typing"}"#).unwrap();
    let batch = serde_json::json!({ "messages": [{
        "space": space.to_string(),
        "channel": "typing",
        "payload": hex(&[7; 64]),
        "seq": seq,
        "links": [{ "id": hex(&link.id), "payload": hex(&forged) }],
    }]})
    .to_string();
    let auth = format!("Bearer {access}");
    let (status, _, answer) = http_full(&addr, "POST", "/v1/ephemeral", &[("Authorization", &auth)], &batch).await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains("\"sent\""), "{answer}");

    // The next thing the follower hears is the next position, sent over HTTP as from a phone in a pocket (had the
    // forged copy gone through, its higher order would have hidden this one).
    let out = EphemeralOut { space, channel: "location".into(), value: at(27.71), ttl_ms: 0, at_ms: 0 };
    let posted = rider.send_ephemeral_http(vec![out]).await.unwrap();
    assert_eq!(posted[0].delivery, teisync::Delivery::Sent, "{posted:?}");
    let m = next_message(&mut follow, Duration::from_secs(5)).await.expect("the position sent over HTTP");
    assert_eq!(m.value, serde_json::json!({ "lat": 27.71, "lon": 85.32 }), "never the typing channel");
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browser_reader_follows_and_an_admin_revoke_ends_it() {
    let Rider { server, client: rider, space, .. } = rider().await;
    let addr = server.addr.clone();
    let link = rider.create_share(space, &content(), &options(None, Some("location"))).await.unwrap();

    // The reader's own script, under Node when it is installed, follows the link as a browser does.
    if let Some(mut child) = node_follow(&link.url, 1) {
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(30), "the reader heard nothing");
            rider.send(space, "location", at(27.72), 0);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let out = child.wait_with_output().unwrap();
        let lines: Vec<serde_json::Value> =
            String::from_utf8_lossy(&out.stdout).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines[0], serde_json::json!({ "opened": true, "live": "location" }), "{lines:?}");
        assert_eq!(lines[1]["type"], "message", "{lines:?}");
        assert_eq!(lines[1]["value"]["lat"], 27.72, "{lines:?}");
        assert_eq!(lines[1]["device"], hex(rider.read(|s| Ok(s.device_id())).unwrap().as_bytes()), "{lines:?}");
    }

    // The app's backend revoking the link through the admin API ends its streams at once too.
    let (_, mut follow) = follow_share(&link.url, None).await.unwrap();
    let revoke = format!("/v1/admin/spaces/{space}/shares/{}?tenant={TENANT}", hex(&link.id));
    let (status, out) = http(&addr, "DELETE", &revoke, ADMIN, "").await;
    assert_eq!(status, 204, "{out}");
    assert_eq!(ended(&mut follow).await, "revoked");
    // The rider learns it when it lists the space's links, and stops sealing for it.
    assert_eq!(rider.live_shares().unwrap().len(), 1);
    assert_eq!(rider.shares(space).await.unwrap(), vec![]);
    assert_eq!(rider.live_shares().unwrap(), vec![]);
    drop(server);
}
