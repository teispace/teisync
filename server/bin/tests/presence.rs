//! Ephemeral channels through the real binary: presence and live location reach the space's members, are never
//! stored, keep to the channel's rate, and disappear the moment a device disconnects; a device in the background
//! sends them over HTTP.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, eventually, http, http_full, subject, token};
use teisync::{Client, Config, Delivery, EphemeralOut, ErrorKind, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 2
ttl_ms = 60000
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_reaches_members_and_leaves_with_the_device() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"ana","role":2}},{{"subject":"ben","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let group: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{sub}.db"))).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (ana, ben, cara) = (open("ana"), open("ben"), open("cara"));
    for c in [&ana, &ben, &cara] {
        c.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();
    }
    let mut heard = ben.ephemeral();

    // Ana shares where she is; Ben sees it, stamped with her device and account.
    ana.send(group, "location", Value::from("27.70,85.32"), 0);
    let first = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.unwrap().unwrap();
    assert_eq!(
        (first.space, first.channel.as_str(), first.value.clone()),
        (group, "location", Some(Value::from("27.70,85.32")))
    );
    assert_eq!(ben.presence(group, "location").len(), 1);
    assert!(ana.presence(group, "location").is_empty(), "a device doesn't hear itself");

    // The channel's rate: a burst of 20 gets through at most the bucket (2 × 2 per second).
    for i in 0..20 {
        ana.send(group, "location", Value::from(format!("27.7{i},85.3")), 0);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut burst = 0;
    while heard.try_recv().is_ok() {
        burst += 1;
    }
    assert!((1..=5).contains(&burst), "{burst} of 20 got through");

    // Mistakes fail that message only: an undeclared channel, a payload over the channel's size, a non-member.
    ana.send(group, "typing", Value::from(true), 0);
    ana.send(group, "location", Value::from("x".repeat(200)), 0);
    cara.send(group, "location", Value::from("not invited"), 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    while heard.try_recv().is_ok() {}
    assert_eq!(*ana.status().borrow(), SyncStatus::Live);
    assert_eq!(*cara.status().borrow(), SyncStatus::Live);
    ana.send(group, "location", Value::from("27.80,85.40"), 0);
    let next = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.unwrap().unwrap();
    assert_eq!(next.value, Some(Value::from("27.80,85.40")));
    assert!(ben.presence(group, "location").iter().all(|e| e.account == next.account), "nothing from cara");

    // Ana's app closes: Ben's presence drops her at once, long before the minute-long TTL.
    drop(ana);
    assert!(eventually(|| ben.presence(group, "location").is_empty()).await, "ana left");
}

const SESSIONS: &str = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

fn out(space: SpaceId, channel: &str, value: &str) -> EphemeralOut {
    EphemeralOut { space, channel: channel.into(), value: Value::from(value), ttl_ms: 0, at_ms: 0 }
}

/// A phone in the background posts its location over HTTP (#179): batched, only the newest per channel goes and
/// counts against the rate (per account), stamped with the token's device; members on a socket hear it, in the
/// sender's order. A token not bound to a device, a removed member and a removed device are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: a phone in a pocket, from sign-in to removal
async fn a_device_in_the_background_sends_over_http() {
    let server = common::start_with(SCHEMA, &Options { extra: SESSIONS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let (ana, ben) = (subject("ana"), subject("ben"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"{ana}","role":2}},{{"subject":"{ben}","role":2}}]}}"#
    );
    let (status, created) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{created}");
    let group: SpaceId =
        serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());

    // Ben has the map open.
    let b = Client::open(
        Config::new(schema.clone()).path(server.dir.join("ben.db")).token(token(&ben)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    b.start();
    b.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();
    let mut heard = b.ephemeral();
    let watching = b.watch(group, "location");

    // Ana's phone is in her pocket: never started, it only posts. Its key is registered and it signs in through a
    // session bound to it.
    let a = Client::open(
        Config::new(schema.clone()).path(server.dir.join("ana.db")).token(token(&ana)).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    let device = a.read(|s| Ok(s.device_id())).unwrap();
    let keys = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let cert = keys.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&ana), &cert).await.0, 204);

    // A token that names no device is refused: the server stamps the sender's device.
    let unbound = a.send_ephemeral_http(vec![out(group, "location", "27.70,85.32")]).await.unwrap_err();
    assert_eq!(unbound.kind(), ErrorKind::Forbidden, "{unbound}");

    let exchange = serde_json::json!({ "id_token": token(&ana), "device": device.to_string() }).to_string();
    let (status, _, session) = http_full(&addr, "POST", "/v1/auth/exchange", &[], &exchange).await;
    assert_eq!(status, 200, "{session}");
    let access =
        serde_json::from_str::<serde_json::Value>(&session).unwrap()["access_token"].as_str().unwrap().to_owned();
    a.set_token(access.clone());

    // A batch: two positions on one channel (only the newest goes), an undeclared channel, a space she isn't in.
    let stranger = SpaceId::new_v7(7);
    let results = a
        .send_ephemeral_http(vec![
            out(group, "location", "27.70,85.32"),
            out(group, "location", "27.71,85.33"),
            out(group, "typing", "x"),
            out(stranger, "location", "27.72,85.34"),
        ])
        .await
        .unwrap();
    assert_eq!(results[1].watchers, Some(1), "ben has the map open");
    assert_eq!(a.watchers(group, "location"), Some(1));
    let deliveries: Vec<_> = results.into_iter().map(|p| p.delivery).collect();
    assert_eq!(deliveries[..2], [Delivery::Superseded, Delivery::Sent]);
    assert!(matches!(&deliveries[2], Delivery::Refused { kind: ErrorKind::NotFound, .. }), "{deliveries:?}");
    assert!(
        matches!(&deliveries[3], Delivery::Refused { kind: ErrorKind::NotFound | ErrorKind::Forbidden, .. }),
        "{deliveries:?}"
    );
    let first = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.unwrap().unwrap();
    assert_eq!((first.device, first.value.clone()), (device, Some(Value::from("27.71,85.33"))));
    assert_eq!(b.presence(group, "location").len(), 1);

    // The channel's rate (2 a second, bursts of 4) holds per device across requests.
    let mut sent = 1;
    let mut dropped = 0;
    for i in 0..8 {
        match a.send_ephemeral_http(vec![out(group, "location", &format!("27.8{i},85.3"))]).await.unwrap()[0].delivery {
            Delivery::Sent => sent += 1,
            Delivery::Dropped => dropped += 1,
            ref other => panic!("{other:?}"),
        }
    }
    assert!(sent <= 5 && dropped >= 3, "{sent} sent, {dropped} dropped");

    // A raw request: more than a batch holds is refused whole.
    let many: Vec<_> = (0..=teisync_gateway::MAX_EPHEMERAL_BATCH)
        .map(|_| serde_json::json!({ "space": group.to_string(), "channel": "location", "payload": "" }))
        .collect();
    let body = serde_json::json!({ "messages": many }).to_string();
    assert_eq!(http(&addr, "POST", "/v1/ephemeral", &access, &body).await.0, 413);
    // A newer message that is refused doesn't hide an older good one: that one goes (here, "left": no payload).
    tokio::time::sleep(Duration::from_millis(600)).await;
    let pair = serde_json::json!({ "messages": [
        { "space": group.to_string(), "channel": "location", "payload": "" },
        { "space": group.to_string(), "channel": "location", "payload": "zz" },
    ] });
    let (status, answer) = http(&addr, "POST", "/v1/ephemeral", &access, &pair.to_string()).await;
    assert_eq!(status, 200, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["results"][0]["status"], "sent", "{answer}");
    assert_eq!(
        (&answer["results"][1]["status"], &answer["results"][1]["kind"]),
        (&"refused".into(), &"invalid".into())
    );
    assert!(eventually(|| b.presence(group, "location").is_empty()).await, "ana left");

    // Order is the sender's `seq`, not the batch's or the network's: in a batch the highest goes, and a later
    // request with a lower seq (one that was overtaken) reaches Ben but he drops it.
    tokio::time::sleep(Duration::from_millis(600)).await;
    while heard.try_recv().is_ok() {}
    let base = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 60_000;
    let said = |text: &str| hex(&prost::Message::encode_to_vec(&teisync_proto::pb::ValueMsg::from(Value::from(text))));
    let message = |text: &str, seq: u64| serde_json::json!({ "space": group.to_string(), "channel": "location", "payload": said(text), "seq": seq });
    let batch = serde_json::json!({ "messages": [message("newest", base + 20), message("older", base + 10)] });
    let (status, answer) = http(&addr, "POST", "/v1/ephemeral", &access, &batch.to_string()).await;
    assert_eq!(status, 200, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        (&answer["results"][0]["status"], &answer["results"][1]["status"]),
        (&"sent".into(), &"superseded".into())
    );
    let newest = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let e = heard.recv().await.unwrap();
            if e.value.is_some() {
                return e;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(newest.value, Some(Value::from("newest")));
    tokio::time::sleep(Duration::from_millis(600)).await;
    let late = serde_json::json!({ "messages": [message("late", base + 15)] });
    let (status, answer) = http(&addr, "POST", "/v1/ephemeral", &access, &late.to_string()).await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains("\"sent\""), "the server can't tell it is late: {answer}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(heard.try_recv().is_err(), "ben drops it");
    assert_eq!(b.presence(group, "location")[0].value, Some(Value::from("newest")));

    // Removed from the space, she is refused there at once.
    let removal = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{ana}","role":2,"removed":true}}]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{group}/members"), ADMIN, &removal).await.0, 204);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let after = a.send_ephemeral_http(vec![out(group, "location", "27.90,85.40")]).await.unwrap();
    assert!(matches!(&after[0].delivery, Delivery::Refused { kind: ErrorKind::Forbidden, .. }), "{after:?}");

    // Her phone is removed (lost): its token stops working at once.
    assert_eq!(http(&addr, "DELETE", &format!("/v1/devices/{device}"), &access, "").await.0, 204);
    let gone = a.send_ephemeral_http(vec![out(group, "location", "27.90,85.40")]).await.unwrap_err();
    assert_eq!(gone.kind(), ErrorKind::Unauthorized, "{gone}");

    drop((a, b, watching));
    drop(server);
}

/// The battery saver (#179): a device sending on a channel learns within 5 s how many other devices watch it, when
/// one starts, stops, or goes away; a device that isn't a member counts only once it is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watcher_count_reaches_the_sender_within_five_seconds() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (ana, ben, cara) = (subject("ana"), subject("ben"), subject("cara"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"{ana}","role":2}},{{"subject":"{ben}","role":2}}]}}"#
    );
    let (status, created) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{created}");
    let group: SpaceId =
        serde_json::from_str::<serde_json::Value>(&created).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{sub}.db"))).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b, c) = (open(&ana), open(&ben), open(&cara));
    for x in [&a, &b, &c] {
        x.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();
    }

    // Ana shares where she is: nobody watches yet, and she hears so as soon as she speaks.
    assert_eq!(a.watchers(group, "location"), None);
    a.send(group, "location", Value::from("27.70,85.32"), 0);
    assert!(eventually(|| a.watchers(group, "location") == Some(0)).await);
    // Her own map doesn't count, and nor does Cara, who isn't in the space.
    let mine = a.watch(group, "location");
    let stranger = c.watch(group, "location");

    // Ben opens the map: Ana hears within 5 s (`eventually` waits at most that), without sending again.
    let started = std::time::Instant::now();
    let watching = b.watch(group, "location");
    let twice = b.watch(group, "location");
    assert!(eventually(|| a.watchers(group, "location") == Some(1)).await, "{:?}", a.watchers(group, "location"));
    assert!(started.elapsed() < Duration::from_secs(5));

    // He closes it (both guards): back to nobody.
    drop(watching);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.watchers(group, "location"), Some(1), "one guard still holds");
    drop(twice);
    assert!(eventually(|| a.watchers(group, "location") == Some(0)).await);

    // He opens it again and his app goes away: his watch goes with his connection.
    let again = b.watch(group, "location");
    assert!(eventually(|| a.watchers(group, "location") == Some(1)).await);
    drop(b);
    assert!(eventually(|| a.watchers(group, "location") == Some(0)).await);

    // Cara, who asked to watch before she was a member, is added: her watch counts from then on.
    let add = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{cara}","role":2}}]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{group}/members"), ADMIN, &add).await.0, 204);
    assert!(eventually(|| a.watchers(group, "location") == Some(1)).await, "{:?}", a.watchers(group, "location"));

    drop((a, c, mine, stranger, again));
    drop(server);
}
