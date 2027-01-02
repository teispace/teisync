//! An account's second device writes in a private space before it has read the space's key log: before its first
//! connection, or as soon as the server lists the space, at a later connection or on an open one. What it wrote goes up
//! sealed, and the server holds none of it in clear.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{Client, Config, Delivery, EphemeralOut, ErrorKind, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
"#;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn note(c: &Client, space: SpaceId, text: &str) -> teisync::RecordId {
    c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
}

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_device_writes_in_a_private_space_before_it_has_its_key() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (alice, keys) = (common::subject("alice"), Arc::new(AccountKeys::generate().unwrap()));
    let open = |device: &str| {
        Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{device}.db")))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };
    let phone = open("phone");
    phone.start();
    live(&phone).await;
    let create = async || {
        let space = phone.create_private_space("notes").await.unwrap();
        eventually("the phone holds the key", || phone.has_key(space).unwrap()).await;
        space
    };
    let mut written = Vec::new();

    // Before its first connection: the app has the space's id from elsewhere (a link, say).
    let first = create().await;
    let laptop = open("laptop");
    written.push((first, note(&laptop, first, "before the first connection")));
    laptop.start();
    eventually("the laptop has the first space's key", || laptop.has_key(first).unwrap()).await;

    // While it is offline, before the connection that lists the space.
    laptop.stop();
    let offline = create().await;
    written.push((offline, note(&laptop, offline, "before a later connection")));
    laptop.start();
    eventually("the laptop has the next space's key", || laptop.has_key(offline).unwrap()).await;

    // On an open connection, as soon as the list has the space.
    live(&laptop).await;
    let opened = create();
    let watch = async {
        loop {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let held = |s: SpaceId| written.iter().any(|(w, _)| *w == s);
            if let Some(g) = laptop.spaces().unwrap().into_iter().find(|g| g.kind == "notes" && !held(g.space)) {
                return (g.space, note(&laptop, g.space, "as soon as it is listed"));
            }
        }
    };
    let (_, listed) = tokio::join!(opened, tokio::time::timeout(Duration::from_secs(10), watch));
    written.push(listed.unwrap());

    for (space, note) in written {
        eventually("the phone reads the laptop's note", || body(&phone, space, note).is_some()).await;
        assert_eq!(laptop.read(|s| s.pending(space, 10)).unwrap(), []);
    }
    assert_eq!(laptop.read(teisync::Store::couldnt_sync).unwrap(), []);

    // An app without the account's keys can't seal: what it writes there stays on the device, and it sends nothing.
    let tv = Client::open(
        Config::new(schema.clone()).token(common::token(&alice)).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    note(&tv, first, "without the keys");
    tv.start();
    live(&tv).await;
    let text = Value::from("a position by the lake, a little north of the old boat house and the jetty");
    let said = EphemeralOut { space: first, channel: "location".into(), value: text, ttl_ms: 0, at_ms: 0 };
    let refused = tv.send_ephemeral_http(vec![said]).await.unwrap();
    assert!(matches!(&refused[0].delivery, Delivery::Refused { kind: ErrorKind::NotFound, .. }), "{refused:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tv.read(|s| s.pending(first, 10)).unwrap().len(), 1);
    assert_eq!(tv.read(teisync::Store::couldnt_sync).unwrap(), []);
}
