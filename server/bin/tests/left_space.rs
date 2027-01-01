//! A space the account lost access to (#304): the device drops what it held of it, reports what it wrote there and
//! couldn't sync, and reads the space from the start when the account is back. A space that is only read-only keeps
//! its data.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, Store, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn bodies(c: &Client, space: SpaceId) -> Vec<String> {
    let mut out: Vec<String> = c
        .read(|s| s.list(space, "note", false))
        .unwrap()
        .into_iter()
        .filter_map(|r| match r.get("body") {
            Value::Text(t) => Some(t),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_loses_the_space_on_the_device_and_reads_it_from_the_start_when_back() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (owner, member) = (common::subject("left"), common::subject("left"));
    let create = |kind: &str| {
        let body = format!(
            r#"{{"tenant":"{TENANT}","kind":"{kind}","mode":"readable",
                "members":[{{"subject":"{owner}","role":1}},{{"subject":"{member}","role":2}}]}}"#
        );
        let addr = addr.clone();
        async move {
            let (code, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
            assert_eq!(code, 201, "{out}");
            serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
        }
    };
    let (family, club) = (create("family").await, create("club").await);

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&owner), open(&member));
    live(&a).await;
    live(&b).await;
    for (space, body) in [(family, "groceries"), (family, "bills"), (club, "ride")] {
        a.write(space, |w| w.create("note", [("body", body.into())])).unwrap();
    }
    assert!(eventually(|| bodies(&b, family).len() == 2 && bodies(&b, club).len() == 1).await, "the member reads both");

    // The club becomes read-only. The member writes in the family offline, and is removed from it meanwhile.
    let status = format!(r#"{{"tenant":"{TENANT}","status":"read_only"}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{club}/status"), ADMIN, &status).await.0, 204);
    let read_only =
        || b.spaces().unwrap().iter().any(|g| g.space == club && g.status == teisync::SpaceStatus::ReadOnly);
    assert!(eventually(read_only).await);
    b.stop();
    let (_, mine) = b.write(family, |w| w.create("note", [("body", "offline".into())])).unwrap();
    let members = format!("/v1/admin/spaces/{family}/members");
    let set = |state: &str| {
        format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{member}","role":2,"state":"{state}"}}]}}"#)
    };
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set("removed")).await.0, 204);

    let mut changes = b.changes();
    b.start();
    assert!(eventually(|| bodies(&b, family).is_empty()).await, "the family's records leave the device");
    let left = b.left_spaces().unwrap();
    assert_eq!(
        left.iter().map(|l| (l.space, l.kind.as_str(), l.couldnt_sync)).collect::<Vec<_>>(),
        [(family, "family", 1)]
    );
    let refused = b.read(Store::couldnt_sync).unwrap();
    assert_eq!(
        refused.iter().map(|(cs, code, _)| (Some(cs.change_id), code.as_str())).collect::<Vec<_>>(),
        [(mine, "forbidden")]
    );
    let mut told = false;
    while let Ok(tags) = changes.try_recv() {
        told |= tags.left.contains(&family);
    }
    assert!(told, "the app hears of it as it happens");
    assert_eq!(bodies(&b, club), ["ride"], "a read-only space keeps its data");
    // The empty change that kept the offline write's turn is refused for good, which takes the turn.
    assert!(eventually(|| b.read(|s| s.pending(family, 10)).unwrap().is_empty()).await);

    // Back in the family, on the open connection: it reads the space from the start and gets everything again,
    // and its next write goes up with no gap in its device sequence.
    a.write(family, |w| w.create("note", [("body", "while away".into())])).unwrap();
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set("active")).await.0, 204);
    assert!(
        eventually(|| bodies(&b, family) == ["bills", "groceries", "while away"]).await,
        "{:?}",
        bodies(&b, family)
    );
    assert!(eventually(|| b.left_spaces().unwrap().is_empty()).await, "back in it: off the list");
    let (note, _) = b.write(family, |w| w.create("note", [("body", "back".into())])).unwrap();
    let got = || a.read(|s| s.get(family, "note", note)).unwrap().is_some_and(|r| r.get("body") == Value::from("back"));
    assert!(eventually(got).await, "the member's write after coming back reaches the owner");

    // Removed again, while connected: the space leaves at once.
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set("removed")).await.0, 204);
    assert!(eventually(|| bodies(&b, family).is_empty()).await, "removed on an open connection");
    assert_eq!(b.left_spaces().unwrap().len(), 1);
    b.dismiss_left_spaces(&[family]).unwrap();
    assert_eq!(b.left_spaces().unwrap(), vec![]);
    assert_eq!(bodies(&b, club), ["ride"]);
    drop((a, b));
    drop(server);
}

/// Bob is removed from a private space and added again a moment later, his device connected all along. What he writes
/// meanwhile goes up once he is back; and however often that happens while he writes, each note ends with Alice or in
/// "Couldn't sync".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_note_is_lost_while_a_member_is_removed_and_added_again() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let subs = [common::subject("alice"), common::subject("bob")];
    let bob = teisync_auth::account_id(TENANT.parse::<TenantId>().unwrap(), "https://auth.test", &subs[1]);
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .token(token(sub))
                .account(Arc::new(AccountKeys::generate().unwrap()))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&subs[0]), open(&subs[1]));
    live(&a).await;
    live(&b).await;
    let space = a.create_private_space("notes").await.unwrap();
    assert!(eventually(|| a.has_key(space).unwrap()).await);
    let add = async || {
        for _ in 0..200 {
            match a.add_account(space, bob, ROLE_WRITER).await {
                Err(e) if e.kind() == ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
                r => return r.unwrap(),
            }
        }
        panic!("no card for bob");
    };
    let write = |c: &Client, text: &str| {
        c.write(space, |w| w.create("note", [("body", text.into())])).unwrap();
    };
    add().await;
    write(&a, "first");
    assert!(eventually(|| bodies(&b, space) == ["first"]).await, "bob reads the space");

    a.remove_account(space, bob).await.unwrap();
    assert!(eventually(|| b.spaces().unwrap().is_empty()).await, "bob is out");
    write(&b, "while out 1");
    write(&b, "while out 2");
    add().await;
    assert!(eventually(|| bodies(&a, space).len() == 3).await, "both go up");
    assert_eq!(b.read(Store::couldnt_sync).unwrap(), vec![]);

    let stop = Arc::new(AtomicBool::new(false));
    let writer = tokio::spawn({
        let (b, stop) = (b.clone(), stop.clone());
        async move {
            let mut n = 0;
            while !stop.load(Ordering::SeqCst) {
                b.write(space, |w| w.create("note", [("body", format!("note {n}").into())])).unwrap();
                n += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            n
        }
    });
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        a.remove_account(space, bob).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        add().await;
    }
    stop.store(true, Ordering::SeqCst);
    let written: usize = writer.await.unwrap();
    assert!(eventually(|| b.read(|s| s.pending_within(space, 1, usize::MAX)).unwrap().is_empty()).await, "all went up");
    let listed = b.read(Store::couldnt_sync).unwrap().len();
    assert!(
        eventually(|| bodies(&a, space).len() + listed == 3 + written).await,
        "{written} written, {} with alice, {listed} listed",
        bodies(&a, space).len() - 3
    );
    assert!(eventually(|| bodies(&a, space) == bodies(&b, space)).await, "both devices show the same");
}
