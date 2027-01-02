//! Parent spaces for private spaces (design §7.3, #165), through a real server: joining a family opens its bikes,
//! someone who leaves it loses them, and a sold bike gets a key the family doesn't have. A workshop that is only in
//! one bike follows along.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_ADMIN, ROLE_READER, ROLE_WRITER};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, TenantId, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

fn body(c: &Client, space: SpaceId, note: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

fn write(c: &Client, space: SpaceId, text: &str) -> RecordId {
    c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
}

/// Retries while the account's card isn't on the server yet (it registers when its client starts).
async fn add(a: &Client, space: SpaceId, who: teisync::AccountId, role: u16) {
    for _ in 0..100 {
        match a.add_account(space, who, role).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r.unwrap(),
        }
    }
    panic!("the account never registered its card");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: attach, join, leave, sell
async fn a_familys_private_bikes_follow_it() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob", "carol", "shop"].map(common::subject);
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}.db", names[i])))
                .token(common::token(&names[i]))
                .account(Arc::new(AccountKeys::generate().unwrap()))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let (alice, bob, carol, shop) = (open(0), open(1), open(2), open(3));
    for c in [&alice, &bob, &carol, &shop] {
        tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Alice's family and two bikes, with something in each before they meet.
    let family = alice.create_private_space("family").await.unwrap();
    let bikes = [alice.create_private_space("bike").await.unwrap(), alice.create_private_space("bike").await.unwrap()];
    let old = bikes.map(|b| write(&alice, b, "bought used"));
    for b in bikes {
        eventually("alice holds the bike's key", || alice.has_key(b).unwrap()).await;
        alice.attach_space(b, family).await.unwrap();
    }
    assert!(alice.attach_space(family, bikes[0]).await.is_err(), "one level");
    assert!(alice.attach_space(bikes[0], family).await.is_err(), "has one already");

    // The shop is in one bike only. Bob joins the family: one change there, and both bikes open for him.
    add(&alice, bikes[0], account(3), ROLE_WRITER).await;
    add(&alice, family, account(1), ROLE_WRITER).await;
    add(&alice, family, account(2), ROLE_READER).await;
    for (b, note) in bikes.into_iter().zip(old) {
        eventually("bob reads the bike", || body(&bob, b, note) == Some(Value::from("bought used"))).await;
        eventually("carol too", || body(&carol, b, note) == Some(Value::from("bought used"))).await;
    }
    let parent = |c: &Client, b| c.spaces().unwrap().into_iter().find(|g| g.space == b).map(|g| (g.role, g.parent));
    eventually("bob's list names the family", || {
        parent(&bob, bikes[0]) == Some((u32::from(ROLE_WRITER), Some(family)))
    })
    .await;
    assert_eq!(bob.members(bikes[1]).unwrap().len(), 3);
    let oil = write(&bob, bikes[0], "changed the oil");
    eventually("alice reads bob", || body(&alice, bikes[0], oil) == Some(Value::from("changed the oil"))).await;
    eventually("the shop too", || body(&shop, bikes[0], oil) == Some(Value::from("changed the oil"))).await;
    assert!(shop.spaces().unwrap().iter().all(|g| g.space == bikes[0]), "and nothing else of the family");
    assert!(bob.attach_space(bikes[0], family).await.is_err() && bob.detach_space(bikes[0]).await.is_err());
    assert!(bob.leave(bikes[0]).await.is_err(), "he is in it through the family");
    let started = std::time::Instant::now();
    let refused = alice.delete_private_space(family).await.unwrap_err();
    assert!(refused.to_string().contains("has children"), "the family still has bikes: {refused}");
    assert!(started.elapsed() < Duration::from_secs(5), "and she hears so at once");

    // Carol is taken out of the family: the bikes follow to keys she never gets, on their own.
    alice.remove_account(family, account(2)).await.unwrap();
    eventually("carol is out of the bikes", || carol.spaces().unwrap().is_empty()).await;
    let secret = write(&alice, bikes[0], "where the key hides");
    let from_shop = write(&shop, bikes[0], "brakes next time");
    eventually("bob reads on", || body(&bob, bikes[0], secret).is_some() && body(&bob, bikes[0], from_shop).is_some())
        .await;
    eventually("the shop reads on", || body(&shop, bikes[0], secret).is_some()).await;
    assert_eq!(body(&carol, bikes[0], secret), None);

    // Alice sells the second bike: the family is out, and she can hand it to anyone.
    alice.detach_space(bikes[1]).await.unwrap();
    eventually("bob is out of the sold bike", || parent(&bob, bikes[1]).is_none()).await;
    eventually("alice is in it alone", || parent(&alice, bikes[1]) == Some((u32::from(ROLE_ADMIN), None))).await;
    let sold = write(&alice, bikes[1], "new owner's notes");
    eventually("it is stored", || alice.read(|s| s.pending(bikes[1], 10)).unwrap().is_empty()).await;
    add(&alice, bikes[1], account(3), ROLE_WRITER).await;
    eventually("its new member reads it", || body(&shop, bikes[1], sold).is_some()).await;
    assert_eq!(body(&bob, bikes[1], sold), None);
    let kept = write(&bob, bikes[0], "ours still");
    eventually("the other bike stays in the family", || body(&alice, bikes[0], kept).is_some()).await;

    drop((alice, bob, carol, shop));
    drop(server);
}
