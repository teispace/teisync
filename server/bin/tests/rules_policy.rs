//! A private space's rules policy through the real binary (design §7.3, #166 part 3): the admin's device signs it on
//! its own, the server takes it, members' devices take it, and the minimum rules version it carries stops an app on
//! an older schema from sealing there (its write waits, `NeedsUpdate`) until it updates.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::AccountKeys;
use teisync::{Client, Config, PrivateState, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

/// The server's schema and the admin's app: mechanics append service entries, and the kind takes no app older than
/// schema 2.
const V2: &str = r#"
version = 2
[spaces.workshop]
write_roles = ["admin", "mechanic"]
roles = { mechanic = 4 }
min_rules = 2
[collections.service]
id = 1
access = { create = ["mechanic"], update = [], delete = [] }
fields = { work = { tag = 1, type = "text" } }
[collections.note]
id = 2
fields = { body = { tag = 1, type = "text" } }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admins_device_signs_the_policy_and_an_older_app_stops_sealing() {
    let server = common::start(V2).await;
    let addr = server.addr.clone();
    let tenant: TenantId = common::TENANT.parse().unwrap();
    // Bob's app is the release before: schema 1, without the minimum.
    let v1 = V2.replace("version = 2", "version = 1").replace("min_rules = 2\n", "");
    let names = ["alice", "bob", "carol"].map(common::subject);
    let schemas = [V2, v1.as_str(), V2].map(|s| Arc::new(Schema::from_toml(s).unwrap()));
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schemas[i].clone())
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
    let (a, b, c) = (open(0), open(1), open(2));
    for x in [&a, &b, &c] {
        live(x).await;
    }

    let space: SpaceId = a.create_private_space("workshop").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    for (i, role) in [(1, 4), (2, 4)] {
        let mut added = false;
        for _ in 0..100 {
            match a.add_account(space, account(i), role).await {
                Err(e) if e.kind() == teisync::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                r => {
                    r.unwrap();
                    added = true;
                    break;
                }
            }
        }
        assert!(added, "the account never registered its card");
    }
    eventually("carol holds the key", || c.has_key(space).unwrap()).await;

    // Alice's device signs the policy on its own (its kind restricts `service`, and says min_rules = 2); Bob's app,
    // on schema 1, takes it and stops sealing there.
    eventually("bob's app needs an update", || b.private_state(space).unwrap() == PrivateState::NeedsUpdate).await;
    assert_eq!(c.private_state(space).unwrap(), PrivateState::Private);
    let (waits, _) = b.write(space, |w| w.create("note", [("body", "from the old app".into())])).unwrap();
    let (goes, _) = c.write(space, |w| w.create("service", [("work", "new chain".into())])).unwrap();
    let get = |x: &Client, coll: &str, id| x.read(|s| s.get(space, coll, id)).unwrap().map(|r| r.get("work"));
    eventually("carol's entry reaches alice", || get(&a, "service", goes) == Some(Value::from("new chain"))).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!b.read(|s| s.pending(space, 10)).unwrap().is_empty(), "bob's write waits on his device");
    assert!(a.read(|s| s.get(space, "note", waits)).unwrap().is_none(), "never sealed, never sent");

    drop((a, b, c));
}
