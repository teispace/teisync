//! Who wrote a record, through the real binary (design §14.1, G1, #156): in a readable space each device names the
//! accounts behind a record's create and newest write once the server has listed their devices, and the read API
//! names them too; in a private space devices name members by the identity whose certificate they verified.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Author, Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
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

fn authors(c: &Client, space: SpaceId, note: RecordId) -> Option<(Option<Author>, Option<Author>)> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| (r.created_by, r.updated_by))
}

fn body(c: &Client, space: SpaceId, note: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_and_the_read_api_name_who_wrote_a_record() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob"].map(common::subject);
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let keys: Vec<Arc<AccountKeys>> = names.iter().map(|_| Arc::new(AccountKeys::generate().unwrap())).collect();
    // Alice has a phone and a laptop; Bob has one device.
    let open = |i: usize, db: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}-{db}.db", names[i])))
                .token(common::token(&names[i]))
                .account(keys[i].clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };

    // A readable space for both.
    let members: Vec<_> = names.iter().map(|s| serde_json::json!({ "subject": s, "role": ROLE_WRITER })).collect();
    let body_json =
        serde_json::json!({ "tenant": common::TENANT, "kind": "notes", "mode": "readable", "members": members });
    let (status, out) = common::http(&addr, "POST", "/v1/admin/spaces", common::ADMIN, &body_json.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let (phone, laptop, bob) = (open(0, "phone"), open(0, "laptop"), open(1, "phone"));
    for c in [&phone, &laptop, &bob] {
        live(c).await;
    }
    let (a, b) = (Some(Author::Account(account(0))), Some(Author::Account(account(1))));

    // Alice's phone creates a note: every device names her as its author once the server listed her phone.
    let (note, _) = phone.write(space, |w| w.create("note", [("body", "hi".into())])).unwrap();
    assert_eq!(authors(&phone, space, note), Some((a, a)), "a device names its own writes at once");
    eventually("bob names alice", || authors(&bob, space, note) == Some((a, a))).await;
    eventually("alice's laptop names her too", || authors(&laptop, space, note) == Some((a, a))).await;

    // Bob edits it: he is the last writer everywhere, and Alice stays its author.
    bob.write(space, |w| w.set("note", note, "body", "bob's")).unwrap();
    eventually("alice's laptop names bob as the last writer", || authors(&laptop, space, note) == Some((a, b))).await;
    eventually("and her phone", || authors(&phone, space, note) == Some((a, b))).await;
    assert_eq!(body(&phone, space, note), Some(Value::from("bob's")));

    // The read API names both as account ids, and members list which account each device writes for.
    let read =
        common::http(&addr, "GET", &format!("/v1/spaces/{space}/records/note"), &common::token(&names[0]), "").await;
    assert_eq!(read.0, 200, "{}", read.1);
    let page: serde_json::Value = serde_json::from_str(&read.1).unwrap();
    assert_eq!(page["records"][0]["created_by"], account(0).to_string().as_str());
    assert_eq!(page["records"][0]["updated_by"], account(1).to_string().as_str());
    let listed =
        common::http(&addr, "GET", &format!("/v1/spaces/{space}/authors"), &common::token(&names[1]), "").await;
    assert_eq!(listed.0, 200, "{}", listed.1);
    let listed: serde_json::Value = serde_json::from_str(&listed.1).unwrap();
    let mut got: Vec<(String, String)> = listed["authors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["device"].as_str().unwrap().to_owned(), r["account"].as_str().unwrap().to_owned()))
        .collect();
    got.sort();
    let mut want = vec![
        (phone.read(|s| Ok(s.device_id())).unwrap().to_string(), account(0).to_string()),
        (bob.read(|s| Ok(s.device_id())).unwrap().to_string(), account(1).to_string()),
    ];
    want.sort();
    assert_eq!(got, want, "the laptop wrote nothing here");
    assert!(listed["next"].is_null());
    let stranger = common::token(&common::subject("stranger"));
    assert_eq!(common::http(&addr, "GET", &format!("/v1/spaces/{space}/authors"), &stranger, "").await.0, 403);
    assert_eq!(
        common::http(&addr, "GET", &format!("/v1/spaces/{space}/authors?after=x"), &common::token(&names[0]), "")
            .await
            .0,
        400
    );

    // A private space: members are named by the identity whose device certificate the reader verified.
    let private = phone.create_private_space("notes").await.unwrap();
    eventually("alice holds the key", || phone.has_key(private).unwrap()).await;
    for _ in 0..100 {
        match phone.add_account(private, account(1), ROLE_WRITER).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => {
                r.unwrap();
                break;
            }
        }
    }
    eventually("bob holds the key", || bob.has_key(private).unwrap()).await;
    let (sealed, _) = phone.write(private, |w| w.create("note", [("body", "sealed".into())])).unwrap();
    eventually("bob reads it", || body(&bob, private, sealed).is_some()).await;
    bob.write(private, |w| w.set("note", sealed, "body", "bob's secret")).unwrap();
    let (ia, ib) =
        (Some(Author::Identity(keys[0].identity_public().0)), Some(Author::Identity(keys[1].identity_public().0)));
    eventually("bob names alice and himself by identity", || authors(&bob, private, sealed) == Some((ia, ib))).await;
    eventually("alice's phone names both", || authors(&phone, private, sealed) == Some((ia, ib))).await;
}
