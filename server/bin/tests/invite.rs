//! Invite codes through the real binary (issue #127): an admin makes a code, the invitee redeems it while the
//! admin's device is offline, the admin's device invites them when it comes back without anyone naming an account,
//! the invitee accepts; a code works once, and a revoked one not at all.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, SyncStatus, Value, WsTransport};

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

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_invites_whoever_redeems_it_first() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let names = ["alice", "bob", "carol"].map(common::subject);
    let keys: Vec<Arc<AccountKeys>> = names.iter().map(|_| Arc::new(AccountKeys::generate().unwrap())).collect();
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}.db", names[i])))
                .token(common::token(&names[i]))
                .account(keys[i].clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b, c) = (open(0), open(1), open(2));
    for x in [&a, &b, &c] {
        live(x).await;
    }
    let space = a.create_private_space("group").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    let (old, _) = a.write(space, |w| w.create("note", [("body", "before".into())])).unwrap();

    // Alice makes a code (no history) and passes it on; only an admin can, and she sees it listed.
    let made = a.create_invite(space, ROLE_WRITER, false, Duration::from_secs(3600)).await.unwrap();
    assert_eq!(made.code.len(), 19);
    assert!(b.create_invite(space, ROLE_WRITER, false, Duration::from_secs(3600)).await.is_err());
    let open_ones = a.invites(space).await.unwrap();
    assert_eq!((open_ones.len(), open_ones[0].id, open_ones[0].claimed), (1, made.id, false));

    // Alice's device is offline when Bob redeems it; Carol is too late; a wrong code finds nothing.
    a.stop();
    let typed = made.code.to_lowercase().replace('-', " ");
    let got = b.redeem_invite(&typed).await.unwrap();
    assert_eq!((got.space, got.role, got.history), (space, ROLE_WRITER, false));
    assert_eq!(c.redeem_invite(&made.code).await.unwrap_err().kind(), ErrorKind::Conflict, "used once");
    assert_eq!(c.redeem_invite("0000-0000-0000-0000").await.unwrap_err().kind(), ErrorKind::NotFound);
    assert!(b.redeem_invite(&made.code).await.is_ok(), "repeating a claim is safe");

    // Alice's device comes back, finds the claim and invites Bob; Bob accepts and reads what comes next.
    a.start();
    live(&a).await;
    eventually("bob is invited", || b.invitations().unwrap().iter().any(|i| i.space == space)).await;
    // The invitation starts a new epoch: until that has synced too, accepting is a conflict to retry.
    let mut accepted = false;
    for _ in 0..250 {
        match b.accept(space).await {
            Err(e) if e.kind() == ErrorKind::Conflict => tokio::time::sleep(Duration::from_millis(20)).await,
            r => {
                r.unwrap();
                accepted = true;
                break;
            }
        }
    }
    assert!(accepted, "bob accepts");
    eventually("bob holds the key", || b.has_key(space).unwrap()).await;
    let (new, _) = a.write(space, |w| w.create("note", [("body", "after".into())])).unwrap();
    eventually("bob reads the new note", || body(&b, space, new) == Some(Value::from("after"))).await;
    assert_eq!(body(&b, space, old), None, "no history: nothing from before");
    assert!(a.invites(space).await.unwrap()[0].claimed);

    // A revoked code stops working.
    let second = a.create_invite(space, ROLE_WRITER, true, Duration::from_secs(3600)).await.unwrap();
    a.revoke_invite(space, second.id).await.unwrap();
    assert_eq!(c.redeem_invite(&second.code).await.unwrap_err().kind(), ErrorKind::NotFound);
    assert!(a.revoke_invite(space, second.id).await.is_err(), "gone already");

    drop((a, b, c));
}
