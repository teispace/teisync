//! Opening a space the server made private, through the real binary (#139): with `[personal_space] mode =
//! "private"`, a new install writes into its personal space before it ever connects, the writes wait sealed, the
//! engine starts the key log at the first handshake, and a second device of the account takes that log and reads
//! the note. A space's mode stays fixed: a readable space is never made private.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_ADMIN};
use teisync::{Client, Config, ErrorKind, PrivateState, Schema, SpaceId, Value, WsTransport};
use teisync_foundation::TenantId;

const NOTE: &str = "0193a1b2-0000-7000-8000-0000000000b1";
const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn eventually(what: &str, f: impl FnMut() -> bool) {
    eventually_or(what, f, String::new).await;
}

/// [`eventually`], whose failure says `state` too.
async fn eventually_or(what: &str, mut f: impl FnMut() -> bool, state: impl Fn() -> String) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}\n{}", state());
}

/// Where a device is in `space`: positions, counts and reasons, no keys and no contents.
fn state(name: &str, c: &Client, space: SpaceId) -> String {
    let info = c.sync_info();
    c.read(|s| {
        let refused: Vec<(String, String)> = s.couldnt_sync()?.into_iter().map(|(_, code, why)| (code, why)).collect();
        let held: Vec<_> = s.quarantined()?.into_iter().map(|q| (q.space == space, q.seq, q.reason)).collect();
        let (applied, keys, holds) = (s.applied_seq(space)?, s.key_cursor(space)?, s.key_holds()?);
        let pending = s.pending(space, 10)?.len();
        Ok(format!(
            "{name}: {info:?}; applied {applied:?}, key cursor {keys:?}, key holds {holds:?}, pending {pending}, \
             couldn't sync {refused:?}, quarantined (here, seq, why) {held:?}\n",
        ))
    })
    .unwrap_or_else(|e| format!("{name}: {e}\n"))
}

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

/// A space made by the app's backend, with `members` (JSON).
async fn backend_space(addr: &str, mode: &str, members: &str) -> SpaceId {
    let body = format!(r#"{{"tenant":"{}","kind":"notes","mode":"{mode}","members":[{members}]}}"#, common::TENANT);
    let (status, out) = common::http(addr, "POST", "/v1/admin/spaces", common::ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: open offline, restart, connect, a second device, the failures
async fn a_private_personal_space_takes_sealed_writes_before_the_first_connection() {
    let opts = common::Options { extra: "[personal_space]\nmode = \"private\"", ..common::Options::default() };
    let server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let (alice, bob) = (common::subject("alice"), common::subject("bob"));
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let mine = SpaceId::personal(tenant, teisync_auth::account_id(tenant, "https://auth.test", &alice));
    // The backend's spaces for Alice: two readable ones she administers (one with a note in it), and a private one
    // where she only writes.
    let readable = backend_space(&addr, "readable", &format!(r#"{{"subject":"{alice}","role":1}}"#)).await;
    let held = backend_space(&addr, "readable", &format!(r#"{{"subject":"{alice}","role":1}}"#)).await;
    let change = format!(
        r#"{{"tenant":"{}","ops":[{{"op":"create","collection":"note","id":"{NOTE}","fields":{{"body":"from the backend"}}}}]}}"#,
        common::TENANT
    );
    let (status, out) =
        common::http(&addr, "POST", &format!("/v1/admin/spaces/{readable}/changes"), common::ADMIN, &change).await;
    assert_eq!(status, 201, "{out}");
    let nowhere = SpaceId::from_bytes(*uuid::Uuid::new_v4().as_bytes());
    let shared =
        backend_space(&addr, "private", &format!(r#"{{"subject":"{bob}","role":1}},{{"subject":"{alice}","role":2}}"#))
            .await;
    let open = |name: &str| {
        Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(common::token(&alice))
                .account(keys.clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };

    // A new install, never connected: it opens its personal space private and writes into it.
    let a = open("alice-1");
    assert_eq!(a.private_state(mine).unwrap(), PrivateState::NotOpened);
    for space in [mine, mine, readable, held, shared, nowhere] {
        a.open_private_space(space).unwrap();
        assert_eq!(a.private_state(space).unwrap(), PrivateState::Waiting);
    }
    let text = "written before the first connection";
    let (note, _) = a.write(mine, |w| w.create("note", [("body", text.into())])).unwrap();
    assert_eq!(a.read(|s| s.pending(mine, 10)).unwrap().len(), 1);
    a.write(held, |w| w.create("note", [("body", "meant to be private".into())])).unwrap();

    // A restart before the first connection: still private, still waiting, the write still pending.
    drop(a);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let a = open("alice-1");
    assert_eq!(a.private_state(mine).unwrap(), PrivateState::Waiting);
    assert_eq!(a.read(|s| s.pending(mine, 10)).unwrap().len(), 1);

    // The first handshake creates the space; the engine starts its log, and the write goes up sealed.
    a.start();
    eventually("alice's device starts the key log", || a.private_state(mine).unwrap() == PrivateState::Private).await;
    eventually("the note is stored", || a.read(|s| s.pending(mine, 10)).unwrap().is_empty()).await;
    assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap().len(), 0, "accepted sealed, not refused as plain");
    let members = a.members(mine).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!((members[0].0, members[0].1.role), (keys.identity_public(), ROLE_ADMIN));

    // The failures. A readable space stays readable: plain again here, so the backend's note reads; and a write made
    // while it was private here never goes up plain. Only an admin starts a log, and an unknown space is no one's.
    for space in [readable, held] {
        assert_eq!(a.private_state(space).unwrap(), PrivateState::NotPrivateOnServer);
    }
    let backend = NOTE.parse().unwrap();
    eventually("the readable space syncs plain", || {
        body(&a, readable, backend) == Some(Value::from("from the backend"))
    })
    .await;
    assert_eq!(a.read(|s| s.pending(held, 10)).unwrap().len(), 1, "it stays on the device");
    assert_eq!(a.private_state(shared).unwrap(), PrivateState::NotAdmin);
    assert_eq!(a.private_state(nowhere).unwrap(), PrivateState::NotMember);
    let refused = a.open_private_space(readable).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Invalid, "{refused}");

    // A second device of the account opens the space too: it takes the log the first one started and reads the note.
    let a2 = open("alice-2");
    a2.open_private_space(mine).unwrap();
    a2.start();
    eventually("the second device holds the key", || a2.private_state(mine).unwrap() == PrivateState::Private).await;
    eventually("the second device reads the note", || body(&a2, mine, note) == Some(Value::from(text))).await;
    assert_eq!(a2.members(mine).unwrap().len(), 1, "one log: the second device's start was a conflict");
    let (back, _) = a2.write(mine, |w| w.create("note", [("body", "and from the second device".into())])).unwrap();
    eventually_or(
        "the first device reads it",
        || body(&a, mine, back) == Some(Value::from("and from the second device")),
        || state("the first", &a, mine) + &state("the second", &a2, mine),
    )
    .await;

    // The server holds ciphertext only (on SQLite, where the test can read its file).
    assert_eq!(a.read(|s| s.pending(held, 10)).unwrap().len(), 1, "still on the device");
    if std::env::var_os("TEISYNC_DATABASE_URL").is_none() {
        let mut db = Vec::new();
        for suffix in ["", "-wal"] {
            db.extend(std::fs::read(server.dir.join(format!("data.db{suffix}"))).unwrap_or_default());
        }
        assert_ne!(db.len(), 0, "the server's database file");
        for plain in [text, "meant to be private"] {
            assert!(!db.windows(plain.len()).any(|w| w == plain.as_bytes()), "the server never sees {plain:?}");
        }
    }
}
