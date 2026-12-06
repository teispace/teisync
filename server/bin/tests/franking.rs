//! Message franking through the real binary (issue #133): a sender's device puts the commitment of a message in its
//! sealed header, the server tags it for the space kinds configured, the recipient receives the tag with the
//! message, and the operator's backend (holding the same secret) verifies a report: the right sender, and nobody
//! else's account or a forged tag. The event feed carries the same tag.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_crypto::franking::{commitment, tag, verify_report, verify_tag};
use teisync_foundation::{AccountId, TenantId};

const SCHEMA: &str = r#"
version = 1
[collections.message]
id = 1
[collections.message.fields]
body       = { tag = 1, type = "text" }
opening    = { tag = 2, type = "bytes" }
commitment = { tag = 3, type = "bytes", franking = true }
"#;
/// What the operator puts in `TEISYNC_FRANKING_SECRET`, on teisync and on its backend.
const FRANKING_SECRET: &str = "a franking secret of at least 32 bytes, shared";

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

/// Retries while the account's card isn't on the server yet (it registers when its client starts).
async fn add(a: &Client, space: SpaceId, who: AccountId) {
    for _ in 0..100 {
        match a.add_account(space, who, ROLE_WRITER).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r.unwrap(),
        }
    }
    panic!("the account never registered its card");
}

fn bytes(c: &Client, space: SpaceId, rec: RecordId, field: &str) -> Option<Vec<u8>> {
    match c.read(|s| s.get(space, "message", rec)).unwrap()?.get(field) {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

/// Sends `text` franked: a fresh opening key inside the record, the commitment in the franking field.
fn send(c: &Client, space: SpaceId, text: &str) -> RecordId {
    let key = teisync::franking::opening_key().unwrap();
    let fields = [
        ("body", Value::from(text)),
        ("opening", Value::Bytes(key.to_vec())),
        ("commitment", Value::Bytes(commitment(&key, text.as_bytes()).to_vec())),
    ];
    c.write(space, |w| w.create("message", fields)).unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: send, receive, report, forge
async fn a_reported_message_proves_its_sender() {
    let extra = "[franking]\nspace_kinds = [\"chat\"]\n";
    let env = [("TEISYNC_FRANKING_SECRET", FRANKING_SECRET)];
    let server = common::start_with(SCHEMA, &common::Options { extra, env: &env, ..Default::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["ana", "ben"].map(common::subject);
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
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let feed = format!("franking-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let spec = serde_json::json!({ "kind": "pull", "tenant": common::TENANT, "kinds": ["change.accepted"] });
    let path = format!("/v1/admin/events/feeds/{feed}");
    assert_eq!(common::http(&addr, "PUT", &path, common::ADMIN, &spec.to_string()).await.0, 201);

    let (a, b) = (open(0), open(1));
    live(&a).await;
    live(&b).await;
    let chat = a.create_private_space("chat").await.unwrap();
    let notes = a.create_private_space("notes").await.unwrap();
    eventually("ana holds the keys", || a.has_key(chat).unwrap() && a.has_key(notes).unwrap()).await;
    for space in [chat, notes] {
        add(&a, space, account(1)).await;
    }
    eventually("ben holds the keys", || b.has_key(chat).unwrap() && b.has_key(notes).unwrap()).await;

    // Ana sends a message in the chat; Ben receives it with the server's tag.
    let text = "meet me at the pass at six";
    let msg = send(&a, chat, text);
    eventually("ben has the message", || bytes(&b, chat, msg, "opening").is_some()).await;
    eventually("ben has its tag", || b.franking(chat, msg).unwrap().is_some()).await;
    let f = b.franking(chat, msg).unwrap().unwrap();
    let opening: [u8; 32] = bytes(&b, chat, msg, "opening").unwrap().try_into().unwrap();
    assert_eq!(f.commitment.to_vec(), bytes(&b, chat, msg, "commitment").unwrap());
    let secret = FRANKING_SECRET.as_bytes();
    assert_eq!(f.tag, tag(secret, &f.commitment, chat, account(0), msg), "the formula the backend recomputes");

    // Ben reports it: the backend's check holds for Ana, and for nothing else.
    assert!(verify_report(secret, text.as_bytes(), &opening, &f.commitment, chat, account(0), msg, &f.tag));
    assert!(!verify_report(
        secret,
        b"meet me at the pass at nine",
        &opening,
        &f.commitment,
        chat,
        account(0),
        msg,
        &f.tag
    ));
    assert!(!verify_tag(secret, &f.commitment, chat, account(1), msg, &f.tag), "the wrong sender is refused");
    let mut forged = f.tag;
    forged[31] ^= 0x80;
    assert!(!verify_tag(secret, &f.commitment, chat, account(0), msg, &forged), "a forged tag is refused");
    let mine = tag(b"ben guesses a secret of thirty-two bytes", &f.commitment, chat, account(1), msg);
    assert!(!verify_tag(secret, &f.commitment, chat, account(1), msg, &mine), "ben can't tag as the server");

    // The event feed carries the same tag; the server never saw the text.
    let (status, page) =
        common::http(&addr, "GET", &format!("/v1/admin/events/{feed}?limit=1000"), common::ADMIN, "").await;
    assert_eq!(status, 200, "{page}");
    let page: serde_json::Value = serde_json::from_str(&page).unwrap();
    let ev = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["record"] == msg.to_string().as_str())
        .unwrap_or_else(|| panic!("a change.accepted for the message: {page}"));
    let hex = |b: &[u8]| {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    };
    assert_eq!(ev["franking"]["tag"], hex(&f.tag).as_str());
    assert_eq!(ev["franking"]["commitment"], hex(&f.commitment).as_str());
    assert_eq!(
        (ev["space"].as_str(), ev["account"].as_str()),
        (Some(chat.to_string().as_str()), Some(account(0).to_string().as_str()))
    );
    assert!(!page.to_string().contains(text));

    // A space kind the server doesn't frank: the message arrives untagged.
    let plain = send(&a, notes, "no tag here");
    eventually("ben has the untagged message", || bytes(&b, notes, plain, "opening").is_some()).await;
    assert_eq!(b.franking(notes, plain).unwrap(), None);

    drop((a, b));
    drop(server);
}
