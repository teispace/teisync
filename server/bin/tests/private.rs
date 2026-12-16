//! Two accounts share an end-to-end encrypted space through the real binary: keys travel through the server,
//! which only ever holds ciphertext, a removed member can't read what comes after, and a recovery code brings
//! the account back.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
"#;
const SECRET: &str = "a dev-only secret of at least thirty-two bytes";
const TENANT: &str = "0193a1b2-0000-7000-8000-000000000002";
const ISSUER: &str = "https://auth.test";

fn token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = serde_json::json!({ "iss": ISSUER, "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes()).unwrap()).unwrap()
}

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

/// Every byte of a SQLite database: the main file and its write-ahead log.
fn db_bytes(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for suffix in ["", "-wal"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        out.extend(std::fs::read(p).unwrap_or_default());
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: create, add, read, write back, remove
async fn two_accounts_share_a_private_space() {
    let dir = std::env::temp_dir().join(format!("teisync-private-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr = format!("127.0.0.1:{port}");
    let server_db = dir.join("server.db");
    std::fs::write(dir.join("schema.toml"), SCHEMA).unwrap();
    std::fs::write(
        dir.join("teisync.toml"),
        format!(
            r#"
listen = "{addr}"
schema = "{schema}"
[storage]
url = "sqlite:{db}"
[[tenants]]
id = "{TENANT}"
issuer = "{ISSUER}"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET}"
"#,
            db = server_db.display(),
            schema = dir.join("schema.toml").display()
        ),
    )
    .unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg(dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        // It reads the database file to prove the server holds ciphertext only, so it stays on SQLite.
        .env_remove("TEISYNC_DATABASE_URL")
        .env("RUST_LOG", "warn")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let bob_account = teisync_auth::account_id(tenant, ISSUER, "bob");
    let alice_keys = Arc::new(AccountKeys::generate().unwrap());
    let alice_root = *alice_keys.root().expose();
    let alice_identity = alice_keys.identity_public();
    let client = |sub: &str, keys: Arc<AccountKeys>| {
        Client::open(
            Config::new(schema.clone())
                .path(dir.join(format!("{sub}.db")))
                .token(token(sub))
                .account(keys)
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };
    let a = client("alice", alice_keys);
    let b = client("bob", Arc::new(AccountKeys::generate().unwrap()));
    a.start();
    b.start();
    for c in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }

    // Alice makes a private space; its first key comes back through the server.
    let space = a.create_private_space("notes").await.unwrap();
    eventually("alice holds the space's key", || a.has_key(space).unwrap()).await;
    let (note, _) = a.write(space, |w| w.create("note", [("body", "meet at the pass at six".into())])).unwrap();
    eventually("alice's note is stored", || a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    // Accepted, not refused: the device registered after it connected, and the server took its key then.
    assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap().len(), 0);

    // Bob registers his card when he starts; Alice adds him by account id.
    let mut added = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..100 {
        added = a.add_account(space, bob_account, ROLE_WRITER).await;
        if added.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    added.unwrap();
    assert_eq!(a.members(space).unwrap().len(), 2);
    assert_eq!(
        a.add_account(space, bob_account, ROLE_WRITER).await.unwrap_err().kind(),
        ErrorKind::Invalid,
        "already a member"
    );

    // Bob gets the key through the server and reads Alice's sealed note.
    eventually("bob reads alice's note", || body(&b, space, note) == Some(Value::from("meet at the pass at six")))
        .await;

    // Bob writes back; Alice opens it once Bob's device certificate reached her.
    let (reply, _) = b.write(space, |w| w.create("note", [("body", "bringing the spare tube".into())])).unwrap();
    eventually("alice reads bob's reply", || body(&a, space, reply) == Some(Value::from("bringing the spare tube")))
        .await;

    // Live location is sealed too: the server routes ciphertext that only members open.
    a.send(space, "location", Value::from("27.70,85.32"), 0);
    let seen = |c: &Client| c.presence(space, "location").first().and_then(|e| e.value.clone());
    eventually("bob sees alice's location", || seen(&b) == Some(Value::from("27.70,85.32"))).await;

    // A notice sealed for the space's members (an app relays it through its own backend) opens for Bob only with
    // the same purpose and context, and names Alice.
    let alert = teisync::keys::SealPurpose::new("test/v1/alert");
    let notice = a.seal_for_space(space, &alert, b"r1", b"flat tyre at the pass").unwrap();
    let opened = b.open_sealed(space, &alert, b"r1", &notice).unwrap();
    assert_eq!((opened.plaintext.as_slice(), opened.sender), (&b"flat tyre at the pass"[..], alice_identity));
    assert_eq!(b.open_sealed(space, &alert, b"r2", &notice).unwrap_err().kind(), ErrorKind::Corrupt);

    // The server holds ciphertext only; the devices never store the account root key.
    let server = db_bytes(&server_db);
    assert!(contains(&server, b"notes"), "the scan sees the space it stored");
    for plain in ["meet at the pass at six", "bringing the spare tube"] {
        assert!(!contains(&server, plain.as_bytes()), "the server database holds {plain:?}");
    }
    assert!(contains(&db_bytes(&dir.join("alice.db")), b"meet at the pass at six"), "the device keeps plaintext");
    assert!(!contains(&db_bytes(&dir.join("alice.db")), &alice_root), "the root key isn't stored");

    // Alice removes Bob: a new epoch only she gets. Bob can't read what she writes next.
    a.remove_account(space, bob_account).await.unwrap();
    assert_eq!(a.members(space).unwrap().len(), 1);
    let (after, _) = a.write(space, |w| w.create("note", [("body", "new plan: the north road".into())])).unwrap();
    eventually("alice's new note is stored", || a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&b, space, after), None, "bob can't read the new note");
    assert!(!contains(&db_bytes(&server_db), b"new plan: the north road"));
    let (late, _) = b.write(space, |w| w.create("note", [("body", "can I still write?".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&a, space, late), None, "the server refuses a removed member's writes");
    a.send(space, "location", Value::from("27.71,85.30"), 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(seen(&b), Some(Value::from("27.71,85.30")), "bob can't open the new epoch's location");
    // Sealed once the removal's events are applied on Alice's device (until then nothing is sealed with the old
    // epoch).
    let mut notice = Vec::new();
    eventually("alice seals under the new epoch", || match a.seal_for_space(space, &alert, b"r3", b"regroup") {
        Ok(n) => {
            notice = n;
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => panic!("seal: {e:?}"),
    })
    .await;
    assert_eq!(b.open_sealed(space, &alert, b"r3", &notice).unwrap_err().kind(), ErrorKind::NotFound, "no new key");

    // Alice's keys survive a restart: the same root key opens the stored keyring.
    drop(a);
    let a = client("alice", Arc::new(AccountKeys::from_root(teisync::keys::Secret::from_bytes(alice_root))));
    assert!(a.has_key(space).unwrap());
    assert_eq!(body(&a, space, after), Some(Value::from("new plan: the north road")));

    // Alice saves a recovery code; a new device gets her account back with it, and only with it.
    let code = teisync::keys::RecoveryCode::generate().unwrap();
    a.save_recovery(&code).await.unwrap();
    let url = format!("http://{addr}");
    let back = teisync::recover(&url, &token("alice"), &teisync::keys::RecoveryCode::parse(&code.display()).unwrap())
        .await
        .unwrap();
    assert_eq!(*back.root().expose(), alice_root, "the same account");
    let wrong = teisync::recover(&url, &token("alice"), &teisync::keys::RecoveryCode::generate().unwrap()).await;
    assert!(matches!(wrong, Err(teisync::Error::Keys(_))), "a wrong code opens nothing: {wrong:?}");
    let unsaved = teisync::recover(&url, &token("bob"), &code).await;
    assert!(matches!(unsaved, Err(teisync::Error::Server { status: 404, .. })), "bob saved none: {unsaved:?}");
    assert!(!contains(&db_bytes(&server_db), &alice_root), "the server holds the root key sealed only");

    // Alice adds a passkey wrap; a new device signing in with that passkey gets her account back, and only with
    // the same PRF output and credential. Removing the passkey removes the wrap.
    let (cred, prf) = (b"alice-passkey-1".as_slice(), [42u8; 32]);
    a.save_passkey_wrap(cred, &prf).await.unwrap();
    a.save_passkey_wrap(b"alice-passkey-2", &[43u8; 32]).await.unwrap();
    let mut listed = a.passkey_wraps().await.unwrap();
    listed.sort_unstable();
    let mut expected = vec![teisync::keys::passkey_ref(cred), teisync::keys::passkey_ref(b"alice-passkey-2")];
    expected.sort_unstable();
    assert_eq!(listed, expected);
    let back = teisync::recover_with_passkey(&url, &token("alice"), cred, &prf).await.unwrap();
    assert_eq!(*back.root().expose(), alice_root, "the same account, by passkey");
    let other_prf = teisync::recover_with_passkey(&url, &token("alice"), cred, &[0u8; 32]).await;
    assert!(matches!(other_prf, Err(teisync::Error::Keys(_))), "another PRF output opens nothing: {other_prf:?}");
    let other_cred = teisync::recover_with_passkey(&url, &token("alice"), b"unknown", &prf).await;
    assert!(matches!(other_cred, Err(teisync::Error::Server { status: 404, .. })), "{other_cred:?}");
    let bobs = teisync::recover_with_passkey(&url, &token("bob"), cred, &prf).await;
    assert!(matches!(bobs, Err(teisync::Error::Server { status: 404, .. })), "per account: {bobs:?}");
    assert!(a.delete_passkey_wrap(&teisync::keys::passkey_ref(cred)).await.unwrap());
    assert!(!a.delete_passkey_wrap(&teisync::keys::passkey_ref(cred)).await.unwrap(), "already gone");
    assert_eq!(a.passkey_wraps().await.unwrap(), vec![teisync::keys::passkey_ref(b"alice-passkey-2")]);
    let gone = teisync::recover_with_passkey(&url, &token("alice"), cred, &prf).await;
    assert!(matches!(gone, Err(teisync::Error::Server { status: 404, .. })), "{gone:?}");
    // The generic route doesn't reach the passkey family.
    let raw = reqwest::Client::new()
        .put(format!("{url}/v1/recovery/passkey-0011"))
        .bearer_auth(token("alice"))
        .json(&serde_json::json!({ "envelope": "00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status(), 400);
    assert!(!contains(&db_bytes(&server_db), &alice_root), "still sealed only");

    drop((a, b));
    child.kill().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
