//! The OpenBao backend against a small stand-in for the transit engine: the calls it uses, with the engine's answers
//! and its rules (a key is deleted only when that was allowed; encrypting makes a missing key).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use teisync_fieldkeys::{BaoToken, CipherError, FieldCipher, OpenBao, OpenBaoConfig};
use teisync_foundation::{FieldKeyName, FieldKeyScope, SpaceId, TenantId};

const TOKEN: &str = "bao-token-5f1e";

/// Keys by name: which key it is (a key made again is another one), and whether it may be deleted.
#[derive(Default)]
struct Engine {
    keys: Mutex<HashMap<String, (u64, bool)>>,
    made: AtomicU64,
    /// Answer everything with this status, when set.
    fails: AtomicU16,
    log: Mutex<Vec<String>>,
}

type Bao = Arc<Engine>;

impl Engine {
    fn enter(&self, headers: &HeaderMap, what: String) -> Result<(), Response> {
        self.log.lock().unwrap().push(what);
        let no = |s: StatusCode, why: &str| Err((s, Json(json!({ "errors": [why] }))).into_response());
        if headers.get("x-vault-token").is_none_or(|t| t != TOKEN) {
            return no(StatusCode::FORBIDDEN, "permission denied");
        }
        if headers.get("x-vault-namespace").is_none_or(|n| n != "apps") {
            return no(StatusCode::NOT_FOUND, "no handler for route");
        }
        match self.fails.load(Ordering::Relaxed) {
            0 => Ok(()),
            s => no(StatusCode::from_u16(s).unwrap(), "Vault is sealed"),
        }
    }

    fn make(&self, name: &str) -> u64 {
        let mut keys = self.keys.lock().unwrap();
        keys.entry(name.into()).or_insert_with(|| (self.made.fetch_add(1, Ordering::Relaxed), false)).0
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.keys.lock().unwrap().keys().cloned().collect();
        names.sort();
        names
    }
}

fn bad(why: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "errors": [why] }))).into_response()
}

async fn make_key(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = b.enter(&h, format!("make {n}")) {
        return r;
    }
    assert_eq!(body["type"], "aes256-gcm96");
    b.make(&n);
    StatusCode::NO_CONTENT.into_response()
}

async fn read_key(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap) -> Response {
    if let Err(r) = b.enter(&h, format!("read {n}")) {
        return r;
    }
    if b.keys.lock().unwrap().contains_key(&n) {
        Json(json!({ "data": { "name": n } })).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(json!({ "errors": [] }))).into_response()
    }
}

async fn delete_key(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap) -> Response {
    if let Err(r) = b.enter(&h, format!("delete {n}")) {
        return r;
    }
    let mut keys = b.keys.lock().unwrap();
    match keys.get(&n) {
        Some((_, true)) => {
            keys.remove(&n);
            StatusCode::NO_CONTENT.into_response()
        }
        Some(_) => bad("deletion is not allowed for this key"),
        None => bad("could not delete key; not found"),
    }
}

async fn config_key(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = b.enter(&h, format!("config {n}")) {
        return r;
    }
    match b.keys.lock().unwrap().get_mut(&n) {
        Some(k) => {
            k.1 = body["deletion_allowed"] == true;
            StatusCode::NO_CONTENT.into_response()
        }
        None => bad("no existing key"),
    }
}

async fn encrypt(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = b.enter(&h, format!("encrypt {n}")) {
        return r;
    }
    let key = b.make(&n);
    let (plain, aad) = (body["plaintext"].as_str().unwrap(), body["associated_data"].as_str().unwrap());
    // Reversed, so that the plain key isn't in it.
    let hidden: String = plain.chars().rev().collect();
    Json(json!({ "data": { "ciphertext": format!("vault:v1:{key}|{aad}|{hidden}"), "key_version": 1 } }))
        .into_response()
}

async fn decrypt(State(b): State<Bao>, Path(n): Path<String>, h: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(r) = b.enter(&h, format!("decrypt {n}")) {
        return r;
    }
    let Some((key, _)) = b.keys.lock().unwrap().get(&n).copied() else { return bad("encryption key not found") };
    let sealed = body["ciphertext"].as_str().unwrap();
    let head = format!("vault:v1:{key}|{}|", body["associated_data"].as_str().unwrap());
    match sealed.strip_prefix(&head) {
        Some(hidden) => {
            let plain: String = hidden.chars().rev().collect();
            Json(json!({ "data": { "plaintext": plain } })).into_response()
        }
        None => bad("cipher: message authentication failed"),
    }
}

async fn engine() -> (Bao, String) {
    let bao = Bao::default();
    let app = axum::Router::new()
        .route("/v1/kv/transit/keys/{name}", get(read_key).post(make_key).delete(delete_key))
        .route("/v1/kv/transit/keys/{name}/config", post(config_key))
        .route("/v1/kv/transit/encrypt/{name}", post(encrypt))
        .route("/v1/kv/transit/decrypt/{name}", post(decrypt))
        .with_state(bao.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (bao, address)
}

fn config(address: &str) -> OpenBaoConfig {
    OpenBaoConfig {
        address: address.into(),
        mount: "kv/transit".into(),
        prefix: "teisync-".into(),
        namespace: Some("apps".into()),
        token: BaoToken::Token(TOKEN.to_owned().into()),
        timeout: Duration::from_secs(5),
    }
}

fn name(id: u8, generation: u32) -> FieldKeyName {
    FieldKeyName { tenant: TenantId::from_bytes([1; 16]), scope: FieldKeyScope::Subject([id; 16]), generation }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_is_wrapped_by_its_own_transit_key() {
    let (bao, address) = engine().await;
    let keys = OpenBao::new(config(&format!("{address}/"))).unwrap();
    let made = keys.create(&name(7, 1)).await.unwrap();
    assert!(made.wrapped.starts_with(b"vault:v1:") && !made.existed);
    assert_eq!(keys.open(&name(7, 1), &made.wrapped).await.unwrap(), made.secret);
    let stem = format!("teisync-{}-2-{}", "01".repeat(16), "07".repeat(16));
    assert_eq!(bao.names(), vec![format!("{stem}-1")]);

    // Two servers at once: each gets a key that works with its own wrapping.
    let again = keys.create(&name(7, 1)).await.unwrap();
    assert!(again.secret != made.secret && again.existed);
    assert_eq!(keys.open(&name(7, 1), &again.wrapped).await.unwrap(), again.secret);
    assert_eq!(keys.open(&name(7, 1), &made.wrapped).await.unwrap(), made.secret);

    // Wrapped for one name, it opens under no other.
    keys.create(&name(8, 1)).await.unwrap();
    let moved = keys.open(&name(8, 1), &made.wrapped).await;
    assert!(matches!(moved, Err(CipherError::Refused(_))), "{moved:?}");
    let space = FieldKeyName { scope: FieldKeyScope::Space(SpaceId::from_bytes([7; 16])), ..name(7, 1) };
    assert_eq!(keys.open(&space, &made.wrapped).await, Err(CipherError::Missing));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destroyed_key_is_deleted_marked_and_never_made_again() {
    let (bao, address) = engine().await;
    let keys = OpenBao::new(config(&address)).unwrap();
    let made = keys.create(&name(7, 1)).await.unwrap();
    let other = keys.create(&name(8, 1)).await.unwrap();
    keys.destroy(&name(7, 1)).await.unwrap();
    keys.destroy(&name(7, 1)).await.unwrap();
    // Never made here, though a server may be about to.
    keys.destroy(&name(9, 1)).await.unwrap();
    for id in [7, 9] {
        assert_eq!(keys.open(&name(id, 1), &made.wrapped).await, Err(CipherError::Destroyed));
        assert_eq!(keys.create(&name(id, 1)).await.unwrap_err(), CipherError::Destroyed);
    }
    let left = bao.names();
    let live: Vec<_> = left.iter().filter(|n| !n.ends_with("-destroyed")).collect();
    assert_eq!((left.len(), live.len()), (3, 1), "{left:?}");
    assert_eq!(keys.open(&name(8, 1), &other.wrapped).await.unwrap(), other.secret);
    keys.create(&name(7, 2)).await.unwrap();

    // A destroy that marked the key and stopped before deleting it: the key is gone already.
    let half = keys.create(&name(5, 1)).await.unwrap();
    let stem = format!("teisync-{}-2-{}-1", "01".repeat(16), "05".repeat(16));
    bao.make(&format!("{stem}-destroyed"));
    assert_eq!(keys.open(&name(5, 1), &half.wrapped).await, Err(CipherError::Destroyed));
    keys.destroy(&name(5, 1)).await.unwrap();
    assert!(!bao.names().contains(&stem));

    // Another server's encrypt made the key again just after it was deleted. It is another key: what the first one
    // wrapped stays shut.
    bao.make(live[0].replace(&"08".repeat(16), &"07".repeat(16)).as_str());
    assert_eq!(keys.open(&name(7, 1), &made.wrapped).await, Err(CipherError::Destroyed));
    keys.destroy(&name(7, 1)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trouble_is_never_taken_for_a_destroyed_key() {
    let (bao, address) = engine().await;
    let keys = OpenBao::new(config(&address)).unwrap();
    let made = keys.create(&name(7, 1)).await.unwrap();
    let all = async |keys: &OpenBao| {
        [
            keys.open(&name(7, 1), &made.wrapped).await.map(|_| ()).unwrap_err(),
            keys.create(&name(8, 1)).await.map(|_| ()).unwrap_err(),
            keys.destroy(&name(7, 1)).await.unwrap_err(),
        ]
    };
    for status in [429, 500, 503, 307] {
        bao.fails.store(status, Ordering::Relaxed);
        for e in all(&keys).await {
            assert!(matches!(e, CipherError::Unavailable(_)), "{status}: {e:?}");
        }
    }
    bao.fails.store(0, Ordering::Relaxed);
    let wrong = OpenBao::new(OpenBaoConfig { token: BaoToken::Token("old".to_owned().into()), ..config(&address) });
    for e in all(&wrong.unwrap()).await {
        assert!(matches!(&e, CipherError::Refused(why) if why.contains("token") && !why.contains("old")), "{e:?}");
    }
    let elsewhere = OpenBao::new(OpenBaoConfig { prefix: "other-".into(), ..config(&address) }).unwrap();
    assert_eq!(elsewhere.open(&name(7, 1), &made.wrapped).await, Err(CipherError::Missing), "another prefix");
    let gone = OpenBao::new(config("http://127.0.0.1:1")).unwrap();
    for e in all(&gone).await {
        let CipherError::Unavailable(why) = &e else { panic!("{e:?}") };
        assert!(!why.contains("0707"), "no ids in errors: {why}");
    }
    assert_eq!(keys.open(&name(7, 1), &made.wrapped).await.unwrap(), made.secret, "nothing was destroyed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_file_is_read_for_each_call_and_the_settings_are_checked() {
    let (_, address) = engine().await;
    let file = std::env::temp_dir().join(format!("teisync-bao-{}", uuid::Uuid::new_v4()));
    let keys = OpenBao::new(OpenBaoConfig { token: BaoToken::File(file.clone()), ..config(&address) }).unwrap();
    let missing = keys.create(&name(7, 1)).await.unwrap_err();
    assert!(matches!(missing, CipherError::Unavailable(_)), "{missing:?}");
    std::fs::write(&file, "expired\n").unwrap();
    assert!(matches!(keys.create(&name(7, 1)).await, Err(CipherError::Refused(_))));
    std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
    assert!(keys.create(&name(7, 1)).await.is_ok());
    std::fs::remove_file(&file).unwrap();

    let refused = |c: OpenBaoConfig| OpenBao::new(c).is_err();
    assert!(refused(config("http://bao.internal:8200")), "keys in clear over the network");
    assert!(refused(config("bao")));
    assert!(refused(OpenBaoConfig { mount: "../sys".into(), ..config(&address) }));
    assert!(refused(OpenBaoConfig { prefix: String::new(), ..config(&address) }));
    assert!(!refused(config("https://bao.internal:8200")));
    let shown = format!("{:?} {:?}", config(&address), config(&address).token);
    assert!(!shown.contains(TOKEN), "{shown}");
}
