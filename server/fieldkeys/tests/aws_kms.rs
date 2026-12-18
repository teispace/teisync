//! The AWS KMS sealer against a small stand-in for KMS's `Encrypt` and `Decrypt`: signed requests, the encryption
//! context, and KMS's errors. A key directory sealed by it makes, opens and destroys keys as with a master key.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use object_store::StaticCredentialProvider;
use object_store::aws::AwsCredential;
use serde_json::{Value, json};
use teisync_crypto::keys::Secret;
use teisync_fieldkeys::{AwsKms, AwsKmsConfig, CipherError, FieldCipher, KeyDir, Sealer};
use teisync_foundation::{FieldKeyName, FieldKeyScope, TenantId};

const KEY: &str = "alias/teisync-fields";

#[derive(Default)]
struct Kms {
    /// Answer with this status and `__type`, when set.
    fails: Mutex<Option<(u16, &'static str)>>,
    calls: AtomicU16,
    seen: Mutex<Vec<String>>,
}

async fn kms(State(k): State<Arc<Kms>>, h: HeaderMap, body: axum::body::Bytes) -> Response {
    // KMS's own media type, which axum's `Json` doesn't take.
    let body: Value = serde_json::from_slice(&body).unwrap();
    k.calls.fetch_add(1, Ordering::Relaxed);
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/"), "{auth}");
    assert!(auth.contains("/eu-west-1/kms/aws4_request") && h.contains_key("x-amz-date"), "{auth}");
    assert_eq!(h["content-type"], "application/x-amz-json-1.1");
    k.seen.lock().unwrap().push(body.to_string());
    if let Some((status, kind)) = *k.fails.lock().unwrap() {
        let body = json!({ "__type": format!("com.amazonaws.kms#{kind}"), "message": "in account 123456789012" });
        return (StatusCode::from_u16(status).unwrap(), Json(body)).into_response();
    }
    assert_eq!(body["KeyId"], KEY);
    let context = body["EncryptionContext"].to_string();
    match h["x-amz-target"].to_str().unwrap() {
        "TrentService.Encrypt" => {
            // Reversed, so the plain key isn't in it; bound to its context.
            let hidden: String = body["Plaintext"].as_str().unwrap().chars().rev().collect();
            let blob = STANDARD.encode(format!("{context}|{hidden}"));
            Json(json!({ "CiphertextBlob": blob, "KeyId": KEY })).into_response()
        }
        "TrentService.Decrypt" => {
            let blob = String::from_utf8(STANDARD.decode(body["CiphertextBlob"].as_str().unwrap()).unwrap()).unwrap();
            if let Some(hidden) = blob.strip_prefix(&format!("{context}|")) {
                Json(json!({ "Plaintext": hidden.chars().rev().collect::<String>() })).into_response()
            } else {
                let body = json!({ "__type": "InvalidCiphertextException" });
                (StatusCode::BAD_REQUEST, Json(body)).into_response()
            }
        }
        other => panic!("{other}"),
    }
}

async fn stand_in() -> (Arc<Kms>, AwsKms) {
    let state = Arc::new(Kms::default());
    let app = axum::Router::new().route("/", post(kms)).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let credential = AwsCredential { key_id: "AKIDTEST".into(), secret_key: "secret-0f1e".into(), token: None };
    let config = AwsKmsConfig {
        key_id: KEY.into(),
        region: "eu-west-1".into(),
        endpoint: Some(endpoint),
        timeout: Duration::from_secs(5),
    };
    (state, AwsKms::new(config, Arc::new(StaticCredentialProvider::new(credential))).unwrap())
}

fn name(id: u8) -> FieldKeyName {
    FieldKeyName { tenant: TenantId::from_bytes([1; 16]), scope: FieldKeyScope::Subject([id; 16]), generation: 1 }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_directory_sealed_by_kms_keeps_and_destroys_keys() {
    let (state, sealer) = stand_in().await;
    let dir = std::env::temp_dir().join(format!("teisync-kms-{}", uuid::Uuid::new_v4()));
    let keys = KeyDir::set_up_sealed_by(&dir, Arc::new(sealer)).unwrap();
    let made = keys.create(&name(7)).await.unwrap();
    assert!(!made.existed);
    assert_eq!(keys.open(&name(7), &[]).await.unwrap(), made.secret);
    assert!(keys.create(&name(7)).await.unwrap().existed);
    let mut files = vec![dir.clone()];
    while let Some(f) = files.pop() {
        if f.is_dir() {
            files.extend(std::fs::read_dir(f).unwrap().map(|e| e.unwrap().path()));
        } else {
            let bytes = std::fs::read(&f).unwrap();
            assert!(!bytes.windows(32).any(|w| w == made.secret.expose()), "sealed on disk");
        }
    }
    // The context names the key by a hash: KMS's logs show the context in clear.
    let seen = state.seen.lock().unwrap().join("\n");
    assert!(!seen.contains(&"07".repeat(16)) && seen.contains("teisync-field-key"), "{seen}");

    keys.destroy(&name(7)).await.unwrap();
    let calls = state.calls.load(Ordering::Relaxed);
    assert_eq!(keys.open(&name(7), &[]).await, Err(CipherError::Destroyed));
    assert_eq!(keys.create(&name(7)).await.unwrap_err(), CipherError::Destroyed);
    assert_eq!(state.calls.load(Ordering::Relaxed), calls, "KMS isn't asked about a destroyed key");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kms_errors_are_never_taken_for_a_destroyed_key() {
    let (state, kms) = stand_in().await;
    let key = Secret::from_bytes([3; 32]);
    let sealed = kms.seal(&name(7), &key).await.unwrap();
    assert_eq!(kms.open(&name(7), &sealed).await.unwrap(), key);
    // Sealed for one name, it opens under no other.
    let moved = kms.open(&name(8), &sealed).await;
    assert!(matches!(moved, Err(CipherError::Refused(_))), "{moved:?}");
    for (status, kind, busy) in [
        (400, "AccessDeniedException", false),
        (400, "DisabledException", false),
        (400, "ThrottlingException", true),
        (400, "KeyUnavailableException", true),
        (500, "KMSInternalException", true),
        (429, "", true),
    ] {
        *state.fails.lock().unwrap() = Some((status, kind));
        let e = kms.open(&name(7), &sealed).await.unwrap_err();
        match &e {
            CipherError::Unavailable(why) | CipherError::Refused(why) => {
                assert!(!why.contains("123456789012"), "the message names an account: {why}");
            }
            _ => panic!("{e:?}"),
        }
        assert_eq!(matches!(e, CipherError::Unavailable(_)), busy, "{status} {kind}: {e:?}");
    }
    *state.fails.lock().unwrap() = None;
    let bad = |c: AwsKmsConfig| {
        let credential = AwsCredential { key_id: "AKIDTEST".into(), secret_key: "s".into(), token: None };
        AwsKms::new(c, Arc::new(StaticCredentialProvider::new(credential))).is_err()
    };
    let config = AwsKmsConfig {
        key_id: KEY.into(),
        region: "eu-west-1".into(),
        endpoint: None,
        timeout: Duration::from_secs(5),
    };
    assert!(bad(AwsKmsConfig { endpoint: Some("http://kms.internal".into()), ..config.clone() }), "keys in clear");
    assert!(bad(AwsKmsConfig { region: "eu west".into(), ..config.clone() }));
    assert!(bad(AwsKmsConfig { key_id: String::new(), ..config.clone() }));
    assert!(!bad(config));
}
