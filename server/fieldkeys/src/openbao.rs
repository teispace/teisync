//! [`OpenBao`]: field keys held by an OpenBao (or HashiCorp Vault) transit engine.

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use teisync_crypto::keys::Secret as Secret32;
use teisync_foundation::FieldKeyName;
use zeroize::Zeroizing;

use crate::{CipherError, CipherFuture, FieldCipher, NewKey, hex};

/// The largest answer read: the engine's are well under it.
const MAX_ANSWER: usize = 64 * 1024;

/// How to reach the transit engine.
#[derive(Clone)]
pub struct OpenBaoConfig {
    /// Its address: `https://bao.internal:8200`, or `http://` on this machine (an agent's listener).
    pub address: String,
    /// Where the transit engine is mounted: `transit`.
    pub mount: String,
    /// What key names start with, so that databases can share an engine: `teisync-`. Letters, digits, `-` and `_`.
    pub prefix: String,
    /// The namespace, if the engine is in one.
    pub namespace: Option<String>,
    /// What to sign in with.
    pub token: BaoToken,
    /// How long one request may take.
    pub timeout: Duration,
}

impl std::fmt::Debug for OpenBaoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenBaoConfig")
            .field("address", &self.address)
            .field("mount", &self.mount)
            .finish_non_exhaustive()
    }
}

/// Where the engine's token comes from. teisync doesn't renew it.
#[derive(Clone)]
pub enum BaoToken {
    /// This token.
    Token(Zeroizing<String>),
    /// A file that something else keeps current (an agent's sink), read for each request.
    File(PathBuf),
}

impl std::fmt::Debug for BaoToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(_) => f.write_str("Token(…)"),
            Self::File(p) => f.debug_tuple("File").field(p).finish(),
        }
    }
}

/// Field keys wrapped by one transit key each.
///
/// A field key is made here and encrypted by the transit key with its name (and with the name as associated data). The
/// sync database keeps the ciphertext; the transit key never leaves the engine. Destroying deletes the transit key, so
/// the ciphertext in any database backup is worthless.
///
/// The engine forgets a deleted key, so a second, empty key named `<name>-destroyed` marks it. That is how a server on
/// a restored database tells "destroyed" from "the wrong engine".
///
/// A snapshot of OpenBao's own storage holds the transit keys: how long those are kept bounds a destroy.
///
/// The token needs this policy, written with this database's exact prefix (for mount `transit` and prefix
/// `teisync-`). Databases sharing an engine take prefixes where neither starts with the other (`teisync-a-`,
/// `teisync-b-`), so that one's token can't reach the other's keys:
///
/// ```hcl
/// path "transit/keys/teisync-*"    { capabilities = ["create", "read", "update", "delete"] }
/// path "transit/encrypt/teisync-*" { capabilities = ["create", "update"] }
/// path "transit/decrypt/teisync-*" { capabilities = ["create", "update"] }
/// ```
#[derive(Debug)]
pub struct OpenBao {
    http: reqwest::Client,
    config: OpenBaoConfig,
}

/// A request body. Wiped when dropped: one carries a field key.
type Body = Zeroizing<Vec<u8>>;

/// An engine's answer: its bytes (wiped when dropped), or the status of a refusal a caller can act on.
enum Answer {
    Ok(Zeroizing<Vec<u8>>),
    /// 400 or 404: no such key, or input it doesn't take.
    No(StatusCode),
}

impl OpenBao {
    /// A client for the engine in `config`. Connects at the first call.
    pub fn new(mut config: OpenBaoConfig) -> Result<Self, CipherError> {
        let bad = |why: &str| Err(CipherError::Refused(why.into()));
        config.address.truncate(config.address.trim_end_matches('/').len());
        crate::check_address(&config.address)?;
        let plain = |s: &str, more: &[u8]| {
            !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
        };
        if !plain(&config.mount, b"-_/") || config.mount.starts_with('/') || config.mount.ends_with('/') {
            return bad("mount is a path of letters, digits, '-' and '_'");
        }
        if !plain(&config.prefix, b"-_") || !config.prefix.as_bytes()[0].is_ascii_alphanumeric() {
            return bad("prefix is letters, digits, '-' and '_', starting with a letter or digit");
        }
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            // The token and the keys go to this address only.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| CipherError::Refused("no HTTP client".into()))?;
        Ok(Self { http, config })
    }

    /// The transit key's name and its mark's.
    fn names(&self, name: &FieldKeyName) -> (String, String) {
        let (code, id) = name.scope.to_parts();
        let key =
            format!("{}{}-{code}-{}-{}", self.config.prefix, hex(name.tenant.as_bytes()), hex(&id), name.generation);
        let mark = format!("{key}-destroyed");
        (key, mark)
    }

    async fn token(&self) -> Result<Zeroizing<String>, CipherError> {
        match &self.config.token {
            BaoToken::Token(t) => Ok(t.clone()),
            BaoToken::File(path) => {
                let text = tokio::fs::read_to_string(path)
                    .await
                    .map(Zeroizing::new)
                    .map_err(|e| CipherError::Unavailable(format!("the OpenBao token file: {}", e.kind())))?;
                Ok(Zeroizing::new(text.trim().to_owned()))
            }
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Body>) -> Result<Answer, CipherError> {
        let url = format!("{}/v1/{}/{path}", self.config.address, self.config.mount);
        let mut token = reqwest::header::HeaderValue::from_str(&self.token().await?)
            .map_err(|_| CipherError::Refused("the OpenBao token isn't a header value".into()))?;
        token.set_sensitive(true);
        let mut request = self.http.request(method, url).header("x-vault-token", token);
        if let Some(ns) = &self.config.namespace {
            request = request.header("x-vault-namespace", ns);
        }
        if let Some(body) = body {
            request = request.header("content-type", "application/json").body(body.to_vec());
        }
        // The URL names a tenant and a person: keep it out of errors.
        let down = |e: reqwest::Error| CipherError::Unavailable(format!("OpenBao: {}", e.without_url()));
        let mut answer = request.send().await.map_err(down)?;
        let status = answer.status();
        match status {
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND => return Ok(Answer::No(status)),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(CipherError::Refused(format!("OpenBao answered {status}: check the token and its policy")));
            }
            s if !s.is_success() => return Err(CipherError::Unavailable(format!("OpenBao answered {status}"))),
            _ => {}
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = answer.chunk().await.map_err(down)? {
            if bytes.len() + chunk.len() > MAX_ANSWER {
                return Err(CipherError::Unavailable("OpenBao sent too long an answer".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Answer::Ok(bytes))
    }

    /// A call that has to work; its answer's data, which holds no key.
    async fn must(&self, method: Method, path: &str, body: &Json) -> Result<Json, CipherError> {
        let body = Zeroizing::new(serde_json::to_vec(body).map_err(|_| CipherError::Refused("a request".into()))?);
        match self.call(method, path, Some(body)).await? {
            Answer::Ok(bytes) if bytes.is_empty() => Ok(Json::Null),
            Answer::Ok(bytes) => serde_json::from_slice::<Envelope>(&bytes).map(|e| e.data).map_err(|_| not_json()),
            Answer::No(status) => Err(CipherError::Refused(format!("OpenBao answered {status}"))),
        }
    }

    async fn exists(&self, key: &str) -> Result<bool, CipherError> {
        match self.call(Method::GET, &format!("keys/{key}"), None).await? {
            Answer::Ok(_) => Ok(true),
            Answer::No(StatusCode::NOT_FOUND) => Ok(false),
            Answer::No(status) => Err(CipherError::Refused(format!("OpenBao answered {status}"))),
        }
    }

    async fn make(&self, key: &str) -> Result<(), CipherError> {
        // A key that is there stays as it is.
        self.must(Method::POST, &format!("keys/{key}"), &json!({ "type": "aes256-gcm96" })).await.map(|_| ())
    }

    async fn delete(&self, key: &str) -> Result<(), CipherError> {
        if !self.exists(key).await? {
            return Ok(());
        }
        let allow = Zeroizing::new(br#"{"deletion_allowed":true}"#.to_vec());
        // Either may find that another server was faster; the look afterwards decides.
        self.call(Method::POST, &format!("keys/{key}/config"), Some(allow)).await?;
        self.call(Method::DELETE, &format!("keys/{key}"), None).await?;
        if self.exists(key).await? {
            return Err(CipherError::Unavailable("OpenBao still has the key".into()));
        }
        Ok(())
    }

    async fn create_key(&self, name: &FieldKeyName) -> Result<NewKey, CipherError> {
        let (key, mark) = self.names(name);
        if self.exists(&mark).await? {
            return Err(CipherError::Destroyed);
        }
        let existed = self.exists(&key).await?;
        self.make(&key).await?;
        let secret = Secret32::random().map_err(|_| CipherError::Unavailable("no randomness".into()))?;
        let plain = Zeroizing::new(STANDARD.encode(secret.expose()));
        let aad = STANDARD.encode(name.to_bytes());
        // By hand, into a buffer that is wiped: base64 needs no escaping.
        let body = Zeroizing::new(format!(r#"{{"plaintext":"{}","associated_data":"{aad}"}}"#, plain.as_str()));
        let data =
            match self.call(Method::POST, &format!("encrypt/{key}"), Some(body.as_bytes().to_vec().into())).await? {
                Answer::Ok(bytes) => serde_json::from_slice::<Envelope>(&bytes).map_err(|_| not_json())?.data,
                Answer::No(status) => return Err(CipherError::Refused(format!("OpenBao answered {status}"))),
            };
        let wrapped = data["ciphertext"]
            .as_str()
            .ok_or_else(|| CipherError::Unavailable("OpenBao sent no ciphertext".into()))?
            .as_bytes()
            .to_vec();
        // Destroyed meanwhile: encrypting may have made the key again.
        if self.exists(&mark).await? {
            self.delete(&key).await?;
            return Err(CipherError::Destroyed);
        }
        Ok(NewKey { secret, wrapped, existed })
    }

    async fn open_key(&self, name: &FieldKeyName, wrapped: &[u8]) -> Result<Secret32, CipherError> {
        let (key, mark) = self.names(name);
        // A destroy that stopped before deleting the key has left its mark: the key is gone.
        if self.exists(&mark).await? {
            return Err(CipherError::Destroyed);
        }
        let ciphertext =
            std::str::from_utf8(wrapped).map_err(|_| CipherError::Refused("not an OpenBao ciphertext".into()))?;
        let body = json!({ "ciphertext": ciphertext, "associated_data": STANDARD.encode(name.to_bytes()) });
        let body = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| CipherError::Refused("a request".into()))?);
        match self.call(Method::POST, &format!("decrypt/{key}"), Some(body)).await? {
            Answer::Ok(answer) => {
                let bad = || CipherError::Unavailable("OpenBao sent no key".into());
                // Borrowed from the answer, which is wiped, rather than copied into a value that isn't.
                let plain = serde_json::from_slice::<Opened<'_>>(&answer).map_err(|_| bad())?.data.plaintext;
                let bytes = Zeroizing::new(STANDARD.decode(plain).map_err(|_| bad())?);
                <[u8; 32]>::try_from(bytes.as_slice()).map(Secret32::from_bytes).map_err(|_| bad())
            }
            // It doesn't say whether the key or the ciphertext is the trouble.
            Answer::No(_) if self.exists(&mark).await? => Err(CipherError::Destroyed),
            Answer::No(_) if self.exists(&key).await? => {
                Err(CipherError::Refused("a field key doesn't open with its OpenBao key".into()))
            }
            Answer::No(_) => Err(CipherError::Missing),
        }
    }

    async fn destroy_key(&self, name: &FieldKeyName) -> Result<(), CipherError> {
        let (key, mark) = self.names(name);
        self.make(&mark).await?;
        self.delete(&key).await
    }
}

fn not_json() -> CipherError {
    CipherError::Unavailable("OpenBao sent an answer that isn't its JSON".into())
}

/// A decrypt answer, read in place.
#[derive(Deserialize)]
struct Opened<'a> {
    #[serde(borrow)]
    data: OpenedData<'a>,
}

#[derive(Deserialize)]
struct OpenedData<'a> {
    plaintext: &'a str,
}

/// The part of an answer that is read.
#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    data: Json,
}

impl FieldCipher for OpenBao {
    fn create<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, NewKey> {
        Box::pin(self.create_key(name))
    }

    fn open<'a>(&'a self, name: &'a FieldKeyName, wrapped: &'a [u8]) -> CipherFuture<'a, Secret32> {
        Box::pin(self.open_key(name, wrapped))
    }

    fn destroy<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, ()> {
        Box::pin(self.destroy_key(name))
    }
}
