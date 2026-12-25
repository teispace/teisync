//! Linking a new device from a trusted one (design §7.4).
//!
//! On the new device, [`crate::link_request`] opens a request and gives a [`LinkRequest`]: show its
//! [`LinkRequest::payload`] as a QR code, wait for [`LinkRequest::code`] and show the six digits, then
//! [`LinkRequest::finish`] returns the account keys. On a trusted device, [`crate::Client::link_requests`] lists open
//! requests, [`crate::Client::link_begin`] answers one and returns the code to compare, and after the user confirms
//! the codes match, [`crate::Client::link_approve`] hands over the keys. The server relays and never sees a key.
//! Moving to a new phone, the old one then leaves the account with [`crate::Client::hand_over`].

use std::time::Duration;

use serde_json::json;
use teisync_crypto::keys::{AccountKeys, BoxPublic};
use teisync_crypto::link::{LinkAnswer, LinkId, LinkKey, LinkSecret, PAYLOAD_SCHEME, code, commitment, parse_payload};
use teisync_crypto::pq::PqPublic;
use teisync_foundation::DeviceId;

use crate::Error;
use crate::http::{hex, json, unhex};

/// How often a device asks whether the other has taken its step.
const POLL: Duration = Duration::from_millis(500);

fn bad(why: &'static str) -> Error {
    Error::Server { status: 502, message: why.into(), kind: None, retry_after_ms: None }
}

fn link_id(s: &str) -> Result<LinkId, Error> {
    unhex(s).and_then(|v| v.try_into().ok()).ok_or(Error::NotConfigured("a link id is 32 hex characters"))
}

fn field32(v: &serde_json::Value, name: &str) -> Option<[u8; 32]> {
    v.get(name)?.as_str().and_then(unhex).and_then(|b| b.try_into().ok())
}

/// The new device's keys as the server lists a link or an ask: its box key (`public`), and its ML-KEM-768 key
/// (`pq`, `null` from a device made before #129).
pub(crate) fn listed_key(v: &serde_json::Value) -> Result<LinkKey, Error> {
    let public = field32(v, "public").map(BoxPublic).ok_or_else(|| bad("the server sent no public key"))?;
    let pq = match v.get("pq") {
        None | Some(serde_json::Value::Null) => None,
        Some(pq) => Some(
            pq.as_str()
                .and_then(unhex)
                .and_then(|b| PqPublic::from_bytes(&b).ok())
                .ok_or_else(|| bad("the server sent a malformed ML-KEM key"))?,
        ),
    };
    Ok(LinkKey { public, pq })
}

/// What a request or an ask sends of the new device's keys: its box key and its ML-KEM-768 key, hex.
pub(crate) fn key_json(secret: &LinkSecret) -> (String, Option<String>) {
    let key = secret.key();
    (hex(&key.public.0), key.pq.map(|pq| hex(pq.as_bytes())))
}

/// One HTTP endpoint with a token.
struct Api {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Api {
    async fn get(&self, id: &LinkId) -> Result<serde_json::Value, Error> {
        let url = format!("{}/v1/links/{}", self.url, hex(id));
        json(self.http.get(url).bearer_auth(&self.token).send().await).await
    }

    async fn put(&self, id: &LinkId, step: &str, body: serde_json::Value) -> Result<(), Error> {
        let url = format!("{}/v1/links/{}/{step}", self.url, hex(id));
        json(self.http.put(url).bearer_auth(&self.token).json(&body).send().await).await.map(drop)
    }

    async fn delete(&self, id: &LinkId) -> Result<(), Error> {
        let url = format!("{}/v1/links/{}", self.url, hex(id));
        match json(self.http.delete(url).bearer_auth(&self.token).send().await).await {
            Ok(_) | Err(Error::Server { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Asks until `ready` finds what it waits for in the request; a lapsed or ended request is a 404.
    async fn wait<T>(&self, id: &LinkId, ready: impl Fn(&serde_json::Value) -> Option<T>) -> Result<T, Error> {
        loop {
            let link = self.get(id).await?;
            if let Some(t) = ready(&link) {
                return Ok(t);
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// A request to link this new device, open on the server. Its secrets live only in this value.
pub struct LinkRequest {
    api: Api,
    secret: LinkSecret,
    expires_ms: i64,
    t_nonce: std::sync::Mutex<Option<[u8; 32]>>,
}

impl std::fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkRequest").field("id", &hex(&self.secret.id())).finish_non_exhaustive()
    }
}

pub(crate) async fn request(url: &str, token: &str) -> Result<LinkRequest, Error> {
    let api = Api { http: crate::http::client()?, url: url.trim_end_matches('/').to_owned(), token: token.to_owned() };
    let secret = LinkSecret::generate().map_err(|e| Error::Keys(teisync_client::KeysError::Crypto(e)))?;
    let (public, pq) = key_json(&secret);
    let body = json!({
        "id": hex(&secret.id()),
        "public": public,
        "pq": pq,
        "commitment": hex(&secret.commitment()),
    });
    let out =
        json(api.http.post(format!("{}/v1/links", api.url)).bearer_auth(&api.token).json(&body).send().await).await?;
    let expires_ms = out.get("expires_ms").and_then(serde_json::Value::as_i64).unwrap_or_default();
    Ok(LinkRequest { api, secret, expires_ms, t_nonce: std::sync::Mutex::new(None) })
}

impl LinkRequest {
    /// The request's id, as a trusted device sees it in [`crate::Client::link_requests`].
    pub fn id(&self) -> String {
        hex(&self.secret.id())
    }

    /// What to show as a QR code for the trusted device to scan: it names this device's public key and the hash of
    /// its ML-KEM key, so the trusted device checks them without comparing codes.
    pub fn payload(&self) -> String {
        self.secret.payload()
    }

    /// When the request lapses (Unix milliseconds).
    pub fn expires_ms(&self) -> i64 {
        self.expires_ms
    }

    /// Waits for a trusted device to answer, reveals this device's nonce and returns the six digits to show. The
    /// user checks the trusted device shows the same. Fails with a 404 when the request lapsed or was turned down.
    pub async fn code(&self) -> Result<String, Error> {
        let id = self.secret.id();
        let t_nonce = self.api.wait(&id, |l| field32(l, "challenge")).await?;
        if self.t_nonce.lock().unwrap_or_else(std::sync::PoisonError::into_inner).replace(t_nonce).is_none() {
            self.api.put(&id, "reveal", json!({ "nonce": hex(&self.secret.nonce()) })).await?;
        }
        Ok(self.secret.code(&t_nonce))
    }

    /// Waits for the trusted device's approval and returns the account keys (pass them to
    /// [`crate::Config::account`]; the host keeps the root key). Call after [`LinkRequest::code`]. The request is
    /// ended on the server either way.
    pub async fn finish(&self) -> Result<AccountKeys, Error> {
        let Some(t_nonce) = *self.t_nonce.lock().unwrap_or_else(std::sync::PoisonError::into_inner) else {
            return Err(Error::NotConfigured("show the code first (LinkRequest::code)"));
        };
        let id = self.secret.id();
        let answer = self.api.wait(&id, |l| l.get("answer")?.as_str().and_then(unhex)).await?;
        let opened = LinkAnswer::from_bytes(&answer).and_then(|a| self.secret.open(&t_nonce, &a));
        let _ = self.api.delete(&id).await;
        opened.map_err(|e| Error::Keys(teisync_client::KeysError::Crypto(e)))
    }

    /// Ends the request.
    pub async fn cancel(&self) -> Result<(), Error> {
        self.api.delete(&self.secret.id()).await
    }
}

/// An open link request, as a trusted device sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingLink {
    /// Its id.
    pub id: String,
    /// When the new device made it (Unix milliseconds, the server's clock).
    pub created_ms: i64,
    /// When it lapses.
    pub expires_ms: i64,
    /// Whether a trusted device has begun answering it.
    pub challenged: bool,
}

/// A request this trusted device began answering: the code to compare, and what approving needs.
pub struct LinkApproval {
    id: LinkId,
    key: LinkKey,
    n_nonce: [u8; 32],
    t_nonce: [u8; 32],
    code: String,
    /// The account's active devices when this device began answering: the new device holds no key yet, so it
    /// registers only after, and [`crate::Client::hand_over`] knows it from every device listed here.
    pub(crate) before: Vec<DeviceId>,
    /// Set once [`crate::Client::link_approve`] handed the keys over: only then may this device hand the account over.
    approved: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for LinkApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkApproval").field("id", &hex(&self.id)).finish_non_exhaustive()
    }
}

impl LinkApproval {
    /// The request's id.
    pub fn id(&self) -> String {
        hex(&self.id)
    }

    /// The six digits the new device shows too. Approve only when the user confirms they match.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Whether this device approved it ([`crate::Client::link_approve`] succeeded).
    pub fn approved(&self) -> bool {
        self.approved.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl crate::private::Keys {
    fn api(&self) -> Api {
        let (http, url, token) = self.http_parts();
        Api { http, url, token }
    }

    pub(crate) async fn link_requests(&self) -> Result<Vec<PendingLink>, Error> {
        let api = self.api();
        let out = json(api.http.get(format!("{}/v1/links", api.url)).bearer_auth(&api.token).send().await).await?;
        let list = out.get("links").and_then(|l| l.as_array()).ok_or_else(|| bad("the server sent no links"))?;
        Ok(list
            .iter()
            .filter_map(|l| {
                Some(PendingLink {
                    id: l.get("id")?.as_str()?.to_owned(),
                    created_ms: l.get("created_ms")?.as_i64()?,
                    expires_ms: l.get("expires_ms")?.as_i64()?,
                    challenged: l.get("challenged")?.as_bool()?,
                })
            })
            .collect())
    }

    pub(crate) async fn link_begin(&self, request: &str) -> Result<LinkApproval, Error> {
        let (id, scanned) = if request.trim().starts_with(PAYLOAD_SCHEME) {
            let scanned = parse_payload(request).map_err(|_| Error::NotConfigured("a malformed link payload"))?;
            (scanned.id, Some(scanned))
        } else {
            (link_id(request.trim())?, None)
        };
        let api = self.api();
        let link = api.get(&id).await?;
        let key = listed_key(&link)?;
        // Before the challenge: the new device can't register until it has the keys.
        let before = self.devices().await?.into_iter().filter(|d| d.revoked_ms.is_none()).map(|d| d.device).collect();
        let commit = field32(&link, "commitment").ok_or_else(|| bad("the server sent no commitment"))?;
        // A scanned payload names the keys: the listing must carry the same ones (an ML-KEM key it named, too).
        if scanned.is_some_and(|s| !s.matches(&key)) {
            return Err(Error::Keys(teisync_client::KeysError::Crypto(teisync_crypto::CryptoError::Decrypt)));
        }
        let t_nonce = teisync_crypto::keys::Secret::random()
            .map_err(|e| Error::Keys(teisync_client::KeysError::Crypto(e)))?
            .expose()
            .to_owned();
        api.put(&id, "challenge", json!({ "nonce": hex(&t_nonce) })).await?;
        let n_nonce = api.wait(&id, |l| field32(l, "reveal")).await?;
        // The server checked the reveal too; this device checks it itself.
        if commitment(&id, &key, &n_nonce) != commit {
            return Err(bad("the new device's nonce doesn't match its commitment"));
        }
        let code = code(&id, &key, &n_nonce, &t_nonce);
        Ok(LinkApproval {
            id,
            key,
            n_nonce,
            t_nonce,
            code,
            before,
            approved: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) async fn link_approve(&self, approval: &LinkApproval) -> Result<(), Error> {
        let a = approval;
        let answer = LinkAnswer::new(self.ring.account(), &a.id, &a.key, &a.n_nonce, &a.t_nonce)
            .and_then(|x| x.to_bytes())
            .map_err(|e| Error::Keys(teisync_client::KeysError::Crypto(e)))?;
        self.api().put(&a.id, "answer", json!({ "answer": hex(&answer) })).await?;
        a.approved.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub(crate) async fn link_deny(&self, id: &str) -> Result<(), Error> {
        self.api().delete(&link_id(id.trim())?).await
    }
}
