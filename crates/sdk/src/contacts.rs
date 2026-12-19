//! Recovery contacts (design §7.4): the account root key split among accounts the owner trusts, any `threshold`
//! of whom give it back.
//!
//! - **The owner**, on a device holding the root key: [`crate::Client::save_recovery_contacts`] with the contacts'
//!   cards ([`crate::Client::card_of`]), [`crate::Client::recovery_contacts`] to show them,
//!   [`crate::Client::delete_recovery_contacts`].
//! - **A new device of the owner**, signed in with no key: [`crate::contact_recovery`] gives a [`ContactRecovery`].
//!   For each contact the owner can reach (a call): [`ContactRecovery::ask`], then [`ContactRecovery::code`] and
//!   show the six digits, then [`ContactRecovery::collect`] once the contact approved. With `threshold` shares,
//!   [`ContactRecovery::finish`] returns the account keys.
//! - **A contact**, on its own client: [`crate::Client::recovery_asks`] lists asks to it,
//!   [`crate::Client::recovery_ask_begin`] returns the code to compare with the owner (on the call, never through
//!   the app), and [`crate::Client::recovery_ask_approve`] hands over its share, or
//!   [`crate::Client::recovery_ask_deny`].

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use teisync_crypto::contacts::{ContactSet, Share, ShareAnswer, rebuild};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::keys::{AccountKeys, BoxPublic, SignPublic};
use teisync_crypto::link::{LinkId, LinkSecret, code, commitment};
use teisync_foundation::AccountId;

use crate::Error;
use crate::http::{hex, json, unhex};

/// How often a device asks whether the other side has taken its step.
const POLL: Duration = Duration::from_millis(500);

fn bad(why: &'static str) -> Error {
    Error::Server { status: 502, message: why.into(), kind: None, retry_after_ms: None }
}

fn crypto(e: teisync_crypto::CryptoError) -> Error {
    Error::Keys(teisync_client::KeysError::Crypto(e))
}

fn ask_id(s: &str) -> Result<LinkId, Error> {
    unhex(s.trim()).and_then(|v| v.try_into().ok()).ok_or(Error::NotConfigured("an ask id is 32 hex characters"))
}

fn field32(v: &serde_json::Value, name: &str) -> Option<[u8; 32]> {
    v.get(name)?.as_str().and_then(unhex).and_then(|b| b.try_into().ok())
}

/// One HTTP endpoint with a token.
struct Api {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Api {
    async fn get(&self, id: &LinkId) -> Result<serde_json::Value, Error> {
        let url = format!("{}/v1/recovery/asks/{}", self.url, hex(id));
        json(self.http.get(url).bearer_auth(&self.token).send().await).await
    }

    async fn put(&self, id: &LinkId, step: &str, body: serde_json::Value) -> Result<(), Error> {
        let url = format!("{}/v1/recovery/asks/{}/{step}", self.url, hex(id));
        json(self.http.put(url).bearer_auth(&self.token).json(&body).send().await).await.map(drop)
    }

    async fn delete(&self, id: &LinkId) -> Result<(), Error> {
        let url = format!("{}/v1/recovery/asks/{}", self.url, hex(id));
        match json(self.http.delete(url).bearer_auth(&self.token).send().await).await {
            Ok(_) | Err(Error::Server { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Asks until `ready` finds what it waits for; a lapsed or ended ask is a 404.
    async fn wait<T>(&self, id: &LinkId, ready: impl Fn(&serde_json::Value) -> Option<T>) -> Result<T, Error> {
        loop {
            let ask = self.get(id).await?;
            if let Some(t) = ready(&ask) {
                return Ok(t);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn contact_set(&self) -> Result<ContactSet, Error> {
        let url = format!("{}/v1/recovery/contacts", self.url);
        let out = json(self.http.get(url).bearer_auth(&self.token).send().await).await?;
        let b = out.get("contacts").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| bad("no contacts sent"))?;
        ContactSet::from_bytes(&b).map_err(crypto)
    }
}

/// An account's recovery contacts, as its owner sees them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryContacts {
    /// How many contacts give the key back.
    pub threshold: u8,
    /// The contacts' identities, in the order they were saved.
    pub contacts: Vec<SignPublic>,
    /// When they were saved (Unix milliseconds, the saving device's clock).
    pub created_ms: u64,
}

/// One ask of a [`ContactRecovery`]: its secrets, the contact's nonce once known, the share once collected.
struct Asked {
    contact: SignPublic,
    secret: LinkSecret,
    c_nonce: Option<[u8; 32]>,
    share: Option<Share>,
}

/// Getting an account's keys back from its recovery contacts, on a new device. Its secrets live only in this
/// value.
pub struct ContactRecovery {
    api: Api,
    set: ContactSet,
    asks: Mutex<Vec<Asked>>,
}

impl std::fmt::Debug for ContactRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContactRecovery").field("threshold", &self.set.threshold()).finish_non_exhaustive()
    }
}

pub(crate) async fn start(url: &str, token: &str) -> Result<ContactRecovery, Error> {
    let api = Api { http: crate::http::client()?, url: url.trim_end_matches('/').to_owned(), token: token.to_owned() };
    let set = api.contact_set().await?;
    Ok(ContactRecovery { api, set, asks: Mutex::new(Vec::new()) })
}

impl ContactRecovery {
    fn with<T>(&self, id: &LinkId, f: impl FnOnce(&mut Asked) -> T) -> Result<T, Error> {
        let mut asks = self.asks.lock().unwrap_or_else(PoisonError::into_inner);
        let a = asks.iter_mut().find(|a| a.secret.id() == *id).ok_or(Error::NotConfigured("no such ask here"))?;
        Ok(f(a))
    }

    /// The contacts' identities (show each with the name the app knows it by).
    pub fn contacts(&self) -> Vec<SignPublic> {
        self.set.contacts()
    }

    /// How many contacts must answer.
    pub fn threshold(&self) -> u8 {
        self.set.threshold()
    }

    /// How many shares this device holds so far.
    pub fn collected(&self) -> usize {
        self.asks.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|a| a.share.is_some()).count()
    }

    /// Asks `contact` for its share; returns the ask's id. Call the contact, then [`ContactRecovery::code`].
    pub async fn ask(&self, contact: SignPublic) -> Result<String, Error> {
        if !self.set.contacts().contains(&contact) {
            return Err(Error::NotConfigured("not one of the account's recovery contacts"));
        }
        let secret = LinkSecret::generate().map_err(crypto)?;
        let body = json!({
            "id": hex(&secret.id()),
            "contact": hex(&contact.0),
            "public": hex(&secret.public().0),
            "commitment": hex(&secret.commitment()),
        });
        let url = format!("{}/v1/recovery/asks", self.api.url);
        json(self.api.http.post(url).bearer_auth(&self.api.token).json(&body).send().await).await?;
        let id = hex(&secret.id());
        self.asks.lock().unwrap_or_else(PoisonError::into_inner).push(Asked {
            contact,
            secret,
            c_nonce: None,
            share: None,
        });
        Ok(id)
    }

    /// Waits for the contact to begin answering, reveals this device's nonce and returns the six digits: the owner
    /// reads them to the contact, whose device shows the same. Fails with a 404 when the ask lapsed or was denied.
    pub async fn code(&self, id: &str) -> Result<String, Error> {
        let id = ask_id(id)?;
        let c_nonce = self.api.wait(&id, |a| field32(a, "challenge")).await?;
        let (first, nonce, code) = self.with(&id, |a| {
            let first = a.c_nonce.replace(c_nonce).is_none();
            (first, a.secret.nonce(), a.secret.code(&c_nonce))
        })?;
        if first {
            self.api.put(&id, "reveal", json!({ "nonce": hex(&nonce) })).await?;
        }
        Ok(code)
    }

    /// Waits for the contact's approval and keeps its share; the ask ends on the server either way. Call after
    /// [`ContactRecovery::code`].
    pub async fn collect(&self, id: &str) -> Result<(), Error> {
        let id = ask_id(id)?;
        if self.with(&id, |a| a.c_nonce.is_none())? {
            return Err(Error::NotConfigured("show the code first (ContactRecovery::code)"));
        }
        let answer = self.api.wait(&id, |a| a.get("answer")?.as_str().and_then(unhex)).await;
        let _ = self.api.delete(&id).await;
        let answer = ShareAnswer::from_bytes(&answer?).map_err(crypto)?;
        let share = self.with(&id, |a| match a.c_nonce {
            Some(c) if answer.contact() == a.contact => answer.open(&self.set, &a.secret, &c).map_err(crypto),
            _ => Err(bad("an answer from another contact")),
        })??;
        self.with(&id, |a| a.share = Some(share))
    }

    /// The account keys, rebuilt from the shares collected (at least the threshold): pass them to
    /// [`crate::Config::account`]; the host keeps the root key. Save a new recovery code afterwards.
    pub fn finish(&self) -> Result<AccountKeys, Error> {
        let asks = self.asks.lock().unwrap_or_else(PoisonError::into_inner);
        rebuild(&self.set, asks.iter().filter_map(|a| a.share.as_ref())).map_err(crypto)
    }

    /// Ends every ask still open.
    pub async fn cancel(&self) -> Result<(), Error> {
        let ids: Vec<LinkId> = self
            .asks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|a| a.share.is_none())
            .map(|a| a.secret.id())
            .collect();
        for id in ids {
            self.api.delete(&id).await?;
        }
        Ok(())
    }
}

/// An open ask to this account as a recovery contact.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingAsk {
    /// Its id.
    pub id: String,
    /// The account asking for its key back.
    pub owner: AccountId,
    /// When its new device made it (Unix milliseconds, the server's clock).
    pub created_ms: i64,
    /// When it lapses.
    pub expires_ms: i64,
    /// Whether this account has begun answering it.
    pub challenged: bool,
}

/// An ask this contact began answering: the code to compare, and what approving needs.
pub struct AskApproval {
    id: LinkId,
    set: ContactSet,
    public: BoxPublic,
    n_nonce: [u8; 32],
    c_nonce: [u8; 32],
    code: String,
}

impl std::fmt::Debug for AskApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AskApproval").field("id", &hex(&self.id)).finish_non_exhaustive()
    }
}

impl AskApproval {
    /// The ask's id.
    pub fn id(&self) -> String {
        hex(&self.id)
    }

    /// The identity asking for its key back.
    pub fn owner(&self) -> SignPublic {
        self.set.owner()
    }

    /// The six digits the owner's new device shows. Approve only when the owner, on a call with this user, reads
    /// the same.
    pub fn code(&self) -> &str {
        &self.code
    }
}

impl crate::private::Keys {
    fn contacts_api(&self) -> Api {
        let (http, url, token) = self.http_parts();
        Api { http, url, token }
    }

    pub(crate) async fn save_recovery_contacts(&self, cards: &[AccountCard], threshold: u8) -> Result<(), Error> {
        // The server keeps contacts signed by the account's pinned identity, which this device's registration pins,
        // as `save_recovery` does.
        self.ensure_registered().await?;
        let set = ContactSet::seal(self.ring.account(), cards, threshold, self.now_ms()).map_err(crypto)?;
        let api = self.contacts_api();
        let body = json!({ "contacts": hex(&set.to_bytes().map_err(crypto)?) });
        let url = format!("{}/v1/recovery/contacts", api.url);
        json(api.http.put(url).bearer_auth(&api.token).json(&body).send().await).await.map(drop)
    }

    pub(crate) async fn recovery_contacts(&self) -> Result<Option<RecoveryContacts>, Error> {
        let set = match self.contacts_api().contact_set().await {
            Ok(set) => set,
            Err(Error::Server { status: 404, .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        if set.owner() != self.ring.account().identity_public() {
            return Err(bad("contacts of another identity"));
        }
        Ok(Some(RecoveryContacts {
            threshold: set.threshold(),
            contacts: set.contacts(),
            created_ms: set.created_ms(),
        }))
    }

    pub(crate) async fn delete_recovery_contacts(&self) -> Result<bool, Error> {
        let api = self.contacts_api();
        let url = format!("{}/v1/recovery/contacts", api.url);
        match json(api.http.delete(url).bearer_auth(&api.token).send().await).await {
            Ok(_) => Ok(true),
            Err(Error::Server { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn recovery_asks(&self) -> Result<Vec<PendingAsk>, Error> {
        let api = self.contacts_api();
        let url = format!("{}/v1/recovery/asks", api.url);
        let out = json(api.http.get(url).bearer_auth(&api.token).send().await).await?;
        let list = out.get("asks").and_then(|l| l.as_array()).ok_or_else(|| bad("the server sent no asks"))?;
        Ok(list
            .iter()
            .filter(|a| a.get("side").and_then(|s| s.as_str()) == Some("contact"))
            .filter_map(|a| {
                Some(PendingAsk {
                    id: a.get("id")?.as_str()?.to_owned(),
                    owner: a.get("owner")?.as_str()?.parse().ok()?,
                    created_ms: a.get("created_ms")?.as_i64()?,
                    expires_ms: a.get("expires_ms")?.as_i64()?,
                    challenged: a.get("challenged")?.as_bool()?,
                })
            })
            .collect())
    }

    pub(crate) async fn recovery_ask_begin(&self, id: &str) -> Result<AskApproval, Error> {
        let id = ask_id(id)?;
        let api = self.contacts_api();
        let ask = api.get(&id).await?;
        let public = field32(&ask, "public").map(BoxPublic).ok_or_else(|| bad("the server sent no public key"))?;
        let commit = field32(&ask, "commitment").ok_or_else(|| bad("the server sent no commitment"))?;
        let set =
            ask.get("contacts").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| bad("no contacts sent"))?;
        let set = ContactSet::from_bytes(&set).map_err(crypto)?;
        if !set.contacts().contains(&self.ring.account().identity_public()) {
            return Err(bad("this account isn't one of the asking account's contacts"));
        }
        let c_nonce = *teisync_crypto::keys::Secret::random().map_err(crypto)?.expose();
        api.put(&id, "challenge", json!({ "nonce": hex(&c_nonce) })).await?;
        let n_nonce = api.wait(&id, |a| field32(a, "reveal")).await?;
        // The server checked the reveal too; this device checks it itself.
        if commitment(&id, &public, &n_nonce) != commit {
            return Err(bad("the asking device's nonce doesn't match its commitment"));
        }
        let code = code(&id, &public, &n_nonce, &c_nonce);
        Ok(AskApproval { id, set, public, n_nonce, c_nonce, code })
    }

    pub(crate) async fn recovery_ask_approve(&self, approval: &AskApproval) -> Result<(), Error> {
        let a = approval;
        let account = self.ring.account();
        let me = account.identity_public();
        // The share went to the box key the card named then: the root key's, or a random one after a revoke.
        let share = match a.set.share_recipient(&me) {
            Some(r) if r == account.box_public() => a.set.open_share(account),
            Some(r) => match self.ring.boxes().iter().find(|b| b.public() == r) {
                Some(b) => a.set.open_share_box(&me, b),
                None => return Err(Error::NotConfigured("this device doesn't hold the box key the share went to")),
            },
            None => return Err(bad("this account isn't one of the asking account's contacts")),
        }
        .map_err(crypto)?;
        let answer = ShareAnswer::new(account, &a.set, &share, &a.id, a.public, &a.n_nonce, &a.c_nonce)
            .and_then(|x| x.to_bytes())
            .map_err(crypto)?;
        self.contacts_api().put(&a.id, "answer", json!({ "answer": hex(&answer) })).await
    }

    pub(crate) async fn recovery_ask_deny(&self, id: &str) -> Result<(), Error> {
        self.contacts_api().delete(&ask_id(id)?).await
    }
}
