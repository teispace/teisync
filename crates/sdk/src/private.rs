//! Private spaces (design §7): end-to-end encrypted, with keys that travel through the server without it being
//! able to read them.
//!
//! The account's keys come from the host ([`crate::Config::account`]): the SDK keeps them in memory only and
//! never writes the root key to the database. The keyring ([`StoreKeyring`]) lives in the device database; epoch
//! keys and this device's key seeds are sealed under the account's vault key there.
//!
//! The control plane is HTTP, with the sync token: after sign-in a background task registers this device
//! (`POST /v1/devices` with its certificate and the account's card) and announces the device in each private space
//! it joins. Creating a space and changing its members post signed key events (`POST /v1/spaces/{id}/keys`) in one
//! batch, so a removal and its new epoch key land together. Every member's devices receive the events on their
//! sync connection, in order; so does this one, which is how its own changes take effect.
//!
//! **Who may create:** any signed-in account can create a private space through `POST /v1/spaces`; it starts as
//! the space's only member and admin. Members are then managed only through the signed membership log, which the
//! server mirrors into its member table. The admin API still creates readable and server spaces, and can create a
//! private space for an app's backend: its first admin member then writes the log's first entry with
//! [`Client::start_private_space`](crate::Client::start_private_space).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use teisync_client::{Keyring, StoreKeyring};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::recovery::{Envelope, RecoveryCode};
use teisync_foundation::{AccountId, Clock, Seq, SpaceId};
use teisync_store::Store;
use tokio::sync::{Notify, mpsc};

use crate::http::{hex, json, unhex};
use crate::{Cmd, Error};

/// How long the announcer waits between checks when nothing happens.
const IDLE: Duration = Duration::from_secs(30);
/// How long it waits after a failure.
const RETRY: Duration = Duration::from_secs(5);

/// The keys half of a client: device registration, announcements, and membership changes.
pub(crate) struct Keys {
    http: reqwest::Client,
    url: String,
    token: Mutex<String>,
    pub(crate) ring: Arc<StoreKeyring>,
    store: Arc<Mutex<Store>>,
    clock: Arc<dyn Clock>,
    cmds: mpsc::UnboundedSender<Cmd>,
    pub(crate) changed: Arc<Notify>,
    registered: tokio::sync::Mutex<bool>,
    on: AtomicBool,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").field("url", &self.url).finish_non_exhaustive()
    }
}

/// Parts for [`Keys::new`].
pub(crate) struct KeysParts {
    pub(crate) url: String,
    pub(crate) token: String,
    pub(crate) ring: Arc<StoreKeyring>,
    pub(crate) store: Arc<Mutex<Store>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) cmds: mpsc::UnboundedSender<Cmd>,
    pub(crate) changed: Arc<Notify>,
}

impl Keys {
    pub(crate) fn new(p: KeysParts) -> Result<Self, Error> {
        Ok(Self {
            http: crate::http::client()?,
            url: p.url.trim_end_matches('/').to_owned(),
            token: Mutex::new(p.token),
            ring: p.ring,
            store: p.store,
            clock: p.clock,
            cmds: p.cmds,
            changed: p.changed,
            registered: tokio::sync::Mutex::new(false),
            on: AtomicBool::new(false),
        })
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn token(&self) -> String {
        self.token.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) async fn set_token(&self, token: &str) {
        token.clone_into(&mut self.token.lock().unwrap_or_else(PoisonError::into_inner));
        *self.registered.lock().await = false;
        self.changed.notify_one();
    }

    pub(crate) fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::Relaxed);
        self.changed.notify_one();
    }

    /// Registers this device's certificate and the account's card once per token.
    pub(crate) async fn ensure_registered(&self) -> Result<(), Error> {
        let mut done = self.registered.lock().await;
        if *done {
            return Ok(());
        }
        let cert = self.ring.cert(self.clock.now_ms()).to_bytes().map_err(keys_err)?;
        let card = self.ring.card().map_err(Error::Keys)?.to_bytes().map_err(keys_err)?;
        let body = json!({ "cert": hex(&cert), "card": hex(&card) });
        json(self.http.post(format!("{}/v1/devices", self.url)).bearer_auth(self.token()).json(&body).send().await)
            .await?;
        *done = true;
        Ok(())
    }

    /// The background task: registers after sign-in and announces this device in spaces it joined.
    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            let wait = if self.on.load(Ordering::Relaxed) {
                match self.announce().await {
                    Ok(()) => IDLE,
                    Err(_) => RETRY,
                }
            } else {
                IDLE
            };
            let _ = tokio::time::timeout(wait, self.changed.notified()).await;
            if Arc::strong_count(&self) == 1 {
                return;
            }
        }
    }

    async fn announce(&self) -> Result<(), Error> {
        self.ensure_registered().await?;
        for space in self.ring.unannounced() {
            let event = self.ring.device_event(self.clock.now_ms()).map_err(Error::Keys)?;
            self.post(space, vec![event]).await?;
        }
        Ok(())
    }

    /// Posts key events to `space` and applies them here at once when nothing came between (the server relays
    /// them back too; the copy is skipped).
    pub(crate) async fn post(&self, space: SpaceId, events: Vec<Vec<u8>>) -> Result<(), Error> {
        self.ensure_registered().await?;
        let body = json!({ "events": events.iter().map(|e| hex(e)).collect::<Vec<_>>() });
        let url = format!("{}/v1/spaces/{space}/keys", self.url);
        let out = json(self.http.post(url).bearer_auth(self.token()).json(&body).send().await).await?;
        let seqs: Vec<u64> = out
            .get("seqs")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().filter_map(serde_json::Value::as_u64).collect())
            .unwrap_or_default();
        let (Some(first), Some(last)) = (seqs.first().copied(), seqs.last().copied()) else { return Ok(()) };
        let changed = {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if self.ring.key_cursor(space) == Some(Seq(first - 1)) {
                let mut changed = false;
                for (seq, e) in seqs.iter().zip(&events) {
                    changed |= self.ring.receive(&mut store, space, Seq(*seq), e)?;
                }
                changed
            } else {
                // Another event came first: these arrive through the sync connection. Until they're applied a
                // rotation isn't known here, so nothing in the space is sealed with the epoch it replaces.
                self.ring.hold(&mut store, space, Seq(last))?;
                false
            }
        };
        if changed {
            let _ = self.cmds.send(Cmd::KeysChanged);
            self.changed.notify_one();
        }
        Ok(())
    }

    /// Creates a private space on the server (or finds the one this account created with that id).
    pub(crate) async fn create_space(&self, space: SpaceId, kind: &str) -> Result<(), Error> {
        self.ensure_registered().await?;
        let body = json!({ "id": space.to_string(), "kind": kind });
        json(self.http.post(format!("{}/v1/spaces", self.url)).bearer_auth(self.token()).json(&body).send().await)
            .await?;
        Ok(())
    }

    /// Marks the space private here and posts its first key events.
    pub(crate) async fn start_space(&self, space: SpaceId) -> Result<(), Error> {
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.mark_private(&mut store, space).map_err(Error::Keys)?;
        }
        let events = self.ring.create_events(space, self.clock.now_ms()).map_err(Error::Keys)?;
        self.post(space, events).await
    }

    /// Seals the account's root key under `code` and stores the envelope as the account's `code` recovery
    /// (after registering this device, which pins the account's identity).
    pub(crate) async fn save_recovery(&self, code: &RecoveryCode) -> Result<(), Error> {
        self.ensure_registered().await?;
        let env = Envelope::seal(self.ring.account(), code).map_err(keys_err)?.to_bytes().map_err(keys_err)?;
        let url = format!("{}/v1/recovery/{RECOVERY_CODE}", self.url);
        let body = json!({ "envelope": hex(&env) });
        json(self.http.put(url).bearer_auth(self.token()).json(&body).send().await).await?;
        Ok(())
    }

    /// An account's card, checked.
    pub(crate) async fn card_of(&self, account: AccountId) -> Result<AccountCard, Error> {
        let url = format!("{}/v1/accounts/{account}/card", self.url);
        let out = json(self.http.get(url).bearer_auth(self.token()).send().await).await?;
        let bytes = out.get("card").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| Error::Server {
            status: 502,
            message: "the server sent no card".into(),
            kind: None,
        })?;
        AccountCard::from_bytes(&bytes).map_err(keys_err)
    }
}

fn keys_err(e: teisync_crypto::CryptoError) -> Error {
    Error::Keys(teisync_client::KeysError::Crypto(e))
}

/// The recovery method name of a recovery code.
const RECOVERY_CODE: &str = "code";

/// Fetches the signed-in account's recovery envelope and opens it with `code` (see [`crate::recover`]).
pub(crate) async fn recover(
    url: &str,
    token: &str,
    code: &RecoveryCode,
) -> Result<teisync_crypto::keys::AccountKeys, Error> {
    let http = crate::http::client()?;
    let url = format!("{}/v1/recovery/{RECOVERY_CODE}", url.trim_end_matches('/'));
    let out = json(http.get(url).bearer_auth(token).send().await).await?;
    let bytes = out.get("envelope").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| Error::Server {
        status: 502,
        message: "the server sent no envelope".into(),
        kind: None,
    })?;
    Envelope::from_bytes(&bytes).and_then(|e| e.open(code)).map_err(keys_err)
}
