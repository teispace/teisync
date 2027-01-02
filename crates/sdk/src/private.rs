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
//! **Revoking a device** ([`Client::revoke_device`](crate::Client::revoke_device)) removes it on the server, then
//! moves the account to a new random box key that only the remaining devices get (`PUT /v1/account/box`), and in
//! each private space moves this account's box in the log and starts a new epoch wrapped to box keys the revoked
//! device doesn't hold. The background task finishes what a failure or a restart left undone: it publishes a
//! box key made here, rekeys spaces whose log names an older box, fetches the account box when wraps wait for
//! it, and grants the box to a device of the account that joined later.
//!
//! **Conflicts.** Every membership change is built from this device's copy of the log and names the index it
//! extends; the server takes it only at the head (else 409). The client then waits for the events it missed to
//! arrive on the sync connection and builds the change again ([`Keys::caught_up`]), so apps don't retry.
//!
//! **Leaving** posts the account's own signed `Leave`. It can't start the next epoch (it would know the key), so
//! the background task of every remaining member's device does: the first rotation the server takes wins, and the
//! others' conflicts are dropped. Until it lands no device seals anything new in the space. The spaces under a parent
//! follow it the same way when someone leaves the parent, and any member of the parent may start their epochs. **Deleting** posts an
//! admin's signed `Delete` to `POST /v1/spaces/{id}/delete`, and the server erases the space.
//!
//! **Invite codes** let an admin invite someone without knowing their account: the admin's device makes a code
//! and files the invitation under an id derived from it (`POST /v1/spaces/{id}/invites`); the invitee's device
//! claims it with the account's card (`POST /v1/invites/{id}/claim`) and learns what it offers; the server puts
//! the claim in the space's key log, and the background task of an admin's device checks it and invites the card
//! with the usual signed entry. The invitee then accepts as for any invitation.
//!
//! **Who may create:** any signed-in account can create a private space through `POST /v1/spaces`; it starts as
//! the space's only member and admin. Members are then managed only through the signed membership log, which the
//! server mirrors into its member table. The admin API still creates readable and server spaces, and can create a
//! private space for an app's backend: its first admin member then writes the log's first entry with
//! [`Client::start_private_space`](crate::Client::start_private_space).
//!
//! **Opening a space the server made private** ([`Client::open_private_space`](crate::Client::open_private_space)):
//! a private personal space, say. The device marks it private at once, so writes made before the first connection
//! wait sealed, and keeps a pending start in its keyring; the background task posts the log's first events once a
//! handshake lists the space as private with this account as admin. A space's mode is fixed: nothing here migrates a
//! readable space.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use serde_json::json;
use teisync_client::SyncStatus;
use teisync_client::{Keyring, KeysError, StoreKeyring};
use teisync_crypto::delivery::{AccountBox, AccountCard};
use teisync_crypto::identity::{IdentityChange, IdentityLink};
use teisync_crypto::invite::InviteCode;
use teisync_crypto::keys::{AccountKeys, BoxPublic, DeviceCert};
use teisync_crypto::membership::ROLE_ADMIN;
use teisync_crypto::recovery::{Envelope, PasskeyWrap, RecoveryCode, passkey_ref};
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{AccountId, Clock, DeviceId, ErrorKind, Seq, SpaceGrant, SpaceId, SpaceMode};
use teisync_store::Store;
use tokio::sync::{Notify, mpsc, watch};

use crate::http::{hex, json, unhex};
use crate::sync_info::LastError;
use crate::{Cmd, Error, SyncError};

/// The longest the key task sleeps when nothing happens: a safety net for an event it missed. Events wake it at
/// once (keys or membership changed, a token, start and stop, a reconnect, a box key due), so an idle phone isn't
/// woken for it.
const IDLE: Duration = Duration::from_secs(60 * 60);
/// How long it waits after a failure, doubling up to [`RETRY_MAX`] while failures go on; a reconnect retries at
/// once.
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);
/// The longest pause while the client is live and this device's registration is on its way: its changes to private
/// spaces wait for it.
const REGISTER_RETRY_MAX: Duration = Duration::from_secs(15);
/// While wraps wait for a box key this device has no grant of yet (it joined after the account's box moved), it
/// asks for the account box again after this, doubling up to [`BOX_RETRY_MAX`]: another device of the account
/// adds a grant once it sees this one announce itself.
const BOX_RETRY: Duration = Duration::from_secs(1);
const BOX_RETRY_MAX: Duration = Duration::from_secs(300);
/// How long, in all, a membership change waits for this device to catch up with a log that moved on before it
/// gives the conflict back (the events it missed come on the sync connection, so offline it waits this long).
const CATCH_UP: Duration = Duration::from_secs(10);
/// The most times a membership change is built and posted.
const CATCH_UP_TRIES: u32 = 8;

/// One of the account's devices, as the server lists it (its certificate checked against the account identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDevice {
    /// The device.
    pub device: DeviceId,
    /// When it registered (Unix milliseconds).
    pub created_ms: i64,
    /// When it was revoked; `None` while active.
    pub revoked_ms: Option<i64>,
    /// Its box key (the account box is sealed to it).
    pub(crate) to: Recipient,
}

/// How long [`Keys::hand_over`] at least watches for the new device to move the account's keys on.
const REKEY_SEEN: Duration = Duration::from_secs(10);

/// A finished hand-over ([`Client::hand_over`](crate::Client::hand_over)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandedOver {
    /// The new device.
    pub device: DeviceId,
    /// Whether this device saw the new one move the account's keys on (a box key this one has no grant for), or there
    /// was nothing sealed to move them for yet (no private space, and no box key but the one the root key derives).
    /// `false`: the new device does so once it hears of the removal; keep it online and signed in until then.
    pub rekeyed: bool,
}

/// This device's outbox, closed while it hands its account over: opened again when dropped, unless the hand-over
/// went through ([`OutboxClosed::keep`]).
struct OutboxClosed<'a> {
    store: &'a Mutex<Store>,
    keep: bool,
}

impl<'a> OutboxClosed<'a> {
    /// Checks the outbox is empty and closes it under one lock: a write lands before (and is seen) or is refused.
    fn close(store: &'a Mutex<Store>) -> Result<Self, Error> {
        let mut s = store.lock().unwrap_or_else(PoisonError::into_inner);
        if s.pending_count()? > 0 || s.pending_uploads()? > 0 {
            return Err(Error::NotConfigured(
                "changes or uploads haven't reached the server yet: flush them, or discard them, first",
            ));
        }
        s.close_outbox(true);
        Ok(Self { store, keep: false })
    }

    /// Keeps the outbox closed for good (the device left its account).
    fn keep(mut self) {
        self.keep = true;
    }
}

impl Drop for OutboxClosed<'_> {
    fn drop(&mut self) {
        if !self.keep {
            self.store.lock().unwrap_or_else(PoisonError::into_inner).close_outbox(false);
        }
    }
}

/// An invite code an admin made ([`Client::create_invite`](crate::Client::create_invite)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedInvite {
    /// The code to pass on, `XXXX-XXXX-XXXX-XXXX`. Shown once: the server never sees it.
    pub code: String,
    /// The invitation's id, to list or revoke it.
    pub id: [u8; 16],
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
}

/// An open invitation of a space, as the server lists it to its admins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenInvite {
    /// Its id.
    pub id: [u8; 16],
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// Someone claimed it (it can't be used again).
    pub claimed: bool,
}

/// What a redeemed code offers ([`Client::redeem_invite`](crate::Client::redeem_invite)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedeemedInvite {
    /// The space.
    pub space: SpaceId,
    /// The role it offers.
    pub role: u16,
    /// Whether the account will read what was written before it joined.
    pub history: bool,
}

/// How far a private space is on this device ([`Client::private_state`](crate::Client::private_state)), for a space
/// opened with [`Client::open_private_space`](crate::Client::open_private_space). A query: read it again when the UI
/// shows it (after [`Client::changes`](crate::Client::changes) or a status change, say).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateState {
    /// Not private on this device: it was never opened here, and no key of it arrived.
    NotOpened,
    /// Private on this device, without a key yet: waiting for the first connection, for the server to list the
    /// space, or for its key log to start (here, or on another device of the account). Writes wait on this device
    /// and are sealed once the key arrives.
    Waiting,
    /// This device holds a key of the space: writes are sealed and sync.
    Private,
    /// Failed: the server keeps the space readable (or server mode). A space's mode is fixed, so it never becomes
    /// private. At the handshake that tells, the space is plain on this device again, unless writes made while it
    /// was private here wait: they never go up plain, so they stay here until the app discards them, or a handshake
    /// leaves the space out and they move to what couldn't sync.
    NotPrivateOnServer,
    /// Failed: the space has no key log yet and this account isn't its admin, so it can't start one.
    NotAdmin,
    /// Failed: the last handshake didn't list the space for this account (a wrong id, or not a member). Looked at
    /// again at every handshake.
    NotMember,
    /// The space's rules policy needs a newer schema than this app's (design §7.3): this device neither seals nor
    /// opens there, and its writes wait, until the app updates.
    NeedsUpdate,
}

impl PrivateState {
    /// The state of `space` from this device's keyring and the spaces of its last handshake (`grants`; `listed`:
    /// a handshake happened).
    /// `schema`: this app's schema version.
    pub(crate) fn of(ring: &StoreKeyring, grants: &[SpaceGrant], listed: bool, space: SpaceId, schema: u32) -> Self {
        if ring.min_rules(space) > schema {
            return Self::NeedsUpdate;
        }
        if ring.holds_any_key(space) {
            return Self::Private;
        }
        // Opened here: still private here, or made plain again once the server listed it readable.
        if !ring.is_private(space) && !ring.start_pending(space) {
            return Self::NotOpened;
        }
        match grants.iter().find(|g| g.space == space) {
            Some(g) if g.mode != SpaceMode::Private => Self::NotPrivateOnServer,
            Some(g) if g.role != u32::from(ROLE_ADMIN) && ring.log(space).is_none() => Self::NotAdmin,
            None if listed => Self::NotMember,
            _ => Self::Waiting,
        }
    }
}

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
    /// One rekey at a time (an explicit revoke and the background task).
    rekeying: tokio::sync::Mutex<()>,
    /// The box key this device made last, and the account's devices that were removed already then: it was never given
    /// to them, so a revoke of one of them that the app repeats needs no other.
    moved_without: Mutex<Option<(BoxPublic, HashSet<DeviceId>)>>,
    /// When to ask for the account box again while wraps wait, and the wait after that.
    box_retry: Mutex<(std::time::Instant, Duration)>,
    /// Passes the background task made (for tests: an idle client makes none).
    passes: AtomicU64,
    /// The time (Unix milliseconds) the last pass looked at the MLS groups with: a turn of this device that came while
    /// the pass ran still counts as ahead ([`Keys::turn_wait`]). The time the pass began, when it failed before that.
    #[cfg(feature = "mls")]
    mls_looked: AtomicU64,
    /// Counts key events this device received (see [`Keys::caught_up`]).
    received: Arc<watch::Sender<u64>>,
    /// Why sync last stopped working, as the app reads it: a refused registration is one.
    last_error: LastError,
    /// The registration refused last, as `last_error` says it.
    refused: Mutex<Option<SyncError>>,
    /// The account moved to another root key here: this client does no more key work (open it again with the new
    /// key).
    retired: AtomicBool,
    /// Spaces whose first key events the server refused (or found started) on this connection: not posted again
    /// until the next one.
    start_refused: Mutex<HashSet<SpaceId>>,
    /// Spaces whose rules policies the server refused on this connection (a server from before policies, say): not
    /// posted again until the next one.
    policy_refused: Mutex<HashSet<SpaceId>>,
    /// Check the account's device list for removed devices that still hold the account box (at start and after
    /// every reconnect: an admin may have removed one meanwhile).
    check_devices: AtomicBool,
    /// The account's active devices as last listed, and whether each has an ML-KEM key.
    active: Mutex<Option<HashSet<(DeviceId, bool)>>>,
    /// Look for devices of the account that have no grant of its box ([`Keys::top_up`]): the connection came back, or the
    /// list has a new one.
    look_for_new: AtomicBool,
    /// Whether the client was connected when the background task's last pass began.
    live: AtomicBool,
}

impl Drop for Keys {
    fn drop(&mut self) {
        // The background task holds a weak reference: wake it so it sees the client is gone and ends.
        self.changed.notify_one();
    }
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
    pub(crate) received: Arc<watch::Sender<u64>>,
    pub(crate) last_error: LastError,
}

impl Keys {
    pub(crate) fn new(p: KeysParts) -> Result<Self, Error> {
        p.ring.await_registration();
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
            rekeying: tokio::sync::Mutex::new(()),
            moved_without: Mutex::new(None),
            box_retry: Mutex::new((std::time::Instant::now(), BOX_RETRY)),
            passes: AtomicU64::new(0),
            #[cfg(feature = "mls")]
            mls_looked: AtomicU64::new(0),
            received: p.received,
            last_error: p.last_error,
            refused: Mutex::new(None),
            retired: AtomicBool::new(false),
            start_refused: Mutex::new(HashSet::new()),
            policy_refused: Mutex::new(HashSet::new()),
            check_devices: AtomicBool::new(true),
            active: Mutex::new(None),
            look_for_new: AtomicBool::new(false),
            live: AtomicBool::new(false),
        })
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn token(&self) -> String {
        self.token.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The HTTP client, the server's URL and the current token (for device links).
    pub(crate) fn http_parts(&self) -> (reqwest::Client, String, String) {
        (self.http.clone(), self.url.clone(), self.token())
    }

    pub(crate) async fn set_token(&self, token: &str) {
        token.clone_into(&mut self.token.lock().unwrap_or_else(PoisonError::into_inner));
        *self.registered.lock().await = false;
        self.changed.notify_one();
    }

    pub(crate) fn set_on(&self, on: bool) {
        self.on.store(on && !self.retired.load(Ordering::Relaxed), Ordering::Relaxed);
        self.changed.notify_one();
    }

    /// Registers this device's certificate and the account's card once per token, and again when the server lost them
    /// ([`StoreKeyring::registration_lost`]).
    pub(crate) async fn ensure_registered(&self) -> Result<(), Error> {
        let mut done = self.registered.lock().await;
        if *done && self.ring.registered() {
            return Ok(());
        }
        *done = false;
        let cert = self.ring.cert(self.clock.now_ms()).to_bytes().map_err(keys_err)?;
        let card = self.ring.card().map_err(Error::Keys)?.to_bytes().map_err(keys_err)?;
        let body = json!({ "cert": hex(&cert), "card": hex(&card) });
        let sent =
            self.http.post(format!("{}/v1/devices", self.url)).bearer_auth(self.token()).json(&body).send().await;
        self.registration_answered(json(sent).await.map(drop))?;
        *done = true;
        drop(done);
        // The server lists this device with its ML-KEM key from now on, so a classic grant to it is a downgrade.
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.set_pq_registered(&mut store)?;
        }
        // Catch up with a box key the account moved to while this device was away.
        self.sync_box().await?;
        Ok(())
    }

    /// The server answered the registration. Taken, or refused (400, 403): sealed changes go up from now on, and the
    /// server says what becomes of them. After any other failure they wait for the next try. A refusal shows in
    /// [`crate::SyncInfo::last_error`] until the registration is taken, and so does any other answer that won't change
    /// by itself (a proxy's, or a wrong URL's).
    fn registration_answered(&self, answer: Result<(), Error>) -> Result<(), Error> {
        let refused = match &answer {
            Ok(()) => None,
            Err(Error::Server { status: 401 | 408 | 429, .. }) => return answer,
            Err(e @ Error::Server { status: status @ (400..=499 | 501), message, .. }) => {
                let why = if message.is_empty() { format!("HTTP {status}") } else { message.clone() };
                Some(SyncError { kind: e.kind(), message: format!("the server didn't register this device: {why}") })
            }
            Err(_) => return answer,
        };
        let before = {
            let mut last = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *last, refused.clone())
        };
        {
            let mut shown = self.last_error.lock().unwrap_or_else(PoisonError::into_inner);
            if refused.is_some() || before.is_some() && *shown == before {
                *shown = refused;
            }
        }
        let judged = matches!(answer, Ok(()) | Err(Error::Server { status: 400 | 403, .. }));
        if judged && self.ring.registration_answered() {
            let _ = self.cmds.send(Cmd::KeysChanged);
        }
        answer
    }

    /// Takes the account's newest box keys from the server, when it has newer ones than this device.
    async fn sync_box(&self) -> Result<(), Error> {
        let Some(ab) = self.fetch_box().await? else { return Ok(()) };
        // No grant for this device yet: another device of the account adds one when it sees this one.
        if ab.generation() < self.ring.box_generation()
            || ab.boxk() == self.ring.box_public()
            || !ab.devices().any(|d| d == self.ring.device_id())
        {
            return Ok(());
        }
        let changed = {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.add_box(&mut store, &ab)?
        };
        if changed {
            let _ = self.cmds.send(Cmd::KeysChanged);
        }
        Ok(())
    }

    async fn fetch_box(&self) -> Result<Option<AccountBox>, Error> {
        let url = format!("{}/v1/account/box", self.url);
        match json(self.http.get(url).bearer_auth(self.token()).send().await).await {
            Ok(out) => {
                let bytes = out.get("box").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| Error::Server {
                    status: 502,
                    message: "the server sent no box".into(),
                    kind: None,
                    retry_after_ms: None,
                })?;
                Ok(Some(AccountBox::from_bytes(&bytes).map_err(keys_err)?))
            }
            Err(Error::Server { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn publish_box(&self, ab: &AccountBox) -> Result<(), Error> {
        let card = self.ring.card()?.to_bytes().map_err(keys_err)?;
        let body = json!({ "card": hex(&card), "box": hex(&ab.to_bytes().map_err(keys_err)?) });
        let url = format!("{}/v1/account/box", self.url);
        json(self.http.put(url).bearer_auth(self.token()).json(&body).send().await).await?;
        Ok(())
    }

    /// The account's devices, as the server lists them; certificates that don't verify against this account's
    /// identity are left out.
    pub(crate) async fn devices(&self) -> Result<Vec<AccountDevice>, Error> {
        Ok(self.listed().await?.into_iter().map(|(d, _)| d).collect())
    }

    /// [`Keys::devices`] with their certificates. Has the background task look whether one that is new since the last time
    /// needs the account's box key ([`Keys::top_up`]).
    async fn listed(&self) -> Result<Vec<(AccountDevice, DeviceCert)>, Error> {
        let out =
            json(self.http.get(format!("{}/v1/devices", self.url)).bearer_auth(self.token()).send().await).await?;
        let me = self.ring.account().identity_public();
        let list = out.get("devices").and_then(|d| d.as_array()).cloned().unwrap_or_default();
        let listed: Vec<(AccountDevice, DeviceCert)> = list
            .iter()
            .filter_map(|d| {
                let cert = DeviceCert::from_bytes(&unhex(d.get("cert")?.as_str()?)?).ok()?;
                let (device, public) = cert.verify().ok()?;
                let ok = cert.account == me && d.get("device")?.as_str()?.parse::<DeviceId>().ok()? == device;
                ok.then(|| {
                    let listed = AccountDevice {
                        device,
                        created_ms: d.get("created_ms").and_then(serde_json::Value::as_i64).unwrap_or(0),
                        revoked_ms: d.get("revoked_ms").and_then(serde_json::Value::as_i64),
                        to: Recipient { boxk: public.boxk, pq: public.pq },
                    };
                    (listed, cert)
                })
            })
            .collect();
        let active = listed.iter().filter(|(d, _)| d.revoked_ms.is_none());
        let active: HashSet<_> = active.map(|(d, _)| (d.device, d.to.pq.is_some())).collect();
        let before = self.active.lock().unwrap_or_else(PoisonError::into_inner).replace(active.clone());
        if before.is_some_and(|b| !active.is_subset(&b)) {
            self.look_for_new.store(true, Ordering::Relaxed);
            self.changed.notify_one();
        }
        Ok(listed)
    }

    /// Removes `device` on the server, then moves the account's keys on (see [`Keys::rekey`]).
    pub(crate) async fn revoke(&self, device: DeviceId) -> Result<(), Error> {
        if device == self.ring.device_id() {
            return Err(Error::NotConfigured("a device can't revoke itself"));
        }
        self.ensure_registered().await?;
        let url = format!("{}/v1/devices/{device}", self.url);
        let before = match json(self.http.delete(url).bearer_auth(self.token()).send().await).await {
            Ok(_) => false,
            // It was revoked already; the keys still move on, unless they did when this was asked for before.
            Err(Error::Server { status: 404, .. }) => true,
            Err(e) => return Err(e),
        };
        let _one = self.rekeying.lock().await;
        let moved = before && {
            let last = self.moved_without.lock().unwrap_or_else(PoisonError::into_inner);
            last.as_ref().is_some_and(|(key, gone)| *key == self.ring.box_public() && gone.contains(&device))
        };
        // And the server has that box: not none, another device's, or one that was granted to this one again.
        let moved = moved
            && self
                .fetch_box()
                .await?
                .is_some_and(|ab| ab.boxk() == self.ring.box_public() && ab.hybrid_for(device).is_none());
        self.rekey_locked(!moved, Some(device)).await
    }

    /// Hands the account over to the device a link approved here (the new phone), then removes this one (design
    /// §7.4, moving to a new phone). From the start until it fails, or for good once it succeeded, this device's
    /// outbox is closed (`Store::close_outbox`), so nothing written after the check that it is empty is lost.
    /// Waits up to `wait` for the one active device of the account that wasn't listed when this device began
    /// answering the link (`before`), makes sure it can open the account's current box (grants it one now when it
    /// has none), removes this device on the server and retires this client. The removal reaches the account's other
    /// connections (the server closes them, reason `devices`), and the new device moves the account's keys on
    /// ([`Keys::drop_removed`]); this watches for that too, within what is left of `wait` (at least [`REKEY_SEEN`]),
    /// and says whether it saw it.
    pub(crate) async fn hand_over(&self, before: &[DeviceId], wait: Duration) -> Result<HandedOver, Error> {
        let me = self.ring.device_id();
        let deadline = tokio::time::Instant::now() + wait;
        let closed = OutboxClosed::close(&self.store)?;
        self.ensure_registered().await?;
        let mut pause = Duration::from_millis(100);
        let (to, active) = loop {
            let active = self.active_boxes().await?;
            let joined: Vec<DeviceId> =
                active.iter().map(|(d, _)| *d).filter(|d| *d != me && !before.contains(d)).collect();
            match joined.as_slice() {
                [one] => break (*one, active),
                [] => {}
                _ => {
                    return Err(Error::NotConfigured(
                        "more than one device joined the account since this link began: revoke the one that isn't \
                         the new phone, or revoke this one from the new phone",
                    ));
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(Error::NotConfigured("the new device hasn't signed in with the account's keys yet"));
            }
            tokio::time::sleep(pause.min(deadline - now)).await;
            pause = (pause * 2).min(Duration::from_secs(1));
        };
        {
            let _one = self.rekeying.lock().await;
            // A box key made here that the server doesn't have yet goes first: the new device's grant is in it.
            if self.ring.box_pending() {
                let ab = self.ring.account_box(&active)?.ok_or(Error::NotConfigured("no box key"))?;
                self.publish_or_adopt(&ab).await?;
            }
            self.sync_box().await?;
            if let Some(current) = self.fetch_box().await? {
                let pq = active.iter().find(|(d, _)| *d == to).is_some_and(|(_, r)| r.pq.is_some());
                let granted = current.hybrid_for(to).is_some_and(|hybrid| hybrid || !pq);
                if !granted {
                    if current.generation() != self.ring.box_generation() {
                        return Err(Error::NotConfigured(
                            "this device isn't on the account's newest box key: it can't hand it over",
                        ));
                    }
                    let ab = self.ring.account_box(&active)?.ok_or(Error::NotConfigured("no box key"))?;
                    self.publish_box(&ab).await?;
                }
            }
            // No box on the server: every device of the account derives it from the root key, the new one too.
        }
        // Nothing sealed is at stake yet (no private space, the box still the one the root key derives): the new
        // device moves the keys on once there is (as `drop_removed` does), and there is nothing to watch for now.
        let nothing_sealed = self.ring.box_generation() == 0 && !self.ring.in_private_space();
        let url = format!("{}/v1/devices/{me}", self.url);
        match json(self.http.delete(url).bearer_auth(self.token()).send().await).await {
            // 404: removed already (an earlier try that lost its answer).
            Ok(_) | Err(Error::Server { status: 404, .. }) => {}
            Err(e) => return Err(e),
        }
        // Removed: the outbox stays closed for good.
        closed.keep();
        self.retired.store(true, Ordering::Relaxed);
        self.set_on(false);
        let until = deadline.max(tokio::time::Instant::now() + REKEY_SEEN);
        let mut rekeyed = nothing_sealed;
        loop {
            // The box the new device moved to has no grant for this one (there was no box before, or it had one).
            rekeyed = rekeyed || matches!(self.fetch_box().await, Ok(Some(ab)) if ab.hybrid_for(me).is_none());
            let now = tokio::time::Instant::now();
            if rekeyed || now >= until {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200).min(until - now)).await;
        }
        Ok(HandedOver { device: to, rekeyed })
    }

    /// Moves the account to a new root key ("lock everything", design §7.3): makes it, hands it to the devices in
    /// `keep` (active devices of the account, sealed to each one's own box key), has the server re-pin the account
    /// to the new identity (every other device is removed, every recovery envelope deleted), and moves this
    /// device's keyring to it. Returns the new keys; this client is retired (see [`Keys::adopt`]).
    pub(crate) async fn rotate_account(&self, keep: &[DeviceId]) -> Result<AccountKeys, Error> {
        let _one = self.rekeying.lock().await;
        self.ensure_registered().await?;
        let listed = self.listed().await?;
        let mut to = Vec::new();
        for d in keep.iter().filter(|d| **d != self.ring.device_id()) {
            let (found, _) = listed
                .iter()
                .find(|(l, _)| l.device == *d && l.revoked_ms.is_none())
                .ok_or(Error::NotConfigured("a device to keep must be an active device of this account"))?;
            to.push((*d, found.to.clone()));
        }
        let new = AccountKeys::generate().map_err(keys_err)?;
        let change = IdentityChange::new(self.ring.account(), &new, &to, self.now_ms()).map_err(keys_err)?;
        let card = AccountCard::new(&new).map_err(keys_err)?;
        {
            // Kept here first: if this device stops after the server took the change, `adopt_change` finishes.
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.stash_pending_root(&mut store, &new)?;
        }
        let body = json!({
            "change": hex(&change.to_bytes().map_err(keys_err)?),
            "card": hex(&card.to_bytes().map_err(keys_err)?),
            "device": self.ring.device_id().to_string(),
        });
        let url = format!("{}/v1/account/identity", self.url);
        json(self.http.put(url).bearer_auth(self.token()).json(&body).send().await).await?;
        self.adopt(&new, change.link())?;
        Ok(new)
    }

    /// Takes the account's new root key after another device moved it ([`Keys::rotate_account`]) and kept this
    /// one, or finishes a move this device started: `None` when the account's newest identity change doesn't start
    /// at this device's identity.
    pub(crate) async fn adopt_change(&self) -> Result<Option<AccountKeys>, Error> {
        let _one = self.rekeying.lock().await;
        let url = format!("{}/v1/account/identity", self.url);
        let bytes = match json(self.http.get(url).bearer_auth(self.token()).send().await).await {
            Ok(out) => out.get("change").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| no_field("change"))?,
            Err(Error::Server { status: 404, .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let change = IdentityChange::from_bytes(&bytes).map_err(keys_err)?;
        if change.link().old() != self.ring.account().identity_public() {
            return Ok(None);
        }
        let pending = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.pending_root(&store)?
        };
        let new = if let Some(p) = pending.filter(|p| p.identity_public() == change.link().new_identity()) {
            p
        } else {
            let device = self.ring.device_keys().ok_or(Error::NotConfigured("no device keys"))?;
            change.open(self.ring.account(), self.ring.device_id(), &device).map_err(keys_err)?
        };
        self.adopt(&new, change.link())?;
        Ok(Some(new))
    }

    /// Moves this device's keyring to `new` along `link`, and retires this client: no more key work, sync stops.
    /// The app keeps `new` in its key store and opens the client again with it; the background task then moves
    /// the account in each of its spaces (`Repin`, and a new epoch the old root key never gets).
    fn adopt(&self, new: &AccountKeys, link: &IdentityLink) -> Result<(), Error> {
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.adopt_identity(&mut store, new, link)?;
        }
        self.retired.store(true, Ordering::Relaxed);
        self.on.store(false, Ordering::Relaxed);
        let _ = self.cmds.send(Cmd::Stop);
        Ok(())
    }

    /// Moves the account to a new box key that only its active devices get, then rekeys every private space
    /// whose log names an older one. With `rotate` false, only finishes what is pending.
    pub(crate) async fn rekey(&self, rotate: bool) -> Result<(), Error> {
        let _one = self.rekeying.lock().await;
        self.rekey_locked(rotate, None).await
    }

    /// [`Keys::rekey`], with `rekeying` held by the caller. For a revoke the app asked for (of `device`), a space whose
    /// log moved on first is rekeyed again on the new head ([`Keys::rekey_space`]); otherwise a conflict is
    /// tried again by the background task once its keys synced. An error in one space doesn't stop the others; the first
    /// one is returned at the end.
    async fn rekey_locked(&self, rotate: bool, device: Option<DeviceId>) -> Result<(), Error> {
        if rotate {
            self.sync_box().await?;
        }
        let listed = self.listed().await?;
        // Not the device just revoked, even when the list still has it as active.
        let keep: Vec<(DeviceId, Recipient)> = listed
            .iter()
            .filter(|(d, _)| d.revoked_ms.is_none() && Some(d.device) != device)
            .map(|(d, _)| (d.device, d.to.clone()))
            .collect();
        let revoked: Vec<DeviceId> =
            listed.iter().filter(|(d, _)| d.revoked_ms.is_some()).map(|(d, _)| d.device).collect();
        let certs: Vec<DeviceCert> = listed.into_iter().map(|(_, c)| c).collect();
        if rotate {
            let ab = {
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                self.ring.set_box_pending(&mut store, true)?;
                self.ring.note_revoked(&mut store, &revoked)?;
                let ab = self.ring.rotate_box(&mut store, &keep)?;
                let gone = revoked.iter().copied().chain(device).collect();
                *self.moved_without.lock().unwrap_or_else(PoisonError::into_inner) = Some((ab.boxk(), gone));
                ab
            };
            self.publish_or_adopt(&ab).await?;
        } else if self.ring.box_pending() {
            let ab = self.ring.account_box(&keep)?.ok_or(Error::NotConfigured("no box key"))?;
            self.publish_or_adopt(&ab).await?;
        }
        let mut first = None;
        let deadline = tokio::time::Instant::now() + CATCH_UP;
        for space in self.ring.stale_spaces() {
            let posted = if device.is_some() {
                self.rekey_space(space, &certs, deadline).await
            } else {
                match self.rekey_events(space, &certs) {
                    Ok(Some(events)) => self.post(space, events).await,
                    Ok(None) => continue,
                    Err(e) => Err(e),
                }
            };
            if let Err(e) = posted {
                first.get_or_insert(e);
            }
        }
        // The app's revoke isn't done while a space can't take its new epoch yet: the background task starts it then.
        let waits = || {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.stale_when_in_step(&store)
        };
        if device.is_some() && waits()? {
            first.get_or_insert(Error::Server {
                status: 409,
                message: "a space's key log isn't in step with the restored server yet".into(),
                kind: Some(ErrorKind::Conflict),
                retry_after_ms: None,
            });
        }
        first.map_or(Ok(()), Err)
    }

    /// The events that move `space` to a new epoch, with the device certificates its log lacks: `None` when it
    /// needs none.
    fn rekey_events(&self, space: SpaceId, certs: &[DeviceCert]) -> Result<Option<Vec<Vec<u8>>>, Error> {
        let Some(rekey) = self.ring.rekey_events(space)? else { return Ok(None) };
        let mut events = self.ring.missing_certs(space, certs)?;
        events.extend(rekey);
        Ok(Some(events))
    }

    /// Rekeys `space`, and when its log moved on first (409: another member's change, or another device of this
    /// account rekeying for the same removal) waits for this space's log to move here and builds the rekey again on
    /// the new head. Each try waits for this space's log to move first (events of other spaces don't count), so a
    /// rekey of many events another device posted is followed event by event without running out of tries; the
    /// `deadline` shared by every space of one revoke bounds it, so the whole revoke waits at most [`CATCH_UP`].
    async fn rekey_space(
        &self,
        space: SpaceId,
        certs: &[DeviceCert],
        deadline: tokio::time::Instant,
    ) -> Result<(), Error> {
        loop {
            self.settled_by(space, deadline).await;
            // Watched from before the attempt, so events that land while it runs count.
            let mut moved = self.received.subscribe();
            let before = self.ring.key_cursor(space);
            let posted = match self.rekey_events(space, certs)? {
                Some(events) => self.post(space, events).await,
                // Nothing to build only because this device's last post to the space hasn't come back yet: not done.
                // It waits for the log to move, as after a conflict, and fails as one when it doesn't in time.
                None if self.ring.holding(space) => Err(Error::Server {
                    status: 409,
                    message: "this device's last key events of the space haven't come back yet".into(),
                    kind: Some(ErrorKind::Conflict),
                    retry_after_ms: None,
                }),
                None => return Ok(()),
            };
            match posted {
                Err(e @ Error::Server { status: 409, .. }) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    while self.ring.key_cursor(space) == before {
                        if !matches!(tokio::time::timeout_at(deadline, moved.changed()).await, Ok(Ok(()))) {
                            return Err(e);
                        }
                    }
                }
                r => return r,
            }
        }
    }

    /// Publishes a box key made here. When another device of the account published one of the same or a later
    /// generation first (409), takes that one instead: it was sealed to this device too.
    async fn publish_or_adopt(&self, ab: &AccountBox) -> Result<(), Error> {
        match self.publish_box(ab).await {
            Ok(()) => {}
            Err(Error::Server { status: 409, .. }) => self.sync_box().await?,
            Err(e) => return Err(e),
        }
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.ring.set_box_pending(&mut store, false)?)
    }

    async fn active_boxes(&self) -> Result<Vec<(DeviceId, Recipient)>, Error> {
        Ok(self.devices().await?.into_iter().filter(|d| d.revoked_ms.is_none()).map(|d| (d.device, d.to)).collect())
    }

    /// Moves the account's keys on ([`Keys::rekey`]) when a device the server lists as removed (by the app's
    /// backend, say, or a revoke this device didn't make) can still open the account box: the box is still the one
    /// the root key derives, or the current random box has a grant for it. Once moved, the new box leaves it out,
    /// so this runs once per removal; another device doing the same at once is settled by `publish_or_adopt`. A
    /// device behind on the box (a new one waiting for its grant) leaves it to the others.
    /// Returns `false` when there was nothing to check yet: the account's box is the root-derived one and this
    /// device is in no private space, so nothing sealed is at stake (the check waits for one).
    async fn drop_removed(&self) -> Result<bool, Error> {
        if self.ring.box_generation() == 0 && !self.ring.in_private_space() {
            return Ok(false);
        }
        // Held throughout: a revoke this device is making settles first, and is seen as done.
        let _one = self.rekeying.lock().await;
        let me = self.ring.device_id();
        let removed: Vec<DeviceId> = self
            .listed()
            .await?
            .into_iter()
            .filter(|(d, _)| d.revoked_ms.is_some() && d.device != me)
            .map(|(d, _)| d.device)
            .collect();
        if removed.is_empty() {
            return Ok(true);
        }
        let mut current = self.fetch_box().await?;
        // A newer box than this device's: take its grant first (a device that handed the account over to this one
        // granted it just before it left, say), so the check below sees the box the removed device was on.
        if current.as_ref().is_some_and(|c| c.generation() > self.ring.box_generation()) {
            self.sync_box().await?;
            current = self.fetch_box().await?;
        }
        let stale = match current {
            // No random box yet: every device, the removed one too, derives the box key from the root key.
            None => self.ring.box_generation() == 0,
            Some(current) if current.generation() == self.ring.box_generation() => {
                removed.iter().any(|d| current.hybrid_for(*d).is_some())
            }
            // Another generation: this device isn't on the newest box yet (`sync_box` catches up first), or it is
            // ahead of what the server holds (its own publish is pending).
            Some(_) => false,
        };
        if stale {
            self.rekey_locked(true, None).await?;
        }
        Ok(true)
    }

    /// [`Keys::top_up`], when the keyring asks for it or there may be a new device. For the latter only while connected,
    /// and not once the server was restored: then the app's next start looks.
    async fn top_up_due(&self) -> Result<(), Error> {
        let asked = self.ring.take_top_up();
        let look = self.live.load(Ordering::Relaxed)
            && self.look_for_new.swap(false, Ordering::Relaxed)
            && self.ring.box_generation() > 0
            && !self.ring.was_restored();
        if !asked && !look {
            return Ok(());
        }
        let done = self.top_up().await;
        if done.is_err() {
            if asked {
                self.ring.want_top_up();
            }
            if look {
                self.look_for_new.store(true, Ordering::Relaxed);
            }
        }
        done
    }

    /// Grants the account box to active devices of the account that have no grant yet (they joined after the box
    /// key moved, with a recovery code say), or only a classic one while they list an ML-KEM key now (they
    /// upgraded, and refuse classic grants from then on).
    async fn top_up(&self) -> Result<(), Error> {
        let Some(current) = self.fetch_box().await? else { return Ok(()) };
        // Also when two devices made a key at once and the server kept the other's: the server takes no other then.
        if current.boxk() != self.ring.box_public() {
            return Ok(());
        }
        let keep = self.active_boxes().await?;
        if keep.iter().all(|(d, to)| current.hybrid_for(*d).is_some_and(|hybrid| hybrid || to.pq.is_none())) {
            return Ok(());
        }
        let _one = self.rekeying.lock().await;
        let ab = self.ring.account_box(&keep)?.ok_or(Error::NotConfigured("no box key"))?;
        self.publish_box(&ab).await
    }

    /// The background task: registers after sign-in, announces this device in spaces it joined and finishes
    /// rekeys. Event-driven: it sleeps until keys or membership change, the token changes, the client starts or
    /// stops, the sync connection comes back, or a box key it waits for is due; [`IDLE`] is only a safety net.
    /// It holds the keys weakly and ends once the client is gone.
    pub(crate) async fn run(keys: Weak<Self>, changed: Arc<Notify>, mut status: watch::Receiver<SyncStatus>) {
        let mut failures = 0u32;
        let mut status_open = true;
        loop {
            let wait = {
                let Some(k) = keys.upgrade() else { return };
                if k.on.load(Ordering::Relaxed) {
                    k.passes.fetch_add(1, Ordering::Relaxed);
                    k.live.store(*status.borrow() == SyncStatus::Live, Ordering::Relaxed);
                    let started = std::time::Instant::now();
                    #[cfg(feature = "mls")]
                    k.mls_looked.store(k.clock.now_ms(), Ordering::Relaxed);
                    if let Err(e) = k.announce().await {
                        failures = failures.saturating_add(1);
                        let live = *status.borrow() == SyncStatus::Live;
                        Some(k.failed_wait(failures, started, live, e.retry_after()))
                    } else {
                        failures = 0;
                        Some(k.box_wait())
                    }
                } else {
                    // Stopped: nothing to do until it starts again (which wakes the task).
                    None
                }
            };
            let sleep = async {
                match wait {
                    Some(w) => tokio::time::sleep(w).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = changed.notified() => {}
                () = sleep => {}
                live = reconnected(&mut status), if status_open => {
                    // `false`: the driver is gone, and the client with it; the weak reference ends the task.
                    status_open = live;
                    if live {
                        failures = 0;
                        if let Some(k) = keys.upgrade() {
                            k.start_refused.lock().unwrap_or_else(PoisonError::into_inner).clear();
                            k.policy_refused.lock().unwrap_or_else(PoisonError::into_inner).clear();
                            k.check_devices.store(true, Ordering::Relaxed);
                            k.look_for_new.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }

    /// How long to sleep after a pass that went well: until a box key this device waits for is due, or its turn to take
    /// a revoked device out of an MLS group or to ask for a tree, else [`IDLE`].
    fn box_wait(&self) -> Duration {
        let idle = self.turn_wait();
        if !self.ring.wants_box() {
            return idle;
        }
        let at = self.box_retry.lock().unwrap_or_else(PoisonError::into_inner).0;
        at.saturating_duration_since(std::time::Instant::now()).clamp(Duration::from_millis(100), idle)
    }

    /// How long until this device's turn to take a revoked device out of an MLS group, or to ask the server for a tree
    /// another device of its account may not have uploaded, as the last pass saw it, else [`IDLE`].
    #[cfg_attr(not(feature = "mls"), allow(clippy::unused_self))]
    fn turn_wait(&self) -> Duration {
        #[cfg(feature = "mls")]
        let turn = self.ring.mls_turn_in(self.mls_looked.load(Ordering::Relaxed)).map(Duration::from_millis);
        #[cfg(not(feature = "mls"))]
        let turn: Option<Duration> = None;
        turn.map_or(IDLE, |t| t.clamp(Duration::from_millis(100), IDLE))
    }

    /// How long to sleep after a pass that failed, the last of `failures` in a row, begun at `started`: its back-off,
    /// or less when a timer is due before ([`Keys::box_wait`]), so one space's trouble doesn't hold up the others. Not
    /// for a timer this pass was to serve and failed before: it is due still, and the task would spin. While `live`,
    /// changes may wait for this device's registration, so it is tried again sooner. Never less than the server `asked`.
    fn failed_wait(&self, failures: u32, started: std::time::Instant, live: bool, asked: Option<Duration>) -> Duration {
        let unserved =
            self.ring.wants_box() && self.box_retry.lock().unwrap_or_else(PoisonError::into_inner).0 <= started;
        let timers = if unserved { self.turn_wait() } else { self.box_wait() };
        let max = if live && !self.ring.registered() { REGISTER_RETRY_MAX } else { RETRY_MAX };
        retry_after(failures).min(timers).min(max).max(asked.unwrap_or_default())
    }

    async fn announce(&self) -> Result<(), Error> {
        if self.retired.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.ensure_registered().await?;
        // One space's error doesn't hold up the others: the first one comes back at the end, so the pass is tried again.
        let mut first = None;
        if self.ring.box_pending() || !self.ring.stale_spaces().is_empty() {
            go_on(&mut first, self.rekey(false).await)?;
        }
        if self.ring.wants_box() {
            let due = {
                let mut r = self.box_retry.lock().unwrap_or_else(PoisonError::into_inner);
                let now = std::time::Instant::now();
                let due = now >= r.0;
                if due {
                    *r = (now + r.1, (r.1 * 2).min(BOX_RETRY_MAX));
                }
                due
            };
            if due {
                self.sync_box().await?;
            }
            if !self.ring.wants_box() {
                *self.box_retry.lock().unwrap_or_else(PoisonError::into_inner) = (std::time::Instant::now(), BOX_RETRY);
            }
        }
        if self.check_devices.swap(false, Ordering::Relaxed) {
            match self.drop_removed().await {
                Ok(true) => {}
                Ok(false) => self.check_devices.store(true, Ordering::Relaxed),
                Err(e) => {
                    self.check_devices.store(true, Ordering::Relaxed);
                    return Err(e);
                }
            }
        }
        go_on(&mut first, self.top_up_due().await)?;
        self.resync_posts().await?;
        go_on(&mut first, self.epochs().await)?;
        // Someone claimed an invite code of a space this account administers: invite their card as the code
        // offers. Another admin device may do the same; the server keeps one, and the other has nothing left to
        // do once it synced.
        for (space, claim) in self.ring.claims() {
            // Nothing to post (the claimant is in the space already, or the claim no longer checks out here): drop it.
            let events = self.ring.claim_events(space, &claim);
            // The space's keys still come: the claim waits for them.
            if matches!(events, Err(KeysError::StillReading)) {
                continue;
            }
            if let Ok(Some(events)) = events {
                match self.post(space, events).await {
                    // The log moved on: try again once it synced.
                    Err(Error::Server { status: 409, .. }) => continue,
                    // Posted, or refused for good (no longer an admin, say).
                    Ok(()) | Err(Error::Server { status: 400..=499, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.drop_claim(&mut store, space, claim.id).map_err(Error::Keys)?;
        }
        self.removals().await?;
        // An admin signs the rules policy each epoch owes (design §7.3): a new epoch someone else started, an older one
        // without one, or rules this app made newer. Another admin's device may post first: its conflict needs nothing.
        for space in self.ring.admin_spaces() {
            if self.policy_refused.lock().unwrap_or_else(PoisonError::into_inner).contains(&space) {
                continue;
            }
            let kind = self.store.lock().unwrap_or_else(PoisonError::into_inner).space_kind(space)?;
            if let Some(kind) = kind {
                self.ring.note_kind(space, &kind);
            }
            let events = match self.ring.policy_events(space).map_err(Error::Keys) {
                Ok(Some(events)) => events,
                Ok(None) => continue,
                Err(e) => {
                    go_on(&mut first, Err(e))?;
                    continue;
                }
            };
            match self.post(space, events).await {
                Ok(()) | Err(Error::Server { status: 409, .. }) => {}
                Err(Error::Server { status: 400..=499, .. }) => {
                    self.policy_refused.lock().unwrap_or_else(PoisonError::into_inner).insert(space);
                }
                Err(e) => return Err(e),
            }
        }
        for space in self.ring.unannounced() {
            let event = self.ring.device_event(self.clock.now_ms()).map_err(Error::Keys)?;
            match self.post(space, vec![event]).await {
                // Out of the space by now (out of its parent, say), and this device hasn't heard yet.
                Ok(()) | Err(Error::Server { status: 400 | 403 | 404 | 409, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        // MLS work never holds up the rest: its failures come back after the spaces' starts resumed.
        #[cfg(feature = "mls")]
        let mls = self.mls().await;
        self.resume_starts().await?;
        #[cfg(feature = "mls")]
        mls?;
        first.map_or(Ok(()), Err)
    }

    /// Starts the epochs due in this account's spaces, and hands out their keys. An error in one space doesn't stop the
    /// others; the first one is returned at the end.
    async fn epochs(&self) -> Result<(), Error> {
        let mut first = None;
        // Someone left (or was removed without a rotation), here or in the space's parent: start the next epoch, so
        // they get nothing new. Another member may be doing the same; the server keeps one, and the other's conflict needs nothing more.
        for space in self.ring.pending_rotations() {
            let posted = match self.ring.rotate_events(space).map_err(Error::Keys) {
                Ok(Some(events)) => self.post(space, events).await,
                Ok(None) => continue,
                Err(e) => Err(e),
            };
            match posted {
                // Refused for good: this account left the space's parent, say, and hasn't heard yet.
                Err(Error::Server { status: 400 | 403 | 404 | 409, .. }) => {}
                r => go_on(&mut first, r)?,
            }
        }
        // A member of the parent started an epoch: an admin gives its key to the space's own members outside the parent.
        for space in self.ring.pending_hand_outs() {
            let posted = match self.ring.hand_out_events(space).map_err(Error::Keys) {
                Ok(Some(events)) => self.post(space, events).await,
                Ok(None) => continue,
                Err(e) => Err(e),
            };
            match posted {
                Err(Error::Server { status: 400 | 403 | 404 | 409, .. }) => {}
                r => go_on(&mut first, r)?,
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Removals and demotions an admin's device makes: accounts the app's backend removed or banned, and, on a
    /// restored server's branch of the log, those this device saw removed or demoted that the branch lost (#184).
    async fn removals(&self) -> Result<(), Error> {
        // The app's backend removed or banned an account the log of a space this account administers names: remove it
        // there, which starts a new epoch without it (#188). Another admin device may do the same; the server keeps
        // one, and the other has nothing left to do once it synced.
        for (space, who) in self.ring.removal_requests() {
            let Ok(events) = self.ring.remove_events(space, who) else { continue };
            match self.post(space, events).await {
                // Posted, the log moved on (try again once synced), or refused for good (no longer an admin, say).
                Ok(()) | Err(Error::Server { status: 400..=499, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        // A demotion this device saw that a restored server's branch of the log lost: an admin's device demotes the
        // account there again, so the space can take the branch (#184).
        for (space, who, role) in self.ring.fork_demotions() {
            let (schema, kind) = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                (store.shared_schema(), store.space_kind(space)?)
            };
            let writers = schema.kind_rules(kind.as_deref());
            let Ok(events) = self.ring.set_role_events(space, who, role, &writers) else { continue };
            match self.post(space, events).await {
                Ok(()) | Err(Error::Server { status: 400..=499, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// After a server restore (design §6.5): the membership entries this device verified that the server lacks go
    /// back to it, in order, whoever signed them. Another member's device may post them first (409: they arrive here
    /// on the sync connection); a refusal changes nothing (the space stays sealed until the server has them). Once a
    /// space is back in step, the epoch keys this account was given for the epochs the server lacked go back, and so
    /// does this device's certificate.
    async fn resync_posts(&self) -> Result<(), Error> {
        for space in self.ring.relay_spaces() {
            let Some(events) = self.ring.relay_events(space).map_err(Error::Keys)? else { continue };
            match self.post(space, events).await {
                Ok(()) | Err(Error::Server { status: 400 | 403 | 404 | 409 | 410 | 413 | 422, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        for space in self.ring.wrap_spaces() {
            // One at a time: one the server refuses (its account left meanwhile, say) doesn't hold back the rest.
            for event in self.ring.wrap_events(space) {
                match self.post(space, vec![event]).await {
                    Ok(()) | Err(Error::Server { status: 400 | 403 | 404 | 409 | 410 | 413 | 422, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.wraps_done(&mut store, space)?;
        }
        for space in self.ring.recert_spaces() {
            let event = self.ring.device_event(self.clock.now_ms()).map_err(Error::Keys)?;
            match self.post(space, vec![event]).await {
                Ok(()) | Err(Error::Server { status: 400 | 403 | 404 | 409 | 410 | 413 | 422, .. }) => {
                    let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    self.ring.recert_done(&mut store, space)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Runs a membership change built from this device's copy of a space's log (`attempt` builds and posts it). When
    /// the log moved on first (409: another member's change, or the epoch that came with an invitation), waits for
    /// the events it missed to arrive on the sync connection, then builds and posts the change again on the new
    /// head, up to [`CATCH_UP_TRIES`] times within [`CATCH_UP`]. A change that is no longer valid at the new head
    /// fails as building it does (the last admin leaving, say); the conflict comes back only when this device
    /// didn't catch up in time (offline, say). One that can't be built while the space's keys still come
    /// ([`KeysError::StillReading`]) waits for them as long, however many events bring them.
    pub(crate) async fn caught_up<F, T>(&self, mut attempt: impl FnMut() -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let deadline = tokio::time::Instant::now() + CATCH_UP;
        let mut tries = 1;
        loop {
            // Watch from before the attempt, so events that land while it runs count.
            let mut moved = self.received.subscribe();
            match attempt().await {
                Err(e @ Error::Keys(KeysError::StillReading)) => {
                    if tokio::time::Instant::now() >= deadline
                        || !matches!(tokio::time::timeout_at(deadline, moved.changed()).await, Ok(Ok(())))
                    {
                        return Err(e);
                    }
                }
                Err(e @ Error::Server { status: 409, .. }) if tries < CATCH_UP_TRIES => {
                    tries += 1;
                    if !matches!(tokio::time::timeout_at(deadline, moved.changed()).await, Ok(Ok(()))) {
                        return Err(e);
                    }
                }
                r => return r,
            }
        }
    }

    /// [`Keys::caught_up`] for events that `build` makes from this device's log and [`Keys::post`] sends.
    pub(crate) async fn change(
        &self,
        space: SpaceId,
        build: impl Fn() -> Result<Vec<Vec<u8>>, Error>,
    ) -> Result<(), Error> {
        self.change_asking(space, build, &AtomicBool::new(false)).await
    }

    /// [`Keys::change`] that says in `asked` whether the server may have taken the change, whatever this returns, and
    /// also when the call is dropped: not before it goes out, when no connection was made, or once it was refused.
    pub(crate) async fn change_asking(
        &self,
        space: SpaceId,
        build: impl Fn() -> Result<Vec<Vec<u8>>, Error>,
        asked: &AtomicBool,
    ) -> Result<(), Error> {
        let deadline = tokio::time::Instant::now() + CATCH_UP;
        self.caught_up(|| async {
            self.settled_by(space, deadline).await;
            self.post_asking(space, build()?, asked).await
        })
        .await
    }

    /// Waits (until `deadline`) until this device applied the key events it posted to `space` itself. A change built
    /// before then would miss them: an add after a remove would wrap the epochs before the remove's rotation, and the new
    /// member couldn't read what is sealed with the new one.
    async fn settled_by(&self, space: SpaceId, deadline: tokio::time::Instant) {
        loop {
            let mut moved = self.received.subscribe();
            if !self.ring.holding(space) {
                return;
            }
            if !matches!(tokio::time::timeout_at(deadline, moved.changed()).await, Ok(Ok(()))) {
                return;
            }
        }
    }

    /// The MLS side of the background task (#186): this device's key packages, the ratchet trees it waits for to join
    /// (or to join again by an external commit), the ones it owes the server and those another device of its account
    /// does (asked for once each, when their turn comes), an admin's switch of a big space to MLS and its scheduled
    /// post-quantum rotation, and the commits that add waiting devices or warm the tree. Another device may post
    /// first: a conflict waits for the next pass, after the log synced. A failure in one space doesn't stop the
    /// others; the first one is returned at the end (the task backs off and tries again).
    #[cfg(feature = "mls")]
    async fn mls(&self) -> Result<(), Error> {
        let mut first: Option<Error> = None;
        let mut keep = |r: Result<(), Error>| {
            if let Err(e) = r {
                first.get_or_insert(e);
            }
        };
        let packages = {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.mls_key_package_events(&mut store).map_err(Error::Keys)
        };
        let packages = match packages {
            Ok(p) => p,
            Err(e) => {
                keep(Err(e));
                Vec::new()
            }
        };
        for (space, event) in packages {
            keep(
                async {
                    if posted(self.post(space, vec![event]).await)? {
                        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                        self.ring.mls_key_package_posted(&mut store, space)?;
                    }
                    Ok(())
                }
                .await,
            );
        }
        // Before the trees kept are looked at: a join takes the commits queued behind it, and keeps trees of its own.
        for (space, epoch) in self.ring.mls_trees_wanted() {
            keep(self.mls_join(space, epoch).await);
        }
        let now = self.clock.now_ms();
        self.mls_looked.store(now, Ordering::Relaxed);
        // (A tree may be megabytes: after a failure a space's older ones wait for the next pass.)
        let mut failed = None;
        for (space, epoch) in self.ring.mls_trees_to_check(now) {
            if failed != Some(space) {
                let r = self.mls_tree_check(space, epoch).await;
                failed = r.is_err().then_some(space);
                keep(r);
            }
        }
        failed = None;
        for (space, epoch) in self.ring.mls_uploads() {
            if failed != Some(space) {
                let r = self.mls_upload(space, epoch).await;
                failed = r.is_err().then_some(space);
                keep(r);
            }
        }
        for space in self.ring.admin_spaces() {
            keep(
                async {
                    if let Some(events) = self.ring.switch_events(space).map_err(Error::Keys)? {
                        posted(self.post(space, events).await)?;
                        return Ok(());
                    }
                    let pq = {
                        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                        self.ring.pq_rotation_events(&mut store, space, now).map_err(Error::Keys)?
                    };
                    if let Some(events) = pq {
                        posted(self.post(space, events).await)?;
                    }
                    Ok(())
                }
                .await,
            );
        }
        for space in self.ring.mls_spaces() {
            keep(
                async {
                    if let Some(events) = self.ring.mls_commit_events(space, now).map_err(Error::Keys)? {
                        posted(self.post(space, events).await)?;
                    }
                    Ok(())
                }
                .await,
            );
        }
        first.map_or(Ok(()), Err)
    }

    /// Fetches the ratchet tree this device waits for in `space`: it joins by its welcome, or posts an external commit
    /// built from the group info of `epoch`. An error while the tree isn't on the server yet.
    #[cfg(feature = "mls")]
    async fn mls_join(&self, space: SpaceId, epoch: u32) -> Result<(), Error> {
        let tree = self.mls_tree(space, epoch).await?;
        let events = {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.mls_tree(&mut store, space, epoch, tree.as_deref()).map_err(Error::Keys)?
        };
        // A join from a welcome brings epoch keys: changes that waited for them open now.
        if tree.is_some() {
            let _ = self.cmds.send(Cmd::KeysChanged);
        }
        if let Some(events) = events {
            match self.post(space, events).await {
                // The log moved on first (a phase-1 rotation, say, which leaves the group as it was): what
                // came wakes the next pass, which builds it again if the group info is still the newest.
                Err(Error::Server { status: 409, .. }) => {}
                // Refused for good: dropped here, not tried again from the same group info.
                r => {
                    if !posted(r)? {
                        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                        self.ring.mls_external_failed(&mut store, space, epoch)?;
                        // The next pass posts a key package if that is the way in now.
                        self.changed.notify_one();
                    }
                }
            }
        } else if tree.is_none() {
            if self.ring.mls_trees_wanted().contains(&(space, epoch)) {
                // Its committer hasn't uploaded it yet: the task asks again soon, as after a failure.
                return Err(Error::Server {
                    status: 404,
                    message: "the MLS tree isn't on the server yet".into(),
                    kind: None,
                    retry_after_ms: None,
                });
            }
            // Given up: the next pass looks for another way in.
            self.changed.notify_one();
        }
        Ok(())
    }

    /// Asks the server whether it has the ratchet tree of an epoch another device of this account committed in `space`:
    /// this device uploads its copy if it doesn't. `HEAD`: the tree itself (megabytes in a big group) stays there. What
    /// refuses that method gets the copy too. What wants no tree (400, 403, 410: not a member any more, say) drops the
    /// copy; after anything else the next pass asks again.
    #[cfg(feature = "mls")]
    async fn mls_tree_check(&self, space: SpaceId, epoch: u32) -> Result<(), Error> {
        let url = format!("{}/v1/spaces/{space}/mls/tree/{epoch}", self.url);
        let r = self.http.head(url).bearer_auth(self.token()).send().await;
        let there = match r.map_err(|e| Error::Network(e.to_string()))?.status().as_u16() {
            404 | 405 | 501 => false,
            200..=299 | 400 | 403 | 410 => true,
            status => {
                return Err(Error::Server { status, message: String::new(), kind: None, retry_after_ms: None });
            }
        };
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.ring.mls_tree_checked(&mut store, space, epoch, there)?)
    }

    /// Uploads a ratchet tree this device owes the server, of an epoch it or another of its account committed in
    /// `space`. One the server refuses for good (400, 403, 404, 410, 413: no longer the epoch's committer, the space
    /// gone) is dropped; anything else is tried again on the next pass.
    #[cfg(feature = "mls")]
    async fn mls_upload(&self, space: SpaceId, epoch: u32) -> Result<(), Error> {
        let tree = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.ring.mls_tree_bytes(&store, space, epoch)?
        };
        let Some(tree) = tree else { return Ok(()) };
        let url = format!("{}/v1/spaces/{space}/mls/tree/{epoch}", self.url);
        let r = self.http.put(url).bearer_auth(self.token()).body(tree).send().await;
        let status = r.map_err(|e| Error::Network(e.to_string()))?.status().as_u16();
        if !matches!(status, 200..=299 | 400 | 403 | 404 | 410 | 413) {
            return Err(Error::Server { status, message: String::new(), kind: None, retry_after_ms: None });
        }
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.ring.mls_tree_uploaded(&mut store, space, epoch)?)
    }

    /// The ratchet tree of `space`'s MLS group at `epoch`, as its committer left it on the server: `None` when the
    /// server has none (404: not uploaded yet, or pruned) or won't give it (403). Other failures are errors, so the
    /// next pass asks again.
    #[cfg(feature = "mls")]
    async fn mls_tree(&self, space: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, Error> {
        self.ensure_registered().await?;
        let url = format!("{}/v1/spaces/{space}/mls/tree/{epoch}", self.url);
        let r = self.http.get(url).bearer_auth(self.token()).send().await.map_err(|e| Error::Network(e.to_string()))?;
        match r.status().as_u16() {
            200 => Ok(Some(r.bytes().await.map_err(|e| Error::Network(e.to_string()))?.to_vec())),
            403 | 404 => Ok(None),
            status => Err(Error::Server { status, message: String::new(), kind: None, retry_after_ms: None }),
        }
    }

    /// Posts key events to `space` and applies them here at once when nothing came between (the server relays
    /// them back too; the copy is skipped).
    pub(crate) async fn post(&self, space: SpaceId, events: Vec<Vec<u8>>) -> Result<(), Error> {
        self.post_asking(space, events, &AtomicBool::new(false)).await
    }

    /// [`Keys::post`], with `asked` as [`Keys::change_asking`] has it.
    async fn post_asking(&self, space: SpaceId, events: Vec<Vec<u8>>, asked: &AtomicBool) -> Result<(), Error> {
        self.ensure_registered().await?;
        // Whether the server took this device's last MLS commit isn't known: it has to answer before another goes, so
        // tries don't pile up (and push that one out) while it doesn't. If it took the last one, it refuses this one.
        #[cfg(feature = "mls")]
        {
            let last = {
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                self.ring.mls_unsettled(&mut store, space, &events)?
            };
            if let Some(epoch) = last {
                self.mls_tree(space, epoch).await?;
            }
        }
        let body = json!({ "events": events.iter().map(|e| hex(e)).collect::<Vec<_>>() });
        let url = format!("{}/v1/spaces/{space}/keys", self.url);
        // Stored before they go: the server may take them though the answer is lost, or this process ends first.
        #[cfg(feature = "mls")]
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if !self.ring.mls_keep(&mut store, space, &events)? {
                // Built too long ago to post: the caller builds them again, as after a conflict.
                return Err(Error::Server {
                    status: 409,
                    message: "newer commits of this device took these key events' place".into(),
                    kind: Some(ErrorKind::Conflict),
                    retry_after_ms: None,
                });
            }
        }
        asked.store(true, Ordering::Relaxed);
        let sent = self.http.post(url).bearer_auth(self.token()).json(&body).send().await;
        let unsent = sent.as_ref().is_err_and(|e| e.is_connect() || e.is_builder());
        let answer = json(sent).await;
        // Refused, or never sent: the server has none of them. (After a timeout or a 5xx it may.)
        let not_taken = unsent || matches!(&answer, Err(Error::Server { status: 400..=407 | 409..=499, .. }));
        if not_taken {
            asked.store(false, Ordering::Relaxed);
        }
        #[cfg(feature = "mls")]
        if not_taken {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let conflict = matches!(&answer, Err(Error::Server { status: 409, .. }));
            self.ring.mls_refused(&mut store, space, &events, conflict)?;
        }
        let out = answer?;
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
                    // The device took a restored server's log, and reads it again from the start: the rest comes with
                    // that. Taken here it would move the cursor past what is to be read.
                    if self.ring.key_cursor(space) != Some(Seq(*seq)) {
                        break;
                    }
                }
                // A change that met this post as a conflict goes on from here: the copies of these events on the sync
                // connection are skipped, so they don't tell it. Not when they didn't all apply (see above, or the account
                // moved to another root key): a change built now could lack the newest key.
                if self.ring.key_cursor(space) == Some(Seq(last)) {
                    self.received.send_modify(|n| *n = n.wrapping_add(1));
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
        // A commit of this device's that applied here: its epoch's tree goes to the server now, before joiners ask for
        // it. A failure is tried again on the next pass of the background task.
        #[cfg(feature = "mls")]
        for (space, epoch) in self.ring.mls_uploads().into_iter().filter(|(s, _)| *s == space) {
            if self.mls_upload(space, epoch).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    /// Deletes a private space on the server with this account's signed `Delete` entry.
    /// Catches up and tries again when the log moved on first (see [`Keys::caught_up`]).
    pub(crate) async fn delete_space(&self, space: SpaceId) -> Result<(), Error> {
        self.ensure_registered().await?;
        let url = format!("{}/v1/spaces/{space}/delete", self.url);
        self.caught_up(|| async {
            let entry = self.ring.delete_event(space).map_err(Error::Keys)?;
            let body = json!({ "entry": hex(&entry) });
            json(self.http.post(&url).bearer_auth(self.token()).json(&body).send().await).await?;
            Ok(())
        })
        .await
    }

    /// Makes an invite code for `space` and files it on the server (admins only).
    pub(crate) async fn create_invite(
        &self,
        space: SpaceId,
        role: u16,
        history: bool,
        ttl: Duration,
    ) -> Result<CreatedInvite, Error> {
        self.ensure_registered().await?;
        let draft =
            self.caught_up(|| async { self.ring.new_invite(space, role, history).map_err(Error::Keys) }).await?;
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let body = json!({
            "id": hex(&draft.id),
            "offer": hex(&draft.offer),
            "escrow": hex(&draft.escrow),
            "epoch": draft.epoch,
            "ttl_ms": ttl_ms,
        });
        let url = format!("{}/v1/spaces/{space}/invites", self.url);
        let out = json(self.http.post(url).bearer_auth(self.token()).json(&body).send().await).await?;
        let expires_ms = out.get("expires_ms").and_then(serde_json::Value::as_i64).unwrap_or(0);
        Ok(CreatedInvite { code: draft.code.display(), id: draft.id, expires_ms })
    }

    /// The open invitations of `space` (admins only).
    pub(crate) async fn invites(&self, space: SpaceId) -> Result<Vec<OpenInvite>, Error> {
        let url = format!("{}/v1/spaces/{space}/invites", self.url);
        let out = json(self.http.get(url).bearer_auth(self.token()).send().await).await?;
        let list = out.get("invites").and_then(|d| d.as_array()).cloned().unwrap_or_default();
        Ok(list
            .iter()
            .filter_map(|i| {
                Some(OpenInvite {
                    id: unhex(i.get("id")?.as_str()?)?.try_into().ok()?,
                    created_ms: i.get("created_ms")?.as_i64()?,
                    expires_ms: i.get("expires_ms")?.as_i64()?,
                    claimed: i.get("claimed")?.as_bool()?,
                })
            })
            .collect())
    }

    /// Revokes an invitation of `space` by its id (admins only).
    pub(crate) async fn revoke_invite(&self, space: SpaceId, id: [u8; 16]) -> Result<(), Error> {
        let url = format!("{}/v1/spaces/{space}/invites/{}", self.url, hex(&id));
        json(self.http.delete(url).bearer_auth(self.token()).send().await).await?;
        Ok(())
    }

    /// Claims the invitation of `code` with this account's card, and opens what it offers.
    pub(crate) async fn redeem(&self, code: &str) -> Result<RedeemedInvite, Error> {
        let code = InviteCode::parse(code).map_err(keys_err)?;
        self.ensure_registered().await?;
        let (id, key) = (code.id(), code.key());
        let card = self.ring.card().map_err(Error::Keys)?.to_bytes().map_err(keys_err)?;
        let body = json!({ "card": hex(&card), "mac": hex(&key.mac(&id, &card)) });
        let url = format!("{}/v1/invites/{}/claim", self.url, hex(&id));
        let out = json(self.http.post(url).bearer_auth(self.token()).json(&body).send().await).await?;
        let bad = || Error::Server {
            status: 502,
            message: "the server sent no offer".into(),
            kind: None,
            retry_after_ms: None,
        };
        let sealed = out.get("offer").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(bad)?;
        let offer = key.open_offer(&id, &sealed).map_err(keys_err)?;
        Ok(RedeemedInvite { space: offer.space, role: offer.role, history: offer.history })
    }

    /// Creates a private space on the server (or finds the one this account created with that id) and starts its key log.
    /// Nothing is created when that couldn't start now ([`Keys::ready_to_start`]). Once the space is there, a start that
    /// may go through later is left to the background task, and this is done: what is written to the space waits here.
    pub(crate) async fn create_space(&self, space: SpaceId, kind: &str) -> Result<(), Error> {
        self.ensure_registered().await?;
        let _one = self.rekeying.lock().await;
        self.ready_to_start().await?;
        // Kept before the server hears of the space, so that whatever it sends for it meets a space this device created.
        // (If the app ends before the request goes out, nothing is ever posted: a start waits for the space to be listed.)
        self.keep_start(space, true)?;
        let mut made = self.post_space(space, kind).await;
        let asked_again = matches!(made, Ok(false));
        if asked_again {
            // No answer: it may be there. Asked again, the server takes this for a retry.
            made = self.post_space(space, kind).await;
        }
        match made {
            Ok(true) => {}
            Ok(false) => return Err(Error::Network("the server didn't say whether it created the space".into())),
            Err(e) => {
                // Refused, or never sent: there is no space to start. (Unless the first request may have made it.)
                if !asked_again || !may_pass_later(&e) {
                    self.ring.undo_start(&mut self.store.lock().unwrap_or_else(PoisonError::into_inner), space)?;
                }
                return Err(e);
            }
        }
        match self.post_start(space).await {
            Err(e) if may_pass_later(&e) => {
                self.changed.notify_one();
                Ok(())
            }
            r => r,
        }
    }

    /// Asks the server for a new private space. `false` when it may have made it and didn't say.
    async fn post_space(&self, space: SpaceId, kind: &str) -> Result<bool, Error> {
        let body = json!({ "id": space.to_string(), "kind": kind });
        let sent = self.http.post(format!("{}/v1/spaces", self.url)).bearer_auth(self.token()).json(&body).send().await;
        let unsent = sent.as_ref().is_err_and(|e| e.is_connect() || e.is_builder());
        match json(sent).await {
            Ok(_) => Ok(true),
            Err(Error::Network(_) | Error::Server { status: 408 | 500.., .. }) if !unsent => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Makes `space`, which this device `created` or starts for the app, private here for good, with a pending start until
    /// its key log is here ([`Keys::resume_starts`]).
    fn keep_start(&self, space: SpaceId, created: bool) -> Result<(), Error> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.ring.start_private(&mut store, space, created)?)
    }

    /// Opens `space` as private here (see [`Client::open_private_space`](crate::Client::open_private_space)) and
    /// wakes the background task, which starts its key log when it can.
    pub(crate) fn open_space(&self, space: SpaceId) -> Result<(), Error> {
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if store.grants()?.iter().any(|g| g.space == space && g.mode != SpaceMode::Private) {
                return Err(Error::Keys(teisync_client::KeysError::Membership(
                    "the server keeps this space readable, and a space's mode is fixed: create a private space instead",
                )));
            }
            self.ring.open_private(&mut store, space)?;
        }
        self.changed.notify_one();
        Ok(())
    }

    /// Finishes the pending starts of spaces opened private here: forgets those whose key log reached this device,
    /// and posts the first key events of the others once the last handshake listed them as private with this
    /// account as admin. A conflict (another device of the account started the log first; it comes on the sync
    /// connection) or another refusal (the space changed on the server since) isn't posted again until the next
    /// connection. What every space would meet (the network, a busy server) ends the pass, which is retried: an app's
    /// create waits for this one meanwhile.
    async fn resume_starts(&self) -> Result<(), Error> {
        if self.ring.pending_starts().is_empty() {
            return Ok(());
        }
        let _one = self.rekeying.lock().await;
        // (Read with the lock held: a start the app waits for may have been finished meanwhile.)
        let pending = self.ring.pending_starts();
        let grants = self.store.lock().unwrap_or_else(PoisonError::into_inner).grants()?;
        let (mut first, mut ready) = (None, false);
        for (space, started) in pending {
            if started {
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                self.ring.drop_start(&mut store, space)?;
                continue;
            }
            let admin = grants
                .iter()
                .any(|g| g.space == space && g.mode == SpaceMode::Private && g.role == u32::from(ROLE_ADMIN));
            let refused = self.start_refused.lock().unwrap_or_else(PoisonError::into_inner).contains(&space);
            // Holding: posted already, and waiting for the events to come back.
            if !admin || refused || self.ring.holding(space) {
                continue;
            }
            let checked = if ready { Ok(()) } else { self.ready_to_start().await };
            let started = match checked {
                Ok(()) => {
                    ready = true;
                    self.post_start(space).await
                }
                Err(e) if may_pass_later(&e) => return Err(e),
                Err(e) => Err(e),
            };
            match started {
                Ok(()) => {}
                Err(e @ Error::Server { .. }) if !may_pass_later(&e) => {
                    self.start_refused.lock().unwrap_or_else(PoisonError::into_inner).insert(space);
                }
                r => go_on(&mut first, r)?,
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Takes the account's newest box key from the server before a space starts, with `rekeying` held by the caller: the
    /// space's first key is wrapped to it, and the server takes the one in the account's card only. Another device may
    /// have moved it on, which no space's log tells an account that is in none. Publishes nothing:
    /// - [`Error::NoAccountKey`] while this device has no grant for it (another device of the account gives one), or made
    ///   it and the background task hasn't published it yet;
    /// - what the server answers to such a start when it doesn't have the key this device holds, or was restored since
    ///   this keyring was opened.
    async fn ready_to_start(&self) -> Result<(), Error> {
        let server = self.fetch_box().await?;
        if self.ring.box_pending() {
            return Err(Error::NoAccountKey);
        }
        let unpublished = || Error::Server {
            status: 403,
            message: "an ML-KEM key the account didn't publish".into(),
            kind: None,
            retry_after_ms: None,
        };
        if server.as_ref().map_or(0, AccountBox::generation) < self.ring.box_generation() {
            return Err(unpublished());
        }
        let Some(server) = server else { return Ok(()) };
        if server.boxk() != self.ring.box_public() {
            self.sync_box().await?;
        }
        if server.boxk() != self.ring.box_public() {
            return Err(Error::NoAccountKey);
        }
        if self.ring.box_generation() > 0 && self.ring.was_restored() {
            return Err(unpublished());
        }
        Ok(())
    }

    /// Starts the key log of a space that is on the server already.
    pub(crate) async fn start_space(&self, space: SpaceId) -> Result<(), Error> {
        // First of all: nothing written there goes up plain from now on, whatever the server answers.
        self.keep_start(space, false)?;
        self.ensure_registered().await?;
        let _one = self.rekeying.lock().await;
        self.ready_to_start().await?;
        self.post_start(space).await
    }

    /// Posts the first key events of a space with a pending start ([`Keys::keep_start`]), after [`Keys::ready_to_start`]
    /// and with `rekeying` still held. When another device moved the account to another box key meanwhile, once more with
    /// that one.
    async fn post_start(&self, space: SpaceId) -> Result<(), Error> {
        let mut again = false;
        loop {
            let boxk = self.ring.box_public();
            let events = self.ring.create_events(space, self.clock.now_ms()).map_err(Error::Keys)?;
            match self.post(space, events).await {
                Ok(()) => break,
                Err(e @ Error::Server { status: 403 | 409, .. }) => {
                    self.ready_to_start().await?;
                    if self.ring.box_public() == boxk {
                        return Err(e);
                    }
                    if again {
                        return Err(Error::NoAccountKey);
                    }
                    again = true;
                }
                Err(e) => return Err(e),
            }
        }
        // (Else its events are still on their way back, and the background task forgets the start.)
        if self.ring.log(space).is_some() {
            self.ring.drop_start(&mut self.store.lock().unwrap_or_else(PoisonError::into_inner), space)?;
        }
        Ok(())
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

    pub(crate) async fn save_passkey_wrap(&self, credential_id: &[u8], prf: &[u8; 32]) -> Result<(), Error> {
        self.ensure_registered().await?;
        let wrap = PasskeyWrap::seal(self.ring.account(), credential_id, prf).map_err(keys_err)?;
        let bytes = wrap.to_bytes().map_err(keys_err)?;
        let url = format!("{}/v1/recovery/passkeys/{}", self.url, hex(&passkey_ref(credential_id)));
        json(self.http.put(url).bearer_auth(self.token()).json(&json!({ "wrap": hex(&bytes) })).send().await).await?;
        Ok(())
    }

    pub(crate) async fn passkey_wraps(&self) -> Result<Vec<[u8; 32]>, Error> {
        let url = format!("{}/v1/recovery/passkeys", self.url);
        let out = json(self.http.get(url).bearer_auth(self.token()).send().await).await?;
        let list = out.get("passkeys").and_then(|p| p.as_array()).ok_or_else(|| no_field("passkeys"))?;
        list.iter()
            .map(|c| {
                c.as_str()
                    .and_then(unhex)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| no_field("passkeys"))
            })
            .collect()
    }

    pub(crate) async fn delete_passkey_wrap(&self, credential: &[u8; 32]) -> Result<bool, Error> {
        let url = format!("{}/v1/recovery/passkeys/{}", self.url, hex(credential));
        match json(self.http.delete(url).bearer_auth(self.token()).send().await).await {
            Ok(_) => Ok(true),
            Err(Error::Server { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// An account's card, checked.
    pub(crate) async fn card_of(&self, account: AccountId) -> Result<AccountCard, Error> {
        let url = format!("{}/v1/accounts/{account}/card", self.url);
        let out = json(self.http.get(url).bearer_auth(self.token()).send().await).await?;
        let bytes = out.get("card").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| Error::Server {
            status: 502,
            message: "the server sent no card".into(),
            kind: None,
            retry_after_ms: None,
        })?;
        AccountCard::from_bytes(&bytes).map_err(keys_err)
    }
}

/// Whether the same key events may go through later: the server wasn't reached or didn't take them for now, or this device
/// needs a new token or the account's newest key first.
fn may_pass_later(e: &Error) -> bool {
    matches!(e, Error::Network(_) | Error::NoAccountKey | Error::Server { status: 401 | 408 | 429 | 500.., .. })
}

/// The wait after `failures` failed passes in a row: [`RETRY`], doubling up to [`RETRY_MAX`].
/// Whether a key post went through (`false`: refused for good, 400, 403 or 413, or the log moved on, 409: the next
/// pass builds it again). Anything else (401, 408, 429, 5xx, the network) is an error, so the pass retries it as it is.
#[cfg(feature = "mls")]
fn posted(r: Result<(), Error>) -> Result<bool, Error> {
    match r {
        Ok(()) => Ok(true),
        Err(Error::Server { status: 400 | 403 | 409 | 413, .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Keeps in `first` an error that is one space's own (its keys, or the server refused what was posted there), so that the
/// work goes on with the next. One that every space would meet (the network, a server that doesn't answer or asks to
/// wait, the store) comes back.
fn go_on(first: &mut Option<Error>, r: Result<(), Error>) -> Result<(), Error> {
    match r {
        Err(e @ Error::Keys(teisync_client::KeysError::Store(_))) => Err(e),
        Err(e @ (Error::Keys(_) | Error::Server { status: 400 | 402..=407 | 409..=428 | 430..=499, .. })) => {
            first.get_or_insert(e);
            Ok(())
        }
        r => r,
    }
}

fn retry_after(failures: u32) -> Duration {
    RETRY.saturating_mul(1 << failures.saturating_sub(1).min(16)).min(RETRY_MAX)
}

/// Resolves when the sync connection is live again after it wasn't (`true`), or when the driver has gone
/// (`false`).
async fn reconnected(status: &mut watch::Receiver<SyncStatus>) -> bool {
    loop {
        if status.changed().await.is_err() {
            return false;
        }
        if *status.borrow_and_update() == SyncStatus::Live {
            return true;
        }
    }
}

fn no_field(what: &str) -> Error {
    Error::Server { status: 502, message: format!("the server sent no {what}"), kind: None, retry_after_ms: None }
}

/// Gets an account back with a passkey: fetches the wrap for `credential_id` and opens it with `prf`.
pub(crate) async fn recover_with_passkey(
    url: &str,
    token: &str,
    credential_id: &[u8],
    prf: &[u8; 32],
) -> Result<teisync_crypto::keys::AccountKeys, Error> {
    let http = crate::http::client()?;
    let url = format!("{}/v1/recovery/passkeys/{}", url.trim_end_matches('/'), hex(&passkey_ref(credential_id)));
    let out = json(http.get(url).bearer_auth(token).send().await).await?;
    let bytes = out.get("wrap").and_then(|c| c.as_str()).and_then(unhex).ok_or_else(|| no_field("wrap"))?;
    PasskeyWrap::from_bytes(&bytes).and_then(|w| w.open(credential_id, prf)).map_err(keys_err)
}

fn keys_err(e: teisync_crypto::CryptoError) -> Error {
    Error::Keys(teisync_client::KeysError::Crypto(e))
}

/// Starts the signed-in account fresh (see [`crate::reset_account`]).
pub(crate) async fn reset_account(url: &str, token: &str) -> Result<AccountKeys, Error> {
    let keys = AccountKeys::generate().map_err(keys_err)?;
    let card = AccountCard::new(&keys).and_then(|c| c.to_bytes()).map_err(keys_err)?;
    let http = crate::http::client()?;
    let url = format!("{}/v1/account/reset", url.trim_end_matches('/'));
    json(http.put(url).bearer_auth(token).json(&json!({ "card": hex(&card) })).send().await).await?;
    Ok(keys)
}

/// The recovery method name of a recovery code.
const RECOVERY_CODE: &str = "code";

/// Whether the signed-in account has keys yet (see [`crate::account_has_keys`]).
pub(crate) async fn account_has_keys(url: &str, token: &str) -> Result<bool, Error> {
    let http = crate::http::client()?;
    let url = format!("{}/v1/account/keys", url.trim_end_matches('/'));
    let out = json(http.get(url).bearer_auth(token).send().await).await?;
    out.get("keys").and_then(serde_json::Value::as_bool).ok_or_else(|| Error::Server {
        status: 502,
        message: "the server sent no answer".into(),
        kind: None,
        retry_after_ms: None,
    })
}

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
        retry_after_ms: None,
    })?;
    Envelope::from_bytes(&bytes).and_then(|e| e.open(code)).map_err(keys_err)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_crypto::keys::AccountKeys;
    use teisync_foundation::SystemClock;
    use teisync_schema::Schema;

    use super::*;

    /// Lets the key task run what is ready (time is paused, so this moves the clock by a millisecond only).
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// As if the server had taken this device's registration.
    async fn registered(keys: &Keys) {
        *keys.registered.lock().await = true;
        keys.ring.registration_answered();
    }

    /// Keys on a fresh device whose server doesn't answer, and their wake-up.
    fn offline_keys() -> (Arc<Keys>, Arc<Notify>) {
        offline_keys_of(Arc::new(AccountKeys::generate().unwrap()))
    }

    fn offline_keys_of(account: Arc<AccountKeys>) -> (Arc<Keys>, Arc<Notify>) {
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let ring = Arc::new(StoreKeyring::open(&mut store, account).unwrap());
        let (cmds, _rx) = mpsc::unbounded_channel();
        let changed = Arc::new(Notify::new());
        let keys = Keys::new(KeysParts {
            // Nothing listens here: a pass that touched the network would fail and back off.
            url: "http://127.0.0.1:9".into(),
            token: String::new(),
            ring,
            store: Arc::new(Mutex::new(store)),
            clock: Arc::new(SystemClock),
            cmds,
            changed: changed.clone(),
            received: Arc::new(watch::channel(0).0),
            last_error: LastError::default(),
        })
        .unwrap();
        (Arc::new(keys), changed)
    }

    fn conflict() -> Error {
        Error::Server { status: 409, message: "the membership log moved on".into(), kind: None, retry_after_ms: None }
    }

    /// Reads one HTTP request and returns its body.
    #[cfg(feature = "mls")]
    async fn request_body(s: &mut tokio::net::TcpStream) -> String {
        request(s).await.1
    }

    /// Reads one HTTP request: its first line, and its body.
    #[cfg(feature = "mls")]
    async fn request(s: &mut tokio::net::TcpStream) -> (String, String) {
        use tokio::io::AsyncReadExt;
        let (mut got, mut buf) = (Vec::new(), vec![0u8; 16 * 1024]);
        loop {
            let n = s.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).into_owned();
            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
            let length = head.to_lowercase().lines().find_map(|l| Some(l.strip_prefix("content-length: ")?.to_owned()));
            if n == 0 || body.len() >= length.map_or(0, |l| l.parse().unwrap()) {
                return (head.lines().next().unwrap_or_default().to_owned(), body.to_owned());
            }
        }
    }

    /// The key logs a server holds, and the spaces whose posts it refuses.
    #[cfg(feature = "mls")]
    #[derive(Default)]
    struct KeyLogs {
        logs: std::collections::BTreeMap<SpaceId, Vec<Vec<u8>>>,
        refused: Vec<SpaceId>,
        /// Posts to those.
        tried: usize,
        /// The account's box.
        account_box: Option<AccountBox>,
        /// It fails when a box is sent.
        box_fails: bool,
        /// The account's devices, as it lists them.
        devices: Vec<serde_json::Value>,
    }

    /// A server that takes key events into `logs`, in the order they come, and keeps the account's box. It knows no
    /// device that is revoked.
    #[cfg(feature = "mls")]
    fn key_server(listener: tokio::net::TcpListener, logs: Arc<Mutex<KeyLogs>>) {
        use tokio::io::AsyncWriteExt;
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let (line, body) = request(&mut s).await;
                let path: Vec<&str> = line.split(' ').nth(1).unwrap_or_default().split('/').collect();
                let (status, body) = match path[..] {
                    [_, _, "spaces", space, "keys"] => {
                        let space: SpaceId = space.parse().unwrap();
                        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                        let events =
                            body["events"].as_array().unwrap().iter().map(|e| unhex(e.as_str().unwrap()).unwrap());
                        let mut l = logs.lock().unwrap();
                        if l.refused.contains(&space) {
                            l.tried += 1;
                            ("403 Forbidden", "{}".to_owned())
                        } else {
                            let log = l.logs.entry(space).or_default();
                            let from = log.len() + 1;
                            log.extend(events);
                            ("200 OK", json!({ "seqs": (from..=log.len()).collect::<Vec<_>>() }).to_string())
                        }
                    }
                    [_, _, "account", "box"] if line.starts_with("PUT") => {
                        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                        let ab = AccountBox::from_bytes(&unhex(body["box"].as_str().unwrap()).unwrap()).unwrap();
                        let mut l = logs.lock().unwrap();
                        let goes_on = l.account_box.as_ref().is_none_or(|old| {
                            ab.generation() > old.generation()
                                || ab.generation() == old.generation() && ab.boxk() == old.boxk()
                        });
                        let status = match () {
                            () if l.box_fails => "503 Service Unavailable",
                            () if !goes_on => "409 Conflict",
                            () => {
                                l.account_box = Some(ab);
                                "200 OK"
                            }
                        };
                        (status, "{}".to_owned())
                    }
                    [_, _, "account", "box"] => match &logs.lock().unwrap().account_box {
                        Some(ab) => ("200 OK", json!({ "box": hex(&ab.to_bytes().unwrap()) }).to_string()),
                        None => ("404 Not Found", "{}".to_owned()),
                    },
                    [_, _, "devices"] => ("200 OK", json!({ "devices": logs.lock().unwrap().devices }).to_string()),
                    _ => ("404 Not Found", "{}".to_owned()),
                };
                let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
                let _ = s.write_all(&[head.as_bytes(), body.as_bytes()].concat()).await;
            }
        });
    }

    /// The entry by which `who` leaves `space`, by the log of `ring`.
    #[cfg(feature = "mls")]
    fn leave(ring: &StoreKeyring, space: SpaceId, who: &AccountKeys) -> Vec<u8> {
        let entry = ring.log(space).unwrap().sign(who, teisync_crypto::membership::Action::Leave).unwrap();
        teisync_crypto::delivery::KeyPayload::Member(entry).to_bytes().unwrap()
    }

    /// Bob's device with three spaces: a member of an MLS group, in a space with Alice, and alone with her in one of his
    /// own. Carol left each, so each owes an epoch. Returns his keys, what the server holds, the spaces and Carol.
    #[cfg(feature = "mls")]
    async fn owing_epochs() -> (Arc<Keys>, Arc<Mutex<KeyLogs>>, [SpaceId; 3], AccountKeys) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut log = Vec::new();
        let (keys, _, alice, mut store, group, n, tree) = welcomed_by(url, false, &mut log).await;
        keys.ring.mls_tree(&mut keys.store.lock().unwrap(), group, n, Some(&tree)).unwrap();
        let logs = Arc::new(Mutex::new(KeyLogs::default()));
        let carol = AccountKeys::generate().unwrap();
        let card = teisync_crypto::delivery::AccountCard::new(&carol).unwrap();
        let spaces = [group, SpaceId::new_v7(2), SpaceId::new_v7(3)];
        for space in spaces {
            // Alice is the admin of the first two, and Bob of the last.
            let mut both = |events: Vec<Vec<u8>>| {
                take(&alice, &mut store, space, &events);
                take(&keys.ring, &mut keys.store.lock().unwrap(), space, &events);
                events
            };
            let (admin, other) = if space == spaces[2] { (&*keys.ring, &alice) } else { (&alice, &*keys.ring) };
            if space != group {
                log = both(admin.create_events(space, 1).unwrap());
                log.extend(both(admin.add_events(space, &other.card().unwrap(), 2).unwrap()));
            }
            log.extend(both(admin.add_events(space, &card, 2).unwrap()));
            log.extend(both(vec![leave(admin, space, &carol)]));
            logs.lock().unwrap().logs.insert(space, std::mem::take(&mut log));
            let grant = |space| teisync_foundation::SpaceGrant {
                space,
                kind: "notes".into(),
                mode: teisync_foundation::SpaceMode::Private,
                status: teisync_foundation::SpaceStatus::Active,
                role: 2,
                parent: None,
            };
            let grants: Vec<_> = spaces.into_iter().map(grant).collect();
            let account = teisync_foundation::AccountId::from_bytes([1; 16]);
            keys.store.lock().unwrap().set_grants(account, &grants).unwrap();
        }
        assert_eq!(keys.ring.pending_rotations(), spaces);
        key_server(listener, logs.clone());
        (keys, logs, spaces, carol)
    }

    /// Reads what the server has of `space`'s key log and this device hasn't.
    #[cfg(feature = "mls")]
    fn read_up(keys: &Keys, logs: &Mutex<KeyLogs>, space: SpaceId) {
        let log = logs.lock().unwrap().logs[&space].clone();
        let mut store = keys.store.lock().unwrap();
        let at = keys.ring.key_cursor(space).map_or(0, |s| s.0);
        take(&keys.ring, &mut store, space, &log[usize::try_from(at).unwrap()..]);
        keys.ring.caught_up(&mut store, space).unwrap();
    }

    /// Private spaces whose logs aren't in step with a restored server's don't hold up the key work of the others, nor
    /// fail its passes: a list dropped them (an MLS space, and one without a group), the MLS space is being read again,
    /// the server doesn't know the account in one (`not_found`: it is asked for again), or it refused their logs. They
    /// get their epoch, and this account's new box key after a revoke, once they are back in step. The app is told that
    /// a revoke waits for a space the account is in, as far as the last list says.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn spaces_out_of_step_dont_hold_up_the_others() {
        for (how, rekey) in ["dropped", "read", "not found", "refused"].iter().flat_map(|h| [(*h, false), (*h, true)]) {
            let what = format!("{how}, rekey: {rekey}");
            let (keys, logs, spaces, _) = owing_epochs().await;
            let [group, plain, own] = spaces;
            let waiting = match how {
                "read" => vec![group],
                "not found" => vec![plain],
                _ => vec![group, plain],
            };
            let epochs = || spaces.map(|s| keys.ring.log(s).unwrap().epoch());
            let before = epochs();
            {
                let mut store = keys.store.lock().unwrap();
                keys.ring.restore(&mut store).unwrap();
                if how == "dropped" {
                    let left: Vec<_> =
                        store.grants().unwrap().into_iter().filter(|g| !waiting.contains(&g.space)).collect();
                    store.set_grants(teisync_foundation::AccountId::from_bytes([1; 16]), &left).unwrap();
                }
                for space in &waiting {
                    match how {
                        "dropped" => keys.ring.resync_dropped(&mut store, *space).unwrap(),
                        "refused" => keys.ring.key_refused(&mut store, *space).unwrap(),
                        _ => {}
                    }
                }
            }
            for space in spaces.into_iter().filter(|s| !waiting.contains(s)) {
                read_up(&keys, &logs, space);
            }
            logs.lock().unwrap().refused = waiting.clone();
            if rekey {
                let r = keys.revoke(DeviceId::new_random()).await;
                let waits = matches!(r, Err(Error::Server { status: 409, .. }));
                assert!(if how == "dropped" { r.is_ok() } else { waits }, "{what}: {r:?}");
            }
            keys.announce().await.unwrap();
            keys.announce().await.unwrap();
            assert_eq!(logs.lock().unwrap().tried, 0, "{what}: nothing goes where it can't be taken");
            let now = epochs();
            assert_eq!(keys.ring.current(own).unwrap().epoch, now[2], "{what}");
            let moved = [0, 1, 2].map(|i| now[i] > before[i]);
            assert_eq!(moved, spaces.map(|s| !waiting.contains(&s)), "{what}: {now:?}, before: {before:?}");
            assert!(waiting.iter().all(|s| keys.ring.current(*s).is_none()), "{what}: nothing is sealed there");
            assert!(keys.ring.stale_spaces().is_empty() && keys.ring.pending_rotations().is_empty(), "{what}");

            // Back in step.
            logs.lock().unwrap().refused.clear();
            for space in &waiting {
                read_up(&keys, &logs, *space);
            }
            keys.announce().await.unwrap();
            let now = epochs();
            for (i, space) in spaces.into_iter().enumerate() {
                assert!(now[i] > before[i], "{what}: {now:?}, before: {before:?}");
                assert_eq!(keys.ring.current(space).unwrap().epoch, now[i], "{what}: it seals again");
            }
            assert!(keys.ring.stale_spaces().is_empty() && keys.ring.pending_rotations().is_empty(), "{what}");
        }
    }

    /// The app repeats a revoke that waits for a space: the device is removed already, and the account's box key has
    /// moved on without it. No other box key is made, and no other epoch in the spaces that took it. Another device's
    /// revoke makes one.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_revoke_repeated_makes_no_other_box_key() {
        let (keys, logs, [group, plain, own], _) = owing_epochs().await;
        keys.ring.restore(&mut keys.store.lock().unwrap()).unwrap();
        for space in [plain, own] {
            read_up(&keys, &logs, space);
        }
        let at = || (keys.ring.box_generation(), [group, plain, own].map(|s| keys.ring.log(s).unwrap().epoch()));
        let lost = DeviceId::new_random();
        let waits = |r| matches!(r, Err(Error::Server { status: 409, .. }));
        assert!(waits(keys.revoke(lost).await));
        let once = at();
        assert_eq!(once.0, 1);
        for _ in 0..3 {
            assert!(waits(keys.revoke(lost).await), "the group's space still waits");
            assert_eq!(at(), once);
        }
        read_up(&keys, &logs, group);
        keys.revoke(lost).await.unwrap();
        let (boxes, epochs) = at();
        assert_eq!((boxes, epochs[1], epochs[2]), (1, once.1[1], once.1[2]));
        assert!(epochs[0] > once.1[0], "and a repeat finishes what waited");

        keys.revoke(DeviceId::new_random()).await.unwrap();
        let (boxes, then) = at();
        assert_eq!(boxes, 2);
        assert!(then.iter().zip(epochs).all(|(a, b)| *a > b), "{then:?}, before: {epochs:?}");
    }

    /// The app repeats a revoke, and the account's box on the server isn't the one this device made without the revoked
    /// one: it never got there and another device put its own (with a grant for the revoked device or without), or
    /// another device, by an older list, granted it to the revoked one. The repeat makes a box key that one doesn't get.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_revoke_repeated_looks_at_the_servers_box() {
        for how in ["another key", "another key, no grant", "granted again"] {
            let (keys, logs, _, _) = owing_epochs().await;
            let root = Arc::new(AccountKeys::from_root(keys.ring.account().root().clone()));
            let (lost, _) = offline_keys_of(root.clone());
            let (laptop, _) = offline_keys_of(root);
            let on = |k: &Keys| {
                let me = k.ring.cert(1).verify().unwrap().1;
                (k.ring.device_id(), Recipient { boxk: me.boxk, pq: me.pq })
            };
            let all = [on(&lost), on(&laptop), on(&keys)];
            let gone = lost.ring.device_id();
            if how == "granted again" {
                keys.revoke(gone).await.unwrap();
                logs.lock().unwrap().account_box = keys.ring.account_box(&all).unwrap();
            } else {
                logs.lock().unwrap().box_fails = true;
                assert!(matches!(keys.revoke(gone).await, Err(Error::Server { status: 503, .. })));
                let to = if how == "another key" { &all[..] } else { &all[1..] };
                let ab = laptop.ring.rotate_box(&mut laptop.store.lock().unwrap(), to).unwrap();
                let mut l = logs.lock().unwrap();
                (l.box_fails, l.account_box) = (false, Some(ab));
            }
            let old = logs.lock().unwrap().account_box.clone().unwrap();
            assert_eq!(old.hybrid_for(gone).is_some(), how != "another key, no grant", "{how}");

            keys.revoke(gone).await.unwrap();
            let new = logs.lock().unwrap().account_box.clone().unwrap();
            assert_eq!(new.hybrid_for(gone), None, "{how}");
            assert_ne!(new.boxk(), old.boxk(), "{how}");
            assert_eq!(new.boxk(), keys.ring.box_public(), "{how}");
        }
    }

    /// The server's list still has the device that was just revoked as active: the new box key isn't for it.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_revoked_device_gets_no_box_key_whatever_the_list_says() {
        let (keys, logs, _, _) = owing_epochs().await;
        let root = Arc::new(AccountKeys::from_root(keys.ring.account().root().clone()));
        let (lost, _) = offline_keys_of(root.clone());
        let (laptop, _) = offline_keys_of(root);
        let listed = |k: &Keys| {
            let cert = hex(&k.ring.cert(1).to_bytes().unwrap());
            json!({ "device": k.ring.device_id().to_string(), "cert": cert })
        };
        logs.lock().unwrap().devices = vec![listed(&lost), listed(&laptop)];
        keys.revoke(lost.ring.device_id()).await.unwrap();
        let ab = logs.lock().unwrap().account_box.clone().unwrap();
        assert!(ab.hybrid_for(laptop.ring.device_id()).is_some(), "the list counts for the others");
        assert_eq!(ab.hybrid_for(lost.ring.device_id()), None);
    }

    /// The server refuses what this device posts to one space, which is in step: the others get their epochs all the
    /// same, and the pass says what failed, so it is tried again.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn an_error_in_one_space_doesnt_hold_up_the_others() {
        let (keys, logs, spaces, carol) = owing_epochs().await;
        logs.lock().unwrap().refused = vec![spaces[0]];
        keys.ring.rotate_box(&mut keys.store.lock().unwrap(), &[]).unwrap();
        // The last one has the new box key already, and Carol came and left again: it owes an epoch, and no rekey.
        keys.post(spaces[2], keys.ring.rekey_events(spaces[2]).unwrap().unwrap()).await.unwrap();
        let card = teisync_crypto::delivery::AccountCard::new(&carol).unwrap();
        keys.post(spaces[2], keys.ring.add_events(spaces[2], &card, 2).unwrap()).await.unwrap();
        let left = leave(&keys.ring, spaces[2], &carol);
        logs.lock().unwrap().logs.get_mut(&spaces[2]).unwrap().push(left);
        read_up(&keys, &logs, spaces[2]);
        assert_eq!(keys.ring.stale_spaces(), spaces[..2]);
        let before = spaces.map(|s| keys.ring.log(s).unwrap().epoch());
        let r = keys.announce().await;
        assert!(matches!(r, Err(Error::Server { status: 403, .. })), "{r:?}");
        let now = spaces.map(|s| keys.ring.log(s).unwrap().epoch());
        assert_eq!(now[0], before[0]);
        assert!(now[1] > before[1] && now[2] > before[2], "{now:?}, before: {before:?}");
        logs.lock().unwrap().refused.clear();
        keys.announce().await.unwrap();
        assert!(keys.ring.log(spaces[0]).unwrap().epoch() > before[0]);
    }

    /// An MLS commit's answer was lost: while the server doesn't answer nothing else is posted; once it does, the next
    /// try goes out (refused, as the server took the first), and the device takes the commit the log has.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_commit_whose_answer_was_lost_is_taken_from_the_log() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (keys, _) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        keys.url = format!("http://{}", listener.local_addr().unwrap());
        registered(&keys).await;
        keys.ring.set_group_keys_policy(
            teisync_client::group_keys::GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0),
        );
        let space = SpaceId::new_v7(1);
        let take = |keys: &Keys, events: &[Vec<u8>]| {
            let at = keys.ring.key_cursor(space).map_or(0, |s| s.0);
            for (i, e) in events.iter().enumerate() {
                let mut store = keys.store.lock().unwrap();
                keys.ring.receive(&mut store, space, Seq(at + i as u64 + 1), e).unwrap();
            }
        };
        take(&keys, &keys.ring.create_events(space, 1).unwrap());
        let server = tokio::spawn(async move {
            let mut posts = 0;
            // The post is taken and its connection breaks before the answer; so does the next request. Then the server
            // has no tree of that epoch, and refuses the next post.
            for answer in [None, None, Some("404 Not Found"), Some("409 Conflict")] {
                let (mut s, _) = listener.accept().await.unwrap();
                posts += u32::from(!request_body(&mut s).await.is_empty());
                if let Some(status) = answer {
                    let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{{}}");
                    s.write_all(head.as_bytes()).await.unwrap();
                }
            }
            posts
        });
        let first = keys.ring.switch_events(space).unwrap().unwrap();
        assert!(matches!(keys.post(space, first.clone()).await, Err(Error::Network(_))));
        let other = keys.ring.switch_events(space).unwrap().unwrap();
        assert!(matches!(keys.post(space, other).await, Err(Error::Network(_))));
        let other = keys.ring.switch_events(space).unwrap().unwrap();
        assert!(matches!(keys.post(space, other).await, Err(Error::Server { status: 409, .. })));
        assert_eq!(server.await.unwrap(), 2, "nothing was posted while the server didn't answer");
        take(&keys, &first);
        let n = keys.ring.log(space).unwrap().epoch();
        assert!(keys.ring.current(space).is_some_and(|k| k.epoch == n), "it holds the key of the commit taken");
        assert_eq!(keys.ring.mls_uploads(), vec![(space, n)]);
    }

    /// Alice's phone removed Bob, a restore lost that, and her laptop added Dave with Bob still in. The phone posts the
    /// removal again and then takes the server's log: it reads that log from the start, and isn't past it already
    /// because of the events it posted after the removal.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_device_that_takes_the_servers_log_by_its_own_post_reads_it_from_the_start() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (phone, _) = offline_keys_of(account.clone());
        let mut phone = Arc::into_inner(phone).unwrap();
        phone.url = format!("http://{}", listener.local_addr().unwrap());
        registered(&phone).await;
        let (laptop, _) = offline_keys_of(account);
        let bob = AccountKeys::generate().unwrap();
        let space = SpaceId::new_v7(1);
        let read = |keys: &Keys, log: &[Vec<u8>]| {
            let at = keys.ring.key_cursor(space).map_or(0, |s| s.0);
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &log[usize::try_from(at).unwrap()..]);
            keys.ring.caught_up(&mut keys.store.lock().unwrap(), space).unwrap();
        };
        let mut log = phone.ring.create_events(space, 1).unwrap();
        read(&phone, &log);
        let card = teisync_crypto::delivery::AccountCard::new(&bob).unwrap();
        log.extend(phone.ring.add_events(space, &card, 2).unwrap());
        read(&phone, &log);
        read(&laptop, &log);
        let lost = phone.ring.remove_events(space, bob.identity_public()).unwrap();
        read(&phone, &[&log[..], &lost].concat());
        let dave = teisync_crypto::delivery::AccountCard::new(&AccountKeys::generate().unwrap()).unwrap();
        log.extend(laptop.ring.add_events(space, &dave, 2).unwrap());

        let grant = teisync_foundation::SpaceGrant {
            space,
            kind: "notes".into(),
            mode: teisync_foundation::SpaceMode::Private,
            status: teisync_foundation::SpaceStatus::Active,
            role: 1,
            parent: None,
        };
        {
            let mut store = phone.store.lock().unwrap();
            store.set_grants(teisync_foundation::AccountId::from_bytes([1; 16]), &[grant]).unwrap();
            phone.ring.restore(&mut store).unwrap();
        }
        read(&phone, &log);
        assert_eq!(phone.ring.removal_requests(), [(space, bob.identity_public())]);
        let removal = phone.ring.remove_events(space, bob.identity_public()).unwrap();
        assert!(removal.len() > 2, "a removal, a rotation and its keys");
        log.extend(removal.clone());
        let body = json!({ "seqs": (log.len() - removal.len() + 1..=log.len()).collect::<Vec<_>>() }).to_string();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            request_body(&mut s).await;
            let head = format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
            s.write_all(&[head.as_bytes(), body.as_bytes()].concat()).await.unwrap();
        });
        phone.post(space, removal).await.unwrap();
        server.await.unwrap();
        assert_eq!(phone.ring.key_cursor(space), Some(Seq(0)));
        read(&phone, &log);
        let newest = phone.ring.log(space).unwrap().epoch();
        assert_eq!(phone.ring.current(space).map(|k| k.epoch), Some(newest), "it seals again");
    }

    /// Which answers to a posted MLS commit mean that the server doesn't have it: after a 408 or a 5xx it may, so the
    /// device keeps the commit and takes it when the log brings it; after a refusal it forgets it, and after a conflict it
    /// keeps it without waiting for it.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_posted_commit_is_forgotten_only_when_the_server_refused_it() {
        use tokio::io::AsyncWriteExt;
        // The answer; whether its outcome stays open; whether the device takes the commit if the log has it.
        for (status, open, taken) in [
            ("503 Service Unavailable", true, true),
            ("500 Internal Server Error", true, true),
            ("408 Request Timeout", true, true),
            ("409 Conflict", false, true),
            ("403 Forbidden", false, false),
            ("413 Payload Too Large", false, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (keys, _) = offline_keys();
            let mut keys = Arc::into_inner(keys).unwrap();
            keys.url = format!("http://{}", listener.local_addr().unwrap());
            registered(&keys).await;
            keys.ring.set_group_keys_policy(
                teisync_client::group_keys::GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0),
            );
            let space = SpaceId::new_v7(1);
            let take = |events: &[Vec<u8>]| {
                let at = keys.ring.key_cursor(space).map_or(0, |s| s.0);
                for (i, e) in events.iter().enumerate() {
                    let mut store = keys.store.lock().unwrap();
                    keys.ring.receive(&mut store, space, Seq(at + i as u64 + 1), e).unwrap();
                }
            };
            take(&keys.ring.create_events(space, 1).unwrap());
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                request_body(&mut s).await;
                let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{{}}");
                s.write_all(head.as_bytes()).await.unwrap();
            });
            let switch = keys.ring.switch_events(space).unwrap().unwrap();
            let answer = keys.post(space, switch.clone()).await;
            assert!(matches!(answer, Err(Error::Server { status: s, .. }) if status.starts_with(&s.to_string())));
            server.await.unwrap();
            let next = keys.ring.switch_events(space).unwrap().unwrap();
            let unsettled = keys.ring.mls_unsettled(&mut keys.store.lock().unwrap(), space, &next).unwrap();
            assert_eq!(unsettled.is_some(), open, "{status}");
            take(&switch);
            let n = keys.ring.log(space).unwrap().epoch();
            assert_eq!(keys.ring.current(space).is_some_and(|k| k.epoch == n), taken, "{status}");
        }
    }

    /// A server that keeps the MLS trees put to it, by path, and gives them back, and refuses every post; the lines of the
    /// requests for trees. `first` may answer a request instead, by its method and path.
    #[cfg(feature = "mls")]
    async fn serve_trees(
        keys: &mut Keys,
        first: impl Fn(&str, &str) -> Option<&'static str> + Send + 'static,
    ) -> Arc<Mutex<(std::collections::HashMap<String, Vec<u8>>, Vec<String>)>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        keys.url = format!("http://{}", listener.local_addr().unwrap());
        *keys.registered.lock().await = true;
        let held = Arc::new(Mutex::new((std::collections::HashMap::new(), Vec::new())));
        let seen = held.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                let (request, start) = loop {
                    s.read_buf(&mut got).await.unwrap();
                    if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (String::from_utf8(got[..at].to_vec()).unwrap().to_lowercase(), at + 4);
                    }
                };
                let length =
                    request.lines().find_map(|l| l.strip_prefix("content-length: ")?.parse().ok()).unwrap_or(0);
                while got.len() < start + length {
                    s.read_buf(&mut got).await.unwrap();
                }
                let line = request.lines().next().unwrap().trim_end_matches(" http/1.1").to_owned();
                let (method, path) = line.split_once(' ').unwrap();
                let mut body = Vec::new();
                let status = {
                    let mut held = seen.lock().unwrap();
                    if path.contains("/mls/tree/") {
                        held.1.push(line.clone());
                    }
                    match (first(method, path), method) {
                        (Some(answer), _) => answer,
                        (None, "put") => {
                            held.0.insert(path.to_owned(), got.split_off(start));
                            "204 No Content"
                        }
                        (None, "head" | "get") if held.0.contains_key(path) => {
                            if method == "get" {
                                body.clone_from(&held.0[path]);
                            }
                            "200 OK"
                        }
                        (None, "post") => "409 Conflict",
                        _ => "404 Not Found",
                    }
                };
                s.write_all(format!("HTTP/1.1 {status}\r\nconnection: close\r\n\r\n").as_bytes()).await.unwrap();
                s.write_all(&body).await.unwrap();
            }
        });
        held
    }

    /// Makes `space`, with two of an account's devices, `laptop` and `phone`, in its MLS group: the laptop added two
    /// members' devices one after the other and uploaded neither epoch's tree. Returns the epoch before those.
    #[cfg(feature = "mls")]
    fn added_two(laptop: &Keys, phone: &Keys, space: SpaceId) -> u32 {
        added_two_while(laptop, phone, space, true)
    }

    /// [`added_two`]; unless the phone `joined` first, it waits for the tree of its welcome's epoch, the one returned.
    #[cfg(feature = "mls")]
    fn added_two_while(laptop: &Keys, phone: &Keys, space: SpaceId, joined: bool) -> u32 {
        for keys in [laptop, phone] {
            keys.ring.set_group_keys_policy(
                teisync_client::group_keys::GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0),
            );
        }
        let mut log = Vec::new();
        // The log's next events, given to each of `to`.
        let mut post = |to: &[&Keys], events: Vec<Vec<u8>>| {
            log.extend(events);
            for keys in to {
                let at = keys.ring.key_cursor(space).map_or(0, |s| s.0);
                for (seq, e) in (1..).zip(&log).skip(at as usize) {
                    keys.ring.receive(&mut keys.store.lock().unwrap(), space, Seq(seq), e).unwrap();
                }
            }
        };
        // The key package a device posts.
        let package = |keys: &Keys| {
            let event = keys.ring.mls_key_package_events(&mut keys.store.lock().unwrap()).unwrap().remove(0).1;
            keys.ring.mls_key_package_posted(&mut keys.store.lock().unwrap(), space).unwrap();
            vec![event]
        };
        let tree = |epoch| laptop.ring.mls_tree_bytes(&laptop.store.lock().unwrap(), space, epoch).unwrap().unwrap();
        let both = [laptop, phone];
        post(&both, laptop.ring.create_events(space, 1).unwrap());
        post(&both, vec![phone.ring.device_event(1).unwrap()]);
        post(&both, package(phone));
        post(&both, laptop.ring.switch_events(space).unwrap().unwrap());
        let n = laptop.ring.log(space).unwrap().epoch();
        if joined {
            assert!(phone.ring.mls_tree(&mut phone.store.lock().unwrap(), space, n, Some(&tree(n))).unwrap().is_none());
        }

        for _ in 0..2 {
            let (member, _) = offline_keys();
            post(&both, laptop.ring.add_events(space, &member.ring.card().unwrap(), 2).unwrap());
            post(&[laptop, phone, &member], vec![member.ring.device_event(1).unwrap()]);
            post(&both, package(&member));
            post(&both, laptop.ring.mls_commit_events(space, 0).unwrap().unwrap());
        }
        n
    }

    /// A device whose account's other device committed asks the server once, when its turn comes, whether it has the
    /// epoch's tree, and uploads its own copy only if it hasn't: a device added by that commit waits for it.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_tree_its_committer_never_uploaded_comes_from_another_device_of_its_account() {
        struct Set(AtomicU64);
        impl Clock for Set {
            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::Relaxed)
            }
        }
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (laptop, _) = offline_keys_of(account.clone());
        let mut phone = Arc::into_inner(offline_keys_of(account).0).unwrap();
        let clock = Arc::new(Set(AtomicU64::new(SystemClock.now_ms())));
        phone.clock = clock.clone();
        let server = serve_trees(&mut phone, |_, _| None).await;
        let space = SpaceId::new_v7(1);
        let n = added_two(&laptop, &phone, space);
        let newest = laptop.ring.log(space).unwrap().epoch();
        assert!(phone.ring.current(space).is_some_and(|k| k.epoch == newest), "it took both commits");
        let path = |epoch| format!("/v1/spaces/{space}/mls/tree/{epoch}");
        let tree = |epoch| laptop.ring.mls_tree_bytes(&laptop.store.lock().unwrap(), space, epoch).unwrap().unwrap();
        // The laptop went away; the server has the tree of the first commit's epoch only.
        server.lock().unwrap().0.insert(path(n + 1), tree(n + 1));

        // Nothing at first: the laptop's upload may be on its way.
        let _ = phone.mls().await;
        assert_eq!(server.lock().unwrap().1, Vec::<String>::new());
        let turn = phone.ring.mls_turn_in(clock.now_ms()).expect("the task wakes for its turn");
        assert!(turn < 2 * 60 * 1000, "long before a device added gives up: {turn} ms");
        clock.0.fetch_add(turn, Ordering::Relaxed);
        let _ = phone.mls().await;
        let asked =
            ["head ".to_owned() + &path(n + 1), "head ".to_owned() + &path(newest), "put ".to_owned() + &path(newest)];
        {
            let mut held = server.lock().unwrap();
            held.1.sort();
            assert_eq!(held.1, asked);
            assert_eq!(held.0.get(&path(newest)), Some(&tree(newest)), "the committer's tree");
        }

        // Both are there: it doesn't ask again.
        assert_eq!(phone.ring.mls_turn_in(clock.now_ms()), None);
        clock.0.fetch_add(60 * 60 * 1000, Ordering::Relaxed);
        let _ = phone.mls().await;
        assert_eq!(server.lock().unwrap().1, asked);
    }

    /// A device that joins by its welcome with commits of its account's other device queued behind it keeps their trees,
    /// and the task wakes for its turn to ask for them.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn trees_kept_while_joining_get_their_turn() {
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (laptop, _) = offline_keys_of(account.clone());
        let mut phone = Arc::into_inner(offline_keys_of(account).0).unwrap();
        let server = serve_trees(&mut phone, |_, _| None).await;
        registered(&phone).await;
        let space = SpaceId::new_v7(1);
        let n = added_two_while(&laptop, &phone, space, false);
        assert_eq!(phone.ring.mls_trees_wanted(), vec![(space, n)]);
        let tree = laptop.ring.mls_tree_bytes(&laptop.store.lock().unwrap(), space, n).unwrap().unwrap();
        server.lock().unwrap().0.insert(format!("/v1/spaces/{space}/mls/tree/{n}"), tree);

        let _ = phone.mls().await;
        assert!(phone.ring.current(space).is_some_and(|k| k.epoch == n + 2), "it joined and took both commits");
        let wait = phone.turn_wait();
        assert!(wait < Duration::from_secs(2 * 60), "{wait:?}");
        phone.ring.mls_trees_to_check(0);
        assert_eq!(phone.ring.mls_trees_to_check(60 * 60 * 1000).len(), 2, "it kept both");
    }

    /// A tree the server keeps failing on doesn't hold up the newer ones of its space: neither its upload nor the question
    /// for it.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_tree_the_server_fails_on_doesnt_hold_up_newer_ones() {
        for down in ["put", "head"] {
            let account = Arc::new(AccountKeys::generate().unwrap());
            let (laptop, _) = offline_keys_of(account.clone());
            let (phone, _) = offline_keys_of(account);
            let (mut laptop, mut phone) = (Arc::into_inner(laptop).unwrap(), Arc::into_inner(phone).unwrap());
            let space = SpaceId::new_v7(1);
            // The laptop owes the trees of its commits; the phone asks for those after the one it joined at.
            let asks = down == "head";
            let keys = if asks { &mut phone } else { &mut laptop };
            let failing = Arc::new(Mutex::new(String::new()));
            let fails = failing.clone();
            let server = serve_trees(keys, move |method, path| {
                (method == down && path == *fails.lock().unwrap()).then_some("503 Service Unavailable")
            })
            .await;
            let n = added_two(&laptop, &phone, space);
            let path = |epoch| format!("/v1/spaces/{space}/mls/tree/{epoch}");
            let oldest = n + u32::from(asks);
            *failing.lock().unwrap() = path(oldest);
            let keys = if asks { &phone } else { &laptop };
            keys.ring.mls_trees_to_check(0);
            for _ in 0..2 {
                assert!(keys.mls().await.is_err(), "{down}: the oldest is tried again");
            }
            let server = server.lock().unwrap();
            for epoch in oldest..=n + 2 {
                assert_eq!(server.0.contains_key(&path(epoch)), epoch > oldest, "{down}: {epoch}, {:?}", server.1);
            }
        }
    }

    /// A server that fails for one space's trees is asked once for it in a pass, and for another space's all the same;
    /// so for their uploads.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn one_spaces_trees_dont_wait_for_anothers() {
        for (down, asks, held) in [("head", 1 + 2, 2), ("put", 2 + 2, 2)] {
            let account = Arc::new(AccountKeys::generate().unwrap());
            let (laptop, _) = offline_keys_of(account.clone());
            let mut phone = Arc::into_inner(offline_keys_of(account).0).unwrap();
            let [first, second] = [1, 2].map(SpaceId::new_v7);
            let server = serve_trees(&mut phone, move |method, path| {
                (method == down && path.contains(&first.to_string())).then_some("503 Service Unavailable")
            })
            .await;
            added_two(&laptop, &phone, first);
            let m = added_two(&laptop, &phone, second);
            // First looked at long ago: their turn has come.
            phone.ring.mls_trees_to_check(0);
            assert!(phone.mls().await.is_err());
            let server = server.lock().unwrap();
            let heads = server.1.iter().filter(|l| l.starts_with("head")).count();
            assert_eq!(heads, asks, "{down}: {:?}", server.1);
            assert_eq!(server.0.len(), held, "{down}");
            assert!([m + 1, m + 2].iter().all(|e| server.0.contains_key(&format!("/v1/spaces/{second}/mls/tree/{e}"))));
            let puts = server.1.iter().filter(|l| l.starts_with("put") && l.contains(&first.to_string())).count();
            assert_eq!(puts, usize::from(down == "put"));
        }
    }

    /// What the server's answers to the question for a tree, and to its upload, make of it: kept to ask again, still to
    /// upload, or gone.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_kept_tree_goes_only_when_the_server_has_it_or_wants_none() {
        for (head, put, kept, owed) in [
            ("200 OK", "", 0, 0),
            ("400 Bad Request", "", 0, 0),
            ("403 Forbidden", "", 0, 0),
            ("410 Gone", "", 0, 0),
            ("401 Unauthorized", "", 2, 0),
            ("429 Too Many Requests", "", 2, 0),
            ("503 Service Unavailable", "", 2, 0),
            ("404 Not Found", "204 No Content", 0, 0),
            ("405 Method Not Allowed", "204 No Content", 0, 0),
            ("404 Not Found", "410 Gone", 0, 0),
            ("404 Not Found", "413 Payload Too Large", 0, 0),
            ("404 Not Found", "503 Service Unavailable", 0, 2),
        ] {
            let account = Arc::new(AccountKeys::generate().unwrap());
            let (laptop, _) = offline_keys_of(account.clone());
            let mut phone = Arc::into_inner(offline_keys_of(account).0).unwrap();
            serve_trees(&mut phone, move |method, _| Some(if method == "head" { head } else { put })).await;
            let space = SpaceId::new_v7(1);
            let n = added_two(&laptop, &phone, space);
            let now = phone.clock.now_ms();
            phone.ring.mls_trees_to_check(now);
            for epoch in [n + 1, n + 2] {
                let _ = phone.mls_tree_check(space, epoch).await;
                if phone.ring.mls_uploads().contains(&(space, epoch)) {
                    let _ = phone.mls_upload(space, epoch).await;
                }
            }
            let asks = phone.ring.mls_trees_to_check(now + 60 * 60 * 1000).len();
            assert_eq!((asks, phone.ring.mls_uploads().len()), (kept, owed), "{head}, {put}");
        }
    }

    /// A server with one tree of an MLS space, which answers every post with the next of `answers` (then 503); the
    /// posts' and the tree requests' counts.
    #[cfg(feature = "mls")]
    fn tree_server(
        listener: tokio::net::TcpListener,
        tree: Arc<Mutex<Option<Vec<u8>>>>,
        answers: Vec<&'static str>,
    ) -> Arc<(AtomicU64, AtomicU64)> {
        use tokio::io::AsyncWriteExt;
        let counts = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
        let seen = counts.clone();
        tokio::spawn(async move {
            let mut answers = answers.into_iter();
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let (status, body) = if request_body(&mut s).await.is_empty() {
                    seen.1.fetch_add(1, Ordering::Relaxed);
                    let tree = tree.lock().unwrap().clone();
                    tree.map_or(("404 Not Found", b"{}".to_vec()), |t| ("200 OK", t))
                } else {
                    seen.0.fetch_add(1, Ordering::Relaxed);
                    (answers.next().unwrap_or("503 Service Unavailable"), b"{}".to_vec())
                };
                let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
                let _ = s.write_all(&[head.as_bytes(), &body].concat()).await;
            }
        });
        counts
    }

    /// Bob's device welcomed to the group of an MLS space: his keys, Alice's keyring and store, the space, its epoch and
    /// that epoch's tree. With `lost` it is out of step (its welcome came with a tree that doesn't fit), and has to join
    /// again.
    #[cfg(feature = "mls")]
    async fn welcomed(url: String, lost: bool) -> (Arc<Keys>, Arc<Notify>, StoreKeyring, Store, SpaceId, u32, Vec<u8>) {
        welcomed_by(url, lost, &mut Vec::new()).await
    }

    /// [`welcomed`], with the space's key log in `log`.
    #[cfg(feature = "mls")]
    async fn welcomed_by(
        url: String,
        lost: bool,
        log: &mut Vec<Vec<u8>>,
    ) -> (Arc<Keys>, Arc<Notify>, StoreKeyring, Store, SpaceId, u32, Vec<u8>) {
        let policy =
            || teisync_client::group_keys::GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(1);
        let (keys, changed) = offline_keys();
        let mut keys = Arc::into_inner(keys).unwrap();
        keys.url = url;
        registered(&keys).await;
        keys.ring.set_group_keys_policy(policy());
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let alice = StoreKeyring::open(&mut store, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        alice.set_group_keys_policy(policy());
        let space = SpaceId::new_v7(1);
        let mut both = |events: Vec<Vec<u8>>| {
            take(&alice, &mut store, space, &events);
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &events);
            log.extend(events);
        };
        both(alice.create_events(space, 1).unwrap());
        both(alice.add_events(space, &keys.ring.card().unwrap(), 2).unwrap());
        both(vec![keys.ring.device_event(1).unwrap()]);
        let package = keys.ring.mls_key_package_events(&mut keys.store.lock().unwrap()).unwrap().remove(0).1;
        keys.ring.mls_key_package_posted(&mut keys.store.lock().unwrap(), space).unwrap();
        both(vec![package]);
        both(alice.switch_events(space).unwrap().unwrap());
        let n = alice.log(space).unwrap().epoch();
        let tree = alice.mls_tree_bytes(&store, space, n).unwrap().unwrap();
        alice.mls_tree_uploaded(&mut store, space, n).unwrap();
        assert_eq!(keys.ring.mls_trees_wanted(), [(space, n)], "its welcome's");
        if lost {
            assert!(keys.ring.mls_tree(&mut keys.store.lock().unwrap(), space, n, Some(b"no tree")).unwrap().is_none());
            assert_eq!(keys.ring.mls_trees_wanted(), [(space, n)], "to join again");
        }
        (Arc::new(keys), changed, alice, store, space, n, tree)
    }

    /// Gives a keyring the next events of `space`'s key log.
    fn take(ring: &StoreKeyring, store: &mut Store, space: SpaceId, events: &[Vec<u8>]) {
        let at = ring.key_cursor(space).map_or(0, |s| s.0);
        for (i, e) in events.iter().enumerate() {
            ring.receive(store, space, Seq(at + i as u64 + 1), e).unwrap();
        }
    }

    /// A phase-1 rotation takes the epoch of a device's external join, which gets a conflict: the group info it was
    /// built from is still the newest, so the device tries again once the rotation is here, and not before. Refused for
    /// good, it doesn't.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn an_external_join_that_met_a_conflict_is_tried_again_once_the_log_moved_here() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (keys, changed, alice, mut store, space, n, tree) = welcomed(url, true).await;
        let counts = tree_server(
            listener,
            Arc::new(Mutex::new(Some(tree))),
            vec!["409 Conflict", "409 Conflict", "403 Forbidden"],
        );
        let posts = || counts.0.load(Ordering::Relaxed);
        let (_status_tx, status) = watch::channel(SyncStatus::Live);
        // (Not `set_on`, which wakes the task once more.)
        keys.on.store(true, Ordering::Relaxed);
        tokio::spawn(Keys::run(Arc::downgrade(&keys), changed.clone(), status));
        let quiet = || tokio::time::sleep(Duration::from_millis(500));
        quiet().await;
        assert_eq!((posts(), keys.passes.load(Ordering::Relaxed)), (1, 1), "one try, no loop while the log stays");
        assert_eq!(keys.ring.mls_trees_wanted(), [(space, n)]);

        // Each phase-1 rotation that came first: one more try, on the log with it.
        for (tries, answer) in [(2, "409"), (3, "403")] {
            // (Its timer starts when the last one is first seen.)
            assert!(alice.pq_rotation_events(&mut store, space, 1).unwrap().is_none());
            let rotation = alice.pq_rotation_events(&mut store, space, u64::MAX).unwrap().unwrap();
            take(&alice, &mut store, space, &rotation);
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &rotation);
            changed.notify_one();
            quiet().await;
            assert_eq!(posts(), tries, "{answer}");
        }
        assert_eq!(keys.ring.mls_trees_wanted(), [], "refused for good: not again from that group info");
    }

    /// The tree a device needs to join, by its welcome or again by an external commit, isn't on the server yet: the pass
    /// counts as failed, so the task asks again soon (not after [`IDLE`]) and joins once it is there.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_tree_that_isnt_uploaded_yet_is_asked_for_again_soon() {
        for lost in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let (keys, _, _, _, space, n, bytes) = welcomed(url, lost).await;
            let tree = Arc::new(Mutex::new(None));
            let counts = tree_server(listener, tree.clone(), vec!["200 OK"]);
            let counts = || (counts.0.load(Ordering::Relaxed), counts.1.load(Ordering::Relaxed));
            assert!(matches!(keys.mls().await, Err(Error::Server { status: 404, .. })), "lost: {lost}");
            assert_eq!(keys.ring.mls_trees_wanted(), [(space, n)]);
            assert_eq!(counts(), (0, 1));
            *tree.lock().unwrap() = Some(bytes);
            keys.mls().await.unwrap();
            assert_eq!(counts(), (u64::from(lost), 2), "it posts a join only when it has no welcome");
            assert_eq!(keys.ring.current(space).is_some_and(|k| k.epoch == n), !lost);
        }
    }

    /// A device whose account was removed while it was out of step asks for no tree (the server gives it none): its
    /// passes go well.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_removed_device_out_of_step_doesnt_fail_its_passes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (keys, _, alice, _, space, _, _) = welcomed(url, true).await;
        let counts = tree_server(listener, Arc::new(Mutex::new(None)), vec![]);
        let removal = alice.remove_events(space, keys.ring.account().identity_public()).unwrap();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &removal);
        keys.mls().await.unwrap();
        assert_eq!((counts.0.load(Ordering::Relaxed), counts.1.load(Ordering::Relaxed)), (0, 0));
    }

    /// Giving up on a group info wakes the task, as the next pass may post a key package instead: when the server
    /// refuses the join, or its tree hasn't come for long enough, also across a restart. A conflict doesn't.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn giving_up_on_a_group_info_wakes_the_task_once() {
        let woken = |changed: Arc<Notify>| async move {
            tokio::time::timeout(Duration::from_millis(50), changed.notified()).await.is_ok()
        };
        for (answer, wakes) in [("403 Forbidden", true), ("409 Conflict", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let (keys, changed, _, _, space, n, tree) = welcomed(url, true).await;
            tree_server(listener, Arc::new(Mutex::new(Some(tree))), vec![answer]);
            keys.mls().await.unwrap();
            assert_eq!(woken(changed).await, wakes, "{answer}");
            assert_eq!(keys.ring.mls_trees_wanted(), if wakes { vec![] } else { vec![(space, n)] });
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (keys, changed, _, _, space, _, _) = welcomed(url, true).await;
        tree_server(listener, Arc::new(Mutex::new(None)), vec![]);
        assert!(keys.mls().await.is_err());
        assert!(!woken(changed.clone()).await, "it waits for the tree");
        // As if it began to wait long ago: that time is in the row, six bytes (seven bits each) for one of these years.
        let mut keys = Arc::into_inner(keys).unwrap();
        {
            const META: u8 = 5;
            let mut store = keys.store.lock().unwrap();
            let mut row = store.mls_row(space, META, &[]).unwrap().unwrap();
            let now = SystemClock.now_ms();
            let time = |b: &[u8]| b.iter().rev().fold(0, |ms, b| (ms << 7) | u64::from(b & 0x7f));
            let at = row.windows(6).rposition(|b| (now - 60_000..=now).contains(&time(b))).unwrap();
            row.splice(at..at + 6, [0]);
            store.mls_write(space, &[], &[(META, Vec::new(), Some(row))]).unwrap();
            let account = AccountKeys::from_root(keys.ring.account().root().clone());
            keys.ring = Arc::new(StoreKeyring::open(&mut store, Arc::new(account)).unwrap());
        }
        keys.mls().await.unwrap();
        assert_eq!(keys.ring.mls_trees_wanted(), []);
        assert!(woken(changed.clone()).await);
        keys.mls().await.unwrap();
        assert!(!woken(changed).await, "once");
    }

    /// While passes fail, a box key's timer that comes before the back-off's end still wakes the task; one the pass
    /// failed to serve doesn't make it spin.
    #[tokio::test]
    async fn a_failing_pass_doesnt_hold_up_the_timers() {
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (keys, changed) = offline_keys_of(account.clone());
        // Another device of the account moved it to a new box key.
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let other = StoreKeyring::open(&mut store, account).unwrap();
        let space = SpaceId::new_v7(1);
        let create = other.create_events(space, 1).unwrap();
        take(&other, &mut store, space, &create);
        other.rotate_box(&mut store, &[]).unwrap();
        let rekey = other.rekey_events(space).unwrap().unwrap();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &[create, rekey].concat());
        assert!(keys.ring.wants_box());

        let due = |at| keys.box_retry.lock().unwrap().0 = at;
        let now = std::time::Instant::now();
        due(now);
        assert_eq!(keys.failed_wait(5, now, true, None), REGISTER_RETRY_MAX, "changes may wait for the registration");
        assert_eq!(keys.failed_wait(5, now, false, None), retry_after(5), "nothing could go up: offline, say");
        assert!(keys.ring.registration_answered() && !keys.ring.registration_answered());
        due(now + Duration::from_secs(8));
        assert_eq!(keys.failed_wait(1, now, true, None), RETRY, "the back-off ends first");
        let wait = keys.failed_wait(5, now, true, None);
        assert!(wait <= Duration::from_secs(8) && wait > Duration::from_secs(4), "{wait:?}");
        due(now);
        assert_eq!(keys.failed_wait(5, now, true, None), retry_after(5), "due already when the pass began");

        // The server doesn't answer: one pass now, one when the box key is due, then the back-off.
        due(std::time::Instant::now() + Duration::from_millis(400));
        keys.on.store(true, Ordering::Relaxed);
        let (_status_tx, status) = watch::channel(SyncStatus::Live);
        tokio::spawn(Keys::run(Arc::downgrade(&keys), changed, status));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(keys.passes.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(keys.passes.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_conflicting_change_is_built_again_once_the_log_moved_here() {
        let (keys, _) = offline_keys();
        let tries = AtomicU64::new(0);
        // The first try meets a conflict; the event that came first arrives a moment later; the second goes in.
        let received = keys.received.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            received.send_modify(|n| *n += 1);
        });
        let start = tokio::time::Instant::now();
        let r = keys
            .caught_up(|| async { if tries.fetch_add(1, Ordering::Relaxed) == 0 { Err(conflict()) } else { Ok(()) } })
            .await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(tries.load(Ordering::Relaxed), 2);
        assert_eq!(start.elapsed(), Duration::from_millis(300), "built again as soon as the log moved, not later");

        // An event that landed while the try ran counts: no wait at all.
        let tries = AtomicU64::new(0);
        let start = tokio::time::Instant::now();
        let r = keys
            .caught_up(|| async {
                if tries.fetch_add(1, Ordering::Relaxed) == 0 {
                    keys.received.send_modify(|n| *n += 1);
                    Err(conflict())
                } else {
                    Ok(())
                }
            })
            .await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoke_isnt_done_while_this_devices_last_post_hasnt_come_back() {
        let (keys, _) = offline_keys();
        let space = SpaceId::new_v7(1);
        {
            let mut store = keys.store.lock().unwrap();
            keys.ring.hold(&mut store, space, Seq(5)).unwrap();
        }
        // Nothing comes back before the deadline: the space was never rekeyed, and the revoke says so.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        let r = keys.rekey_space(space, &[], deadline).await;
        assert!(matches!(r, Err(Error::Server { status: 409, .. })), "{r:?}");
        assert_eq!(tokio::time::Instant::now(), deadline, "it waited for the post to come back until the deadline");
        // A space with nothing held and nothing to move is done at once.
        let r = keys.rekey_space(SpaceId::new_v7(2), &[], tokio::time::Instant::now()).await;
        assert!(r.is_ok(), "{r:?}");
    }

    /// A change meets a post of this device's own background work, whose answer comes before or after the conflict.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_change_that_met_this_devices_own_post_is_built_again_once_that_applied() {
        use tokio::io::AsyncWriteExt;
        async fn answer(s: &mut tokio::net::TcpStream, status: &str, body: &str) {
            let head =
                format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len());
            s.write_all(head.as_bytes()).await.unwrap();
        }
        for conflict_first in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (keys, _) = offline_keys();
            let mut keys = Arc::into_inner(keys).unwrap();
            keys.url = format!("http://{}", listener.local_addr().unwrap());
            registered(&keys).await;
            let space = SpaceId::new_v7(1);
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &keys.ring.create_events(space, 1).unwrap());
            let cards = [(); 2]
                .map(|()| teisync_crypto::delivery::AccountCard::new(&AccountKeys::generate().unwrap()).unwrap());
            let own = keys.ring.add_events(space, &cards[0], 2).unwrap();
            let at = keys.ring.key_cursor(space).unwrap().0;
            let seqs = |from: u64, n: usize| json!({ "seqs": (from + 1..=from + n as u64).collect::<Vec<_>>() });
            let (sent, goes) = tokio::sync::oneshot::channel();
            let server = async {
                let (mut first, _) = listener.accept().await.unwrap();
                request_body(&mut first).await;
                sent.send(()).unwrap();
                let (mut second, _) = listener.accept().await.unwrap();
                request_body(&mut second).await;
                if conflict_first {
                    answer(&mut second, "409 Conflict", "{}").await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                answer(&mut first, "200 OK", &seqs(at, own.len()).to_string()).await;
                while keys.ring.key_cursor(space) == Some(Seq(at)) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                if !conflict_first {
                    answer(&mut second, "409 Conflict", "{}").await;
                }
                let (mut third, _) = listener.accept().await.unwrap();
                let body: serde_json::Value = serde_json::from_str(&request_body(&mut third).await).unwrap();
                let n = body["events"].as_array().unwrap().len();
                answer(&mut third, "200 OK", &seqs(at + own.len() as u64, n).to_string()).await;
            };
            let change = async {
                goes.await.unwrap();
                keys.change(space, || Ok(keys.ring.add_events(space, &cards[1], 2)?)).await
            };
            let all = async {
                tokio::select! {
                    (posted, changed) = async { tokio::join!(keys.post(space, own.clone()), change) } => (posted, changed),
                    () = async { server.await; std::future::pending().await } => unreachable!(),
                }
            };
            let (posted, changed) = all.await;
            assert!(posted.is_ok() && changed.is_ok(), "conflict first: {conflict_first}, {posted:?}, {changed:?}");
            let members = keys.ring.members(space);
            assert!(cards.iter().all(|c| members.iter().any(|(who, _)| *who == c.identity())), "{members:?}");
        }
    }

    /// A change goes on after a post of this device's only when its events applied here: not when the device took a restored
    /// server's log with it, which it reads from the start first, nor once the account moved to another root key.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_post_of_this_device_counts_as_received_once_it_applied() {
        let space = SpaceId::new_v7(1);
        for case in ["applies", "takes a log", "moved"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let account = Arc::new(AccountKeys::generate().unwrap());
            let (keys, _) = offline_keys_of(account.clone());
            let mut keys = Arc::into_inner(keys).unwrap();
            keys.url = format!("http://{}", listener.local_addr().unwrap());
            registered(&keys).await;
            let cards = [(); 2]
                .map(|()| teisync_crypto::delivery::AccountCard::new(&AccountKeys::generate().unwrap()).unwrap());
            let mut log = keys.ring.create_events(space, 1).unwrap();
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &log);
            let add = keys.ring.add_events(space, &cards[0], 2).unwrap();
            take(&keys.ring, &mut keys.store.lock().unwrap(), space, &add);
            log.extend(add);
            if case == "takes a log" {
                // The restored server lacks the removal this device saw, and has an entry of another device instead.
                let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
                let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
                let other = StoreKeyring::open(&mut store, account.clone()).unwrap();
                take(&other, &mut store, space, &log);
                log.extend(other.add_events(space, &cards[1], 2).unwrap());
                let remove = keys.ring.remove_events(space, cards[0].identity()).unwrap();
                let mut store = keys.store.lock().unwrap();
                take(&keys.ring, &mut store, space, &remove);
                keys.ring.restore(&mut store).unwrap();
                take(&keys.ring, &mut store, space, &log);
                keys.ring.caught_up(&mut store, space).unwrap();
                assert_eq!(keys.ring.removal_requests(), [(space, cards[0].identity())]);
            }
            let own = match case {
                "takes a log" => keys.ring.remove_events(space, cards[0].identity()).unwrap(),
                _ => keys.ring.add_events(space, &cards[1], 2).unwrap(),
            };
            if case == "moved" {
                let new = AccountKeys::generate().unwrap();
                let link = IdentityLink::new(keys.ring.account(), &new, 1).unwrap();
                keys.ring.adopt_identity(&mut keys.store.lock().unwrap(), &new, &link).unwrap();
            }
            let logs = Arc::new(Mutex::new(KeyLogs::default()));
            logs.lock().unwrap().logs.insert(space, log.clone());
            key_server(listener, logs);
            let received = keys.received.subscribe();
            keys.post(space, own.clone()).await.unwrap();
            let at = match case {
                "applies" => log.len() + own.len(),
                "takes a log" => 0,
                _ => log.len(),
            };
            assert_eq!(keys.ring.key_cursor(space), Some(Seq(at as u64)), "{case}");
            assert_eq!(received.has_changed().unwrap(), case == "applies", "{case}");
        }
    }

    /// Alice's device in a space she runs, whose server was restored and has gone on from there with two epochs of another
    /// device of hers. She removed Dan there again, and the device took that log: it reads it from the start, and has the
    /// first epoch's key so far. Returns what the server holds too.
    #[cfg(feature = "mls")]
    async fn reading_again(space: SpaceId) -> (Arc<Keys>, Arc<Mutex<KeyLogs>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (keys, _) = offline_keys_of(account.clone());
        let mut keys = Arc::into_inner(keys).unwrap();
        keys.url = format!("http://{}", listener.local_addr().unwrap());
        registered(&keys).await;
        let dan = new_card();
        let mut log = keys.ring.create_events(space, 1).unwrap();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &log);
        let add = keys.ring.add_events(space, &dan, 2).unwrap();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &add);
        log.extend(add);
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let other = StoreKeyring::open(&mut store, account).unwrap();
        take(&other, &mut store, space, &log);
        for _ in 0..2 {
            let next = other.invite_events(space, &new_card(), 2, false).unwrap();
            take(&other, &mut store, space, &next);
            log.extend(next);
        }
        {
            let remove = keys.ring.remove_events(space, dan.identity()).unwrap();
            let mut store = keys.store.lock().unwrap();
            take(&keys.ring, &mut store, space, &remove);
            keys.ring.restore(&mut store).unwrap();
            take(&keys.ring, &mut store, space, &log);
            keys.ring.caught_up(&mut store, space).unwrap();
        }
        let logs = Arc::new(Mutex::new(KeyLogs::default()));
        logs.lock().unwrap().logs.insert(space, log);
        key_server(listener, logs.clone());
        keys.post(space, keys.ring.remove_events(space, dan.identity()).unwrap()).await.unwrap();
        assert_eq!(keys.ring.key_cursor(space), Some(Seq(0)));
        assert!(keys.ring.epoch(space, 0).is_some() && keys.ring.epoch(space, 1).is_none());
        (Arc::new(keys), logs)
    }

    #[cfg(feature = "mls")]
    fn new_card() -> teisync_crypto::delivery::AccountCard {
        teisync_crypto::delivery::AccountCard::new(&AccountKeys::generate().unwrap()).unwrap()
    }

    /// The sync connection of `keys`: brings what `logs` has of `space`, one event after the other, and says when that was
    /// all.
    #[cfg(feature = "mls")]
    async fn sync_slowly(keys: &Keys, logs: &Mutex<KeyLogs>, space: SpaceId) {
        let ring = crate::Ring {
            inner: keys.ring.clone(),
            changed: keys.changed.clone(),
            received: keys.received.clone(),
            unregistered: Mutex::new(None),
        };
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let at = ring.key_cursor(space).unwrap().0;
            let next = logs.lock().unwrap().logs[&space].get(usize::try_from(at).unwrap()).cloned();
            match next {
                Some(e) => drop(ring.receive(&mut keys.store.lock().unwrap(), space, Seq(at + 1), &e).unwrap()),
                None => drop(ring.caught_up(&mut keys.store.lock().unwrap(), space).unwrap()),
            }
        }
    }

    /// Who is added while this device reads the space's log again gets the key of every epoch, as someone added before or
    /// after does. So does who is invited with the history, by the app or for an invite code.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_member_added_while_the_log_is_read_again_gets_every_key() {
        let space = SpaceId::new_v7(1);
        for how in ["writer", "reader", "invited"] {
            let (keys, logs) = reading_again(space).await;
            let newcomer = Arc::new(AccountKeys::generate().unwrap());
            let card = teisync_crypto::delivery::AccountCard::new(&newcomer).unwrap();
            let add = keys.change(space, || {
                Ok(match how {
                    "writer" => keys.ring.add_events(space, &card, 2)?,
                    "reader" => keys.ring.add_events(space, &card, 3)?,
                    _ => keys.ring.invite_events(space, &card, 2, true)?,
                })
            });
            let started = std::time::Instant::now();
            tokio::select! {
                added = add => added.unwrap(),
                () = sync_slowly(&keys, &logs, space) => unreachable!(),
            }
            assert!(started.elapsed() < CATCH_UP / 2, "{how}: it goes on once the log is read");
            let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
            let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
            let ring = StoreKeyring::open(&mut store, newcomer).unwrap();
            take(&ring, &mut store, space, &logs.lock().unwrap().logs[&space]);
            let newest = ring.log(space).unwrap().epoch();
            assert_eq!(newest, 3);
            for epoch in 0..=newest {
                let has = ring.epoch(space, epoch).map(|k| *k.secret().expose());
                assert!(has.is_some(), "{how}: epoch {epoch}");
                assert_eq!(has, keys.ring.epoch(space, epoch).map(|k| *k.secret().expose()), "{how}: epoch {epoch}");
            }
        }
    }

    /// Someone claimed a code that offers the history while this device waits for the newest key: the claim is kept, and they
    /// are invited once the key is here.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_claim_waits_for_the_newest_key() {
        use teisync_crypto::delivery::KeyPayload;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let account = Arc::new(AccountKeys::generate().unwrap());
        let (keys, _) = offline_keys_of(account.clone());
        let mut keys = Arc::into_inner(keys).unwrap();
        keys.url = format!("http://{}", listener.local_addr().unwrap());
        registered(&keys).await;
        let space = SpaceId::new_v7(1);
        let mut log = keys.ring.create_events(space, 1).unwrap();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &log);
        let code = keys.ring.new_invite(space, 2, true).unwrap();
        let bob = new_card();
        let card = bob.to_bytes().unwrap();
        let mac = code.code.key().mac(&code.id, &card);
        let (id, offer, escrow, epoch) = (code.id, code.offer.clone(), code.escrow.clone(), code.epoch);
        let claim = teisync_crypto::invite::InviteClaim { id, offer, escrow, epoch, card, mac };
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
        let other = StoreKeyring::open(&mut store, account).unwrap();
        take(&other, &mut store, space, &log);
        let mut next = vec![claim.to_bytes().unwrap()];
        take(&other, &mut store, space, &next);
        next.extend(other.invite_events(space, &new_card(), 2, false).unwrap());
        let entry = |e: &Vec<u8>| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Member(_)));
        let entries = next.iter().rposition(entry).unwrap() + 1;
        log.extend(next.iter().cloned());
        let logs = Arc::new(Mutex::new(KeyLogs::default()));
        logs.lock().unwrap().logs.insert(space, log);
        key_server(listener, logs);
        let invited = || keys.ring.log(space).unwrap().invitation(&bob.identity()).is_some();
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &next[..entries]);
        keys.announce().await.unwrap();
        assert!(keys.ring.claims().len() == 1 && !invited());
        take(&keys.ring, &mut keys.store.lock().unwrap(), space, &next[entries..]);
        keys.announce().await.unwrap();
        assert!(keys.ring.claims().is_empty() && invited());
    }

    /// When the log doesn't come (the device is offline, say), nothing is posted, and the app hears to try again later.
    #[cfg(feature = "mls")]
    #[tokio::test]
    async fn a_member_isnt_added_while_the_log_doesnt_come() {
        let space = SpaceId::new_v7(1);
        let (keys, logs) = reading_again(space).await;
        let held = || logs.lock().unwrap().logs[&space].len();
        let before = held();
        let started = std::time::Instant::now();
        let card = new_card();
        let added = keys.change(space, || Ok(keys.ring.add_events(space, &card, 2)?)).await.unwrap_err();
        let waited = started.elapsed();
        assert!(matches!(added, Error::Keys(KeysError::StillReading)), "{added:?}");
        assert_eq!(added.kind(), ErrorKind::Retry);
        assert!(waited >= CATCH_UP && waited < CATCH_UP + Duration::from_secs(5), "{waited:?}");
        assert_eq!(held(), before);
        // Someone is removed all the same: that hands out no older key.
        let who = keys.ring.log(space).unwrap().invited().next().unwrap().0;
        keys.post(space, keys.ring.remove_events(space, who).unwrap()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_gives_the_conflict_back_when_the_log_never_catches_up() {
        let (keys, _) = offline_keys();
        let tries = AtomicU64::new(0);
        let start = tokio::time::Instant::now();
        let r: Result<(), Error> = keys
            .caught_up(|| async {
                tries.fetch_add(1, Ordering::Relaxed);
                Err(conflict())
            })
            .await;
        assert!(matches!(r, Err(Error::Server { status: 409, .. })), "{r:?}");
        assert_eq!((tries.load(Ordering::Relaxed), start.elapsed()), (1, CATCH_UP), "offline: one try, then the wait");

        // Other failures come back at once, unretried.
        let tries = AtomicU64::new(0);
        let r: Result<(), Error> = keys
            .caught_up(|| async {
                tries.fetch_add(1, Ordering::Relaxed);
                Err(Error::Server { status: 403, message: "not an admin".into(), kind: None, retry_after_ms: None })
            })
            .await;
        assert!(matches!(r, Err(Error::Server { status: 403, .. })));
        assert_eq!(tries.load(Ordering::Relaxed), 1);

        // A log that keeps moving under it: at most CATCH_UP_TRIES tries.
        let tries = AtomicU64::new(0);
        let r: Result<(), Error> = keys
            .caught_up(|| async {
                tries.fetch_add(1, Ordering::Relaxed);
                keys.received.send_modify(|n| *n += 1);
                Err(conflict())
            })
            .await;
        assert!(matches!(r, Err(Error::Server { status: 409, .. })));
        assert_eq!(tries.load(Ordering::Relaxed), u64::from(CATCH_UP_TRIES));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_client_does_no_periodic_work() {
        let (keys, changed) = offline_keys();
        // Registered, in no space, nothing pending: a pass needs no network.
        registered(&keys).await;
        let (status_tx, status) = watch::channel(SyncStatus::Live);
        let task = tokio::spawn(Keys::run(Arc::downgrade(&keys), changed.clone(), status));
        let passes = |k: &Keys| k.passes.load(Ordering::Relaxed);

        // Stopped: it never wakes.
        tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
        assert_eq!(passes(&keys), 0, "a stopped client does no work");

        // Started: one pass, then nothing until the safety net.
        keys.set_on(true);
        settle().await;
        assert_eq!(passes(&keys), 1, "starting wakes it once");
        tokio::time::sleep(IDLE.saturating_sub(Duration::from_secs(1))).await;
        assert_eq!(passes(&keys), 1, "an idle client does no periodic work");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(passes(&keys), 2, "the safety net, once an hour");

        // Events wake it at once: keys changed, a reconnect.
        changed.notify_one();
        settle().await;
        assert_eq!(passes(&keys), 3, "keys changed");
        status_tx.send(SyncStatus::Offline).unwrap();
        settle().await;
        assert_eq!(passes(&keys), 3, "going offline needs no pass");
        status_tx.send(SyncStatus::Live).unwrap();
        settle().await;
        assert_eq!(passes(&keys), 4, "a reconnect");

        // The client is gone: the task ends instead of sleeping on.
        drop(keys);
        tokio::time::timeout(Duration::from_secs(1), task).await.unwrap().unwrap();
    }

    #[cfg(feature = "mls")]
    #[test]
    fn only_refusals_for_good_count_as_posted_or_not() {
        let server = |status| Err(Error::Server { status, message: String::new(), kind: None, retry_after_ms: None });
        assert!(super::posted(Ok(())).unwrap());
        for status in [400, 403, 409, 413] {
            assert!(!super::posted(server(status)).unwrap(), "{status}");
        }
        for status in [401, 404, 408, 429, 500, 503] {
            assert!(super::posted(server(status)).is_err(), "{status}: tried again");
        }
    }

    #[test]
    fn failures_back_off() {
        let waits: Vec<u64> = (1..=9).map(|n| retry_after(n).as_secs()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(retry_after(u32::MAX), RETRY_MAX);
    }

    /// A restored server gets the registration again at once, before anything sealed; one that says it has none too, but
    /// not for each such answer.
    #[tokio::test]
    async fn a_lost_registration_is_sent_again() {
        use teisync_client::Keyring;
        let (keys, changed) = offline_keys();
        let ring = crate::Ring {
            inner: keys.ring.clone(),
            changed: changed.clone(),
            received: keys.received.clone(),
            unregistered: Mutex::new(None),
        };
        let woken = || async { tokio::time::timeout(Duration::from_millis(20), changed.notified()).await.is_ok() };
        registered(&keys).await;
        assert!(keys.ensure_registered().await.is_ok() && ring.registered() && !woken().await);

        for _ in 0..2 {
            ring.restore(&mut keys.store.lock().unwrap()).unwrap();
            assert!(!ring.registered() && woken().await);
            assert!(keys.ensure_registered().await.is_err(), "it asks the server, which isn't there");
            registered(&keys).await;
        }

        ring.unregistered();
        assert!(!ring.registered() && woken().await);
        registered(&keys).await;
        ring.unregistered();
        assert!(ring.registered() && !woken().await, "it said so a moment ago");
        let long_ago = std::time::Instant::now().checked_sub(crate::REGISTER_AGAIN).unwrap();
        *ring.unregistered.lock().unwrap() = Some(long_ago);
        ring.unregistered();
        assert!(!ring.registered() && woken().await);
    }

    /// A server that names a wait gets it, whatever else would end the pause sooner; a shorter one changes nothing.
    #[test]
    fn a_failed_pass_waits_as_long_as_the_server_asked() {
        let (keys, _) = offline_keys();
        let now = std::time::Instant::now();
        let wait = |failures, asked| keys.failed_wait(failures, now, true, Some(Duration::from_secs(asked))).as_secs();
        assert!(!keys.ring.registered());
        assert_eq!([wait(1, 60), wait(5, 60), wait(5, 600)], [60, 60, 600]);
        assert_eq!([wait(1, 1), wait(5, 1)], [5, 15]);
        assert!(keys.ring.registration_answered());
        assert_eq!([wait(1, 60), wait(5, 60)], [60, 80]);
    }

    /// Sealed changes wait while the registration fails for now, and go up once the server took it or refused it for good;
    /// a refusal is shown until it is taken, and never clears another error.
    #[test]
    fn a_registration_that_fails_for_now_holds_sealed_changes() {
        let (keys, _) = offline_keys();
        let answer = |status: u16| {
            let kind = None;
            let e = Error::Server { status, message: "no".into(), kind, retry_after_ms: None };
            keys.registration_answered(if status == 204 { Ok(()) } else { Err(e) }).is_ok()
        };
        let shown = || keys.last_error.lock().unwrap().as_ref().map(|e| e.kind);
        for status in [401, 408, 429, 500, 503] {
            assert!(!answer(status) && !keys.ring.registered() && shown().is_none(), "{status}");
        }
        // A proxy or a wrong URL, most likely: they wait on, and the app sees why.
        for status in [404, 405, 409, 413, 422, 501] {
            assert!(!answer(status) && !keys.ring.registered() && shown().is_some(), "{status}");
            assert!(!answer(503) && shown().is_some(), "{status}: nothing changed since");
        }
        assert!(answer(204) && keys.ring.registered() && shown().is_none());
        assert!(!answer(403) && keys.ring.registered());
        assert_eq!(shown(), Some(ErrorKind::Forbidden));
        assert!(answer(204));
        assert_eq!(shown(), None);
        *keys.last_error.lock().unwrap() = Some(SyncError::local(ErrorKind::Io, "offline"));
        assert!(answer(204));
        assert_eq!(shown(), Some(ErrorKind::Io), "not the registration's");
    }

    #[cfg(feature = "mls")]
    mod starts;
}
