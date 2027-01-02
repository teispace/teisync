//! teisync for Rust apps: a local-first database that syncs.
//!
//! ```no_run
//! # async fn demo(schema: std::sync::Arc<teisync::Schema>) -> Result<(), teisync::Error> {
//! use teisync::{Client, Config, WsTransport};
//! let client = Client::open(
//!     Config::new(schema).path("app.db").token("<jwt>"),
//!     WsTransport::new("wss://sync.example.com/v1/sync"),
//! )?;
//! client.start();
//! let space = teisync::SpaceId::new_v7(1);
//! let (note, _) = client.write(space, |w| w.create("note", [("body", "hi".into())]))?;
//! let row = client.read(|s| s.get(space, "note", note))?;
//! # let _ = row; Ok(()) }
//! ```
//!
//! **Private spaces** are end-to-end encrypted: the server stores and relays ciphertext and keys it can't read. The
//! host keeps the account root key in the platform key store and passes it at open:
//!
//! ```no_run
//! # async fn demo(schema: std::sync::Arc<teisync::Schema>, root: [u8; 32], friend: teisync::AccountId)
//! # -> Result<(), teisync::Error> {
//! use teisync::{Client, Config, WsTransport};
//! let config = Config::new(schema).path("app.db").token("<jwt>").account_root(root).server("https://sync.example.com");
//! let client = Client::open(config, WsTransport::new("wss://sync.example.com/v1/sync"))?;
//! client.start();
//! let space = client.create_private_space("notes").await?;
//! client.add_account(space, friend, teisync::keys::ROLE_WRITER).await?;
//! # Ok(()) }
//! ```
//!
//! Writes commit locally at once and wait in the outbox; a background task (on the caller's Tokio runtime)
//! keeps one connection to the server, pushes the outbox, pulls other devices' changes and reconnects with backoff.
//!
//! **Memory stays bounded** whatever the app or the network does. Writes waiting for the task coalesce per space,
//! and ephemeral messages per channel (the newest wins); the outbox goes up in pushes of at most 100 changes and
//! 1 MiB; a frame that waits more than 30 s for the connection drops it (the engine reconnects); frames larger than
//! the protocol's 16 MiB are refused; [`Client::changes`] and [`Client::ephemeral`] keep at most
//! [`EVENT_BUFFER`] events for a receiver that doesn't read (it then sees `Lagged`), and none without receivers.

#[cfg(feature = "http")]
mod authors;
#[cfg(feature = "private")]
mod contacts;
mod driver;
mod ephemeral;
#[cfg(feature = "export")]
mod export;
#[cfg(feature = "files")]
mod files;
#[cfg(feature = "http")]
mod http;
mod leave_with;
#[cfg(feature = "private")]
mod link;
mod mailbox;
#[cfg(feature = "private")]
mod private;
#[cfg(feature = "http")]
mod push;
#[cfg(feature = "http")]
mod recent;
#[cfg(feature = "http")]
mod scheduled;
#[cfg(feature = "share")]
mod share;
#[cfg(feature = "share")]
mod share_live;
mod signed;
mod signout;
#[cfg(feature = "http")]
mod support;
mod sync_info;
#[cfg(any(feature = "ws", feature = "http"))]
mod tls;
mod transport;
#[cfg(feature = "files")]
mod variants;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(feature = "private")]
pub use contacts::{AskApproval, ContactRecovery, PendingAsk, RecoveryContacts};
pub use ephemeral::{Delivery, Ephemeral, EphemeralOut, Published, Watching};
#[cfg(feature = "export")]
pub use export::{EXPORT_FORMAT, EXPORT_VERSION, ExportSummary, ImportSummary};
#[cfg(feature = "files")]
pub use files::{
    FileInfo, FileMode, FileUsage, FilesConfig, TransferConditions, TransferPlan, TransferPolicy, TransferReport,
    TransferTask,
};
pub use leave_with::LeftWith;
#[cfg(feature = "private")]
pub use link::{LinkApproval, LinkRequest, PendingLink};
#[cfg(feature = "private")]
pub use private::{AccountDevice, CreatedInvite, HandedOver, OpenInvite, PrivateState, RedeemedInvite};
#[cfg(feature = "http")]
pub use push::{
    MAX_BUNDLE_EPOCHS, MAX_BUNDLE_SPACES, MAX_PUSH_TARGET_ID, NoticeBundle, Notified, PushKind, PushNotice,
    PushPlatform, PushTarget, PushTargetInfo, open_push,
};
#[cfg(feature = "http")]
pub use scheduled::{FireWhen, MAX_SCHEDULED_NAME, Notice, NotifyClass, NotifyTo, Scheduled};
#[cfg(feature = "share")]
pub use share::{CreatedShare, ShareContent, ShareLinkInfo, ShareOptions, read_share};
#[cfg(feature = "share")]
pub use share_live::{LiveEvent, LiveFollow, LiveMessage, LiveShare, follow_share};
pub use signed::{RecordSignature, SignatureStatus};
pub use signout::Unsynced;
#[cfg(feature = "http")]
pub use support::{SupportRequest, SupportStatus};
pub use sync_info::{SyncError, SyncInfo};
pub use teisync_client::{KeysError, SyncStatus};
pub use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, ErrorKind, Points, RecordId, Seq, SeriesError, SpaceGrant,
    SpaceId, SpaceMode, SpaceStatus, SystemClock, TenantId, Value,
};
pub use teisync_schema::Schema;
pub use teisync_store::StoreKey;
pub use teisync_store::{
    Author, ChangeTags, Conflict, CopyFilter, Duplicate, ExportCounts, FieldChange, Franked, HistoryEntry, Imported,
    LeftSpace, LocalSpace, LostClaim, MAX_REDIRECT_HOPS, PendingChange, PendingTarget, PendingTouch, RecordRef, Row,
    SEARCH_DEFAULT_LIMIT, SEARCH_MAX_LIMIT, SNIPPET_MAX_TOKENS, SearchHit, SeriesPart, SeriesRange, SeriesRead,
    SkipReason, Snippet, Store, StoreError, TrashItem, UndoSkip, Undone, UploadState, Window, Writer,
};
use tokio::sync::{broadcast, mpsc, watch};
#[cfg(feature = "ws")]
pub use transport::WsTransport;

/// Events [`Client::changes`] and [`Client::ephemeral`] keep for each receiver that hasn't read them. A receiver
/// further behind gets `RecvError::Lagged` and goes on from the oldest kept; with no receivers nothing is kept.
pub const EVENT_BUFFER: usize = 256;

pub use transport::{BoxFuture, Link, Transport};

/// Message franking (design §7.6): a sender writes a fresh [`franking::opening_key`] into the encrypted record and
/// the [`franking::commitment`] to the plaintext into the collection's franking field; the server tags it, and
/// [`Client::franking`] reads the tag on a received message for a report.
pub mod franking {
    pub use teisync_crypto::franking::{commitment, opening_key};
}

/// Keys for private spaces (design §7): the account's keys, its card, and member roles.
pub mod keys {
    pub use teisync_client::group_keys::GroupKeysPolicy;
    pub use teisync_client::{IdentityMove, Invitation, Unsealed};
    pub use teisync_crypto::delivery::AccountCard;
    pub use teisync_crypto::keys::{AccountKeys, Secret, SignPublic};
    pub use teisync_crypto::membership::{Member, ROLE_ADMIN};
    pub use teisync_crypto::notice::{
        DEFAULT_SIGN_LABEL, MAX_CONTEXT, MAX_PLAINTEXT, NoticeHeader, NoticeKey, OVERHEAD, SealPurpose, notice_header,
        open_notice_with,
    };
    pub use teisync_crypto::recovery::{RecoveryCode, passkey_prf_input, passkey_ref};
    /// Reads and writes.
    pub const ROLE_WRITER: u16 = 2;
    /// Reads only.
    pub const ROLE_READER: u16 = 3;
}

/// Gets an account back on a new device: fetches the signed-in account's recovery envelope from `url` (the
/// server [`Config::server`] names) with the app's `token`, and opens it with the code the user typed. Pass the
/// keys to [`Config::account`]; the host keeps the root key in its key store. Fails with a decrypt error on a
/// wrong code, and with a 404 [`Error::Server`] when the account saved none.
#[cfg(feature = "private")]
pub async fn recover(url: &str, token: &str, code: &keys::RecoveryCode) -> Result<keys::AccountKeys, Error> {
    private::recover(url, token, code).await
}

/// Starts the signed-in account fresh ("start fresh", design §7.3) when every device and the recovery code are
/// lost: makes a new root key and has the server at `url` re-pin the account to it on the app's `token` alone.
/// Every device of the account is removed and every recovery envelope and passkey wrap deleted; each private space
/// the account is in gets a notice its members see ([`Client::identity_changes`], `signed` false). The new keys
/// open nothing sealed before: the account rejoins a space when an admin there adds its new card, and gets the
/// space's history then only if the space hands history to new members. Ask the
/// identity provider for a step-up first: the sign-in is all the server checks. Returns the new keys: keep the
/// root key in the host's key store, open the client with them ([`Config::account`]), and save a new recovery
/// code. Fails with a 404 [`Error::Server`] when the account has no keys yet (create them instead).
#[cfg(feature = "private")]
pub async fn reset_account(url: &str, token: &str) -> Result<keys::AccountKeys, Error> {
    private::reset_account(url, token).await
}

/// Gets an account back on a new device with a passkey (design §7.4): fetches the signed-in account's wrap for
/// `credential_id` (the WebAuthn credential id of the passkey the user just signed in with) from `url` with the
/// app's `token`, and opens it with `prf`, that passkey's PRF output for [`keys::passkey_prf_input`]. Fails with a
/// decrypt error when the output differs (another authenticator that doesn't sync the PRF secret), and with a 404
/// [`Error::Server`] when the account saved no wrap for that credential.
#[cfg(feature = "private")]
pub async fn recover_with_passkey(
    url: &str,
    token: &str,
    credential_id: &[u8],
    prf: &[u8; 32],
) -> Result<keys::AccountKeys, Error> {
    private::recover_with_passkey(url, token, credential_id, prf).await
}

/// Whether the signed-in account already has keys (a device of it registered its card), asked at `url` with the
/// app's `token` before this device holds any key: on a new phone, `true` means offer recovery
/// ([`recover`]) or a link from another device ([`link_request`]), `false` means make new keys
/// ([`keys::AccountKeys::generate`]). Needs the network; the answer reveals nothing else about the account.
#[cfg(feature = "private")]
pub async fn account_has_keys(url: &str, token: &str) -> Result<bool, Error> {
    private::account_has_keys(url, token).await
}

/// Asks to link this new device to the signed-in account from a device that already holds its keys (design §7.4):
/// opens a short-lived request at `url` with the app's `token`. Show [`LinkRequest::payload`] as a QR code or the
/// six digits from [`LinkRequest::code`], then [`LinkRequest::finish`] returns the account keys once the user
/// approves on the trusted device ([`Client::link_begin`], [`Client::link_approve`]). The server relays the request
/// and never sees a key. An account has at most three requests open; each lapses after five minutes.
#[cfg(feature = "private")]
pub async fn link_request(url: &str, token: &str) -> Result<LinkRequest, Error> {
    link::request(url, token).await
}

/// Starts getting the signed-in account's keys back from its recovery contacts (design §7.4), on a new device with
/// no key: fetches the account's contact set from `url` with the app's `token`. Ask enough contacts
/// ([`ContactRecovery::ask`], [`ContactRecovery::code`], [`ContactRecovery::collect`]), then
/// [`ContactRecovery::finish`]. Fails with a 404 [`Error::Server`] when the account keeps no recovery contacts.
#[cfg(feature = "private")]
pub async fn contact_recovery(url: &str, token: &str) -> Result<ContactRecovery, Error> {
    contacts::start(url, token).await
}

/// What went wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The local database.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `Client::open` was called outside a Tokio runtime.
    #[error("teisync needs a Tokio runtime")]
    NoRuntime,
    /// The keys of private spaces.
    #[error(transparent)]
    Keys(#[from] KeysError),
    /// The server couldn't be reached.
    #[error("network: {0}")]
    Network(String),
    /// The server refused a request.
    #[error("the server answered {status}: {message}")]
    Server {
        /// The HTTP status.
        status: u16,
        /// The server's reason.
        message: String,
        /// The kind the server named (a `403` may be `quota`, say), when it named one.
        kind: Option<ErrorKind>,
        /// How long the server asked to wait before trying again, in milliseconds, when it said (a rate limit's
        /// `429` does: its body's `retry_after_ms`, else its `Retry-After` header).
        retry_after_ms: Option<u64>,
    },
    /// The account's newest key, which a new private space starts with, isn't ready on this device yet. Another of the
    /// account's devices hands it over when it is online; one made here is being published.
    #[error("the account's newest key isn't ready on this device yet: try again later")]
    NoAccountKey,
    /// The client isn't set up for this: private spaces need [`Config::account`] and [`Config::server`].
    #[error("{0}")]
    NotConfigured(&'static str),
    /// A file a blob field's upload policy refuses: larger than its `max_bytes`, or of a type its `types` don't
    /// name.
    #[error(transparent)]
    File(#[from] teisync_schema::FileRefusal),
}

impl Error {
    /// What the caller can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Store(e) | Self::Keys(KeysError::Store(e)) => e.kind(),
            Self::NoRuntime => ErrorKind::Internal,
            Self::Keys(KeysError::Crypto(e)) => e.kind(),
            Self::Keys(KeysError::OtherAccount | KeysError::NotMember) => ErrorKind::Forbidden,
            Self::Keys(KeysError::NoKey) => ErrorKind::NotFound,
            Self::Network(_) | Self::NoAccountKey | Self::Keys(KeysError::StillReading) => ErrorKind::Retry,
            Self::File(teisync_schema::FileRefusal::TooLarge { .. }) => ErrorKind::TooLarge,
            Self::Keys(_) | Self::NotConfigured(_) | Self::File(_) => ErrorKind::Invalid,
            Self::Server { kind: Some(kind), .. } => *kind,
            Self::Server { status, .. } => match status {
                401 => ErrorKind::Unauthorized,
                403 => ErrorKind::Forbidden,
                404 => ErrorKind::NotFound,
                409 => ErrorKind::Conflict,
                413 => ErrorKind::TooLarge,
                429 | 500.. => ErrorKind::Retry,
                _ => ErrorKind::Invalid,
            },
        }
    }

    /// How long to wait before trying again, when that is known: what the server asked for (a rate-limited request's
    /// refusal names it), or a few seconds for [`Error::NoAccountKey`] and [`KeysError::StillReading`]. `None` for every
    /// other error, and for a refusal that named no wait.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Server { retry_after_ms: Some(ms), .. } => Some(std::time::Duration::from_millis(*ms)),
            Self::NoAccountKey | Self::Keys(KeysError::StillReading) => Some(std::time::Duration::from_secs(5)),
            _ => None,
        }
    }
}

/// How to open a client.
#[derive(Clone)]
pub struct Config {
    schema: Arc<Schema>,
    path: Option<PathBuf>,
    store_key: Option<StoreKey>,
    token: String,
    build: String,
    clock: Arc<dyn Clock>,
    account: Option<Arc<keys::AccountKeys>>,
    server: Option<String>,
    window_ttl: std::time::Duration,
    group_keys: keys::GroupKeysPolicy,
    #[cfg(feature = "files")]
    files: Option<FilesConfig>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config").field("path", &self.path).field("build", &self.build).finish_non_exhaustive()
    }
}

impl Config {
    /// An in-memory database for `schema` (set [`Config::path`] to keep data).
    pub fn new(schema: Arc<Schema>) -> Self {
        Self {
            schema,
            path: None,
            store_key: None,
            token: String::new(),
            build: concat!("teisync-rust/", env!("CARGO_PKG_VERSION")).into(),
            clock: Arc::new(SystemClock),
            account: None,
            server: None,
            window_ttl: std::time::Duration::from_millis(teisync_store::WINDOW_TTL_MS),
            group_keys: keys::GroupKeysPolicy::default(),
            #[cfg(feature = "files")]
            files: None,
        }
    }

    /// How long a record from a window (a feed post, say) stays on the device after no window lists it, so it still
    /// reads offline once the feed moves on. Default 7 days; records in spaces synced in full are never evicted.
    #[must_use]
    pub fn window_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.window_ttl = ttl;
        self
    }

    /// When this account's devices move a private space's keys to an MLS group and how often an MLS space gets a
    /// post-quantum rotation (every 7 days by default). The switch is off by default; turn it on with
    /// [`keys::GroupKeysPolicy::with_auto_mls`]`(true)` (above 200 members by default). Nothing switches in a build
    /// without the `mls` feature (#186).
    #[must_use]
    pub fn group_keys(mut self, policy: keys::GroupKeysPolicy) -> Self {
        self.group_keys = policy;
        self
    }

    /// The signed-in account's keys, for private spaces. The host keeps the account root key in the platform's
    /// key store (Keychain, Keystore) and hands it over at open; the SDK keeps it in memory only and never writes
    /// it to the database.
    #[must_use]
    pub fn account(mut self, keys: Arc<keys::AccountKeys>) -> Self {
        self.account = Some(keys);
        self
    }

    /// Like [`Config::account`], from the 32 bytes of the account root key.
    #[must_use]
    pub fn account_root(self, root: [u8; 32]) -> Self {
        self.account(Arc::new(keys::AccountKeys::from_root(keys::Secret::from_bytes(root))))
    }

    /// The server's base URL (`https://sync.example.com`) for its HTTP API: device registration and private
    /// spaces' keys.
    #[must_use]
    pub fn server(mut self, url: impl Into<String>) -> Self {
        self.server = Some(url.into());
        self
    }

    /// The database file.
    #[must_use]
    pub fn path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Encrypts the database file at rest under this raw 32-byte key (design §7.5), applied before any other
    /// statement. The host keeps it in the platform's key store (Keychain, Keystore) and passes it at every open; the
    /// SDK keeps it in memory only and never prints it. The codec comes from the SQLite linked into the build:
    /// SQLCipher (`rusqlite`'s `bundled-sqlcipher` feature in the app's own crate, or a system SQLCipher with
    /// `bundled-sqlite` off) or SQLite3 Multiple Ciphers, which is switched to SQLCipher v4's scheme. Without one,
    /// [`Client::open`] fails with `unsupported` rather than write in the clear; a wrong key fails with `invalid`.
    /// Ignored for an in-memory database.
    #[must_use]
    pub fn store_key(mut self, key: [u8; 32]) -> Self {
        self.store_key = Some(StoreKey::from_bytes(key));
        self
    }

    /// The sign-in token sent in the handshake.
    #[must_use]
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    /// The app's build, such as `myapp-ios/2.3.1`, for server logs and upgrade checks.
    #[must_use]
    pub fn build(mut self, build: impl Into<String>) -> Self {
        self.build = build.into();
        self
    }

    /// Turns on files: the server's base URL and a local directory for staged uploads and the cache.
    #[must_use]
    #[cfg(feature = "files")]
    pub fn files(mut self, files: FilesConfig) -> Self {
        self.files = Some(files);
        self
    }

    /// The wall clock (tests use a fake one).
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

/// Commands for the background task: rare ones, at the app's pace. Writes and ephemeral messages, which can come
/// much faster, go through the coalescing [`mailbox::Mailbox`].
#[derive(Debug)]
pub(crate) enum Cmd {
    Start,
    Stop,
    Token(String),
    Subscribed(u64),
    Unsubscribed(u64),
    #[cfg_attr(not(feature = "private"), allow(dead_code))]
    KeysChanged,
    Watch(SpaceId, String),
    Unwatch(SpaceId, String),
    Wake(SpaceId),
    CatchUp(SpaceId),
    /// Connect anew: the handshake lists the account's spaces.
    #[cfg_attr(not(feature = "private"), allow(dead_code))]
    Reconnect,
}

/// How often at most a server that says it has no registration of this device gets it again: one that takes it and says
/// so still isn't asked for ever.
const REGISTER_AGAIN: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The keyring the engine uses: wakes the keys task when keys change (to announce this device in new spaces), and when
/// the server lost this device's registration.
#[derive(Debug)]
struct Ring {
    inner: Arc<teisync_client::StoreKeyring>,
    changed: Arc<tokio::sync::Notify>,
    /// Counts key events received, so a membership change that met a conflict knows when the log moved here.
    received: Arc<watch::Sender<u64>>,
    /// When the server last said it had no registration of this device, and it was sent again.
    unregistered: Mutex<Option<std::time::Instant>>,
}

impl teisync_client::Keyring for Ring {
    fn is_private(&self, space: SpaceId) -> bool {
        self.inner.is_private(space)
    }
    fn current(&self, space: SpaceId) -> Option<teisync_crypto::keys::EpochKey> {
        self.inner.current(space)
    }
    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<teisync_crypto::keys::EpochKey> {
        self.inner.epoch(space, epoch)
    }
    fn device_keys(&self) -> Option<Arc<teisync_crypto::keys::DeviceKeys>> {
        self.inner.device_keys()
    }
    fn registered(&self) -> bool {
        self.inner.registered()
    }
    fn unregistered(&self) {
        let mut last = self.unregistered.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|at| at.elapsed() >= REGISTER_AGAIN) && self.inner.registration_lost() {
            *last = Some(std::time::Instant::now());
            self.changed.notify_one();
        }
    }
    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<keys::SignPublic> {
        self.inner.device_public(space, device)
    }
    fn may_write(&self, space: SpaceId, device: DeviceId, epoch: u32, roles: &dyn Fn(u16) -> bool) -> bool {
        self.inner.may_write(space, device, epoch, roles)
    }
    fn own_role(&self, space: SpaceId) -> Option<u16> {
        self.inner.own_role(space)
    }
    fn min_rules(&self, space: SpaceId) -> u32 {
        self.inner.min_rules(space)
    }
    fn key_cursor(&self, space: SpaceId) -> Option<Seq> {
        self.inner.key_cursor(space)
    }
    fn receive(&self, store: &mut Store, space: SpaceId, seq: Seq, payload: &[u8]) -> Result<bool, StoreError> {
        let changed = self.inner.receive(store, space, seq, payload)?;
        if changed {
            self.changed.notify_one();
        }
        self.received.send_modify(|n| *n = n.wrapping_add(1));
        Ok(changed)
    }
    /// The restored server may be from before this device registered: the keys task registers it again.
    fn restore(&self, store: &mut Store) -> Result<(), StoreError> {
        self.inner.registration_lost();
        self.inner.restore(store)?;
        self.changed.notify_one();
        Ok(())
    }
    fn resyncing(&self) -> Vec<SpaceId> {
        self.inner.resyncing()
    }
    fn key_refused(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        self.inner.key_refused(store, space)
    }
    fn settling_spaces(&self) -> Vec<SpaceId> {
        self.inner.settling_spaces()
    }
    fn resync_dropped(&self, store: &mut Store, space: SpaceId) -> Result<(), StoreError> {
        self.inner.resync_dropped(store, space)
    }
    fn out_of(&self, space: SpaceId) -> bool {
        self.inner.out_of(space)
    }
    /// Wakes the keys task when a space read again after a restore settles: it has entries to post again.
    fn caught_up(&self, store: &mut Store, space: SpaceId) -> Result<teisync_client::CaughtUp, StoreError> {
        let step = self.inner.caught_up(store, space)?;
        // A change that waits for the space to be read again goes on.
        if step != teisync_client::CaughtUp::Nothing {
            self.received.send_modify(|n| *n = n.wrapping_add(1));
        }
        if step == teisync_client::CaughtUp::Changed {
            self.changed.notify_one();
        }
        Ok(step)
    }
    /// Wakes the keys task when it learns a private space's kind: an admin's device may owe it a rules policy.
    fn granted(&self, store: &mut Store, grants: &[SpaceGrant]) -> Result<(), StoreError> {
        let learns = grants
            .iter()
            .any(|g| g.mode == SpaceMode::Private && self.inner.kind_of(g.space).as_deref() != Some(g.kind.as_str()));
        self.inner.granted(store, grants)?;
        if learns {
            self.changed.notify_one();
        }
        Ok(())
    }
}

/// A local database that syncs. Cheap to clone; the background task ends when the last clone is dropped.
#[derive(Clone, Debug)]
pub struct Client {
    store: Arc<Mutex<Store>>,
    cmds: mpsc::UnboundedSender<Cmd>,
    mailbox: Arc<mailbox::Mailbox>,
    status: watch::Receiver<SyncStatus>,
    last_error: sync_info::LastError,
    changes: broadcast::Sender<ChangeTags>,
    ephemeral: broadcast::Sender<Ephemeral>,
    presence: ephemeral::Presence,
    watches: ephemeral::Watches,
    seqs: ephemeral::Seqs,
    clock: ephemeral::Now,
    #[cfg(feature = "files")]
    files: Option<Arc<files::Files>>,
    ring: Option<Arc<teisync_client::StoreKeyring>>,
    #[cfg(feature = "private")]
    keys: Option<Arc<private::Keys>>,
    #[cfg(feature = "http")]
    http: Option<Arc<ephemeral::Http>>,
    /// The share links this device seals live copies for.
    #[cfg(feature = "share")]
    live: Arc<share_live::LiveLinks>,
}

/// The server's HTTP API, when the config names a server, and the tasks that name authors and take back records due
/// through it.
#[cfg(feature = "http")]
fn open_http(
    server: Option<&str>,
    token: &str,
    rt: &tokio::runtime::Handle,
    (store, ring): (&Arc<Mutex<Store>>, Option<Arc<teisync_client::StoreKeyring>>),
    changes: &broadcast::Sender<ChangeTags>,
) -> Result<Option<Arc<ephemeral::Http>>, Error> {
    let Some(url) = server else { return Ok(None) };
    let http = Arc::new(ephemeral::Http::new(url, token)?);
    authors::spawn(rt, http.clone(), store, changes.subscribe());
    recent::spawn(rt, http.clone(), ring, store, changes.subscribe());
    Ok(Some(http))
}

/// The commands to the background task.
fn commands(ring: Option<&teisync_client::StoreKeyring>) -> (mpsc::UnboundedSender<Cmd>, mpsc::UnboundedReceiver<Cmd>) {
    let (cmds, rx) = mpsc::unbounded_channel();
    // Keys that had waited opened with the keyring: the changes that waited for them open now, without a server.
    if ring.is_some_and(teisync_client::StoreKeyring::opened_at_start) {
        let _ = cmds.send(Cmd::KeysChanged);
    }
    (cmds, rx)
}

impl Client {
    /// Opens the database and starts the background task (stopped until [`Client::start`]).
    // Without files nothing keeps the config; the signature stays the same in every build.
    #[cfg_attr(not(feature = "files"), allow(clippy::needless_pass_by_value))]
    pub fn open(config: Config, transport: impl Transport) -> Result<Self, Error> {
        let rt = tokio::runtime::Handle::try_current().map_err(|_| Error::NoRuntime)?;
        let mut store = match &config.path {
            Some(p) => match &config.store_key {
                Some(key) => Store::open_keyed(p, key, config.schema.clone(), config.clock.clone())?,
                None => Store::open(p, config.schema.clone(), config.clock.clone())?,
            },
            None => Store::open_in_memory(config.schema.clone(), config.clock.clone())?,
        };
        store.set_window_ttl(u64::try_from(config.window_ttl.as_millis()).unwrap_or(u64::MAX));
        store.evict_old_if_due()?;
        let (changes, _) = broadcast::channel(EVENT_BUFFER);
        let tx = changes.clone();
        store.on_change(move |tags| {
            let _ = tx.send(tags.clone());
        });
        let seed = u64::from_le_bytes(store.device_id().as_bytes()[..8].try_into().unwrap_or_default());
        let keys_changed = Arc::new(tokio::sync::Notify::new());
        let received = Arc::new(watch::channel(0u64).0);
        let ring = signed::open_ring(&mut store, &config)?;
        let store = Arc::new(Mutex::new(store));
        let (cmds, rx) = commands(ring.as_deref());
        let (status_tx, status) = watch::channel(SyncStatus::Stopped);
        let mut engine = teisync_client::SyncEngine::new(seed);
        if let Some(r) = &ring {
            engine = engine.with_keyring(Arc::new(Ring {
                inner: r.clone(),
                changed: keys_changed.clone(),
                received: received.clone(),
                unregistered: Mutex::new(None),
            }));
        }
        let (eph_tx, _) = broadcast::channel(EVENT_BUFFER);
        let presence = ephemeral::Presence::default();
        let d = driver::Driver::new(
            store.clone(),
            Arc::new(transport),
            config.clock.clone(),
            engine,
            &config.token,
            &config.build,
            status_tx,
            (eph_tx.clone(), presence.clone()),
        );
        #[cfg(feature = "private")]
        let keys = match (&ring, &config.server) {
            (Some(r), Some(url)) => {
                let k = Arc::new(private::Keys::new(private::KeysParts {
                    url: url.clone(),
                    token: config.token.clone(),
                    ring: r.clone(),
                    store: store.clone(),
                    clock: config.clock.clone(),
                    cmds: cmds.clone(),
                    changed: keys_changed.clone(),
                    received,
                    last_error: d.last_error(),
                })?);
                rt.spawn(private::Keys::run(Arc::downgrade(&k), keys_changed, status.clone()));
                Some(k)
            }
            _ => None,
        };
        #[cfg(feature = "files")]
        let files = match config.files {
            Some(fc) => {
                let f = Arc::new(files::Files::new(fc, &config.token, store.clone(), config.clock.clone())?);
                files::Files::spawn_worker(&f, &rt);
                Some(f)
            }
            None => None,
        };
        #[cfg(feature = "http")]
        let http = open_http(config.server.as_deref(), &config.token, &rt, (&store, ring.clone()), &changes)?;
        let seqs = ephemeral::Seqs::new(store.lock().unwrap_or_else(PoisonError::into_inner).ephemeral_floor()?);
        let mailbox = Arc::new(mailbox::Mailbox::default());
        let client = Self {
            #[cfg(feature = "share")]
            live: share_live::LiveLinks::open(&store)?,
            store,
            watches: ephemeral::Watches::new(&cmds),
            cmds,
            mailbox,
            status,
            last_error: d.last_error(),
            changes,
            ephemeral: eph_tx,
            seqs,
            presence,
            clock: ephemeral::Now(config.clock.clone()),
            #[cfg(feature = "files")]
            files,
            ring,
            #[cfg(feature = "private")]
            keys,
            #[cfg(feature = "http")]
            http,
        };
        // A removed device stops its key and file tasks for good; its data stays until the app wipes it.
        rt.spawn(d.on_revoked(client.halt()).run(rx, client.mailbox.clone()));
        Ok(client)
    }

    /// Turns the key and file tasks off for good (held weakly, so this keeps neither alive): this device was
    /// removed from its account.
    #[cfg_attr(not(any(feature = "files", feature = "private")), allow(clippy::unused_self))]
    fn halt(&self) -> impl Fn() + Send + 'static {
        #[cfg(feature = "files")]
        let files = self.files.as_ref().map(Arc::downgrade);
        #[cfg(feature = "private")]
        let keys = self.keys.as_ref().map(Arc::downgrade);
        move || {
            #[cfg(feature = "files")]
            if let Some(f) = files.as_ref().and_then(std::sync::Weak::upgrade) {
                f.set_on(false);
            }
            #[cfg(feature = "private")]
            if let Some(k) = keys.as_ref().and_then(std::sync::Weak::upgrade) {
                k.set_on(false);
            }
        }
    }

    /// Starts syncing. Does nothing once this device was removed ([`SyncStatus::Revoked`]).
    pub fn start(&self) {
        if *self.status.borrow() == SyncStatus::Revoked {
            return;
        }
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_on(true);
        }
        #[cfg(feature = "private")]
        if let Some(k) = &self.keys {
            k.set_on(true);
        }
        let _ = self.cmds.send(Cmd::Start);
    }

    /// Stops syncing and closes the connection; local reads and writes keep working.
    pub fn stop(&self) {
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_on(false);
        }
        #[cfg(feature = "private")]
        if let Some(k) = &self.keys {
            k.set_on(false);
        }
        let _ = self.cmds.send(Cmd::Stop);
    }

    /// Replaces the sign-in token (used from the next handshake).
    pub fn set_token(&self, token: impl Into<String>) {
        let token = token.into();
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_token(&token);
        }
        #[cfg(feature = "private")]
        if let Some(k) = self.keys.clone() {
            let t = token.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move { k.set_token(&t).await });
            }
        }
        #[cfg(feature = "http")]
        if let Some(h) = &self.http {
            h.set_token(&token);
        }
        let _ = self.cmds.send(Cmd::Token(token));
    }

    /// Writes in one local transaction; the change syncs in the background. More than 10,000 ops for the server in one
    /// write fail with [`ErrorKind::TooLarge`] and change nothing. A change refused because it points at a record of a
    /// later change goes again under a new id: match by record, or read [`Client::pending_summary`] and
    /// [`Store::couldnt_sync`] afresh before acting on ids.
    pub fn write<R>(
        &self,
        space: SpaceId,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<ChangeId>), Error> {
        let out = self.store.lock().unwrap_or_else(PoisonError::into_inner).write(space, f)?;
        if out.1.is_some() {
            self.mailbox.wrote(space);
        }
        Ok(out)
    }

    /// The id of the one record for `key` in collection `coll` of `space` (settings rows, one metric per day):
    /// [`RecordId::derived`], which every device and the server derive the same way (design §14.1). Inside a write,
    /// [`Writer::ensure`] creates the record under it unless the device already holds it.
    pub fn record_id(&self, space: SpaceId, coll: &str, key: &[u8]) -> Result<RecordId, Error> {
        self.read(|s| {
            let c = s
                .schema()
                .collection(coll)
                .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
            Ok(RecordId::derived(space, c.id, key))
        })
    }

    /// The id that stands for record `id` of collection `coll` in `space` (design §4.3): where its redirects lead
    /// among the records this device holds ([`Writer::redirect`]), or `id` itself. Stored references are never
    /// rewritten; resolve one with this before following it. [`Store::get`] resolves on its own.
    pub fn resolve(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<RecordId, Error> {
        self.read(|s| s.resolve(space, coll, id))
    }

    /// Reads from the local database.
    pub fn read<R>(&self, f: impl FnOnce(&Store) -> Result<R, StoreError>) -> Result<R, Error> {
        Ok(f(&self.store.lock().unwrap_or_else(PoisonError::into_inner))?)
    }

    /// Pins a record for offline use: time never evicts it from this device (load by recency, a feed window's TTL,
    /// a stream's `since` window). Losing access to its space still takes it away. One this device let go of for its
    /// age comes back with the next change that arrives, or when opened ([`Client::open_record`]).
    pub fn pin(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<(), Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).pin(space, coll, id)?)
    }

    /// Unpins a record; if time would have evicted it already, it goes now.
    pub fn unpin(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<(), Error> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).unpin(space, coll, id)?;
        Ok(())
    }

    /// The records pinned in `space`, as `(collection, id)`.
    pub fn pinned(&self, space: SpaceId) -> Result<Vec<(String, RecordId)>, Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).pinned(space)?)
    }

    /// A record, as [`Store::get`] reads it, fetched from the server first when this device let it go of for its
    /// age (a collection's `load = { instant_within, by }`, design §6.3): it then stays for the window TTL, offline
    /// too. Needs the network only for such a record; `None` when there is no such record, or the server no longer
    /// has it.
    #[cfg(feature = "http")]
    pub async fn open_record(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Option<Row>, Error> {
        let c = self.store.lock().unwrap_or_else(PoisonError::into_inner).schema().collection(coll).map(|c| c.id);
        let Some(c) = c else { return self.read(|s| s.get(space, coll, id)) };
        // A change the server took while the fetch was on its way can make its answer too old to take: ask again.
        for _ in 0..3 {
            if !self.read(|s| s.is_evicted(space, coll, id))? {
                break;
            }
            let http =
                self.http.clone().ok_or(Error::NotConfigured("opening an evicted record needs Config::server"))?;
            recent::fetch(&http, self.ring.as_deref(), &Arc::downgrade(&self.store), space, &[(c, id)], true).await?;
        }
        if self.read(|s| s.is_evicted(space, coll, id))? {
            return Err(Error::Network(
                "the server's answer lacks changes this device has seen of the record; try again".into(),
            ));
        }
        self.read(|s| s.get(space, coll, id))
    }

    /// The records of `coll` this device let go of for their age, newest first, with their `by` value (Unix
    /// milliseconds), records in Trash left out; at most `limit` (0: all). [`Client::open_record`] brings one back.
    pub fn evicted(&self, space: SpaceId, coll: &str, limit: usize) -> Result<Vec<(RecordId, i64)>, Error> {
        self.read(|s| s.evicted(space, coll, limit))
    }

    /// Writes one chunk of `parent`'s series in append collection `coll` (a ride's track points, say; design §9b),
    /// in its own transaction, numbered one past the series' last chunk on this device. Returns the chunk's number
    /// and the change. Batch points into chunks of a few hundred (a minute or five of a 1 Hz track).
    pub fn append_series(
        &self,
        space: SpaceId,
        coll: &str,
        parent: RecordId,
        points: &Points,
    ) -> Result<(u64, Option<ChangeId>), Error> {
        self.write(space, |w| w.append_series(coll, parent, points))
    }

    /// Reads `parent`'s series in append collection `coll`: the points whose key is in the range, in series order.
    /// Only the chunks that overlap the range are unpacked; offline too.
    pub fn read_series(
        &self,
        space: SpaceId,
        coll: &str,
        parent: RecordId,
        range: SeriesRange,
    ) -> Result<SeriesRead, Error> {
        self.read(|s| s.read_series(space, coll, parent, range))
    }

    /// Deletes `parent`'s series in append collection `coll`, for good, here and on the server. Deleting the parent
    /// record does this already when the collection says `on_delete = "cascade"`.
    pub fn delete_series(&self, space: SpaceId, coll: &str, parent: RecordId) -> Result<Option<ChangeId>, Error> {
        Ok(self.write(space, |w| w.delete_series(coll, parent))?.1)
    }

    /// Makes a space that lives only on this device (guest data before sign-in, drafts that must never leave):
    /// everything written to it stays here. Its records read and write like any other space's.
    pub fn create_local_space(&self, kind: &str) -> Result<SpaceId, Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).create_local_space(kind)?)
    }

    /// The spaces that live only on this device, oldest first.
    pub fn local_spaces(&self) -> Result<Vec<LocalSpace>, Error> {
        self.read(Store::local_spaces)
    }

    /// Deletes a local space and everything in it, its files' bytes on this device too. Fails with an `invalid`
    /// error for a space that syncs.
    pub fn delete_local_space(&self, space: SpaceId) -> Result<(), Error> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        // A local space's files live only in this device's staging: they go with it.
        #[cfg(feature = "files")]
        let held = match &self.files {
            Some(_) if store.is_local_space(space)? => files::blob_ids(&store, space)?,
            _ => std::collections::BTreeSet::new(),
        };
        store.delete_local_space(space)?;
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.forget_local(&store, space, held)?;
        }
        Ok(())
    }

    /// Copies records and kv entries into the local space `target`, every field with its stamp: what is pending
    /// (sign-out: "keep a copy"), some pending changes, or a whole space. A record already there with the same id
    /// is replaced. Returns how many were copied.
    pub fn copy_to_local(&self, target: SpaceId, filter: &CopyFilter) -> Result<usize, Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).copy_to_local(target, filter)?)
    }

    /// Imports the local space `from` into the synced space `into` (guest data at sign-in, `space.import@1`): each
    /// record merges by id and stamp, kv entries by stamp, and series chunks the target lacks are appended. The
    /// writes sync like any other. Idempotent. Reports likely duplicates (the same values under another id) for the
    /// app to merge or keep. A batch move is this followed by [`Client::delete_local_space`].
    pub fn import_local(&self, from: SpaceId, into: SpaceId) -> Result<Imported, Error> {
        let out = self.store.lock().unwrap_or_else(PoisonError::into_inner).import_local(from, into)?;
        self.mailbox.wrote(into);
        Ok(out)
    }

    /// The spaces this account belongs to, with kind, mode, status and role, as of the last connection; offline too.
    /// Refreshed at every handshake: read it again when [`Client::status`] turns live.
    pub fn spaces(&self) -> Result<Vec<SpaceGrant>, Error> {
        self.read(Store::grants)
    }

    /// The spaces this device dropped because the account lost access to them (it left, was removed or banned, or
    /// the space was deleted), oldest first, so the app can tell the person: each with its kind, when, and how many
    /// changes made here went to "Couldn't sync" with it. [`Client::changes`] names them in [`ChangeTags::left`] as it
    /// happens; this list keeps them until [`Client::dismiss_left_spaces`], or until the account is back in the space
    /// (which then syncs from the start). A space that is only read-only, frozen or archived is still the account's
    /// and keeps its data.
    pub fn left_spaces(&self) -> Result<Vec<LeftSpace>, Error> {
        self.read(Store::left_spaces)
    }

    /// Searches the records of table collection `collection` on this device, in `space` or in every space, for `text`
    /// (design §14.2 B6): records whose `fts` fields hold every word, the last one as a prefix unless the text ends
    /// with a space, best first, at most `limit` (0 takes [`SEARCH_DEFAULT_LIMIT`]). It reads the device's own index
    /// only, so it works offline and a search in a private space never reaches the server. See [`Store::search`].
    pub fn search(
        &self,
        space: Option<SpaceId>,
        collection: &str,
        text: &str,
        limit: u32,
    ) -> Result<Vec<SearchHit>, Error> {
        self.read(|s| s.search(space, collection, text, limit, None))
    }

    /// [`Client::search`], with an excerpt of the best-matching field of each hit, marked up as `snippet` says.
    pub fn search_snippets(
        &self,
        space: Option<SpaceId>,
        collection: &str,
        text: &str,
        limit: u32,
        snippet: &Snippet,
    ) -> Result<Vec<SearchHit>, Error> {
        self.read(|s| s.search(space, collection, text, limit, Some(snippet)))
    }

    /// A record's history, newest first (#172): each change that altered it within its collection's `history_days`,
    /// this device's and others', with who wrote it and each field from what to what. Local: it works offline and in
    /// private spaces. See [`Store::history`].
    pub fn history(&self, space: SpaceId, coll: &str, rec: RecordId) -> Result<Vec<HistoryEntry>, Error> {
        self.read(|s| s.history(space, coll, rec))
    }

    /// Undoes a change in a record's history with a new change that syncs like any write: fields back to their
    /// earlier values, a create to Trash, a delete restored. What changed again since is left alone and listed. Take
    /// the id from [`Client::history`]: a write that went again after a refusal has a new one. See [`Store::undo`].
    pub fn undo(&self, change: ChangeId) -> Result<Undone, Error> {
        let out = self.store.lock().unwrap_or_else(PoisonError::into_inner).undo(change)?;
        if let (Some(_), Some(space)) = (out.change, out.space) {
            self.mailbox.wrote(space);
        }
        Ok(out)
    }

    /// What is in Trash in `space` and can still be restored, most recently deleted first (records past their
    /// collection's `retention_days` left it for good). Restore one with [`Writer::restore`]. See [`Store::trash`].
    pub fn trash(&self, space: SpaceId) -> Result<Vec<TrashItem>, Error> {
        self.read(|s| s.trash(space))
    }

    /// Takes spaces off [`Client::left_spaces`] once the app has told the person.
    pub fn dismiss_left_spaces(&self, spaces: &[SpaceId]) -> Result<(), Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).dismiss_left_spaces(spaces)?)
    }

    /// This device's `first_wins` writes that lost to an earlier one in the server's order (design §4.2), oldest
    /// first, so the app can tell the person ("that name was taken"). [`Client::changes`] names the changes in
    /// [`ChangeTags::lost_claims`] as it happens; this list keeps them until [`Client::dismiss_lost_claims`]. A write
    /// still pending shows as written, tentatively, until the server orders it. See [`Store::lost_claims`].
    pub fn lost_claims(&self) -> Result<Vec<LostClaim>, Error> {
        self.read(Store::lost_claims)
    }

    /// Takes the claims of `changes` off [`Client::lost_claims`] once the app has told the person.
    pub fn dismiss_lost_claims(&self, changes: &[ChangeId]) -> Result<(), Error> {
        Ok(self.store.lock().unwrap_or_else(PoisonError::into_inner).dismiss_lost_claims(changes)?)
    }

    /// Opens a space that sleeps (design §6.3): an archived space isn't pulled until it moves, so a device that
    /// never synced it has none of its records. Call it when the person opens one; it is pulled now (or once
    /// connected) and kept up to date while the client runs. Does nothing for other spaces, which sync anyway.
    pub fn wake_space(&self, space: SpaceId) {
        let _ = self.cmds.send(Cmd::Wake(space));
    }

    /// The signed-in account, once the server has told it (after the first connection).
    pub fn account(&self) -> Result<Option<AccountId>, Error> {
        self.read(Store::account)
    }

    /// Asks the server now which accounts wrote the records of readable and server spaces whose authors this device
    /// doesn't know yet (design §14.1, G1; [`Row::created_by`], [`Row::updated_by`]), and returns how many devices
    /// it named. A background task does the same after changes arrive; this is for an app that wants the names
    /// before it shows a list. Private spaces need no asking: their authors come from the device certificates.
    /// Needs the network.
    #[cfg(feature = "http")]
    pub async fn refresh_authors(&self) -> Result<usize, Error> {
        let http = self.http.clone().ok_or(Error::NotConfigured("naming authors needs Config::server"))?;
        authors::refresh(&http, &Arc::downgrade(&self.store)).await
    }

    /// Subscribes to a server stream, such as a ranked feed or a post's comments (design §6.4). The window is kept
    /// on this device and read with [`Client::window`], offline too; [`Client::changes`] tells when it changes.
    pub fn subscribe(&self, stream: &str, params: &std::collections::BTreeMap<String, Value>) -> Result<u64, Error> {
        let id = self.store.lock().unwrap_or_else(PoisonError::into_inner).subscribe(stream, params)?;
        let _ = self.cmds.send(Cmd::Subscribed(id));
        Ok(id)
    }

    /// Subscribes to one page of a stream (design §6.4, queries), such as a long ranked list: at most `limit`
    /// records (1 to 1000; 0: 50), the first page with an empty `cursor`, the next with the [`Window::next_cursor`] of the
    /// page before. Each page is a subscription of its own (the same stream, params, limit and cursor give the same
    /// id), kept on this device as a window and read with [`Client::window`], offline too; unsubscribe from the pages
    /// the app no longer shows, and their records go after the window TTL.
    pub fn subscribe_page(
        &self,
        stream: &str,
        params: &std::collections::BTreeMap<String, Value>,
        limit: u32,
        cursor: &[u8],
    ) -> Result<u64, Error> {
        let mut params = params.clone();
        let limit = if limit == 0 { teisync_client::DEFAULT_PAGE } else { limit };
        params.insert(teisync_client::LIMIT_PARAM.into(), Value::I64(i64::from(limit)));
        if cursor.is_empty() {
            params.remove(teisync_client::CURSOR_PARAM);
        } else {
            params.insert(teisync_client::CURSOR_PARAM.into(), Value::Bytes(cursor.to_vec()));
        }
        self.subscribe(stream, &params)
    }

    /// Asks the server for the subscription's window again (pull to refresh).
    pub fn refresh(&self, id: u64) {
        let _ = self.cmds.send(Cmd::Subscribed(id));
    }

    /// Ends a subscription.
    pub fn unsubscribe(&self, id: u64) -> Result<(), Error> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).unsubscribe(id)?;
        let _ = self.cmds.send(Cmd::Unsubscribed(id));
        Ok(())
    }

    /// A subscription's window as this device has it: the records in order, when it was loaded, any error.
    pub fn window(&self, id: u64) -> Result<Option<Window>, Error> {
        self.read(|s| s.window(id))
    }

    /// The sync status, live. [`SyncStatus::Revoked`]: the server said this device was removed from its account. It
    /// stopped for good and kept its data: tell the person, and erase it with [`Client::wipe`] when the app chooses
    /// (then remove the account root key and the sign-in from the platform key store). Opened again, it is refused
    /// again.
    pub fn status(&self) -> watch::Receiver<SyncStatus> {
        self.status.clone()
    }

    /// What changed, after every local write and every applied batch from the server (re-run queries that use
    /// these collections). A receiver more than [`EVENT_BUFFER`] behind gets `Lagged`: re-run every query then.
    pub fn changes(&self) -> broadcast::Receiver<ChangeTags> {
        self.changes.subscribe()
    }

    /// Sends an ephemeral message on a channel the schema declares (presence, typing, live location) to the
    /// space's connected members. Never stored, sealed in private spaces, dropped when offline (it would be stale).
    /// `ttl_ms` 0 uses the channel's own. The server enforces the channel's size and rate. A message still waiting
    /// to go (a slow connection) is replaced by the next one on the same channel.
    pub fn send(&self, space: SpaceId, channel: &str, value: Value, ttl_ms: u32) {
        let seq = self.seq(0);
        let links = self.live_copies(space, channel, (seq, 0), &value);
        let payload = ephemeral::encode(value);
        self.mailbox.ephemeral(mailbox::Waiting { space, channel: channel.to_owned(), payload, ttl_ms, seq, links });
    }

    /// Copies of a message (its `seq`, and when the app made it: `at_ms`, 0 for now) for the share links that follow
    /// its channel (#173): none without a live link.
    #[allow(clippy::unused_self)] // without share links
    fn live_copies(&self, space: SpaceId, channel: &str, (seq, at_ms): (u64, u64), value: &Value) -> ephemeral::Copies {
        #[cfg(feature = "share")]
        {
            let now = self.clock.0.now_ms();
            if self.live.any(space, channel, now) {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let (device, schema) = (store.device_id(), store.schema());
                let Some(max_bytes) = schema.channels.get(channel).map(|c| c.max_bytes) else { return Vec::new() };
                let at_ms = if at_ms == 0 { now } else { at_ms };
                return self.live.copies((space, channel, max_bytes), (device, seq, at_ms, now), value);
            }
        }
        #[cfg(not(feature = "share"))]
        let _ = (space, channel, seq, at_ms, value);
        Vec::new()
    }

    /// Asks to join `space`, a readable or server space (a club, a team): the app's backend decides, through the admin
    /// API, and the space syncs once the membership is active. `true` when the request is stored, `false` when this
    /// account is in the space already. Fails with `forbidden` for an account the space banned and `invalid` for a
    /// private space (those take invitations). Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn ask_to_join(&self, space: SpaceId) -> Result<bool, Error> {
        let http = self.http.clone().ok_or(Error::NotConfigured("asking to join needs Config::server"))?;
        http.ask_to_join(space).await
    }

    /// Sends a batch of ephemeral messages over HTTP (`POST /v1/ephemeral`), for an app the system keeps in the
    /// background, where it can't hold the connection open (live location from a phone in a pocket). Needs
    /// [`Config::server`] and a token bound to this device (a server-issued session's). Messages in a private space
    /// are sealed here, as on the connection; one this device has no key for yet is refused without being sent.
    /// Only the newest message per space and channel goes (the others are [`Delivery::Superseded`]) and counts
    /// against the channel's rate. Answers one [`Published`] per message, in order; `Err` when the request as a
    /// whole failed (the network, the token), so the caller may send the batch again.
    #[cfg(feature = "http")]
    pub async fn send_ephemeral_http(&self, messages: Vec<EphemeralOut>) -> Result<Vec<Published>, Error> {
        use teisync_client::Keyring;
        let http = self.http.clone().ok_or(Error::NotConfigured("ephemeral messages over HTTP need Config::server"))?;
        let device = self.store.lock().unwrap_or_else(PoisonError::into_inner).device_id();
        let out: Vec<_> = messages
            .into_iter()
            .map(|m| {
                let seq = self.seq(m.at_ms);
                let links = self.live_copies(m.space, &m.channel, (seq, m.at_ms), &m.value);
                let payload = ephemeral::encode(m.value.clone());
                let payload = match self.ring.as_deref() {
                    Some(ring) if ring.is_private(m.space) => match ring.current(m.space) {
                        Some(key) => {
                            teisync_crypto::ephemeral::seal_ephemeral_at(&key, &m.channel, device, seq, &payload)
                                .map_err(|e| {
                                    Published::new(Delivery::Refused { kind: e.kind(), message: e.to_string() })
                                })
                        }
                        None => Err(Published::new(Delivery::Refused {
                            kind: ErrorKind::NotFound,
                            message: "no key for this space on this device yet".into(),
                        })),
                    },
                    _ => Ok(payload),
                };
                (m, seq, payload, links)
            })
            .collect();
        let keys: Vec<(SpaceId, String)> = out.iter().map(|(m, _, _, _)| (m.space, m.channel.clone())).collect();
        let results = http.post(out).await?;
        // While live the connection says when a count changes; an answer here would only go stale under it.
        if *self.status.borrow() != SyncStatus::Live {
            for ((space, channel), p) in keys.into_iter().zip(&results) {
                if let Some(n) = p.watchers {
                    self.presence.told(space, channel, n);
                }
            }
        }
        Ok(results)
    }

    /// Arms, or re-arms, the account's scheduled notification `name` (1 to 64 letters, digits, `-`, `_` or `.`,
    /// chosen by the app) for the members of `space`: the server sends `notice` at a set time, or once the account's
    /// devices stop calling [`Client::extend_scheduled`] for the given silence (a dead-man's switch), even when this
    /// device has died. Arming the same name again replaces it, so a call whose answer was lost can be repeated.
    /// Answers when it is due (Unix milliseconds, the server's clock). Needs [`Config::server`] and the network.
    ///
    /// The payload is sealed here in a private space ([`Notice::payload`]): fails with [`ErrorKind::NotFound`]
    /// while this device holds no key for it, or doesn't know the space yet (before it first synced). The server
    /// checks the notification as one sent at once: the sender and recipients are active members, the payload and
    /// disclosed fields fit, the account's notify rate. At most 16 armed per account ([`ErrorKind::Conflict`] past
    /// that); [`ErrorKind::Unsupported`] when the server sends no notifications.
    #[cfg(feature = "http")]
    pub async fn schedule_notify(
        &self,
        name: &str,
        space: SpaceId,
        when: FireWhen,
        notice: &Notice,
    ) -> Result<u64, Error> {
        let api = self.scheduled_api()?;
        scheduled::check_name(name)?;
        let payload = self.notice_payload(space, notice)?;
        api.arm(name, &scheduled::arm_body(space, when, notice, &payload)?).await
    }

    /// Whether a payload for `space` must be sealed: the keyring or the space's grant says it is private. Fails when
    /// this device knows neither yet, so nothing goes plain by mistake.
    #[cfg(feature = "http")]
    fn space_is_private(&self, space: SpaceId) -> Result<bool, Error> {
        use teisync_client::Keyring as _;
        if self.ring.as_deref().is_some_and(|r| r.is_private(space)) {
            return Ok(true);
        }
        match self.spaces()?.into_iter().find(|g| g.space == space) {
            Some(g) => Ok(g.mode == SpaceMode::Private),
            None => Err(Error::Keys(KeysError::NoKey)),
        }
    }

    /// The heartbeat of the account's scheduled notification `name`: a silence timer becomes due its silence from
    /// now, or either kind moves to `fire_at_ms` when given (a set time needs one). Answers when it is due. Fails
    /// with [`ErrorKind::NotFound`] once it fired or was cancelled: the alert went, or never will. Any of the
    /// account's devices may extend it. Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn extend_scheduled(&self, name: &str, fire_at_ms: Option<u64>) -> Result<u64, Error> {
        self.scheduled_api()?.extend(name, fire_at_ms).await
    }

    /// Cancels the account's scheduled notification `name`, so it never goes out. Answers whether it was still
    /// armed (`false`: it already fired, or was cancelled). Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn cancel_scheduled(&self, name: &str) -> Result<bool, Error> {
        self.scheduled_api()?.cancel(name).await
    }

    /// The account's armed scheduled notifications, whichever of its devices armed them, without what they send.
    /// Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn scheduled(&self) -> Result<Vec<Scheduled>, Error> {
        self.scheduled_api()?.list().await
    }

    /// Support operators' requests to act for this account (#191), newest first: pending ones to decide, and past
    /// ones with when their access was last used. Needs [`Config::server`], the network and the person's own
    /// sign-in ([`ErrorKind::Forbidden`] with an API key or support access).
    #[cfg(feature = "http")]
    pub async fn support_requests(&self) -> Result<Vec<SupportRequest>, Error> {
        self.support_api()?.support_requests().await
    }

    /// Approves a pending support request: its operator may then act for this account, read-only unless the request
    /// said otherwise, until [`SupportRequest::ends_ms`]. Show the user who asks, why and for how long first. Fails
    /// with [`ErrorKind::NotFound`] for another account's request and [`ErrorKind::Conflict`] once decided or lapsed.
    #[cfg(feature = "http")]
    pub async fn approve_support(&self, id: &str) -> Result<(), Error> {
        self.support_api()?.support_decide(id, "approve").await
    }

    /// Turns a pending support request down.
    #[cfg(feature = "http")]
    pub async fn deny_support(&self, id: &str) -> Result<(), Error> {
        self.support_api()?.support_decide(id, "deny").await
    }

    /// Ends a pending or active support request: its access is refused at once and its connections close.
    #[cfg(feature = "http")]
    pub async fn revoke_support(&self, id: &str) -> Result<(), Error> {
        self.support_api()?.support_decide(id, "revoke").await
    }

    #[cfg(feature = "http")]
    fn support_api(&self) -> Result<scheduled::Api, Error> {
        let http = self.http.as_deref().ok_or(Error::NotConfigured("support access needs Config::server"))?;
        Ok(http.api())
    }

    #[cfg(feature = "http")]
    fn scheduled_api(&self) -> Result<scheduled::Api, Error> {
        let http = self.http.as_deref().ok_or(Error::NotConfigured("scheduled notifications need Config::server"))?;
        Ok(http.api())
    }

    /// Registers where notifications reach this device, or updates it: the push target `id` (1 to 64 letters,
    /// digits, `-`, `_` or `.`, chosen by the app: one per service and kind, such as `apns` and `live-1`). Setting
    /// the same id again replaces it, so call it whenever the platform hands the app a new token. A device holds at
    /// most 8 targets ([`ErrorKind::Conflict`] past that). Removing the device or erasing the account removes its
    /// targets. Needs [`Config::server`] and the network; the device must be registered (a private-space account
    /// or a server-issued session does that).
    #[cfg(feature = "http")]
    pub async fn set_push_target(&self, id: &str, target: &PushTarget) -> Result<(), Error> {
        let device = self.device_id()?;
        self.push_api()?.set_target(device, id, target).await
    }

    /// Removes this device's push target `id`. Answers whether it was there. Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn remove_push_target(&self, id: &str) -> Result<bool, Error> {
        let device = self.device_id()?;
        self.push_api()?.remove_target(device, id).await
    }

    /// This device's push targets, without their tokens. Needs [`Config::server`] and the network.
    #[cfg(feature = "http")]
    pub async fn push_targets(&self) -> Result<Vec<PushTargetInfo>, Error> {
        let device = self.device_id()?;
        self.push_api()?.targets(device).await
    }

    /// Notifies members of `space` now: the server pushes `notice` to every push target of each recipient's devices,
    /// retrying what fails, and never reads a sealed payload. Answers the notification's id and how many accounts it
    /// goes to. Needs [`Config::server`] and the network.
    ///
    /// The payload is sealed here in a private space, as [`Client::schedule_notify`] seals it; the recipients open
    /// the push with [`Client::open_push`] or, in a notification extension, [`open_push`]. Fails with
    /// [`ErrorKind::NotFound`] while this device holds no key for the space or doesn't know it yet,
    /// [`ErrorKind::Forbidden`] when this account or a recipient isn't an active member, [`ErrorKind::Retry`] over
    /// the account's notify rate, and [`ErrorKind::Unsupported`] when the server sends no notifications.
    #[cfg(feature = "http")]
    pub async fn notify(&self, space: SpaceId, notice: &Notice) -> Result<Notified, Error> {
        let api = self.push_api()?;
        let payload = self.notice_payload(space, notice)?;
        api.notify(space, &scheduled::notify_body(notice, &payload)?).await
    }

    /// A notice's payload as it goes: sealed for the members of a private space, as given elsewhere.
    #[cfg(feature = "http")]
    fn notice_payload(&self, space: SpaceId, notice: &Notice) -> Result<Vec<u8>, Error> {
        if notice.payload.is_empty() || !self.space_is_private(space)? {
            return Ok(notice.payload.clone());
        }
        let purpose = keys::SealPurpose::new(&notice.label);
        let purpose = if notice.sign_label.is_empty() { purpose } else { purpose.signed_as(&notice.sign_label) };
        self.seal_for_space(space, &purpose, &notice.context, &notice.payload)
    }

    /// Opens a push that arrived for this account, with this device's keys: `push` is the push as JSON (the APNs
    /// `userInfo`, the FCM `data` map, or a Web Push body), and `purpose` and `context` the sender's, as for
    /// [`Client::open_sealed`]. In a private space the sender must be a member now, by the membership log on this
    /// device; in any other space the payload is as the sender gave it. Local: no network.
    ///
    /// Fails as [`open_push`] does, and with [`ErrorKind::NotFound`] for a space this device doesn't know.
    #[cfg(feature = "http")]
    pub fn open_push(&self, push: &[u8], purpose: &keys::SealPurpose<'_>, context: &[u8]) -> Result<PushNotice, Error> {
        let push::Arrived { mut notice, sealed } = push::parse(push)?;
        if sealed.is_empty() || !self.space_is_private(notice.space)? {
            notice.payload = sealed;
            return Ok(notice);
        }
        let opened = self.open_sealed(notice.space, purpose, context, &sealed)?;
        notice.payload = opened.plaintext;
        notice.sender = Some(opened.sender);
        notice.epoch = Some(opened.epoch);
        Ok(notice)
    }

    /// What a notification extension needs to open pushes for `spaces` with [`open_push`], without this client:
    /// for each private space, the notice keys of the newest `max_epochs` epochs this device holds (1 to
    /// [`MAX_BUNDLE_EPOCHS`]) and the account identities whose notices [`Client::open_push`] accepts now; for any
    /// other space, that its pushes carry their payload as given. Nothing else of the spaces: a notice key opens
    /// notices and nothing more (design §6.7).
    ///
    /// Export it again after the device syncs, when the space's keys or members may have changed, and keep the bytes
    /// ([`NoticeBundle::to_bytes`]) only where the app and its extensions read them (a shared keychain group).
    /// Fails with [`ErrorKind::NotFound`] for a space this device doesn't know yet, and [`ErrorKind::Invalid`] past
    /// [`MAX_BUNDLE_SPACES`] spaces or for `max_epochs` out of range. A private space whose key hasn't arrived yet
    /// is in it without keys, so its pushes fail with [`ErrorKind::NotFound`] until the next export. Local.
    #[cfg(feature = "http")]
    pub fn notice_bundle(&self, spaces: &[SpaceId], max_epochs: usize) -> Result<NoticeBundle, Error> {
        if !(1..=MAX_BUNDLE_EPOCHS).contains(&max_epochs) {
            return Err(Error::NotConfigured("a notice bundle keeps 1 to 16 epochs per space"));
        }
        if spaces.len() > MAX_BUNDLE_SPACES {
            return Err(Error::NotConfigured("a notice bundle holds at most 1024 spaces"));
        }
        let mut bundle = NoticeBundle::default();
        for &space in spaces {
            if bundle.spaces().contains(&space) {
                continue;
            }
            if self.space_is_private(space)? {
                let ring = self.ring()?;
                bundle.add_private(space, ring.notice_keys(space, max_epochs), ring.notice_senders(space));
            } else {
                bundle.add_plain(space);
            }
        }
        Ok(bundle)
    }

    #[cfg(feature = "http")]
    fn push_api(&self) -> Result<scheduled::Api, Error> {
        let http = self.http.as_deref().ok_or(Error::NotConfigured("push notifications need Config::server"))?;
        Ok(http.api())
    }

    #[cfg(feature = "http")]
    fn device_id(&self) -> Result<DeviceId, Error> {
        self.read(|s| Ok(s.device_id()))
    }

    /// Watches an ephemeral channel while the guard is held (a map that is open): the devices sending on it learn
    /// someone watches, through [`Client::watchers`] on theirs, and can send more often. Told to the server now and
    /// on every connection; dropping the last guard for the channel stops. Watching doesn't change what this device
    /// hears: that is [`Client::ephemeral`] and [`Client::presence`].
    pub fn watch(&self, space: SpaceId, channel: &str) -> Watching {
        self.watches.hold(space, channel)
    }

    /// How many other devices watch `channel` in `space` ([`Client::watch`]), as the server last told this device
    /// after it sent there: on the connection while live (a change arrives within a few seconds), else in
    /// [`Client::send_ephemeral_http`]'s answers; `None` before that, and again when the connection drops. Lets a
    /// phone send its location less often while nobody looks.
    pub fn watchers(&self, space: SpaceId, channel: &str) -> Option<u32> {
        self.presence.watchers(space, channel)
    }

    /// The order of a message the app made at `at_ms` (0: now); stores a new floor when the seqs reach it, so they
    /// keep rising across restarts.
    fn seq(&self, at_ms: u64) -> u64 {
        let (seq, floor) = self.seqs.next(at_ms, self.clock.0.now_ms());
        if let Some(floor) = floor {
            // Not stored: a restart may start below this seq, and receivers drop those messages until it lapses.
            let _ = self.store.lock().unwrap_or_else(PoisonError::into_inner).set_ephemeral_floor(floor);
        }
        seq
    }

    /// Other devices' ephemeral messages as they arrive (a `None` value: that device left). A receiver more than
    /// [`EVENT_BUFFER`] behind gets `Lagged` and misses the oldest; [`Client::presence`] still has the latest.
    pub fn ephemeral(&self) -> broadcast::Receiver<Ephemeral> {
        self.ephemeral.subscribe()
    }

    /// Who is present in `space` on `channel` now: each device's latest message that hasn't expired, newest first.
    /// Empty while offline.
    pub fn presence(&self, space: SpaceId, channel: &str) -> Vec<Ephemeral> {
        self.presence.get(space, channel, self.clock.0.now_ms())
    }

    fn ring(&self) -> Result<&teisync_client::StoreKeyring, Error> {
        self.ring.as_deref().ok_or(Error::NotConfigured("private spaces need Config::account"))
    }

    /// This account's card: its identity and box key, signed. Share it (a link, a QR code) so others can add this
    /// account to their private spaces with [`Client::add_member`].
    pub fn account_card(&self) -> Result<keys::AccountCard, Error> {
        Ok(self.ring()?.card()?)
    }

    /// The members of a private space and their roles, from its membership log on this device. The members of its parent
    /// count, when this account is one of them.
    pub fn members(&self, space: SpaceId) -> Result<Vec<(keys::SignPublic, keys::Member)>, Error> {
        Ok(self.ring()?.members(space))
    }

    /// The franking of a message this device received in a private space (design §7.6): the sender's commitment
    /// and the server's tag, when the record's collection has a franking field and the server tags the space's
    /// kind. A report hands both to the operator with the plaintext and the opening key.
    pub fn franking(&self, space: SpaceId, record: RecordId) -> Result<Option<Franked>, Error> {
        self.read(|s| s.franking(space, record))
    }

    /// Checks the signature of a record of a `signed` collection (design §7.8) against the record as this device
    /// holds it: who signed (device and account identity), when, the signed values, and whether it still verifies.
    /// `None` when this device doesn't hold the record. Local: no keys, no network; it works after compaction and
    /// after the record moved to another space.
    pub fn verify_record(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Option<RecordSignature>, Error> {
        self.read(|s| {
            let Some(rec) = s.record_state(space, coll, id)? else { return Ok(None) };
            let c = s
                .schema()
                .collection(coll)
                .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })?;
            Ok(Some(RecordSignature::of(c, teisync_client::signed::check(c, &rec))))
        })
    }

    /// Whether this device holds a key for `space` (it can read and write it).
    pub fn has_key(&self, space: SpaceId) -> Result<bool, Error> {
        use teisync_client::Keyring as _;
        Ok(self.ring()?.current(space).is_some())
    }

    /// Seals `plaintext` for the current members of the private space `space`, signed by this account, for the
    /// app to relay (a push, an alert) through a server that can't read it. `purpose` names what it is for and
    /// `context` what it is about (a kind, an alert id); both are bound as associated data, so the payload opens
    /// only with the same ones, in the same space. Sealed under the space's current epoch: a member removed before
    /// can't open it. Local and offline: no network. At most [`keys::MAX_PLAINTEXT`] bytes, plus
    /// [`keys::OVERHEAD`].
    ///
    /// Fails with [`ErrorKind::NotFound`] while this device holds no key for the space (or a rotation it posted
    /// waits to be applied), and [`ErrorKind::Forbidden`] once this account was removed from it.
    pub fn seal_for_space(
        &self,
        space: SpaceId,
        purpose: &keys::SealPurpose<'_>,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Ok(self.ring()?.seal_for_space(space, purpose, context, plaintext)?)
    }

    /// Opens a payload sealed with [`Client::seal_for_space`] for `space`, with the same `purpose` and `context`,
    /// and says who sealed it. The sender must be a member of the space now, by its membership log on this device.
    ///
    /// Fails with [`ErrorKind::NotFound`] when this device holds no key for the epoch it names (sealed before this
    /// account joined, or under a rotation that hasn't synced yet), [`ErrorKind::Forbidden`] when the sender isn't a
    /// member, [`ErrorKind::Corrupt`] when it doesn't open (another purpose, context or space, or changed on the
    /// way) and [`ErrorKind::Invalid`] when it isn't a sealed payload.
    pub fn open_sealed(
        &self,
        space: SpaceId,
        purpose: &keys::SealPurpose<'_>,
        context: &[u8],
        sealed: &[u8],
    ) -> Result<keys::Unsealed, Error> {
        Ok(self.ring()?.open_sealed(space, purpose, context, sealed)?)
    }

    /// The notice keys of the newest `max_epochs` epochs of `space` this device holds, newest first, for a host
    /// that opens [`Client::seal_for_space`] payloads where the client doesn't run (a notification extension):
    /// [`keys::open_notice_with`] opens them with the sender's identity from [`Client::members`]. A notice key opens
    /// notices of its space and epoch and nothing else (design §6.7). Export again after the space's keys change,
    /// keep them only where the app and its extensions read them, and delete them when the account leaves the space.
    /// Empty while this device holds no key for the space.
    pub fn notice_keys(&self, space: SpaceId, max_epochs: usize) -> Result<Vec<keys::NoticeKey>, Error> {
        Ok(self.ring()?.notice_keys(space, max_epochs))
    }

    #[cfg(feature = "private")]
    /// Stores this account's root key on the server sealed under `code` (design §7.4), so a new device can get
    /// the account back with [`recover`]. Show the code once ([`keys::RecoveryCode::display`]) and never keep it;
    /// the server can't open the envelope. Saving again with a new code replaces the old one. Needs the network.
    #[cfg(feature = "private")]
    pub async fn save_recovery(&self, code: &keys::RecoveryCode) -> Result<(), Error> {
        self.keys()?.save_recovery(code).await
    }

    /// Stores this account's root key on the server sealed under a passkey (design §7.4): `prf` is the PRF output
    /// of the passkey `credential_id` for [`keys::passkey_prf_input`], so [`recover_with_passkey`] gets the account
    /// back on a new device that signs in with the same passkey. One wrap per credential (saving again replaces
    /// it), at most 16 per account; never the only method. The server can't open it. Needs the network.
    #[cfg(feature = "private")]
    pub async fn save_passkey_wrap(&self, credential_id: &[u8], prf: &[u8; 32]) -> Result<(), Error> {
        self.keys()?.save_passkey_wrap(credential_id, prf).await
    }

    /// The credentials ([`keys::passkey_ref`]s) this account keeps a passkey wrap for. Needs the network.
    #[cfg(feature = "private")]
    pub async fn passkey_wraps(&self) -> Result<Vec<[u8; 32]>, Error> {
        self.keys()?.passkey_wraps().await
    }

    /// Removes this account's passkey wrap for `credential`, a [`keys::passkey_ref`] as [`Client::passkey_wraps`]
    /// lists it (the user removed the passkey, or turned passkey recovery off). Returns whether there was one. Needs
    /// the network.
    #[cfg(feature = "private")]
    pub async fn delete_passkey_wrap(&self, credential: &[u8; 32]) -> Result<bool, Error> {
        self.keys()?.delete_passkey_wrap(credential).await
    }

    #[cfg(feature = "private")]
    fn keys(&self) -> Result<&private::Keys, Error> {
        self.keys.as_deref().ok_or(Error::NotConfigured("private spaces need Config::account and Config::server"))
    }

    /// Creates an end-to-end encrypted space of the app-defined `kind`, with this account as its only member and
    /// admin, and returns its id. Needs the network. Writes to it wait on this device until its first key is
    /// back from the server (at once when connected).
    ///
    /// # Errors
    ///
    /// [`Error::NoAccountKey`] ([`ErrorKind::Retry`]), with nothing created, while this device doesn't have the account's
    /// newest key (it just signed in with a recovery code, say): another of the account's devices hands it over when it is
    /// online. After a server restore it may be refused ([`ErrorKind::Forbidden`]), with nothing created either, until the
    /// app restarts or the account's key moves on.
    ///
    /// When only the start fails for now, this returns the id all the same: the space is there, and this device starts it
    /// by itself when it can. After a network error the space may be there too; then it is listed and started like that.
    /// A space this device created stays private here whatever the server lists it as: nothing in it goes up plain.
    #[cfg(feature = "private")]
    pub async fn create_private_space(&self, kind: &str) -> Result<SpaceId, Error> {
        let k = self.keys()?;
        let space = SpaceId::new_v7(k.now_ms());
        k.create_space(space, kind).await?;
        Ok(space)
    }

    /// Starts the key log of a private space the app's backend created (through the admin API) with this
    /// account as an admin member: makes the first epoch key and makes this account the log's admin. When it fails the
    /// start stays pending, as with [`Client::open_private_space`], and the space stays private here whatever the server
    /// lists it as.
    ///
    /// Also for a space that [`Client::create_private_space`] of an earlier version made and then failed to start: it is
    /// listed, never gets to [`PrivateState::Private`] by itself, and can't be deleted before it started.
    #[cfg(feature = "private")]
    pub async fn start_private_space(&self, space: SpaceId) -> Result<(), Error> {
        self.keys()?.start_space(space).await
    }

    /// Opens a space the server already created private, such as the personal space
    /// ([`SpaceId::personal`]) of a server with `[personal_space] mode = "private"`, or a private space the app's
    /// backend created with this account as its admin. Local and offline: call it before the first write, even
    /// before the first connection. The space is private on this device from now on: writes wait here and are
    /// sealed once its first key exists, never sent plain. The background task starts its key log (the first epoch
    /// key and this account as the log's admin) once a handshake lists the space as private with this account as
    /// admin, or takes the log another device of the account started. The pending start is stored and resumed when
    /// the client opens again; calling this again changes nothing. Follow it with [`Client::private_state`].
    ///
    /// A space's mode is fixed: this never migrates a readable space. It fails (invalid) when the last handshake
    /// listed the space as readable or server mode. A space opened before the device knew is plain again at the
    /// handshake that tells ([`PrivateState::NotPrivateOnServer`]), unless writes made while it was private here
    /// wait: those never go up plain. One that was private here before (this device created it, or has its key log) stays
    /// private whatever it is listed as. To move data into end-to-end encryption, create a private space and copy the
    /// records across.
    #[cfg(feature = "private")]
    pub fn open_private_space(&self, space: SpaceId) -> Result<(), Error> {
        self.keys()?.open_space(space)
    }

    /// How far `space` is on this device as a private space (see [`PrivateState`]): not opened, waiting for its
    /// first key, private, or failed. Local and offline; poll it while the UI shows it.
    #[cfg(feature = "private")]
    pub fn private_state(&self, space: SpaceId) -> Result<PrivateState, Error> {
        let ring = self.ring()?;
        let (grants, listed, schema) = self.read(|s| Ok((s.grants()?, s.account()?.is_some(), s.schema().version)))?;
        Ok(PrivateState::of(ring, &grants, listed, space, schema))
    }

    /// The card of an account, from the server (checked: signed by the account's identity).
    #[cfg(feature = "private")]
    pub async fn card_of(&self, account: AccountId) -> Result<keys::AccountCard, Error> {
        self.keys()?.card_of(account).await
    }

    /// Adds the account of `card` to `space` with `role` ([`keys::ROLE_ADMIN`], [`keys::ROLE_WRITER`] or
    /// [`keys::ROLE_READER`]) and gives it every key this device holds for the space, so it reads the history
    /// too. Only an admin can. When another admin changed the members first, it catches up with their change and
    /// adds on top of it (see [`Client::leave`] for how long it waits).
    #[cfg(feature = "private")]
    pub async fn add_member(&self, space: SpaceId, card: &keys::AccountCard, role: u16) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.add_events(space, card, role)?)).await
    }

    /// Adds an account by its id: looks its card up on the server, then [`Client::add_member`].
    #[cfg(feature = "private")]
    pub async fn add_account(&self, space: SpaceId, account: AccountId, role: u16) -> Result<(), Error> {
        let card = self.card_of(account).await?;
        self.add_member(space, &card, role).await
    }

    /// Removes a member (by its identity key) and moves the space to a new key epoch that only the remaining
    /// members receive. The removed account can't read anything new, and its devices drop the space
    /// ([`Client::left_spaces`]).
    #[cfg(feature = "private")]
    pub async fn remove_member(&self, space: SpaceId, member: keys::SignPublic) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.remove_events(space, member)?)).await
    }

    /// Invites the account of `card` to `space` with `role`. It joins only when it accepts
    /// ([`Client::accept`]); until then it reads nothing and isn't a member. With `history` it reads everything
    /// written before too once it accepts; without, only what is written from now on. Only an admin can. The
    /// keys travel with the invitation, so no admin has to be online when it accepts.
    #[cfg(feature = "private")]
    pub async fn invite(
        &self,
        space: SpaceId,
        card: &keys::AccountCard,
        role: u16,
        history: bool,
    ) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.invite_events(space, card, role, history)?)).await
    }

    /// Invites an account by its id (see [`Client::invite`]).
    #[cfg(feature = "private")]
    pub async fn invite_account(
        &self,
        space: SpaceId,
        account: AccountId,
        role: u16,
        history: bool,
    ) -> Result<(), Error> {
        let card = self.card_of(account).await?;
        self.invite(space, &card, role, history).await
    }

    /// The private spaces this account is invited to and hasn't answered, as this device knows them: an
    /// invitation arrives over the sync connection, live or at the next connect.
    #[cfg(feature = "private")]
    pub fn invitations(&self) -> Result<Vec<keys::Invitation>, Error> {
        Ok(self.ring()?.invitations())
    }

    /// Accepts the invitation to `space`: this account becomes a member and the space syncs. Needs the network.
    #[cfg(feature = "private")]
    pub async fn accept(&self, space: SpaceId) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.answer_events(space, true, self.clock.0.now_ms())?)).await
    }

    /// Makes an invite code for `space`, open for `ttl` (a minute to 7 days), offering `role` (with `history`,
    /// what was written before too). Pass the code on any way you like: whoever redeems it first
    /// ([`Client::redeem_invite`]) is invited by an admin device of the space, which needs no one's account id.
    /// Only an admin can; a space has at most 20 open. Needs the network.
    #[cfg(feature = "private")]
    pub async fn create_invite(
        &self,
        space: SpaceId,
        role: u16,
        history: bool,
        ttl: std::time::Duration,
    ) -> Result<CreatedInvite, Error> {
        self.keys()?.create_invite(space, role, history, ttl).await
    }

    /// The open invitations of `space`, oldest first (admins only). Needs the network.
    #[cfg(feature = "private")]
    pub async fn invites(&self, space: SpaceId) -> Result<Vec<OpenInvite>, Error> {
        self.keys()?.invites(space).await
    }

    /// Revokes an invitation by its id ([`CreatedInvite::id`], [`OpenInvite::id`]); a code no one claimed stops working. Needs the
    /// network.
    #[cfg(feature = "private")]
    pub async fn revoke_invite(&self, space: SpaceId, id: [u8; 16]) -> Result<(), Error> {
        self.keys()?.revoke_invite(space, id).await
    }

    /// Redeems an invite code: claims it for this account (once; it then works for no one else) and returns what
    /// it offers. An admin device of the space invites the account as soon as it is online; the invitation then
    /// shows in [`Client::invitations`] and [`Client::accept`] joins. Fails with 404 when the code is wrong, lapsed
    /// or revoked, and 409 when someone else used it. Needs the network.
    #[cfg(feature = "private")]
    pub async fn redeem_invite(&self, code: &str) -> Result<RedeemedInvite, Error> {
        self.keys()?.redeem(code).await
    }

    /// Makes a share link for `space` (admins only, any space mode): seals `content` under a new random secret,
    /// posts the sealed body, and returns a URL with the secret in its fragment. Anyone holding the URL opens it in
    /// a browser without an account, within `options` (expiry, opens, PIN); the server never sees the secret or the
    /// content. Hand out a PIN apart from the link. Needs [`Config::server`] and [`Config::account`], and the
    /// network.
    #[cfg(feature = "share")]
    pub async fn create_share(
        &self,
        space: SpaceId,
        content: &ShareContent,
        options: &ShareOptions,
    ) -> Result<CreatedShare, Error> {
        let k = self.keys()?;
        let (http, url, token) = k.http_parts();
        let (made, secret) = share::create(&http, &url, &token, space, content, options, k.now_ms()).await?;
        if let Some(channel) = &options.live {
            let share = LiveShare {
                id: made.id,
                space,
                channel: channel.clone(),
                expires_ms: u64::try_from(made.expires_ms).unwrap_or(0),
            };
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            self.live.add(&mut store, share, &secret)?;
        }
        Ok(made)
    }

    /// Seals copies for another device's share link with a live part from now on: what this device sends on
    /// `channel` in `space` reaches the link's holders too, until the link lapses (a group's spectator link, which
    /// every rider's phone feeds). `link` is the URL the app got from the device that made it (over the space, say),
    /// and `channel` the one the link follows (the server doesn't say which to anyone; copies on another channel
    /// reach nobody). Its expiry comes from the server, which counts nothing for asking. `NotFound` when the link
    /// doesn't stand or has no live part. Needs the network.
    #[cfg(feature = "share")]
    pub async fn add_live_share(&self, space: SpaceId, channel: &str, link: &str) -> Result<LiveShare, Error> {
        let p = share_live::parse(link)?;
        let expires_ms = share_live::status(&p).await?;
        let share = LiveShare { id: p.id, space, channel: channel.to_owned(), expires_ms };
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.live.add(&mut store, share.clone(), &p.secret)?;
        Ok(share)
    }

    /// The share links this device seals live copies for, without their secrets; lapsed ones are dropped first.
    #[cfg(feature = "share")]
    pub fn live_shares(&self) -> Result<Vec<LiveShare>, Error> {
        let now = self.clock.0.now_ms();
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.live.drop_where(&mut store, |l| l.expires_ms <= now)?;
        Ok(self.live.list())
    }

    /// Stops sealing copies for share link `id` on this device (the link itself stays; see
    /// [`Client::revoke_share`]). `false` when this device didn't seal for it.
    #[cfg(feature = "share")]
    pub fn drop_live_share(&self, id: [u8; 16]) -> Result<bool, Error> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.live.drop_where(&mut store, |l| l.id == id)
    }

    /// The live share links of `space`, oldest first (admins only). This device stops sealing copies for the
    /// space's links that aren't listed (revoked or lapsed). Needs the network.
    #[cfg(feature = "share")]
    pub async fn shares(&self, space: SpaceId) -> Result<Vec<ShareLinkInfo>, Error> {
        let (http, url, token) = self.keys()?.http_parts();
        let list = share::list(&http, &url, &token, space).await?;
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.live.drop_where(&mut store, |l| l.space == space && !list.iter().any(|s| s.id == l.id))?;
        Ok(list)
    }

    /// Revokes a share link by its id ([`CreatedShare::id`], [`ShareLinkInfo::id`]): its next open fails (admins
    /// only). Needs the network.
    #[cfg(feature = "share")]
    pub async fn revoke_share(&self, space: SpaceId, id: [u8; 16]) -> Result<(), Error> {
        let (http, url, token) = self.keys()?.http_parts();
        share::revoke(&http, &url, &token, space, id).await?;
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.live.drop_where(&mut store, |l| l.id == id)?;
        Ok(())
    }

    /// Declines the invitation to `space`. Needs the network.
    #[cfg(feature = "private")]
    pub async fn decline(&self, space: SpaceId) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.answer_events(space, false, self.clock.0.now_ms())?)).await
    }

    /// This account's devices as the server lists them, oldest first, revoked ones included (each certificate
    /// checked against the account's identity). Show them so the user can revoke one they don't recognise.
    #[cfg(feature = "private")]
    pub async fn devices(&self) -> Result<Vec<AccountDevice>, Error> {
        self.keys()?.devices().await
    }

    /// Revokes one of this account's devices (a lost phone) and moves the account's keys on, so it can't read
    /// anything written from now on (design §7.3):
    ///
    /// - the server removes the device;
    /// - the account moves to a new box key, sealed only to its active devices;
    /// - every private space it is in starts a new key epoch, wrapped to box keys the revoked device doesn't hold.
    ///
    /// The devices that remain keep every older key, so history stays readable. Needs the network; when part of it
    /// fails, the error is returned and the background task finishes the rest. With [`ErrorKind::Conflict`] the device
    /// is removed already, and only a space that can't take its new epoch yet is left (its key log moved on first, or
    /// isn't in step with a restored server's): that follows by itself, so the call needn't be repeated. The revoked
    /// device keeps the account root key, so it must also lose its sign-in (end its sessions at the identity provider):
    /// one that can still sign in as the account could register itself again.
    #[cfg(feature = "private")]
    pub async fn revoke_device(&self, device: DeviceId) -> Result<(), Error> {
        self.keys()?.revoke(device).await
    }

    /// Locks everything (design §7.3): moves this account to a new root key, so a lost or revoked device that kept
    /// the old one can no longer act as the account or read anything written from now on. Ask the user to prove who
    /// they are first (the identity provider's step-up), and revoke the old root key's sessions there too.
    ///
    /// - A new root key (identity, box and vault keys) is made here.
    /// - The devices in `keep` (active devices of this account, from [`Client::devices`]) get it, sealed to each
    ///   one's own box key; they take it with [`Client::adopt_account_change`]. This device is always kept.
    /// - The server re-pins the account to the new identity (the old one signs the move), removes every other
    ///   device and deletes every recovery envelope and passkey wrap: each sealed the old root key.
    /// - This device's keys move to the new root key; then each private space the account is in hears of the move
    ///   (a `Repin` entry members see in [`Client::identity_changes`]) and starts a new epoch the old key never gets.
    ///
    /// Returns the new keys: keep them in the host's key store, then open the client again with them
    /// ([`Config::account`]); this client stops and does no more key work. Save a new recovery code
    /// ([`Client::save_recovery`]) and passkey wraps afterwards. Data sealed before stays readable on the devices
    /// kept. Needs the network. If this device stops after the server took the move, [`Client::adopt_account_change`]
    /// finishes it.
    #[cfg(feature = "private")]
    pub async fn rotate_account(&self, keep: &[DeviceId]) -> Result<keys::AccountKeys, Error> {
        let keys = self.keys()?.rotate_account(keep).await?;
        self.stop();
        Ok(keys)
    }

    /// Takes this account's new root key when another of its devices locked everything ([`Client::rotate_account`])
    /// and kept this one, or finishes a move this device started: `None` when the account's newest identity change
    /// doesn't start at this device's identity (nothing to take). Like [`Client::rotate_account`], this client then
    /// stops: keep the returned keys in the host's key store and open the client again with them. Call it when the
    /// app starts, or when the server refuses this device's keys. Needs the network.
    #[cfg(feature = "private")]
    pub async fn adopt_account_change(&self) -> Result<Option<keys::AccountKeys>, Error> {
        let keys = self.keys()?.adopt_change().await?;
        if keys.is_some() {
            self.stop();
        }
        Ok(keys)
    }

    /// The identity changes of `space`'s members (the account is the same, its keys are new): show each as a
    /// key-change notice. First the moves its membership log took (an account locked everything, [`Client::rotate_account`],
    /// signed by its old identity: the space moved it with its role), then the fresh starts the server reported
    /// ([`reset_account`]: `signed` false). Nothing signed by the old identity backs a fresh start, so the space still
    /// names the old identity: an admin who confirmed the change with the account's owner (not through the app)
    /// removes it ([`Client::remove_member`]) and adds the new `card` ([`Client::add_member`]).
    pub fn identity_changes(&self, space: SpaceId) -> Result<Vec<keys::IdentityMove>, Error> {
        Ok(self.ring()?.identity_changes(space))
    }

    /// The open requests to link a new device to this account, oldest first (see [`link_request`]).
    #[cfg(feature = "private")]
    pub async fn link_requests(&self) -> Result<Vec<PendingLink>, Error> {
        self.keys()?.link_requests().await
    }

    /// Splits this account's root key among recovery contacts (design §7.4): `cards` of accounts the user trusts
    /// (each from [`Client::card_of`]; at most 8), any `threshold` of whom (at least 2) give the key back to a new
    /// device of this account when every device and the recovery code are lost; fewer learn nothing. Each share is
    /// sealed to its contact, and the server keeps the set and opens none. Replaces the contacts saved before.
    /// Needs the network.
    #[cfg(feature = "private")]
    pub async fn save_recovery_contacts(&self, cards: &[keys::AccountCard], threshold: u8) -> Result<(), Error> {
        self.keys()?.save_recovery_contacts(cards, threshold).await
    }

    /// This account's recovery contacts, as saved; `None` when it keeps none. Needs the network.
    #[cfg(feature = "private")]
    pub async fn recovery_contacts(&self) -> Result<Option<RecoveryContacts>, Error> {
        self.keys()?.recovery_contacts().await
    }

    /// Forgets this account's recovery contacts; `false` when it kept none. Needs the network.
    #[cfg(feature = "private")]
    pub async fn delete_recovery_contacts(&self) -> Result<bool, Error> {
        self.keys()?.delete_recovery_contacts().await
    }

    /// The open asks to this account as another account's recovery contact.
    #[cfg(feature = "private")]
    pub async fn recovery_asks(&self) -> Result<Vec<PendingAsk>, Error> {
        self.keys()?.recovery_asks().await
    }

    /// Begins answering an ask ([`Client::recovery_asks`]): waits for the asking device, then returns the six
    /// digits. Approve ([`Client::recovery_ask_approve`]) only when the account's owner, on a call with this user
    /// (never through the app), reads the same digits from their new device; otherwise deny it. Fails with a 409
    /// when this account began answering it already.
    #[cfg(feature = "private")]
    pub async fn recovery_ask_begin(&self, id: &str) -> Result<AskApproval, Error> {
        self.keys()?.recovery_ask_begin(id).await
    }

    /// Hands this account's share to the asking device, sealed to it and signed by this account, after the user
    /// confirmed the codes match.
    #[cfg(feature = "private")]
    pub async fn recovery_ask_approve(&self, approval: &AskApproval) -> Result<(), Error> {
        self.keys()?.recovery_ask_approve(approval).await
    }

    /// Turns an ask down: it ends, and the asking device gets nothing from this account.
    #[cfg(feature = "private")]
    pub async fn recovery_ask_deny(&self, id: &str) -> Result<(), Error> {
        self.keys()?.recovery_ask_deny(id).await
    }

    /// Begins answering a link request: `request` is its id from [`Client::link_requests`], or the payload scanned
    /// from the new device's QR code (which also checks the new device's key). Waits for the new device, then
    /// returns the six-digit code: show it and ask the user whether the new device shows the same, then call
    /// [`Client::link_approve`], or [`Client::link_deny`] when they differ. Fails with a 409 when another device
    /// began answering first.
    #[cfg(feature = "private")]
    pub async fn link_begin(&self, request: &str) -> Result<LinkApproval, Error> {
        self.keys()?.link_begin(request).await
    }

    /// Hands the account's keys to the new device, sealed to it and signed by this account, after the user
    /// confirmed the codes match. The new device then gets the account's newer box keys from this device as soon as
    /// it announces itself (design §7.3).
    #[cfg(feature = "private")]
    pub async fn link_approve(&self, approval: &LinkApproval) -> Result<(), Error> {
        self.keys()?.link_approve(approval).await
    }

    /// Turns down a link request (by its id): it ends, and the new device's wait fails.
    #[cfg(feature = "private")]
    pub async fn link_deny(&self, id: &str) -> Result<(), Error> {
        self.keys()?.link_deny(id).await
    }

    /// Moves the account to a new phone and takes this one out of it (design §7.4), after a link this device
    /// approved ([`Client::link_begin`], then [`Client::link_approve`]; an approval only begun is refused):
    ///
    /// - waits up to `wait` for the new device to sign in with the keys: the one active device of the account that
    ///   wasn't one when this device began answering the link. When more than one joined meanwhile (another device
    ///   recovered with the code, say) it refuses rather than guess: revoke the one that isn't the new phone
    ///   ([`Client::revoke_device`]) and call it again, or revoke this device from the new phone instead;
    /// - makes sure the new device can open the account's current box key (grants it one now when it has none, so it
    ///   reads every private space's history);
    /// - removes this device on the server. The server tells the account's other connections, and the new device
    ///   moves the account's keys on, as after any removal, so this one reads nothing written from then on. This
    ///   watches for that within what is left of `wait` (at least 10 s): [`HandedOver::rekeyed`].
    ///
    /// Refused while changes or uploads haven't reached the server ([`Client::unsynced`]): flush first
    /// ([`Client::flush`]), or let the person discard them ([`Client::discard_pending`]). From then on writes that
    /// would sync are refused (local-only data still writes): until it fails, when they are taken again, or for good
    /// once it succeeded. It fails, and this device stays in the account, when the new device doesn't sign in within
    /// `wait`; call it again. On success this client stops and does no more key work: wipe it ([`Client::wipe`]) and
    /// remove the account root key and the sign-in from the platform key store. A device lost before it could hand
    /// over is revoked from the new one instead ([`Client::revoke_device`]).
    #[cfg(feature = "private")]
    pub async fn hand_over(&self, approval: &LinkApproval, wait: std::time::Duration) -> Result<HandedOver, Error> {
        let keys = self.keys()?;
        if !approval.approved() {
            return Err(Error::NotConfigured("approve the link first (Client::link_approve)"));
        }
        let out = keys.hand_over(&approval.before, wait).await?;
        self.stop();
        Ok(out)
    }

    /// Removes an account by its id (its card names its identity).
    #[cfg(feature = "private")]
    pub async fn remove_account(&self, space: SpaceId, account: AccountId) -> Result<(), Error> {
        let card = self.card_of(account).await?;
        self.remove_member(space, card.identity()).await
    }

    /// Leaves a private space. The account stops receiving it at once, and its devices drop the space
    /// ([`Client::left_spaces`]); a
    /// remaining member's device starts a new key epoch on its own, so the account reads nothing written after.
    /// The space keeps an admin: its last admin hands the role over first ([`Client::set_role`]), and its last
    /// member deletes it instead ([`Client::delete_private_space`]). Needs the network.
    ///
    /// Like every membership change here (adding, removing, inviting, answering an invitation, roles, deleting), it
    /// is built from this device's copy of the space's membership log. When the log moved on first (someone else's
    /// change, or the epoch that came with an invitation), the client waits for what it missed on the sync
    /// connection and builds the change again on the new head; it fails as building does when the change is no
    /// longer valid there, and with a conflict only when it couldn't catch up within ten seconds (offline, say). One
    /// that hands out the space's earlier keys (adding someone, say) waits as long while some of them still come to this
    /// device, and then fails with [`KeysError::StillReading`] ([`ErrorKind::Retry`]), with nothing changed.
    #[cfg(feature = "private")]
    pub async fn leave(&self, space: SpaceId) -> Result<(), Error> {
        self.leave_asking(space, &std::sync::atomic::AtomicBool::new(false)).await
    }

    /// [`Client::leave`] that says in `asked` whether the server may have taken it ([`private::Keys::change_asking`]).
    #[cfg(feature = "private")]
    async fn leave_asking(&self, space: SpaceId, asked: &std::sync::atomic::AtomicBool) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change_asking(space, || Ok(ring.leave_events(space)?), asked).await
    }

    /// Puts the private `space` under `parent`, another private space: the parent's members become members of it, with
    /// their role there, and read all of it. One key wrap per epoch serves them all, so whoever joins the parent later
    /// opens every space under it too (a family and its bikes). When someone leaves the parent, its spaces start new
    /// epochs on their own. The space's own members and admins stay, and only its admins change it. This account must
    /// be an admin of `space` and a member of `parent` who may write there. A parent can't have a parent itself.
    /// Needs the network.
    #[cfg(feature = "private")]
    pub async fn attach_space(&self, space: SpaceId, parent: SpaceId) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.attach_events(space, parent)?)).await
    }

    /// Takes the private `space` out of its parent and starts a new epoch (a bike is sold): the parent's members stop
    /// receiving it at once, keep what they could already read and read nothing written after. Only the space's own
    /// members are left. Only an admin of the space can. Needs the network.
    #[cfg(feature = "private")]
    pub async fn detach_space(&self, space: SpaceId) -> Result<(), Error> {
        let ring = self.ring()?;
        self.keys()?.change(space, || Ok(ring.detach_events(space)?)).await
    }

    /// Gives a member (by its identity key) a new role: hands the admin role over ([`keys::ROLE_ADMIN`]), or
    /// changes a writer to a reader. Only an admin can, and the space must keep an admin. Needs the network.
    ///
    /// A change that takes a right away (writing, by the space kind's `write_roles` in the schema, or anything a
    /// collection's or field group's table grants) also moves the space to a new key epoch, as a removal does:
    /// members' devices then refuse the member's changes sealed under it that need the right.
    #[cfg(feature = "private")]
    pub async fn set_role(&self, space: SpaceId, member: keys::SignPublic, role: u16) -> Result<(), Error> {
        let ring = self.ring()?;
        let (schema, kind) = self.read(|s| Ok((s.shared_schema(), s.space_kind(space)?)))?;
        let writers = schema.kind_rules(kind.as_deref());
        self.keys()?.change(space, || Ok(ring.set_role_events(space, member, role, &writers)?)).await
    }

    /// Gives a member (by its account id) a new role (see [`Client::set_role`]).
    #[cfg(feature = "private")]
    pub async fn set_account_role(&self, space: SpaceId, account: AccountId, role: u16) -> Result<(), Error> {
        let card = self.card_of(account).await?;
        self.set_role(space, card.identity(), role).await
    }

    /// Deletes a private space for everyone: the server erases it and everything in it (records, history, keys,
    /// files). Only an admin can; the members' devices see the admin's signed delete before the space goes.
    /// Needs the network.
    #[cfg(feature = "private")]
    pub async fn delete_private_space(&self, space: SpaceId) -> Result<(), Error> {
        self.keys()?.delete_space(space).await
    }

    /// Attaches a file: returns the value for a `blob` field and uploads the bytes in the background (they are
    /// staged on this device until then). Write the value in the same space.
    #[cfg(feature = "files")]
    pub fn attach(
        &self,
        space: SpaceId,
        bytes: &[u8],
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        self.files()?.attach(space, bytes, mode, media_type, name, None)
    }

    /// Attaches a file for the blob field `collection`.`field`, like [`Client::attach`]: stored the way the field's
    /// `upload` says, and refused at once ([`Error::File`]) when it is larger than the field's `max_bytes` or of a
    /// media type its `types` don't name. The upload names the field, so the server applies the same policy.
    #[cfg(feature = "files")]
    pub fn attach_field(
        &self,
        space: SpaceId,
        collection: &str,
        field: &str,
        bytes: &[u8],
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        self.files()?.attach(space, bytes, FileMode::Sealed, media_type, name, Some((collection, field)))
    }

    /// Attaches the file at `path` for a blob field, like [`Client::attach_field`], without reading it into memory
    /// (as [`Client::attach_path`]); its size is checked before anything is staged.
    #[cfg(feature = "files")]
    pub fn attach_field_path(
        &self,
        space: SpaceId,
        collection: &str,
        field: &str,
        path: &std::path::Path,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        self.files()?.attach_path(space, path, FileMode::Sealed, media_type, name, Some((collection, field)))
    }

    /// Attaches the file at `path` like [`Client::attach`], without reading it into memory: it is sealed and
    /// staged chunk by chunk, so a large video costs one chunk of memory. The upload resumes after a restart and
    /// skips chunks the server already holds.
    #[cfg(feature = "files")]
    pub fn attach_path(
        &self,
        space: SpaceId,
        path: &std::path::Path,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        self.files()?.attach_path(space, path, mode, media_type, name, None)
    }

    /// A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked.
    #[cfg(feature = "files")]
    pub async fn fetch(&self, value: &Value) -> Result<Vec<u8>, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.fetch(b).await
    }

    /// Frees the space a file (a `blob` field's value) takes on this device: its cached copy goes, and opening it
    /// later with [`Client::fetch`] downloads it again. Returns the bytes freed (0 for a file kept inside its
    /// record, or not cached). A file that hasn't uploaded yet is refused (`Invalid`): this device holds its only
    /// copy.
    #[cfg(feature = "files")]
    pub fn offload(&self, value: &Value) -> Result<u64, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.offload(b)
    }

    /// Writes a file's bytes (a `blob` field's value) to `dest` without holding the file in memory: downloaded
    /// chunk by chunk, each checked, and the whole checked against the file's hash. `dest` appears only once
    /// it is complete; a failed download leaves nothing behind. For large files; [`Client::fetch`] for small ones.
    #[cfg(feature = "files")]
    pub async fn fetch_to_path(&self, value: &Value, dest: &std::path::Path) -> Result<(), Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.fetch_to_path(b, dest).await
    }

    /// What a file reference (a `blob` field's value) says about its file: size, media type, name, pixel size, length,
    /// the names of its variants and how it is stored. Read on this device; needs neither the network nor files on.
    #[cfg(feature = "files")]
    pub fn file_info(&self, value: &Value) -> Result<FileInfo, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        FileInfo::of(b)
    }

    /// The bytes of a file's variant `name` (a thumbnail, a preview), fetched on their own: a list shows thumbnails
    /// without downloading the originals. From this device when staged or cached, else downloaded and checked;
    /// `None` when the file has no such variant (made by an app without them, or an image this device couldn't
    /// decode).
    #[cfg(feature = "files")]
    pub async fn fetch_variant(&self, value: &Value, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.fetch_variant(b, name).await
    }

    /// Writes a file's variant `name` to `dest` like [`Client::fetch_to_path`]; `false` (and nothing written) when the
    /// file has no such variant.
    #[cfg(feature = "files")]
    pub async fn fetch_variant_to_path(
        &self,
        value: &Value,
        name: &str,
        dest: &std::path::Path,
    ) -> Result<bool, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.fetch_variant_to_path(b, name, dest).await
    }

    /// Says that `space` no longer needs a file (a `blob` field's value): call it when a record holding the file is
    /// deleted, or the field gets another file, and no other record of the space refers to it. The server stops
    /// counting the file for quotas at once and deletes it after its grace period (30 days by default) unless the
    /// space commits it again. Queued and sent in the background; this device's copies go now.
    #[cfg(feature = "files")]
    pub fn release_file(&self, space: SpaceId, value: &Value) -> Result<(), Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.release(space, b)
    }

    /// The file bytes the signed-in account holds on the server and its quota, and those of `space` when given.
    #[cfg(feature = "files")]
    pub async fn file_usage(&self, space: Option<SpaceId>) -> Result<FileUsage, Error> {
        self.files()?.usage(space).await
    }

    /// The host's network and power state; call it whenever its monitors report a change. Background uploads
    /// follow it and the [`TransferPolicy`].
    #[cfg(feature = "files")]
    pub fn set_transfer_conditions(&self, conditions: TransferConditions) {
        if let Some(f) = &self.files {
            f.set_conditions(conditions);
        }
    }

    /// When background uploads may run (an app's data-saver setting, say).
    #[cfg(feature = "files")]
    pub fn set_transfer_policy(&self, policy: TransferPolicy) {
        if let Some(f) = &self.files {
            f.set_policy(policy);
        }
    }

    /// Hands up to `max_files` due uploads to the host's background transfer service (an iOS background
    /// `URLSession`, Android WorkManager), which keeps going while the app is suspended or killed: one task per
    /// object the server doesn't hold yet, each a request that sends a staged file. Run them, then report each with
    /// [`Client::report_transfer`]; the engine commits a file after its last task. The files are the host's for a
    /// day (this client's own worker leaves them) unless a failure is reported first. A file the server already
    /// holds is committed now. Needs the network.
    #[cfg(feature = "files")]
    pub async fn plan_uploads(&self, max_files: usize) -> Result<TransferPlan, Error> {
        self.files()?.plan_uploads(max_files).await
    }

    /// Plans downloading a file (a `blob` field's value) to `dest` in the host's background transfer service:
    /// tasks that write the file's objects to the paths they name. Report each with [`Client::report_transfer`];
    /// after the last one the engine checks the file and puts it at `dest`, as [`Client::fetch_to_path`] does. A
    /// file this device holds is written to `dest` at once and the plan is empty. Needs the network otherwise.
    #[cfg(feature = "files")]
    pub async fn plan_download(&self, value: &Value, dest: &std::path::Path) -> Result<TransferPlan, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.plan_download(b, dest).await
    }

    /// Reports a task of [`Client::plan_uploads`] or [`Client::plan_download`] as done (`error` `None`: a 2xx
    /// answer) or failed. The file's last task commits an upload or puts a download in place (needs the network
    /// for an upload); a failed one sends the upload back to the queue with backoff
    /// ([`TransferReport::Retry`]) or fails the download.
    #[cfg(feature = "files")]
    pub async fn report_transfer(&self, task: u64, error: Option<&str>) -> Result<TransferReport, Error> {
        self.files()?.report(task, error).await
    }

    /// Where this device's upload of a file stands (`None`: not uploaded from here), its variants' uploads included:
    /// done once all are, failed when any failed for good, else queued (with the original's attempts and error).
    #[cfg(feature = "files")]
    pub fn upload_state(&self, value: &Value) -> Result<Option<UploadState>, Error> {
        let Value::Blob(b) = value else { return Ok(None) };
        let blob =
            teisync_blobs::BlobRef::from_bytes(b).map_err(|e| Error::Store(StoreError::Invalid(e.to_string())))?;
        let variants: Vec<[u8; 16]> = blob.variants.values().map(|v| *v.blob_id.as_bytes()).collect();
        self.read(|s| {
            let Some(own) = s.upload_state(*blob.blob_id.as_bytes())? else { return Ok(None) };
            let mut state = own;
            for v in &variants {
                match (s.upload_state(*v)?, &state) {
                    (Some(f @ UploadState::Failed(_)), _) => return Ok(Some(f)),
                    (Some(UploadState::Queued { .. }), UploadState::Done) => {
                        state = UploadState::Queued { attempts: 0, error: None };
                    }
                    _ => {}
                }
            }
            Ok(Some(state))
        })
    }

    #[cfg(feature = "files")]
    fn files(&self) -> Result<&files::Files, Error> {
        self.files.as_deref().ok_or_else(|| Error::Store(StoreError::Invalid("files aren't configured".into())))
    }
}
