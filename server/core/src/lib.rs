//! The server's sync logic (design §4.5), independent of transport, auth and storage backend.
//!
//! A gateway authenticates a connection, calls [`Server::hello`] to open a [`Session`], then passes each client
//! message to [`Server::handle`] and sends back what it returns. After a push it publishes [`Pushed::accepted`] on
//! the bus so other connections learn of the new changes.
//!
//! Acceptance, per space and in one storage transaction:
//! 1. dedupe by change id (a retry gets the first answer again) and by device sequence;
//! 2. check membership, role and the write rule, the device, the clock and the collections;
//! 3. in readable and server spaces, fold the ops into the materialised records;
//! 4. commit: each accepted change gets the next seq; refusals are remembered so a retry gets the same answer.
//!
//! Private spaces take sealed changes only (design §7.2): the server reads the cleartext header (space, device,
//! device seq, clock, key epoch), checks the signature under the device's registered key ([`Server::register_device`]), and stores the sealed
//! bytes as the change body. It never sees or materialises the ops. Readable and server spaces take plain
//! changes only.
//!
//! Private spaces' keys travel through the server as key events it stores and relays but can't read or forge
//! (design §7.3, the `keys` module): [`Server::post_keys`], [`Server::pull_keys`], [`Server::register_card`].
//!
//! Not yet: re-running named mutations on the server, quotas and rates.

mod access;
mod budget;
mod contacts;
mod devices;
mod error;
pub mod events;
mod export;
mod feed;
pub mod fields;
mod franking;
mod generations;
mod group;
mod heard;
mod intents;
mod invites;
mod json;
mod keys;
pub mod limits;
mod link;
mod materialise;
mod membership;
pub mod notify;
mod page_json;
mod policy;
mod provider;
mod read;
mod record_limits;
mod refusal;
use generations::Generations;
use policy::Policies;
use record_limits::RecordLimits;
use refusal::Refused;
use stored::Stored;
use strict_refs::StrictRefs;
pub mod rules;
pub mod scheduled;
mod search;
mod series;
mod shares;
mod snapshot;
mod stored;
mod strict_refs;
mod switches;
mod trash;
use trash::TrashGate;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use group::Waiting;
use tokio::sync::oneshot;

pub use access::{Access, MemberAccess, ROLE_ADMIN, ROLE_READER, ROLE_WRITER};
pub use budget::{
    PAGE_ROOM, ROOM_PAGES, ReadBudget, ReadBy, ReadLimits, ReadObserver, ReadPlace, ReadRoom, ReadsFull, WINDOW_ROOM,
    retry_after_ms, spread_ms,
};
pub use contacts::{ASK_TTL_MS, AskSide, CONTACTS_METHOD, MAX_ASK_ANSWER_BYTES, MAX_CONTACT_SET_BYTES, MAX_OPEN_ASKS};
pub use devices::check_cert;
pub use error::CoreError;
pub use events::{Actor, EventLimits, Events, FeedKind, FeedSpec, FileEvent, Format, OldSecret, OnFull, SpaceRef};
pub use export::{ExportCounts, ExportLines};
pub use feed::{FEED_MARGIN_MS, FEED_MAX_AGE_MS};
pub use fields::{DEFAULT_KEY_AGE, FieldKeys};
pub use franking::{FrankingConfig, MIN_FRANKING_SECRET};
pub use generations::{MAX_GENERATION_SKIP, RESET_NEXT};
pub use heard::FLUSH_EVERY as FLUSH_HEARD_EVERY;
pub use intents::{IntentCtx, IntentMap, IntentResult, Intents, Queued};
pub use invites::{
    InviteClaimed, MAX_INVITE_PART_BYTES, MAX_INVITE_TTL_MS, MAX_OPEN_INVITES, MIN_INVITE_TTL_MS, NewInvite,
};
pub use json::{ops_from_json, value as value_from_json, value_json};
pub use keys::{
    IdentityReset, KEY_PACKAGE_WINDOW_MS, KEY_PACKAGES_PER_DEVICE, KeyPosted, MAX_ACCOUNT_BOX_BYTES,
    MAX_ENVELOPE_BYTES, MAX_IDENTITY_CHANGE_BYTES, MAX_KEY_BATCH_BYTES, MAX_KEY_EVENT_BYTES, MAX_KEY_EVENTS,
    MAX_PASSKEY_WRAPS, SpaceErased,
};
pub use limits::{
    ConnBuckets, Limiter, Limits, Op as Limited, Rate, Refusal, ScopeRates, SharedBucket, SharedFuture, SharedLimits,
    SharedVerdict, Who,
};
pub use link::{LINK_TTL_MS, MAX_LINK_ANSWER_BYTES, MAX_OPEN_LINKS};
pub use membership::{Asked, EXPIRED};
pub use notify::{Notice, NotifyClass, NotifyRequest, Reach, Recipients};
pub use provider::{
    MAX_PROVIDER_CURSOR, MAX_PROVIDER_IDS, PROVIDED_VERSION, Provided, ProvidedWindow, WindowAsk, WindowProvider,
};
pub use read::{
    DEFAULT_READ_PAGE, FetchedMonths, FetchedRecords, MAX_FETCH, MAX_FETCH_MONTHS, MAX_MONTH_PAGE, MAX_READ_PAGE,
    MonthsStep, ReadRecord, Reader, RecordsPage, RecordsQuery,
};
pub use rules::{GoOn, MAX_RULE_SPACES, PageSink, RuleAnswer, RulesBuilt, SPACE_PARAM};
pub use scheduled::{Fired, ScheduleRequest, Scheduled, When};
pub use search::{DEFAULT_SEARCH_LIMIT, SearchBuilt, SearchHit, SearchPage, SearchQuery};
pub use series::{SERIES_PART_BYTES, SeriesAppended, SeriesPart, SeriesRange, SeriesRead, SeriesRest};
pub use shares::{
    MAX_LIVE_SHARES, MAX_PIN_FAILURES, MAX_SHARE_BYTES, MAX_SHARE_TTL_MS, MIN_SHARE_TTL_MS, NewShare, ShareStatus,
};
pub use switches::{DISABLED as MUTATION_DISABLED, PAUSED as MUTATION_PAUSED, Switches};
use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome, SnapshotPos};
use teisync_crypto::keys::SignPublic;
use teisync_crypto::sealed::SealedChange;
use teisync_foundation::{
    AccountId, BucketId, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, ErrorKind, Hlc, Seq, SeriesKey,
    SpaceGrant, SpaceId, TenantId, Value, within_drift,
};
use teisync_merge::{ChangeSet, Op, Record, SeriesIndex};
use teisync_schema::{DEFAULT_WRITE_ROLES, Schema};
use teisync_storage::{
    AccountHold, BatchEntry, CommitBatch, KnownOutcome, KvKey, KvLatest, Limit, Member, MemberState, NewChange,
    NewSpace, PAGE_BYTES, RecordKey, RecordSlot, Rejection, SpaceAuthor, SpaceInfo, SpaceLimits, SpaceMode, SpaceWrite,
    StoreError, StoredChange, SyncStore,
};

/// The answer to a `Hello` ([`Server::greet`]).
#[derive(Debug)]
pub struct Greeting {
    /// The session it opened.
    pub session: Session,
    /// The `Welcome`, with the account feed's invitations.
    pub welcome: Vec<Incoming>,
    /// What comes after it, in order.
    pub catch_up: Vec<CatchUp>,
}

/// One step of a device's catch-up after its `Welcome`.
#[derive(Debug)]
pub enum CatchUp {
    /// The first page of `space`'s changes after `after` ([`Server::pull`]).
    Pull {
        /// The space.
        space: SpaceId,
        /// Where the device is in its log.
        after: Seq,
    },
    /// This message.
    Say(Incoming),
}

/// Limits, sizes and per-account defaults.
#[derive(Clone, Debug)]
pub struct Config {
    /// Changes per pull page.
    pub pull_rows: u32,
    /// Bytes per pull page (at least one change is always sent).
    pub pull_bytes: u32,
    /// The most changes one push may carry. The rest are answered as refused for now (retryable), so the device
    /// sends them again in its next push; one transaction never grows past this.
    pub max_push_changes: usize,
    /// The most stored bytes the records one push writes may take together, before the push. They are sized in the
    /// database before any is read. The changes past it are answered as refused for now (retryable), like those past
    /// [`max_push_changes`](Self::max_push_changes); a single change that needs more goes alone. Below what a store
    /// takes in one commit (`StoreCaps::max_batch_bytes`, 16 MiB), which a push's changes and the records they leave
    /// share.
    pub max_push_stored_bytes: u64,
    /// The most stored bytes the records one change writes may take together, before the change. One that writes more
    /// is refused for good (`too_large`) by their sizes, before any is read: the app writes fewer records at a time.
    /// Never below [`max_push_stored_bytes`](Self::max_push_stored_bytes). It holds for the backend's writes too.
    pub max_change_stored_bytes: u64,
    /// Changes at most this size are published whole; larger ones as a poke.
    pub inline_publish_bytes: usize,
    /// How far before a device's account-feed cursor the feed reads (design §6.3, [`FEED_MARGIN_MS`]): it must
    /// outlast the longest write transaction, or a commit in flight at a handshake can be missed until it moves again.
    pub feed_margin_ms: i64,
    /// Sealed changes must verify under the device's registered key (`false` only checks their shape: tests and
    /// local development).
    pub require_device_keys: bool,
    /// When set, every account gets its personal space ([`SpaceId::personal`]) at its first handshake, with the
    /// account as its admin.
    pub personal_space: Option<PersonalSpace>,
    /// Rate limits and quotas.
    pub limits: Limits,
    /// Message franking (design §7.6): which space kinds' sealed messages the server tags, with which secret.
    /// `None` (the default): no change is tagged.
    pub franking: Option<FrankingConfig>,
    /// Whether the server pushes notifications ([`Server::notify`]): a notify worker runs with at least one way to
    /// send them. Off (the default): requests are refused as unsupported.
    pub notify: bool,
    /// Group commit (design §4.5): pushes to one space that wait for its write lock at the same time on this node
    /// share one transaction, up to [`max_push_changes`](Self::max_push_changes) changes. On by default.
    pub group_commit: bool,
}

/// What a device holds of a window once it has the answer to its subscription, for sending the next one.
#[derive(Clone, Debug, Default)]
pub struct WindowHeld {
    /// The space the window is of, whose later publishes answer the subscription again; also when the window is refused
    /// as too large. `None` when there is no window.
    pub space: Option<SpaceId>,
    /// The fingerprints of its records on the device (of a refused window: those found so far).
    pub listed: Vec<u64>,
    /// The key and version it was published under; `None` for a provider's window.
    pub published: Option<(String, u64)>,
}

/// A subscription's window before its records are read ([`Server::rank_window`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum Ranked {
    /// A published window, found again as it is when it is read.
    Published,
    /// The window provider's list.
    Provided(ProvidedWindow),
    /// None: this answers the subscription.
    Refused(Incoming),
}

/// The answer to a subscription no stream or window answers.
fn no_stream(id: u64, stream: &str) -> Incoming {
    Incoming::StreamError { id, kind: ErrorKind::NotFound, message: format!("no stream {stream}") }
}

/// What the window keys kept for accounts start with ([`account_key`]). The app's own keys start with something else.
const ACCOUNT_KEYS: &str = "account:";

/// The window key a subscription's `key` parameter names: one of the app's, or the `account`'s own.
fn key_param(params: &BTreeMap<String, Value>, account: AccountId) -> Result<Option<&str>, CoreError> {
    let Some(Value::Text(key)) = params.get("key") else { return Ok(None) };
    let kept = key.trim_start().get(..ACCOUNT_KEYS.len()).is_some_and(|k| k.eq_ignore_ascii_case(ACCOUNT_KEYS));
    if kept && *key != account_key(account) {
        return Err(CoreError::Refused(
            ErrorKind::Forbidden,
            "window keys with `account:` are kept for accounts".into(),
        ));
    }
    Ok(Some(key))
}

/// Stored bytes of records or changes that surely fit a frame. A value may take more bytes there than stored: four
/// times, for a list of nulls.
const SURELY_FITS: usize = teisync_proto::MAX_FRAME_BYTES / 8;

/// How many records or changes of `reply`, in order, a device takes in one frame; `None` when it takes them all. They are
/// `stored` bytes as stored: the frame's own size is asked only when it can matter.
fn fitting(reply: &Incoming, stored: usize) -> Result<Option<usize>, CoreError> {
    if stored <= SURELY_FITS {
        return Ok(None);
    }
    teisync_wire::fitting(reply).map_err(|_| CoreError::Encode)
}

/// The rows to read again of a page of `rows` when only its first `fit` go in a frame: fewer than it had, and one at
/// least.
fn shorter(rows: usize, fit: usize) -> u32 {
    u32::try_from(fit.min(rows.saturating_sub(1))).unwrap_or(u32::MAX).max(1)
}

/// The kind and mode of the personal spaces a server creates.
#[derive(Clone, Debug)]
pub struct PersonalSpace {
    /// The app-defined kind (`personal`).
    pub kind: String,
    /// Readable or private; server mode makes no sense for a personal space.
    pub mode: SpaceMode,
}

impl Config {
    /// What a page a device pulls reserves: one change larger than `pull_bytes` still goes, alone.
    fn pull_room(&self) -> u64 {
        ROOM_PAGES * (self.pull_bytes as usize).max(self.limits.max_change_bytes) as u64
    }

    /// The node's bytes for reads, in which the pages devices pull are the small reads.
    fn budget(&self) -> ReadBudget {
        ReadBudget::new(self.limits.reads, self.pull_room())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pull_rows: 500,
            pull_bytes: 1 << 20,
            max_push_changes: 1000,
            max_push_stored_bytes: 8 << 20,
            max_change_stored_bytes: 64 << 20,
            inline_publish_bytes: 4096,
            require_device_keys: true,
            personal_space: None,
            limits: Limits::default(),
            franking: None,
            notify: false,
            feed_margin_ms: FEED_MARGIN_MS,
            group_commit: true,
        }
    }
}

/// What a page a device pulls is read in.
#[derive(Debug)]
pub struct PageIn<'a> {
    /// The room reserved for it ([`Server::room_for`]).
    pub room: &'a mut ReadRoom,
    /// The most bytes of records a snapshot's page may hold, when there is room for more than other pages have
    /// ([`Config::pull_bytes`]): what the device's link takes in time.
    pub snapshot: u32,
}

/// One authenticated connection.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Session {
    /// The tenant.
    pub tenant: TenantId,
    /// The signed-in account.
    pub account: AccountId,
    /// The device, from `Hello`.
    pub device: DeviceId,
    /// The spaces the account was a member of at the handshake.
    pub spaces: Vec<SpaceId>,
    /// The device's registered signing key, loaded at the handshake (or by a push after it, once it is registered).
    pub sign_key: Option<SignPublic>,
    /// The device was removed after the handshake, before a push looked its key up.
    pub removed: bool,
    /// The schema version the device writes, from `Hello`: a private space's rules policy may need a newer one
    /// (design §7.3).
    pub schema: u32,
    /// `Some` on a session that reads the account feed (design §6.3): the spaces of [`Session::spaces`] that sleep
    /// (archived), which the connection doesn't follow live until they move.
    pub asleep: Option<Vec<SpaceId>>,
}

/// Who sends an ephemeral message: the device and account the server stamps on it (design §6.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sender {
    /// The tenant.
    pub tenant: TenantId,
    /// The signed-in account.
    pub account: AccountId,
    /// The sending device.
    pub device: DeviceId,
}

/// What a push produced.
#[derive(Clone, PartialEq, Debug)]
pub struct Pushed {
    /// The answer for the pushing device.
    pub reply: Incoming,
    /// The space.
    pub space: SpaceId,
    /// The changes now in the log, with their seqs, for the bus.
    pub accepted: Vec<(Seq, Envelope)>,
    /// The space's head after the commit.
    pub head: Seq,
    /// The sync-rule buckets the commit changed (design §6.3): their subscribers read them again.
    pub buckets: Vec<BucketId>,
    /// The space syncs by rules: its log goes to nobody, so the changes aren't published to its topic.
    pub rules: bool,
    /// The limits of the app's backend that held changes back (design §8.3), one per change, for metrics.
    pub limited: Vec<PlanLimit>,
    /// How many pushes shared this push's commit (design §4.5): 1 when it had the commit to itself. Of a group, one
    /// push carries the commit's [`accepted`](Self::accepted) changes, `buckets` and `limited`; the others carry
    /// none, so the commit is published once.
    pub group: usize,
}

/// An async intent the app's backend finished ([`Server::finish_intent`]).
#[derive(Debug)]
pub struct IntentFinished {
    /// Where the finish is in the space's log.
    pub seq: Seq,
    /// It was finished before: nothing new was written.
    pub again: bool,
    /// What to publish to connected devices.
    pub pushed: Box<Pushed>,
}

/// The async intent a server write finishes.
struct Ending<'a> {
    /// The finish's own change id ([`finish_id`]).
    change: ChangeId,
    /// The intent: the call's change id.
    intent: ChangeId,
    /// The call.
    call: &'a teisync_merge::MutationCall,
    /// Why it failed, when it did.
    failure: Option<&'a str>,
}

/// The change id an intent's finish is logged under: derived from the intent's, so a second finish is a duplicate.
fn finish_id(intent: ChangeId) -> ChangeId {
    use sha2::Digest;
    let d = sha2::Sha256::new().chain_update(b"teisync/v1/intent-finish").chain_update(intent.as_bytes()).finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    // A UUIDv8 (custom), RFC 9562 variant.
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    ChangeId::from_bytes(id)
}

/// A limit the app's backend set (design §8.3) that held something back, for metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanLimit {
    /// Whose limit: `space` or `account`.
    pub scope: &'static str,
    /// Which: `bytes`, `records` or `spaces`.
    pub limit: &'static str,
}

/// The sync server over a storage backend.
pub struct Server<S> {
    store: Arc<S>,
    schema: Option<Arc<Schema>>,
    clock: Arc<dyn Clock>,
    access: Arc<dyn Access>,
    /// Whether `access` is the app's own ([`Server::with_access`]): its refusals are in the app's words.
    app_access: bool,
    intents: Arc<dyn Intents>,
    /// Mutations the operator turned off (design §6.4).
    switches: Arc<Switches>,
    config: Config,
    limiter: Arc<Limiter>,
    /// What this node holds for reads (design §8.4).
    reads: ReadBudget,
    events: Arc<Events>,
    field_keys: Option<Arc<FieldKeys>>,
    /// What this node heard on channels that extend silence timers, not yet written.
    heard: Arc<heard::Heard>,
    /// Private spaces' rules policies as this node read them (design §7.3).
    policy_cache: Arc<policy::PolicyCache>,
    /// Ranks the streams the app's backend didn't publish a window of (design §6.4).
    window_provider: Option<Arc<dyn WindowProvider>>,
    /// Pushes waiting for their space's write lock, to commit together (design §4.5).
    lanes: Arc<group::Lanes>,
}

impl<S> std::fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("config", &self.config).finish_non_exhaustive()
    }
}

/// How often a push may stop to get keys for encrypted fields: once for what its changes need, and again for what a
/// handler's ops turn out to.
const KEY_ROUNDS: usize = 4;

/// What one pass over a push came to.
enum Pass {
    /// It was answered.
    Done(Box<Pushed>),
    /// Nothing was written: these field keys are needed first.
    Needs(std::collections::BTreeSet<teisync_foundation::FieldKeyScope>),
}

/// One device's push in a pass over its space.
struct Unit<'a> {
    session: &'a Session,
    changes: Vec<Envelope>,
    /// How many of `changes`, from the first, go again after a server restore.
    again: usize,
    member: Option<&'a Member>,
    fetched: &'a fields::Fetched,
    policies: &'a Policies,
}

/// What one pass over a group of pushes came to.
enum GroupPass {
    /// Each push was answered, in order.
    Done(Vec<Pushed>),
    /// Nothing was written: these field keys are needed first.
    Needs(std::collections::BTreeSet<teisync_foundation::FieldKeyScope>),
    /// Nothing was written: the space takes no writes now. With the pushes' change ids.
    NotWritable(StoreError, Vec<ChangeId>),
    /// Nothing was written: together they are too much for one pass, so each goes in its own.
    Apart,
}

/// The answer to a push whose group pass ended before answering it (the leading request was dropped): the device
/// sends it again, and a change that was stored meanwhile gets its first answer.
fn group_lost() -> CoreError {
    CoreError::Refused(ErrorKind::Retry, "the push wasn't answered; send it again".into())
}

/// Why a plain change carrying an op this server doesn't know waits (retryable).
const UNKNOWN_OP: &str = "an op this server doesn't know waits for the server to be upgraded";

/// A change's fate before commit.
enum Verdict {
    /// Already answered: send the same answer again.
    Known(PushOutcome),
    /// Goes into the log; with ops when a mutation handler rewrote them.
    Accept(Option<Vec<Op>>),
    /// Refused for good; remembered.
    Refuse(Refused),
    /// Can't be decided now (a gap, a clock ahead): stop here, the device retries this and the rest.
    Later(ErrorKind, String),
}

impl<S> Server<S> {
    /// What this node holds in memory for reads (design §8.4): whoever answers one reserves its room there first.
    pub const fn reads(&self) -> &ReadBudget {
        &self.reads
    }
}

impl Verdict {
    /// Refused for good by one of the server's rules.
    fn refuse(kind: ErrorKind, why: impl Into<String>) -> Self {
        Self::Refuse(Refused::new(kind, why))
    }
}

impl<S: SyncStore> Server<S> {
    /// A server. `schema` enables validation and materialised records in readable and server spaces.
    ///
    /// A schema with `server_encrypt` fields (design §5.1) also needs [`Server::with_field_keys`]: without keys, changes
    /// that write such a field are refused, never stored in clear.
    pub fn new(store: Arc<S>, schema: Option<Arc<Schema>>, clock: Arc<dyn Clock>) -> Self {
        Self {
            limiter: Arc::new(Limiter::new(Limits::default(), clock.clone())),
            reads: Config::default().budget(),
            store,
            schema,
            clock,
            access: Arc::new(MemberAccess),
            app_access: false,
            intents: Arc::new(IntentMap::new()),
            switches: Arc::default(),
            config: Config::default(),
            events: Arc::new(Events::default()),
            field_keys: None,
            heard: Arc::default(),
            policy_cache: Arc::default(),
            window_provider: None,
            lanes: Arc::default(),
        }
    }

    /// Sets the window provider (design §6.4): it ranks a stream for a subscriber when the app's backend published
    /// no window of it for them.
    #[must_use]
    pub fn with_window_provider(mut self, provider: Arc<dyn WindowProvider>) -> Self {
        self.window_provider = Some(provider);
        self
    }

    /// Sets the event feeds (design §8.4): every write then emits its events to the outbox in its transaction.
    #[must_use]
    pub fn with_events(mut self, events: Arc<Events>) -> Self {
        self.events = events;
        self
    }

    /// The event feeds.
    pub const fn events(&self) -> &Arc<Events> {
        &self.events
    }

    /// The server's time in Unix milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Sets the mutation handlers (design §6.4).
    #[must_use]
    pub fn with_intents(mut self, intents: Arc<dyn Intents>) -> Self {
        self.intents = intents;
        self
    }

    /// The kill switches this node applies (design §6.4); set them as the configuration and storage change.
    pub fn switches(&self) -> &Switches {
        &self.switches
    }

    /// Replaces the access rules.
    #[must_use]
    pub fn with_access(mut self, access: Arc<dyn Access>) -> Self {
        self.access = access;
        self.app_access = true;
        self
    }

    /// Replaces the limits.
    #[must_use]
    pub fn with_config(mut self, config: Config) -> Self {
        self.limiter = Arc::new(Limiter::new(config.limits.clone(), self.clock.clone()));
        self.reads = config.budget();
        self.config = config;
        self
    }

    /// The rate limiter (account and tenant buckets of this node), shared with the HTTP routes.
    pub const fn limiter(&self) -> &Arc<Limiter> {
        &self.limiter
    }

    /// What a page a device pulls reserves in [`Server::reads`]: changes, key events, a snapshot's records.
    pub fn pull_room(&self) -> u64 {
        self.config.pull_room()
    }

    /// What `msg` reserves in [`Server::reads`] before [`Server::handle`] answers it; `None` when it reads no page. (A
    /// subscription reserves on its own, as it reads.)
    pub fn room_for(&self, msg: &Outgoing) -> Option<u64> {
        match msg {
            Outgoing::Pull { .. } | Outgoing::PullSnapshot { .. } | Outgoing::PullKeys { .. } => Some(self.pull_room()),
            _ => None,
        }
    }

    /// The storage backend.
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Opens a session for an authenticated account and answers its `Hello`: `Welcome`, then each space's
    /// changes after the device's cursor (or from the start), so the device catches up at once. All of it at once in
    /// memory; a connection takes it a page at a time instead ([`Server::greet`]).
    pub async fn hello(
        &self,
        tenant: TenantId,
        account: AccountId,
        hello: &Outgoing,
    ) -> Result<(Session, Vec<Incoming>), CoreError> {
        let Greeting { session, welcome: mut out, catch_up } = self.greet(tenant, account, hello).await?;
        for step in catch_up {
            match step {
                CatchUp::Pull { space, after } => out.extend(self.pull(&session, space, after).await?),
                CatchUp::Say(msg) => out.push(msg),
            }
        }
        Ok((session, out))
    }

    /// Opens a session for an authenticated account and answers its `Hello`, with the `Welcome` made and what the
    /// device catches up on named: a page per space, for the caller to read and send one after the other.
    pub async fn greet(&self, tenant: TenantId, account: AccountId, hello: &Outgoing) -> Result<Greeting, CoreError> {
        let Outgoing::Hello { device, schema, cursors, account: feed_cursor } = hello else {
            return Err(CoreError::Protocol("the first message must be hello"));
        };
        if let Some(s) = &self.schema
            && *schema > s.version
        {
            return Err(CoreError::Refused(
                ErrorKind::UpgradeRequired,
                "the server's schema is older than the app's".into(),
            ));
        }
        // A removed device stays out, whatever token it holds.
        let registered = self.store.device(tenant, account, *device).await?;
        if registered.is_some_and(|d| d.revoked_ms.is_some()) {
            return Err(CoreError::DeviceRevoked);
        }
        let sign_key = registered.map(|d| SignPublic(d.sign_key));
        let mut listed: Vec<(SpaceInfo, u16)> =
            self.store.account_space_infos(tenant, account).await?.into_iter().map(|(i, m)| (i, m.role)).collect();
        if let Some(p) = &self.config.personal_space {
            let id = SpaceId::personal(tenant, account);
            if !listed.iter().any(|(i, _)| i.id == id) {
                let ns = NewSpace {
                    // The personal space counts toward its account, but its `spaces` limit doesn't hold it back.
                    account: Some(account),
                    capped: false,
                    id,
                    kind: p.kind.clone(),
                    mode: p.mode,
                    parent: None,
                    created_ms: i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX),
                    members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
                };
                let events =
                    self.events.space_created(tenant, &ns, Actor::device(account, *device), self.clock.now_ms())?;
                match self.store.create_space_with(tenant, ns, events).await {
                    // Another device of the account made it first.
                    Ok(()) | Err(StoreError::SpaceExists) => {
                        listed.extend(self.store.space(tenant, id).await?.map(|i| (i, ROLE_ADMIN)));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let spaces: Vec<SpaceId> = listed.iter().map(|(i, _)| i.id).collect();
        let mut session = Session {
            tenant,
            account,
            device: *device,
            spaces: spaces.clone(),
            sign_key,
            removed: false,
            schema: *schema,
            asleep: None,
        };
        // The account feed (design §6.3): with a cursor, only what moved since, and no changes.
        if let Some(cursor) = feed_cursor
            && let Some(welcome) = self.feed_welcome(tenant, account, cursor, &listed).await?
        {
            let asleep = feed::asleep(&listed);
            let mut catch_up = Vec::new();
            // A device without a cursor said where it is in each space: its changes come now, as without the feed,
            // except in archived spaces, which sleep.
            if cursor.is_empty() {
                for (info, _) in &listed {
                    if !asleep.contains(&info.id) && !self.syncs_by_rules(info) {
                        let after = cursors.iter().find(|(s, _)| *s == info.id).map_or(Seq::ZERO, |(_, q)| *q);
                        catch_up.push(CatchUp::Pull { space: info.id, after });
                    }
                }
            }
            session.asleep = Some(asleep);
            return Ok(Greeting { session, welcome, catch_up });
        }
        let by_rules: HashSet<SpaceId> =
            listed.iter().filter(|(i, _)| self.syncs_by_rules(i)).map(|(i, _)| i.id).collect();
        // A device that sent a feed cursor said nowhere where it is, and storage here keeps no feed: it forgets the
        // cursor at this answer and connects again with its positions, so nothing is sent from the start.
        let blind = feed_cursor.as_ref().is_some_and(|c| !c.is_empty());
        let grants = listed.into_iter().map(|(info, role)| grant(info, role)).collect();
        let backend_epoch = self.store.backend_epoch().await?.0;
        let welcome =
            Incoming::Welcome { server_ms: self.clock.now_ms(), account, spaces: grants, feed: None, backend_epoch };
        let mut catch_up = Vec::new();
        for space in spaces {
            // A space that syncs by rules is read through subscriptions only.
            if !by_rules.contains(&space) && !blind {
                let after = cursors.iter().find(|(s, _)| *s == space).map_or(Seq::ZERO, |(_, q)| *q);
                catch_up.push(CatchUp::Pull { space, after });
            }
            let keys = self.store.key_head(tenant, space).await?;
            if keys > Seq::ZERO {
                catch_up.push(CatchUp::Say(Incoming::KeyPoke { space, seq: keys }));
            }
        }
        // Open invitations: the device pulls their key logs to learn of them (no data until it accepts).
        for (space, _) in self.store.account_spaces_in(tenant, account, MemberState::Invited).await? {
            let keys = self.store.key_head(tenant, space).await?;
            if keys > Seq::ZERO {
                catch_up.push(CatchUp::Say(Incoming::KeyPoke { space, seq: keys }));
            }
        }
        Ok(Greeting { session, welcome: vec![welcome], catch_up })
    }

    /// The account's spaces as they are now, as the `Welcome` that replaces the list a device holds: for an open
    /// connection whose account's spaces, roles or space statuses changed.
    pub async fn regrant(&self, session: &Session) -> Result<Incoming, CoreError> {
        let infos = self.store.account_space_infos(session.tenant, session.account).await?;
        let spaces = infos.into_iter().map(|(info, m)| grant(info, m.role)).collect();
        let backend_epoch = self.store.backend_epoch().await?.0;
        Ok(Incoming::Welcome {
            server_ms: self.clock.now_ms(),
            account: session.account,
            spaces,
            feed: None,
            backend_epoch,
        })
    }

    /// Whether the session's device is still registered as it was at the handshake, asked of storage:
    /// [`CoreError::DeviceRevoked`], or `unauthorized` when the account was erased (its devices go with it), otherwise.
    pub async fn still_registered(&self, session: &Session) -> Result<(), CoreError> {
        match self.store.device(session.tenant, session.account, session.device).await? {
            Some(d) if d.revoked_ms.is_some() => Err(CoreError::DeviceRevoked),
            None if session.sign_key.is_some() => {
                Err(CoreError::Refused(ErrorKind::Unauthorized, "this account was erased".into()))
            }
            _ => Ok(()),
        }
    }

    /// Answers one client message (not `Hello`). An error here is for this request only; send it as
    /// `Incoming::Error` and keep the connection.
    pub async fn handle(&self, session: &Session, msg: Outgoing) -> Result<(Vec<Incoming>, Option<Pushed>), CoreError> {
        self.handle_in(session, msg, None).await
    }

    /// [`Server::handle`] in the room reserved for it ([`Server::room_for`]), which becomes what the answer holds.
    pub async fn handle_in(
        &self,
        session: &Session,
        msg: Outgoing,
        page: Option<PageIn<'_>>,
    ) -> Result<(Vec<Incoming>, Option<Pushed>), CoreError> {
        match msg {
            Outgoing::Push { space, changes, again } => {
                let pushed = self.push_again(session, space, changes, again).await?;
                Ok((vec![pushed.reply.clone()], Some(pushed)))
            }
            Outgoing::Pull { space, after } => Ok((self.pull_in(session, space, after, page).await?, None)),
            Outgoing::PullSnapshot { space, upto, after } => {
                Ok((self.pull_snapshot_in(session, space, upto, after, page).await?, None))
            }
            Outgoing::PullKeys { space, after } => Ok((self.pull_keys(session, space, after).await?, None)),
            Outgoing::Ping => Ok((vec![Incoming::Pong { server_ms: self.clock.now_ms() }], None)),
            Outgoing::Subscribe { id, stream, params, have, have_filter, positions } => {
                if let Some(a) = self.subscribe_rules(session, id, &stream, &params, &positions, None).await? {
                    return Ok((a.msgs, None));
                }
                let have = Have::new(have, &have_filter);
                Ok((vec![self.subscribe(session, id, &stream, &params, &have).await?.0], None))
            }
            // Windows aren't live yet, so there is nothing to stop.
            Outgoing::Unsubscribe { .. } => Ok((vec![], None)),
            Outgoing::Hello { .. } => Err(CoreError::Protocol("hello was already sent")),
            Outgoing::Ephemeral { .. } => Err(CoreError::Protocol("ephemeral messages go through Server::ephemeral")),
            _ => Err(CoreError::Protocol("unknown message")),
        }
    }

    /// Checks an ephemeral message (design §6.6) and stamps who sent it: the channel must be declared, the sender an
    /// active member, the payload within the channel's size (sealed in private spaces). The message is `(payload,
    /// ttl_ms, seq)`; the sender's `seq` passes through. Returns the message to fan
    /// out to the space and the channel, whose rate the transport enforces. Nothing is stored.
    pub async fn ephemeral(
        &self,
        session: &Session,
        space: SpaceId,
        channel: &str,
        (payload, ttl_ms, seq): (Vec<u8>, u32, u64),
    ) -> Result<(Incoming, teisync_schema::Channel), CoreError> {
        let sender = Sender { tenant: session.tenant, account: session.account, device: session.device };
        self.ephemeral_from(sender, space, channel, (payload, ttl_ms, seq)).await
    }

    /// [`Server::ephemeral`] for a sender without a connection: a device posting over HTTP (`POST /v1/ephemeral`),
    /// its device taken from its device-bound token.
    pub async fn ephemeral_from(
        &self,
        sender: Sender,
        space: SpaceId,
        channel: &str,
        (payload, ttl_ms, seq): (Vec<u8>, u32, u64),
    ) -> Result<(Incoming, teisync_schema::Channel), CoreError> {
        let declared = self
            .schema
            .as_ref()
            .and_then(|s| s.channels.get(channel))
            .cloned()
            .ok_or_else(|| CoreError::Refused(ErrorKind::NotFound, format!("no channel {channel}")))?;
        let info = self.store.space(sender.tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        let member = self.store.membership(sender.tenant, space, sender.account).await?;
        if !member.is_some_and(|m| m.state == MemberState::Active) {
            return Err(CoreError::Refused(ErrorKind::Forbidden, "not a member of this space".into()));
        }
        let room = declared.max_bytes as usize
            + if info.mode == SpaceMode::Private { teisync_crypto::ephemeral::OVERHEAD } else { 0 };
        if payload.len() > room {
            return Err(CoreError::Refused(ErrorKind::TooLarge, format!("over {} bytes", declared.max_bytes)));
        }
        if info.mode == SpaceMode::Private && !payload.is_empty() && payload.len() < teisync_crypto::ephemeral::OVERHEAD
        {
            return Err(CoreError::Refused(ErrorKind::Invalid, "private spaces take sealed messages only".into()));
        }
        let ttl_ms = if ttl_ms == 0 { declared.ttl_ms } else { ttl_ms.min(declared.ttl_ms) };
        // A message on a channel extends the account's silence timers that name it (design §14.2 B6).
        self.hear(sender.tenant, sender.account, space, channel);
        let msg = Incoming::Ephemeral {
            space,
            channel: channel.to_owned(),
            device: sender.device,
            account: sender.account,
            payload,
            ttl_ms,
            seq,
        };
        Ok((msg, declared))
    }

    /// Checks that the session may watch `channel` in `space` (design §6.6): the channel is declared and the
    /// account an active member. Returns the channel.
    pub async fn may_watch(
        &self,
        session: &Session,
        space: SpaceId,
        channel: &str,
    ) -> Result<teisync_schema::Channel, CoreError> {
        let declared = self
            .schema
            .as_ref()
            .and_then(|s| s.channels.get(channel))
            .cloned()
            .ok_or_else(|| CoreError::Refused(ErrorKind::NotFound, format!("no channel {channel}")))?;
        let member = self.store.membership(session.tenant, space, session.account).await?;
        if !member.is_some_and(|m| m.state == MemberState::Active) {
            return Err(CoreError::Refused(ErrorKind::Forbidden, "not a member of this space".into()));
        }
        Ok(declared)
    }

    /// Publishes a window (design §6.4): the ordered records stream `stream` shows under `key` (`""` for
    /// everyone, [`account_key`] for one account, or any key the app passes as the `key` parameter, such as a
    /// post id for its comments). The window itself grants read access to its records. Returns its version.
    pub async fn publish_window(
        &self,
        tenant: TenantId,
        stream: &str,
        key: &str,
        space: SpaceId,
        ids: &[RecordKey],
    ) -> Result<u64, CoreError> {
        if ids.len() > MAX_WINDOW {
            return Err(CoreError::Refused(
                ErrorKind::TooLarge,
                format!("a window holds at most {MAX_WINDOW} records"),
            ));
        }
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode == SpaceMode::Private {
            return Err(CoreError::Refused(ErrorKind::Invalid, "windows can't show private spaces".into()));
        }
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        Ok(self.store.window_put(tenant, stream, key, space, ids, now).await?)
    }

    /// Answers a subscription with its window: the `key` parameter's window, else the account's, else everyone's,
    /// else the window provider's when one ranks the stream. Records the device holds in that exact version ([`Have`]) are named but not sent. The window carries the
    /// sum of every listed record's fingerprint, so a device that was wrongly skipped (a filter's false positive)
    /// notices. Also returns what the device holds once it takes the answer. A window that is larger than a frame is
    /// refused ([`ErrorKind::TooLarge`]).
    pub async fn subscribe(
        &self,
        session: &Session,
        id: u64,
        stream: &str,
        params: &BTreeMap<String, Value>,
        have: &Have,
    ) -> Result<(Incoming, WindowHeld), CoreError> {
        let ranked = self.rank_window(session, id, stream, params).await?;
        self.read_window(session, id, stream, params, ranked, have).await
    }

    /// The first half of [`Server::subscribe`]: finds the subscription's window, or asks the provider for its list,
    /// which may take a while and holds next to nothing.
    pub async fn rank_window(
        &self,
        session: &Session,
        id: u64,
        stream: &str,
        params: &BTreeMap<String, Value>,
    ) -> Result<Ranked, CoreError> {
        if self.published(session, stream, params).await?.is_some() {
            return Ok(Ranked::Published);
        }
        if let Some(p) = self.window_provider.as_deref().filter(|p| p.ranks(stream)) {
            return self.provided_window(p, session, id, stream, params).await;
        }
        Ok(Ranked::Refused(no_stream(id, stream)))
    }

    /// The second half of [`Server::subscribe`]: reads the records of the window ranked ([`WINDOW_ROOM`] at most).
    pub async fn read_window(
        &self,
        session: &Session,
        id: u64,
        stream: &str,
        params: &BTreeMap<String, Value>,
        ranked: Ranked,
        have: &Have,
    ) -> Result<(Incoming, WindowHeld), CoreError> {
        match ranked {
            Ranked::Published => {
                let published = self.published_window(session, id, stream, params, have).await?;
                Ok(published.unwrap_or_else(|| (no_stream(id, stream), WindowHeld::default())))
            }
            Ranked::Provided(w) => {
                self.window_reply(session, id, w.space, PROVIDED_VERSION, &w.ids, w.next_cursor, have).await
            }
            Ranked::Refused(reply) => Ok((reply, WindowHeld::default())),
        }
    }

    /// Whether the window provider ranks `stream`: subscribing to it may wait for the app's backend.
    pub fn provides(&self, stream: &str) -> bool {
        self.window_provider.as_deref().is_some_and(|p| p.ranks(stream))
    }

    /// [`Server::subscribe`] with published windows only, never asking the provider: `None` when none applies. For
    /// sending a window again after a publish or a membership change, which shouldn't call the app's backend once
    /// per connection.
    pub async fn published_window(
        &self,
        session: &Session,
        id: u64,
        stream: &str,
        params: &BTreeMap<String, Value>,
        have: &Have,
    ) -> Result<Option<(Incoming, WindowHeld)>, CoreError> {
        let Some((key, w)) = self.published(session, stream, params).await? else { return Ok(None) };
        let (listed_ids, next_cursor) = match window_page(&w.ids, w.version, params) {
            Ok(page) => page,
            Err((kind, message)) => {
                return Ok(Some((Incoming::StreamError { id, kind, message }, WindowHeld::default())));
            }
        };
        let (reply, held) = self.window_reply(session, id, w.space, w.version, listed_ids, next_cursor, have).await?;
        Ok(Some((reply, WindowHeld { published: Some((key, w.version)), ..held })))
    }

    /// Whether the window a subscription reads was published again since `held` was read. Asked once the subscription's
    /// place on the bus is taken: a publish before that was announced to nobody.
    pub async fn published_since(
        &self,
        session: &Session,
        stream: &str,
        params: &BTreeMap<String, Value>,
        held: &WindowHeld,
    ) -> Result<bool, CoreError> {
        let now = self.published(session, stream, params).await?;
        Ok(now.is_some_and(|(key, w)| held.published != Some((key, w.version))))
    }

    /// The published window a subscription reads, with its key: the `key` parameter's ([`key_param`]), else the
    /// account's, else everyone's.
    async fn published(
        &self,
        session: &Session,
        stream: &str,
        params: &BTreeMap<String, Value>,
    ) -> Result<Option<(String, teisync_storage::StoredWindow)>, CoreError> {
        let mut keys = Vec::with_capacity(3);
        if let Some(k) = key_param(params, session.account)? {
            keys.push(k.to_owned());
        }
        keys.push(account_key(session.account));
        keys.push(String::new());
        for k in keys {
            if let Some(w) = self.store.window_get(session.tenant, stream, &k).await? {
                return Ok(Some((k, w)));
            }
        }
        Ok(None)
    }

    /// A window the provider ranks (design §6.4): asked with the subscription's parameters and page, and
    /// checked.
    async fn provided_window(
        &self,
        p: &dyn WindowProvider,
        session: &Session,
        id: u64,
        stream: &str,
        params: &BTreeMap<String, Value>,
    ) -> Result<Ranked, CoreError> {
        let refuse = |kind, message: String| Ok(Ranked::Refused(Incoming::StreamError { id, kind, message }));
        let max = teisync_client::MAX_PAGE;
        let limit = match params.get(teisync_client::LIMIT_PARAM) {
            None => None,
            Some(Value::I64(n)) if (1..=i64::from(max)).contains(n) => u32::try_from(*n).ok(),
            Some(_) => return refuse(ErrorKind::Invalid, format!("`@limit` is a number from 1 to {max}")),
        };
        let cursor = match params.get(teisync_client::CURSOR_PARAM) {
            None => None,
            Some(Value::Bytes(b)) if b.len() <= MAX_PROVIDER_CURSOR => Some(b.as_slice()),
            Some(_) => return refuse(ErrorKind::Invalid, "`@cursor` isn't one this stream gave".into()),
        };
        let own: BTreeMap<String, Value> =
            params.iter().filter(|(k, _)| !k.starts_with('@')).map(|(k, v)| (k.clone(), v.clone())).collect();
        let ask = WindowAsk { tenant: session.tenant, account: session.account, stream, params: &own, limit, cursor };
        let answer = match p.window(ask).await {
            Ok(Some(a)) => a,
            Ok(None) => return refuse(ErrorKind::NotFound, format!("no stream {stream}")),
            Err(why) => {
                tracing::warn!(stream, "the window provider didn't answer: {why}");
                return refuse(ErrorKind::Retry, format!("the app's backend didn't rank {stream}; try again later"));
            }
        };
        let most = limit.map_or(MAX_PROVIDER_IDS, |l| (l as usize).min(MAX_PROVIDER_IDS));
        if answer.ids.len() > most || answer.next_cursor.len() > MAX_PROVIDER_CURSOR {
            tracing::warn!(stream, "the window provider's answer is over the limits");
            return refuse(ErrorKind::Retry, format!("the app's backend didn't rank {stream}; try again later"));
        }
        // The answer grants what it lists, as a published window does, but only in the tenant's readable and server
        // spaces: a private space's records are sealed.
        match self.store.space(session.tenant, answer.space).await? {
            Some(info) if info.mode != SpaceMode::Private => {}
            _ => {
                tracing::warn!(stream, "the window provider named a space that is missing or private");
                return refuse(ErrorKind::Retry, format!("the app's backend didn't rank {stream}; try again later"));
            }
        }
        Ok(Ranked::Provided(answer))
    }

    /// A window of `listed_ids` in `space` for the session's device, as [`Server::subscribe`] answers.
    #[allow(clippy::too_many_arguments)]
    async fn window_reply(
        &self,
        session: &Session,
        id: u64,
        space: SpaceId,
        version: u64,
        listed_ids: &[RecordKey],
        next_cursor: Vec<u8>,
        have: &Have,
    ) -> Result<(Incoming, WindowHeld), CoreError> {
        // Records of restricted collections (design §6.3.2) are listed only to members who see them, cut to the
        // fields they see; the window grants nothing past that.
        let restricted =
            |k: &RecordKey| self.schema.as_deref().and_then(|s| s.by_id(k.coll)).filter(|c| c.restricted());
        let reader = if listed_ids.iter().any(|k| restricted(k).is_some()) {
            self.store
                .membership(session.tenant, space, session.account)
                .await?
                .filter(|m| m.state == MemberState::Active)
                .map(|m| teisync_schema::Reader { role: m.role, account: session.account })
        } else {
            None
        };
        // What each listed record is to the device: its fingerprint, and the record itself unless the device holds that
        // version. Read a few MiB at a time, so only what is sent stays in memory.
        let mut seen_as: HashMap<RecordKey, Option<(u64, Option<Record>)>> = HashMap::with_capacity(listed_ids.len());
        // Refused, with the fingerprints of the records the device has.
        let too_large = |held: Vec<u64>| {
            let message = "this window's records are too large to send".to_owned();
            let held = WindowHeld { space: Some(space), listed: held, published: None };
            (Incoming::StreamError { id, kind: ErrorKind::TooLarge, message }, held)
        };
        let mut left: Vec<RecordKey> = listed_ids.to_vec();
        left.sort_unstable();
        left.dedup();
        let mut sending = 0;
        while !left.is_empty() {
            let asked = std::mem::take(&mut left);
            let slots = self.store.records_within(session.tenant, space, &asked, PAGE_BYTES).await?;
            for (key, slot) in asked.iter().zip(slots) {
                let row = match slot {
                    RecordSlot::Read(row) => row,
                    RecordSlot::Missing => {
                        seen_as.insert(*key, None);
                        continue;
                    }
                    RecordSlot::Left => {
                        left.push(*key);
                        continue;
                    }
                };
                let cut = restricted(key);
                let (fp, size, rec) = if cut.is_none() && !self.may_hold_sealed(&row.body) {
                    match crate::materialise::reread_record(&row.body).ok_or(CoreError::Corrupt(row.seq))? {
                        // A state an earlier build stored as unknown, read again: devices hold (and fingerprint) the
                        // record as this build reads it.
                        (rec, true) => {
                            let body = postcard::to_allocvec(&rec).map_err(|_| CoreError::Encode)?;
                            (teisync_foundation::fingerprint(&body), body.len(), rec)
                        }
                        // Sent as it is stored.
                        (rec, false) => (teisync_foundation::fingerprint(&row.body), row.body.len(), rec),
                    }
                } else {
                    let mut rec = crate::materialise::stored_record(&row.body).ok_or(CoreError::Corrupt(row.seq))?;
                    self.open_records(session.tenant, space, std::slice::from_mut(&mut rec)).await?;
                    let seen = match cut {
                        Some(c) => reader.and_then(|r| c.view(r, rec)),
                        None => Some(rec),
                    };
                    let Some(seen) = seen else { continue };
                    let body = postcard::to_allocvec(&seen).map_err(|_| CoreError::Encode)?;
                    (teisync_foundation::fingerprint(&body), body.len(), seen)
                };
                // The device holds this exact version already: the window only names it.
                let send = !have.holds(fp);
                sending += if send { size } else { 0 };
                seen_as.insert(*key, Some((fp, send.then_some(rec))));
            }
            // Stored, it is more than a frame carries already: it stops here rather than read on.
            if sending > teisync_proto::MAX_FRAME_BYTES {
                break;
            }
        }
        let held = seen_as.values().flatten().filter(|(_, rec)| rec.is_none()).map(|(fp, _)| *fp).collect();
        if sending > teisync_proto::MAX_FRAME_BYTES {
            return Ok(too_large(held));
        }
        let mut records = Vec::new();
        let mut listed = Vec::with_capacity(listed_ids.len());
        let mut ids = Vec::with_capacity(listed_ids.len());
        for key in listed_ids {
            // One the reader may not see isn't named.
            let Some(seen) = seen_as.get_mut(key) else { continue };
            ids.push((key.coll, key.rec));
            if let Some((fp, rec)) = seen {
                listed.push(*fp);
                records.extend(rec.take());
            }
        }
        let checksum = teisync_foundation::fingerprint_sum(listed.iter().copied());
        let reply = Incoming::Window { id, space, list_version: version, ids, records, checksum, next_cursor };
        if fitting(&reply, sending)?.is_some() {
            return Ok(too_large(held));
        }
        Ok((reply, WindowHeld { space: Some(space), listed, published: None }))
    }

    /// The changes after `after`, one page. A partial page is followed by a `Poke` with the head, so the device
    /// pulls again. A device behind the log gets the first page of its snapshot ([`Server::pull_snapshot`]).
    pub async fn pull(&self, session: &Session, space: SpaceId, after: Seq) -> Result<Vec<Incoming>, CoreError> {
        self.pull_in(session, space, after, None).await
    }

    /// [`Server::pull`] in the room reserved for it ([`Server::pull_room`]), which becomes what the page holds.
    pub async fn pull_in(
        &self,
        session: &Session,
        space: SpaceId,
        after: Seq,
        page: Option<PageIn<'_>>,
    ) -> Result<Vec<Incoming>, CoreError> {
        let info = self.readable_log(session, space).await?;
        let mut limit = Limit { rows: self.config.pull_rows, bytes: self.config.pull_bytes };
        loop {
            let page = match self.store.changes_after(session.tenant, space, after, limit).await {
                // Behind the floor: the space's records instead, then the log after them (§6.5).
                Err(StoreError::Pruned { .. }) if self.keeps_records(&info) => {
                    let bytes = self.snapshot_bytes(session, page);
                    return self.snapshot(session.tenant, &info, None, SnapshotPos::START, bytes).await;
                }
                r => r?,
            };
            let stored = page.changes.iter().map(StoredChange::size).sum();
            let mut changes = page
                .changes
                .iter()
                .map(|c| {
                    Ok((c.seq, self.for_devices(decode_body(info.mode, &c.body).ok_or(CoreError::Corrupt(c.seq))?)))
                })
                .collect::<Result<Vec<_>, CoreError>>()?;
            self.open_changes(session.tenant, space, &mut changes).await?;
            let last = changes.last().map_or(after, |(s, _)| *s);
            let reply = Incoming::Changes { space, after, changes };
            // Larger in a frame than a device takes: read again as far as it takes them.
            let rows = page.changes.len();
            if rows > 1
                && let Some(fit) = fitting(&reply, stored)?
            {
                limit.rows = shorter(rows, fit);
                continue;
            }
            let mut out = vec![reply];
            if page.has_more || page.head > last {
                out.push(Incoming::Poke { space, seq: page.head });
            }
            return Ok(out);
        }
    }

    /// A change as devices are sent it: without its ops on restricted collections (design §6.3.2), whose records
    /// reach devices only through their visibility buckets, nor, in a schema with any, ops this build doesn't know.
    /// Every reader gets the same change, so it is cut once. The seq stays, so a device's position in the log moves
    /// on even when nothing is left.
    pub(crate) fn for_devices(&self, e: Envelope) -> Envelope {
        match (e, self.schema.as_deref()) {
            (Envelope::Plain(mut cs), Some(schema)) => {
                // An op newer than this build names no collection it can read, so it is kept only where no
                // collection is restricted.
                let any_restricted = schema.collections.values().any(teisync_schema::Collection::restricted);
                cs.ops.retain(|op| if op.is_unknown() { !any_restricted } else { !schema.restricted(op.collection()) });
                Envelope::Plain(cs)
            }
            (e, _) => e,
        }
    }

    /// The space, when the session's account may read its log (a member, and not a space that syncs by rules).
    async fn readable_log(&self, session: &Session, space: SpaceId) -> Result<SpaceInfo, CoreError> {
        let info = self.store.space(session.tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        let member = self.store.membership(session.tenant, space, session.account).await?;
        if !self.access.can_read(&info, member.as_ref()) {
            return Err(CoreError::Refused(ErrorKind::Forbidden, "not a member of this space".into()));
        }
        if self.syncs_by_rules(&info) {
            return Err(CoreError::Refused(
                ErrorKind::Forbidden,
                "this space syncs by rules: subscribe to its streams".into(),
            ));
        }
        Ok(info)
    }

    /// Accepts what it can of one device's changes to one space (§4.5). Changes past
    /// [`Config::max_push_changes`] are not looked at: they are answered as refused for now (retryable,
    /// `quota`), and the device sends them again. So are those past the records
    /// [`Config::max_push_stored_bytes`] lets one push read.
    pub async fn push(&self, session: &Session, space: SpaceId, changes: Vec<Envelope>) -> Result<Pushed, CoreError> {
        self.push_again(session, space, changes, 0).await
    }

    /// [`Server::push`], where the first `again` of `changes` go again after a server restore (design §6.5): the
    /// server took them before it, or may have. Such a change isn't refused for a strict ref at no live record
    /// (`missing_ref`, design §4.2, #445); every other check holds.
    pub async fn push_again(
        &self,
        session: &Session,
        space: SpaceId,
        mut changes: Vec<Envelope>,
        again: usize,
    ) -> Result<Pushed, CoreError> {
        let over = changes.split_off(changes.len().min(self.config.max_push_changes.max(1)));
        let again = again.min(changes.len());
        let mut pushed = self.push_within(session, space, changes, again).await?;
        if !over.is_empty()
            && let Incoming::PushResult { results, .. } = &mut pushed.reply
        {
            let why = format!("at most {} changes per push; send the rest again", self.config.max_push_changes);
            results.extend(over.iter().map(|e| {
                (e.change_id(), PushOutcome::Rejected { kind: ErrorKind::Quota, message: why.clone(), retryable: true })
            }));
        }
        Ok(pushed)
    }

    /// Per change of a pass: whether its push sends it again after a server restore (design §6.5): the server
    /// took it before the restore, or may have (it went up and no answer came back). A strict ref of such a change
    /// isn't refused for its target missing now (#445): the target's own change may come back after it, or not at
    /// all. The server can't always tell it was restored (a backup from before any device sequence, its epoch row
    /// deleted), so the device's word decides: a writer can skip the check by claiming a re-push. A strict ref
    /// keeps honest devices consistent and is no access rule (a member may also delete its target).
    /// By change id, so it follows each change through whatever the pass does to the list.
    fn taken_before(units: &[Unit<'_>]) -> HashSet<ChangeId> {
        units.iter().flat_map(|u| u.changes.iter().take(u.again).map(Envelope::change_id)).collect()
    }

    async fn push_within(
        &self,
        session: &Session,
        space: SpaceId,
        changes: Vec<Envelope>,
        again: usize,
    ) -> Result<Pushed, CoreError> {
        // A device that registered its key after the handshake (sign-in, then registration) gets it now.
        let session = if session.sign_key.is_none() && changes.iter().any(|e| matches!(e, Envelope::Sealed(_))) {
            let device = self.store.device(session.tenant, session.account, session.device).await?;
            let removed = device.as_ref().is_some_and(|d| d.revoked_ms.is_some());
            let sign_key = device.filter(|_| !removed).map(|d| SignPublic(d.sign_key));
            Session { sign_key, removed, ..session.clone() }
        } else {
            session.clone()
        };
        // Keys for encrypted fields are looked up with the space unlocked; a pass that turns out to need one that
        // wasn't writes nothing, gets it, and starts over.
        let fetched = {
            let ops = changes.iter().filter_map(|e| match e {
                Envelope::Plain(cs) if self.check_ops(&cs.ops).is_ok() => Some(cs.ops.as_slice()),
                _ => None,
            });
            let ops: Vec<&[Op]> = ops.collect();
            self.find_keys(session.tenant, space, &ops).await?
        };
        let policies = self.policies_for(&session, space, &changes).await?;
        let member = self.store.membership(session.tenant, space, session.account).await?;
        let push =
            Waiting { token: 0, session, changes, again, member, fetched, policies, answer: oneshot::channel().0 };
        if !self.config.group_commit {
            return self.push_alone(space, push).await;
        }
        self.push_grouped(space, push).await
    }

    /// A push through its space's lane (design §4.5): it either gets its answer from the pass of another push that
    /// leads, or leads a pass over what is queued itself.
    async fn push_grouped(&self, space: SpaceId, mut push: Waiting) -> Result<Pushed, CoreError> {
        let joined = self.lanes.join(push.session.tenant, space);
        let Some(lane) = joined.lane() else { return Err(group_lost()) };
        let (tx, mut rx) = oneshot::channel();
        push.token = joined.token;
        push.answer = tx;
        lane.enqueue(push);
        loop {
            let leading = tokio::select! {
                biased;
                answer = &mut rx => return answer.unwrap_or_else(|_| Err(group_lost())),
                leading = lane.leader.lock() => leading,
            };
            // An earlier leader may have answered it while this one waited for the lock.
            match rx.try_recv() {
                Ok(answer) => return answer,
                Err(oneshot::error::TryRecvError::Closed) => return Err(group_lost()),
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
            let group = lane.take(joined.token, self.config.max_push_changes.max(1));
            if group.is_empty() {
                return Err(group_lost());
            }
            self.run_group(space, group, joined.token).await;
            drop(leading);
        }
    }

    /// Answers each push of `group`: in one pass when it holds several, and one by one when that pass can't finish
    /// (it needs keys, is too much for one commit, the space takes no writes, or storage failed), so one push never
    /// fails the others. `lead` is the leading push's token: its answer carries the whole commit's changes for the
    /// bus.
    async fn run_group(&self, space: SpaceId, mut group: Vec<Waiting>, lead: u64) {
        if group.len() == 1
            && let Some(push) = group.pop()
        {
            let (answer, push) = push.take_answer();
            let _ = answer.send(self.push_alone(space, push).await);
            return;
        }
        let lead = group.iter().position(|w| w.token == lead).unwrap_or(0);
        let units = group
            .iter()
            .map(|w| Unit {
                session: &w.session,
                changes: w.changes.clone(),
                again: w.again,
                member: w.member.as_ref(),
                fetched: &w.fetched,
                policies: &w.policies,
            })
            .collect();
        if let Ok(GroupPass::Done(pushed)) = self.push_units(space, units, lead).await {
            for (w, p) in group.into_iter().zip(pushed) {
                let _ = w.answer.send(Ok(p));
            }
            return;
        }
        for push in group {
            let (answer, push) = push.take_answer();
            let _ = answer.send(self.push_alone(space, push).await);
        }
    }

    /// One push on its own, with as many passes as getting keys for encrypted fields takes.
    async fn push_alone(&self, space: SpaceId, push: Waiting) -> Result<Pushed, CoreError> {
        let Waiting { session, mut changes, again: pushed_again, member, mut fetched, policies, .. } = push;
        for _ in 0..KEY_ROUNDS {
            let again = self.field_keys.is_some().then(|| changes.clone());
            let unit = Unit {
                session: &session,
                changes,
                again: pushed_again,
                member: member.as_ref(),
                fetched: &fetched,
                policies: &policies,
            };
            match self.push_units(space, vec![unit], 0).await? {
                GroupPass::Done(mut pushed) => return pushed.pop().ok_or(CoreError::Encode),
                GroupPass::Needs(scopes) => self.fetch_keys(session.tenant, scopes, &mut fetched).await?,
                // The space takes no writes now. Its status can change back, so the changes wait on the device.
                GroupPass::NotWritable(e, ids) if crate::access::active(member.as_ref()) => {
                    return self.not_writable(session.tenant, space, ids, &e).await;
                }
                GroupPass::NotWritable(e, _) => return Err(e.into()),
                // Only what several pushes answer.
                GroupPass::Apart => return Err(group_lost()),
            }
            changes = again.ok_or(CoreError::Encode)?;
        }
        Err(CoreError::Refused(ErrorKind::Retry, "the keys for encrypted fields changed meanwhile; try again".into()))
    }

    /// One pass over pushes to one space, its space locked: every push's changes are judged in turn, as if each had
    /// taken the lock after the one before, and go into one commit. `lead`: the push whose answer carries the
    /// commit's changes, buckets and limits for the bus and metrics; the others carry none.
    #[allow(clippy::too_many_lines)] // one transaction, in order
    async fn push_units(&self, space: SpaceId, mut units: Vec<Unit<'_>>, lead: usize) -> Result<GroupPass, CoreError> {
        let t = units.first().ok_or(CoreError::Encode)?.session.tenant;
        let mut w = match self.store.begin_write(t, space).await {
            Ok(w) => w,
            Err(e @ StoreError::NotWritable(_)) => {
                let ids = units.iter().flat_map(|u| u.changes.iter().map(Envelope::change_id)).collect();
                return Ok(GroupPass::NotWritable(e, ids));
            }
            Err(e) => return Err(e.into()),
        };
        let info = w.space().clone();

        // Every push's changes in one list, each push a range of it.
        let taken_before = Self::taken_before(&units);
        let mut ranges = Vec::with_capacity(units.len());
        let mut changes = Vec::new();
        for u in &mut units {
            let start = changes.len();
            changes.append(&mut u.changes);
            ranges.push(start..changes.len());
        }
        let ids: Vec<ChangeId> = changes.iter().map(Envelope::change_id).collect();
        let known: HashMap<ChangeId, KnownOutcome> =
            w.known_changes(&ids).await?.into_iter().map(|k| (k.change_id, k.outcome)).collect();
        let mut devices: Vec<DeviceId> = units.iter().map(|u| u.session.device).collect();
        devices.sort_unstable();
        devices.dedup();
        let mut last: HashMap<DeviceId, DeviceSeq> = w.device_seqs(&devices).await?.into_iter().collect();
        let wrote_here: Vec<bool> = units.iter().map(|u| last.contains_key(&u.session.device)).collect();
        let authors: HashMap<DeviceId, AccountId> =
            w.authors(&devices).await?.into_iter().map(|a| (a.device, a.account)).collect();

        let mut sizes = Stored::new(self.store.caps());
        let mut existing = self.existing_created(&mut w, &mut sizes, &info, &changes).await?;
        let mut verdicts = Vec::with_capacity(changes.len());
        // After a restore a device's sequence may go on past a gap, once (design §6.5).
        let since = i64::try_from(self.clock.now_ms().saturating_sub(RESTORE_GRACE_MS)).unwrap_or(i64::MAX);
        let mut restored: Vec<DeviceId> = Vec::new();
        for (u, r) in units.iter().zip(&ranges) {
            let (part, device) = (&changes[r.clone()], u.session.device);
            let skips = !restored.contains(&device)
                && gap_first(device, part, &known, &last)
                && w.restored(device, since).await?;
            restored.extend(skips.then_some(device));
            let (known, seqs, existing) = (&known, (&mut last, skips), &mut existing);
            verdicts.extend(self.judge(u.session, &info, u.member, space, part, known, seqs, existing, u.policies));
        }
        let mut unbound = Vec::with_capacity(units.len());
        for ((u, r), wrote) in units.iter().zip(&ranges).zip(wrote_here) {
            let author = authors.get(&u.session.device).copied();
            unbound.push(self.authored(&mut w, u.session, wrote, author, &mut verdicts[r.clone()]).await?);
        }
        let changes = {
            let mut logged = Vec::with_capacity(changes.len());
            let mut rest = changes.into_iter();
            for (u, r) in units.iter().zip(&ranges) {
                let part: Vec<Envelope> = rest.by_ref().take(r.len()).collect();
                logged.extend(self.as_logged(u.session, &info, part, &mut verdicts[r.clone()]));
            }
            logged
        };
        if self.hold_back(&mut w, &mut sizes, &info, &changes, &mut verdicts, &ranges).await? && units.len() > 1 {
            return Ok(GroupPass::Apart);
        }
        // `stored` goes into the database; `changes`, in clear, is what devices are told.
        let starts: Vec<usize> = ranges.iter().skip(1).map(|r| r.start).collect();
        // The keys each push found; any of them seals any change of the pass.
        let fetched: std::borrow::Cow<'_, fields::Fetched> = match units.as_slice() {
            [one] => std::borrow::Cow::Borrowed(one.fetched),
            _ => std::borrow::Cow::Owned(units.iter().flat_map(|u| u.fetched.clone()).collect()),
        };
        let limits = w.limits().await?;
        // Holds the account's lock to the commit when it has limits: its other spaces' pushes judge after this one.
        let account = w.account_limits().await?;
        let schema = self.schema.as_deref().filter(|_| info.mode != SpaceMode::Private);
        let (mut batch, limited) = loop {
            // A change waiting for a key holds back the rest of its own push only.
            let sealed = match self
                .seal_changes(&mut w, &mut sizes, t, &info, &changes, &mut verdicts, &fetched, &starts)
                .await?
            {
                fields::Sealed::Needs(scopes) => return Ok(GroupPass::Needs(scopes)),
                fields::Sealed::Changes(sealed) => Some(sealed),
                fields::Sealed::AsTheyAre => None,
            };
            let stored: &[Envelope] = sealed.as_deref().unwrap_or(&changes);
            let series = series_indexes(stored, &mut verdicts);
            let deleted = deleted_series(&mut w, &series, &verdicts).await?;
            let mut gates = self.gates(&mut w, &mut sizes, &info, &limits, account.as_ref(), stored, &verdicts).await?;
            gates.taken_before.clone_from(&taken_before);
            let accepted: Vec<bool> = verdicts.iter().map(|v| matches!(v, Verdict::Accept(_))).collect();
            let room = Room::new(&info, &limits, account.as_ref(), self.config.limits.max_private_space_bytes);
            let (mut batch, limited) =
                self.batch(room, &mut gates, &changes, stored, &series, deleted, &mut verdicts, &starts)?;
            let refused = accepted.iter().zip(&verdicts).any(|(was, v)| *was && matches!(v, Verdict::Refuse(..)));
            // What is refused here gives its records no subject, so the changes after it are sealed again without it.
            // That refuses no more for these limits, so it ends.
            if sealed.is_some() && refused {
                continue;
            }
            // The changes alone can be more than a commit takes: what a call's handler writes counts, not what the
            // device sent.
            let most = self.store.caps().max_batch_bytes;
            if batch.body_bytes() > most {
                if units.len() > 1 {
                    return Ok(GroupPass::Apart);
                }
                if take_less(&mut verdicts, &format!("the changes take more than {most} bytes in one commit")) {
                    continue;
                }
            }
            if let Some(schema) = schema {
                // Each accepted change with the seq the commit gives it: the next ones after the space's, in order.
                let mut at = info.seq;
                let accepted: Vec<(Seq, &ChangeSet)> = stored
                    .iter()
                    .zip(&verdicts)
                    .filter(|(_, v)| matches!(v, Verdict::Accept(_)))
                    .filter_map(|(e, _)| {
                        at = Seq(at.0 + 1);
                        match e {
                            Envelope::Plain(cs) => Some((at, cs)),
                            Envelope::Sealed(_) => None,
                        }
                    })
                    .collect();
                let streams = self.streams_for(&info);
                let room = (self.store.caps(), batch.body_bytes());
                match materialise::fold(&mut w, &mut sizes, schema, &accepted, &streams, room).await {
                    Ok(f) => (batch.records, batch.buckets, batch.search) = (f.records, f.buckets, f.search),
                    Err(CoreError::Store(StoreError::TooLarge(_))) if units.len() > 1 => return Ok(GroupPass::Apart),
                    // The store wouldn't take this commit: a smaller part of the push goes, and a change that is too
                    // much alone is refused.
                    Err(CoreError::Store(StoreError::TooLarge(why))) if take_less(&mut verdicts, &why) => continue,
                    Err(e) => return Err(e),
                }
            }
            let mut events = PassEvents { room: self.store.caps().max_batch_bytes as u64, ..PassEvents::default() };
            let mut emitted = Ok(());
            for (u, r) in units.iter().zip(&ranges) {
                let (stored, verdicts) = (&stored[r.clone()], &verdicts[r.clone()]);
                emitted = emitted
                    .and_then(|()| self.push_events(u.session, &info, stored, verdicts, &batch.records, &mut events));
            }
            match emitted {
                Ok(()) => batch.outbox = events.out,
                Err(CoreError::Store(StoreError::TooLarge(_))) if units.len() > 1 => return Ok(GroupPass::Apart),
                Err(CoreError::Store(StoreError::TooLarge(why))) if take_less(&mut verdicts, &why) => continue,
                Err(e) => return Err(e),
            }
            break (batch, limited);
        };
        batch.restored = restored;
        // Any change it logs binds it, a refused one too: then a device the space has a device seq for and no
        // binding wrote there before the server kept authors.
        for ((u, r), unbound) in units.iter().zip(&ranges).zip(&unbound) {
            let logs = verdicts[r.clone()].iter().any(|v| matches!(v, Verdict::Accept(_) | Verdict::Refuse(..)));
            let device = u.session.device;
            if *unbound && logs && !batch.authors.iter().any(|a| a.device == device) {
                batch.authors.push(SpaceAuthor { device, account: u.session.account });
            }
        }
        let buckets = rules::touched(&batch.buckets);

        let (head, seqs) = if batch.entries.is_empty() {
            drop(w);
            (info.seq, Vec::new())
        } else {
            let out = w.commit(batch).await?;
            (out.head, out.seqs)
        };

        let rules = self.syncs_by_rules(&info);
        let group = units.len();
        let mut seqs = seqs.into_iter();
        let mut changes = changes.into_iter();
        let mut verdicts = verdicts.into_iter();
        let mut accepted = Vec::new();
        let mut pushed = Vec::with_capacity(units.len());
        for r in &ranges {
            let mut results = Vec::with_capacity(r.len());
            for (e, v) in changes.by_ref().take(r.len()).zip(verdicts.by_ref().take(r.len())) {
                let outcome = match v {
                    Verdict::Known(o) => o,
                    Verdict::Accept(rewritten) => {
                        let seq = seqs.next().flatten().ok_or(CoreError::Encode)?;
                        let o = match rewritten {
                            Some(ops) => PushOutcome::Rewritten(seq, ops),
                            None => PushOutcome::Accepted(seq),
                        };
                        results.push((e.change_id(), o));
                        accepted.push((seq, self.for_devices(e)));
                        continue;
                    }
                    Verdict::Refuse(r) => {
                        seqs.next();
                        rejected(r.kind, r.why)
                    }
                    Verdict::Later(kind, why) => PushOutcome::Rejected { kind, message: why, retryable: true },
                };
                results.push((e.change_id(), outcome));
            }
            let reply = Incoming::PushResult { space, results };
            let (accepted, buckets, limited) = (Vec::new(), Vec::new(), Vec::new());
            pushed.push(Pushed { reply, space, accepted, head, buckets, rules, limited, group });
        }
        // One commit, one publish: its changes in seq order, so a device that reads it sees no gap another push of
        // the group would fill later.
        let lead = pushed.get_mut(lead).ok_or(CoreError::Encode)?;
        (lead.accepted, lead.buckets, lead.limited) = (accepted, buckets, limited);
        Ok(GroupPass::Done(pushed))
    }

    /// Checks that the session's device writes for the session's account in the space being written (design §14.1,
    /// G1). A record's authors come from its stamps' devices, so another account writing under the device's id would
    /// write as it: every change it would accept is refused instead when the device writes for another account here
    /// or in any other space of the tenant (an erased one's included), and so are changes from the server's own
    /// device id, which writes for no account. `author`: the account the space has bound the device to, if any.
    /// Returns whether the commit binds the device to the account: a device that wrote here before the server kept
    /// authors is bound only when its registered certificate says it is the account's; otherwise it stays unbound
    /// and its records name no author.
    async fn authored<W: SpaceWrite>(
        &self,
        w: &mut W,
        session: &Session,
        wrote_here: bool,
        author: Option<AccountId>,
        verdicts: &mut [Verdict],
    ) -> Result<bool, CoreError> {
        let refuse = |verdicts: &mut [Verdict]| {
            for v in verdicts.iter_mut() {
                if matches!(v, Verdict::Accept(_)) {
                    *v = Verdict::refuse(ErrorKind::Forbidden, "this device writes for another account in this space");
                }
            }
        };
        if session.device == server_device(session.tenant) {
            refuse(verdicts);
            return Ok(false);
        }
        match author {
            Some(a) if a == session.account => return Ok(false),
            Some(_) => {
                refuse(verdicts);
                return Ok(false);
            }
            None => {}
        }
        if w.device_account(session.device).await?.is_some_and(|a| a != session.account) {
            refuse(verdicts);
            return Ok(false);
        }
        if !wrote_here {
            return Ok(true);
        }
        let registered = self.store.device(session.tenant, session.account, session.device).await?;
        Ok(registered.is_some_and(|d| d.revoked_ms.is_none()))
    }

    /// The answer to a push into a space that takes no writes: every change it doesn't know is refused for now.
    async fn not_writable(
        &self,
        tenant: TenantId,
        space: SpaceId,
        ids: Vec<ChangeId>,
        why: &StoreError,
    ) -> Result<Pushed, CoreError> {
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        // A change stored before its answer was lost is done, whatever the space's status is now.
        let known: HashMap<ChangeId, KnownOutcome> = self
            .store
            .known_changes(tenant, space, &ids)
            .await?
            .into_iter()
            .map(|k| (k.change_id, k.outcome))
            .collect();
        let refused = PushOutcome::Rejected { kind: why.kind(), message: why.to_string(), retryable: true };
        let results =
            ids.into_iter().map(|id| (id, known.get(&id).map_or_else(|| refused.clone(), known_outcome))).collect();
        Ok(Pushed {
            reply: Incoming::PushResult { space, results },
            space,
            accepted: Vec::new(),
            head: info.seq,
            buckets: Vec::new(),
            rules: self.syncs_by_rules(&info),
            limited: Vec::new(),
            group: 1,
        })
    }

    /// Adds the events of a push's accepted changes to the pass's, each with its batch entry.
    fn push_events(
        &self,
        session: &Session,
        info: &SpaceInfo,
        stored: &[Envelope],
        verdicts: &[Verdict],
        records: &[teisync_storage::RecordUpsert],
        events: &mut PassEvents,
    ) -> Result<(), CoreError> {
        if self.events.is_empty() {
            return Ok(());
        }
        // Each accepted change with its batch entry (refusals take entries too), counting on from the last push's.
        let entry = &mut events.entry;
        let mut emitted = Vec::new();
        for (e, v) in stored.iter().zip(verdicts) {
            match v {
                Verdict::Accept(_) => {
                    emitted.push((*entry, e));
                    *entry += 1;
                }
                Verdict::Refuse(..) => *entry += 1,
                _ => {}
            }
        }
        let actor = Actor::device(session.account, session.device);
        let now = self.clock.now_ms();
        let space_ref = events::SpaceRef::from(info);
        // A change's events carry its records' values: many changes to one record repeat them.
        for change in &emitted {
            let one = std::slice::from_ref(change);
            let of_one =
                self.events.changes(self.schema.as_deref(), session.tenant, &space_ref, actor, one, records, now)?;
            let bytes: usize = of_one.iter().map(|e| e.payload.len()).sum();
            events.bytes = events.bytes.saturating_add(bytes as u64);
            if !events.out.is_empty() && events.bytes > events.room {
                let why = format!("the changes' events take more than {} bytes in one commit", events.room);
                return Err(StoreError::TooLarge(why).into());
            }
            events.out.extend(of_one);
        }
        // Async intents (design §6.4): the backend learns of each accepted call, with its arguments.
        for (entry, e) in emitted {
            if let Envelope::Plain(cs) = e
                && let Some(call) = &cs.mutation
                && self.intents.queued(call).is_some()
            {
                let (tenant, id) = (session.tenant, cs.change_id);
                // Arguments may repeat values events never carry in clear: then they stay out.
                let call = if events::sensitive(self.schema.as_deref(), &cs.ops) { Err(call) } else { Ok(call) };
                events.out.extend(self.events.intent(
                    "intent.queued",
                    tenant,
                    &space_ref,
                    actor,
                    id,
                    call,
                    None,
                    entry,
                    now,
                )?);
            }
        }
        Ok(())
    }

    /// Writes `ops` into a readable or server space as the tenant's server device (the app's backend, a
    /// handler's follow-up). Publish the result like a device's push. More than [`Limits::max_change_ops`] ops are
    /// refused ([`ErrorKind::TooLarge`]).
    pub async fn write_as_server(&self, tenant: TenantId, space: SpaceId, ops: Vec<Op>) -> Result<Pushed, CoreError> {
        self.write_as_server_at(tenant, space, ops, None).await
    }

    /// [`Server::write_as_server`], stamped at `at_ms` (Unix milliseconds) instead of now when given: a write
    /// applied again after a restore (the deletion ledger, design §6.5) keeps its place among the writes devices push
    /// again, so a later one of theirs still wins.
    pub async fn write_as_server_at(
        &self,
        tenant: TenantId,
        space: SpaceId,
        mut ops: Vec<Op>,
        at_ms: Option<u64>,
    ) -> Result<Pushed, CoreError> {
        self.check_ops(&ops).map_err(|(k, why)| CoreError::Refused(k, why))?;
        let mut fetched = self.find_keys(tenant, space, &[&ops]).await?;
        for _ in 0..KEY_ROUNDS {
            let again = self.field_keys.is_some().then(|| ops.clone());
            match self.write_once(tenant, space, (ops, at_ms), &fetched, None).await? {
                Pass::Done(pushed) => return Ok(*pushed),
                Pass::Needs(scopes) => self.fetch_keys(tenant, scopes, &mut fetched).await?,
            }
            ops = again.ok_or(CoreError::Encode)?;
        }
        Err(CoreError::Refused(ErrorKind::Retry, "the keys for encrypted fields changed meanwhile; try again".into()))
    }

    /// Finishes the async intent `intent` (design §6.4: the call's change id, as its `intent.queued` event names
    /// it) in `space`: writes `ops` as the server device, with an `intent.done` event, or `intent.failed` with
    /// `failure` (the reason the app may show). Publish the result like a device's push.
    ///
    /// Finishing is idempotent: the finish is logged under a change id derived from the intent's, so finishing again
    /// writes nothing and answers the first finish's seq ([`IntentFinished::again`]). Refused `not_found` when the
    /// space logs no call to a queued mutation under that id (or its log was compacted past it): keep a mutation
    /// queued while its calls wait, and turn it off with a kill switch instead of removing it.
    pub async fn finish_intent(
        &self,
        tenant: TenantId,
        space: SpaceId,
        intent: ChangeId,
        mut ops: Vec<Op>,
        failure: Option<String>,
    ) -> Result<IntentFinished, CoreError> {
        let not_found =
            || CoreError::Refused(ErrorKind::NotFound, "no queued intent with this id in this space".into());
        let known = self.store.known_changes(tenant, space, &[intent]).await?;
        let Some(KnownOutcome::Accepted(at)) = known.into_iter().next().map(|k| k.outcome) else {
            return Err(not_found());
        };
        let limit = Limit { rows: 1, bytes: u32::MAX };
        let page = match self.store.changes_after(tenant, space, Seq(at.0.saturating_sub(1)), limit).await {
            Err(teisync_storage::StoreError::Pruned { .. }) => return Err(not_found()),
            page => page?,
        };
        let call = page
            .changes
            .into_iter()
            .find(|c| c.seq == at && c.change_id == intent)
            .and_then(|c| match decode_body(SpaceMode::Readable, &c.body) {
                Some(Envelope::Plain(cs)) => cs.mutation,
                _ => None,
            })
            .filter(|call| self.intents.queued(call).is_some())
            .ok_or_else(not_found)?;
        let ending = Ending { change: finish_id(intent), intent, call: &call, failure: failure.as_deref() };
        self.check_ops(&ops).map_err(|(k, why)| CoreError::Refused(k, why))?;
        let mut fetched = self.find_keys(tenant, space, &[&ops]).await?;
        for _ in 0..KEY_ROUNDS {
            let again = self.field_keys.is_some().then(|| ops.clone());
            match self.write_once(tenant, space, (ops, None), &fetched, Some(&ending)).await? {
                Pass::Done(pushed) => {
                    let Incoming::PushResult { results, .. } = &pushed.reply else { return Err(CoreError::Encode) };
                    return match results.first().map(|r| &r.1) {
                        Some(PushOutcome::Accepted(seq)) => Ok(IntentFinished { seq: *seq, again: false, pushed }),
                        Some(PushOutcome::Duplicate(seq)) => Ok(IntentFinished { seq: *seq, again: true, pushed }),
                        _ => Err(CoreError::Encode),
                    };
                }
                Pass::Needs(scopes) => self.fetch_keys(tenant, scopes, &mut fetched).await?,
            }
            ops = again.ok_or(CoreError::Encode)?;
        }
        Err(CoreError::Refused(ErrorKind::Retry, "the keys for encrypted fields changed meanwhile; try again".into()))
    }

    /// One pass over a server write, its space locked. `ending`: the async intent the write finishes.
    #[allow(clippy::too_many_lines)] // one transaction, in order
    async fn write_once(
        &self,
        tenant: TenantId,
        space: SpaceId,
        (ops, at_ms): (Vec<Op>, Option<u64>),
        fetched: &fields::Fetched,
        ending: Option<&Ending<'_>>,
    ) -> Result<Pass, CoreError> {
        let device = server_device(tenant);
        let mut w = self.store.begin_write(tenant, space).await?;
        let info = w.space().clone();
        if info.mode == SpaceMode::Private {
            return Err(CoreError::Refused(ErrorKind::Invalid, "the server can't write into a private space".into()));
        }
        if let Some(end) = ending
            && let Some(k) = w.known_changes(&[end.change]).await?.into_iter().next()
        {
            // Finished before: the first finish stands.
            let KnownOutcome::Accepted(seq) = k.outcome else { return Err(CoreError::Encode) };
            let reply = Incoming::PushResult { space, results: vec![(end.change, PushOutcome::Duplicate(seq))] };
            let (accepted, buckets, limited) = (Vec::new(), Vec::new(), Vec::new());
            let rules = self.syncs_by_rules(&info);
            let pushed = Pushed { reply, space, accepted, head: info.seq, buckets, rules, limited, group: 1 };
            return Ok(Pass::Done(Box::new(pushed)));
        }
        let mut held = Stored::new(self.store.caps());
        let last = w.device_seqs(&[device]).await?.into_iter().next().map_or(DeviceSeq::default(), |(_, s)| s);
        let next = last.next();
        let now = at_ms.unwrap_or_else(|| self.clock.now_ms());
        if self.schema.is_some() {
            let keys: HashSet<RecordKey> = ops.iter().filter_map(materialise::record_op).collect();
            let (most, why) = self.change_room();
            if !held.within(&mut w, &keys.into_iter().collect::<Vec<_>>(), most).await? {
                return Err(CoreError::Refused(ErrorKind::TooLarge, why));
            }
        }
        // The backend can't read a resettable field's generation: the server fills it in.
        let ops = match &self.schema {
            Some(schema) => generations::fill(&mut w, &mut held, schema, ops).await?,
            None => ops,
        };
        let cs = ChangeSet {
            change_id: ending.map_or_else(ChangeId::new_random, |end| end.change),
            space_id: space,
            device_id: device,
            device_seq: next,
            base_seq: info.seq,
            // The device sequence orders writes within one millisecond.
            hlc: Hlc::new(now, (next.0 & 0xffff) as u16),
            schema: self.schema.as_ref().map_or(0, |s| s.version),
            mutation: None,
            ops,
        };
        let index = cs.series_index();
        if let Some((key, _)) = index.chunk
            && !w.series_deleted(&[key]).await?.is_empty()
        {
            return Err(CoreError::Refused(ErrorKind::NotFound, SERIES_DELETED.into()));
        }
        if let Some(schema) = &self.schema {
            materialise::validate(schema, &cs).map_err(|(k, why)| CoreError::Refused(k, why))?;
        }
        let e = Envelope::Plain(cs);
        // What goes into the database; `e`, in clear, is what devices are told.
        let mut verdict = [Verdict::Accept(None)];
        let one = std::slice::from_ref(&e);
        let sealed = self.seal_changes(&mut w, &mut held, tenant, &info, one, &mut verdict, fetched, &[]).await?;
        match verdict {
            [Verdict::Refuse(Refused { kind, why, .. }) | Verdict::Later(kind, why)] => {
                return Err(CoreError::Refused(kind, why));
            }
            [Verdict::Known(_) | Verdict::Accept(_)] => {}
        }
        let sealed = match sealed {
            fields::Sealed::Needs(scopes) => return Ok(Pass::Needs(scopes)),
            fields::Sealed::Changes(mut sealed) => sealed.pop(),
            fields::Sealed::AsTheyAre => None,
        };
        let stored = sealed.as_ref().unwrap_or(&e);
        let mut batch = CommitBatch { series_deleted: index.deleted, ..CommitBatch::default() };
        if let (Some(schema), Envelope::Plain(cs)) = (&self.schema, stored) {
            if let Some(gate) = TrashGate::load(&mut w, schema, [cs]).await? {
                gate.check(cs).map_err(|why| CoreError::Refused(ErrorKind::NotFound, why))?;
            }
            if let Some(refs) = StrictRefs::load(&mut w, &mut held, schema, [cs]).await? {
                refs.check(cs, false).map_err(|why| CoreError::Refused(ErrorKind::Invalid, why))?;
            }
            if let Some(g) = Generations::load(&mut w, &mut held, schema, [cs]).await? {
                g.check(schema, cs).map_err(|why| CoreError::Refused(ErrorKind::Invalid, why))?;
            }
            let streams = self.streams_for(&info);
            let one = [(Seq(info.seq.0 + 1), cs)];
            let room = (self.store.caps(), 0);
            let folded = materialise::fold(&mut w, &mut held, schema, &one, &streams, room).await?;
            (batch.records, batch.buckets, batch.search) = (folded.records, folded.buckets, folded.search);
        }
        let buckets = rules::touched(&batch.buckets);
        batch.entries.push(BatchEntry::Accept(NewChange {
            change_id: e.change_id(),
            device_id: device,
            device_seq: next,
            hlc: e.hlc(),
            body: encode_body(stored)?,
            series: index.chunk,
            kv: kv_latest(self.schema.as_deref(), &e),
            months: Vec::new(),
        }));
        batch.outbox = self.events.changes(
            self.schema.as_deref(),
            tenant,
            &events::SpaceRef::from(&info),
            Actor::server(device),
            &[(0, stored)],
            &batch.records,
            self.clock.now_ms(),
        )?;
        if let Some(end) = ending {
            let kind = if end.failure.is_some() { "intent.failed" } else { "intent.done" };
            let (space_ref, now) = (events::SpaceRef::from(&info), self.clock.now_ms());
            let (actor, call) = (Actor::server(device), end.call);
            let ev = self.events.intent(kind, tenant, &space_ref, actor, end.intent, Ok(call), end.failure, 0, now)?;
            batch.outbox.extend(ev);
        }
        let out = w.commit(batch).await?;
        let seq = out.seqs.first().copied().flatten().ok_or(CoreError::Encode)?;
        let reply = Incoming::PushResult { space, results: vec![(e.change_id(), PushOutcome::Accepted(seq))] };
        let rules = self.syncs_by_rules(&info);
        let accepted = vec![(seq, self.for_devices(e))];
        let limited = Vec::new();
        Ok(Pass::Done(Box::new(Pushed { reply, space, accepted, head: out.head, buckets, rules, limited, group: 1 })))
    }

    /// Registers the device certificate `cert` (postcard bytes) for `account`. `token_device` is the device the
    /// sign-in token names, if any. The device's next handshake uses the key.
    pub async fn register_device(
        &self,
        tenant: TenantId,
        account: AccountId,
        token_device: Option<DeviceId>,
        cert: &[u8],
    ) -> Result<(), CoreError> {
        use teisync_storage::DeviceRegistration as R;
        let (identity, device, key) =
            devices::check_cert(cert, token_device).map_err(|(k, why)| CoreError::Refused(k, why))?;
        let now_ms = self.clock.now_ms();
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let refused = |why: &str| Err(CoreError::Refused(ErrorKind::Forbidden, why.into()));
        let events = self.events.device(tenant, account, device, Actor::device(account, device), false, now_ms)?;
        match self.store.device_register(tenant, account, identity.0, device, key.0, cert.to_vec(), now, events).await?
        {
            R::Registered => Ok(()),
            R::OtherIdentity => refused("the certificate isn't signed by this account's identity"),
            R::KeyChanged => refused("this device is registered with another key"),
            R::Revoked => refused("this device was removed"),
        }
    }

    /// Removes a device: its key stops verifying at its next handshake, and every server-issued session bound to it
    /// ends (its refresh tokens stop working). Returns whether there was anything to remove: an active registered
    /// device, or a session. Close its open connections afterwards (the gateway's `publish_device_removed`).
    pub async fn revoke_device(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
    ) -> Result<bool, CoreError> {
        self.revoke_device_as(tenant, account, device, Actor::device(account, device)).await
    }

    /// [`Server::revoke_device`], with the `device.revoked` event naming `actor` (the app's backend, say).
    pub async fn revoke_device_as(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        actor: Actor,
    ) -> Result<bool, CoreError> {
        let now_ms = self.clock.now_ms();
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let events = self.events.device(tenant, account, device, actor, true, now_ms)?;
        let active = self.store.device_revoke(tenant, account, device, now, events).await?;
        // After the registry says removed: a refresh racing this one sees the removal and ends what it stored.
        let ended = self.store.session_end_device(tenant, account, device).await?;
        // A session of the account bound to no device may be this device's: it ends too, and the account's other
        // devices sign in again (#188). Only for a removed device (also when a retry finds it removed already): an
        // unknown id ends nothing.
        let removed = active
            || ended > 0
            || self.store.device(tenant, account, device).await?.is_some_and(|d| d.revoked_ms.is_some());
        if removed {
            self.store.session_end_account(tenant, account, true).await?;
        }
        Ok(active || ended > 0)
    }

    /// Queues a notification to members of a space (design §14.2 B6) for the notify worker. `from` is the member
    /// sending it, who must be active in an active space; `None` is the app's backend, which may notify any space.
    /// Recipients must be active members ([`Recipients::Members`]: all but the sender). Returns the notification's
    /// id and how many accounts it goes to (none queues nothing).
    pub async fn notify(
        &self,
        tenant: TenantId,
        from: Option<AccountId>,
        req: NotifyRequest,
    ) -> Result<(String, usize), CoreError> {
        let notice = self.notice(tenant, from, req, false).await?;
        let n = notice.accounts.len();
        if n > 0 {
            let now = i64::try_from(notice.created_ms).unwrap_or(i64::MAX);
            self.store.notify_enqueue(tenant, notice.to_bytes(), now).await?;
        }
        Ok((notice.id, n))
    }

    /// Checks a notification request as [`Server::notify`] does and builds the notice it queues; one with no
    /// recipients queues nothing. Scheduled notifications go through it when armed and again when they fire.
    /// `firing` is a scheduled one firing, armed when all of this held: the sender must still be an active member,
    /// but the space's status doesn't stop it, and named recipients who have left are passed over, so an alert
    /// still reaches whoever is left.
    pub(crate) async fn notice(
        &self,
        tenant: TenantId,
        from: Option<AccountId>,
        req: NotifyRequest,
        firing: bool,
    ) -> Result<Notice, CoreError> {
        let refuse = |kind, why: &str| CoreError::Refused(kind, why.to_owned());
        if !self.config.notify {
            return Err(refuse(ErrorKind::Unsupported, "this server sends no notifications"));
        }
        notify::check(&req)?;
        let info =
            self.store.space(tenant, req.space).await?.ok_or_else(|| refuse(ErrorKind::NotFound, "no such space"))?;
        if from.is_some() && !firing && info.status != teisync_foundation::SpaceStatus::Active {
            return Err(refuse(ErrorKind::Forbidden, "the space takes no notifications now"));
        }
        let active: HashSet<AccountId> = self
            .store
            .members(tenant, req.space)
            .await?
            .into_iter()
            .filter(|m| m.state == teisync_storage::MemberState::Active)
            .map(|m| m.account)
            .collect();
        if from.is_some_and(|a| !active.contains(&a)) {
            return Err(refuse(ErrorKind::Forbidden, "not a member of this space"));
        }
        let mut accounts: Vec<AccountId> = match req.to {
            Recipients::Members => active.iter().copied().filter(|a| Some(*a) != from).collect(),
            Recipients::Accounts(list) if firing => list.into_iter().filter(|a| active.contains(a)).collect(),
            Recipients::Accounts(list) => {
                if let Some(a) = list.iter().find(|a| !active.contains(a)) {
                    return Err(refuse(ErrorKind::Forbidden, &format!("{a} is not a member of this space")));
                }
                list
            }
        };
        accounts.sort_unstable();
        accounts.dedup();
        if accounts.len() > notify::MAX_RECIPIENTS {
            return Err(refuse(ErrorKind::Invalid, "a notification reaches at most 1000 members"));
        }
        let id = uuid::Uuid::now_v7().hyphenated().to_string();
        let now_ms = self.clock.now_ms();
        Ok(Notice {
            id,
            space: req.space,
            from,
            accounts,
            class: req.class,
            collapse_key: req.collapse_key,
            sealed: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &req.sealed),
            disclosed: req.disclosed,
            created_ms: now_ms,
            done: Vec::new(),
            scheduled: firing,
            reach: Vec::new(),
            held: 0,
        })
    }

    /// The schema, when the server has one.
    pub fn schema(&self) -> Option<&Arc<Schema>> {
        self.schema.as_ref()
    }

    /// Refuses a change of more ops than [`Limits::max_change_ops`], before anything it touches is read.
    fn check_ops(&self, ops: &[Op]) -> Result<(), (ErrorKind, String)> {
        let max = self.config.limits.max_change_ops;
        if ops.len() <= max {
            return Ok(());
        }
        let why = format!("a change of {} ops; the limit is {max} (write fewer records at a time)", ops.len());
        Err((ErrorKind::TooLarge, why))
    }

    /// The most stored bytes one change's records may take, and why a change to more is refused.
    fn change_room(&self) -> (u64, String) {
        let max = self.config.max_change_stored_bytes.max(self.config.max_push_stored_bytes);
        let why = format!("a change of records that take more than {max} bytes stored (write fewer records at a time)");
        (max, why)
    }

    /// Has the changes wait whose records, with those of the changes before them, take more stored bytes than
    /// [`Config::max_push_stored_bytes`]. The first accepted change goes alone up to
    /// [`Config::max_change_stored_bytes`], and is refused past it; a later one gets there first in its push. Nothing
    /// but sizes is read, and those not far past the limit. Whether pushes that share a commit must go one by one;
    /// `pushes`: each push's range of `changes`.
    async fn hold_back<W: SpaceWrite + Send>(
        &self,
        w: &mut W,
        stored: &mut Stored,
        info: &SpaceInfo,
        changes: &[Envelope],
        verdicts: &mut [Verdict],
        pushes: &[std::ops::Range<usize>],
    ) -> Result<bool, CoreError> {
        if self.schema.is_none() || info.mode == SpaceMode::Private {
            return Ok(false);
        }
        let max = self.config.max_push_stored_bytes;
        let mut written = written_first(changes, verdicts);
        // The first change goes whatever it takes, unless that is too much for any.
        let mut always = 1;
        let (most, why) = self.change_room();
        if let Some((i, keys)) = written.first()
            && !stored.within(w, keys, most).await?
        {
            if pushes.len() > 1 {
                return Ok(true);
            }
            refuse_first(&mut verdicts[*i..], why);
            written = written_first(changes, verdicts);
            always = 0;
        }
        let all: Vec<RecordKey> = written.iter().flat_map(|(_, keys)| keys).copied().collect();
        if written.len() <= always || stored.within(w, &all, max).await? {
            return Ok(false);
        }
        let mut total = 0_u64;
        let mut over = false;
        for (n, (i, keys)) in written.iter().enumerate() {
            total = keys.iter().map(|k| stored.size(k)).fold(total, u64::saturating_add);
            if n >= always && total > max {
                over = true;
                if let Some(push) = pushes.iter().find(|r| r.contains(i)) {
                    let why = format!("one push takes changes to {max} stored bytes of records; send the rest again");
                    wait(&mut verdicts[*i..push.end], &why);
                }
            }
        }
        Ok(over)
    }

    /// The records the push's plain changes create that the space holds already (deleted or not), when a
    /// collection's access table needs to know (design §14.1 Rules): creating one writes over it, an update.
    async fn existing_created<W: SpaceWrite + Send>(
        &self,
        w: &mut W,
        stored: &mut Stored,
        info: &SpaceInfo,
        changes: &[Envelope],
    ) -> Result<HashSet<RecordKey>, CoreError> {
        let Some(schema) = self.schema.as_deref().filter(|_| info.mode == SpaceMode::Readable) else {
            return Ok(HashSet::new());
        };
        if !schema.kind_rules(Some(&info.kind)).per_op() {
            return Ok(HashSet::new());
        }
        let created: Vec<Vec<RecordKey>> = changes
            .iter()
            .filter_map(|e| match e {
                Envelope::Plain(cs) if self.check_ops(&cs.ops).is_ok() => Some(&cs.ops),
                _ => None,
            })
            .map(|ops| {
                let made = ops.iter().filter_map(|op| match op {
                    Op::Create { coll, rec, .. } => Some(RecordKey { coll: *coll, rec: *rec }),
                    _ => None,
                });
                made.collect::<BTreeSet<_>>().into_iter().collect()
            })
            .collect();
        let all: Vec<RecordKey> = created.iter().flatten().copied().collect::<BTreeSet<_>>().into_iter().collect();
        // A change that writes more than one may isn't looked at past that: it is refused whatever it creates.
        let (most, _) = self.change_room();
        stored.ask(w, &all, most).await?;
        if !stored.knows(&all) {
            for keys in &created {
                stored.ask(w, keys, most).await?;
            }
        }
        Ok(all.into_iter().filter(|k| stored.holds(k)).collect())
    }

    /// Decides each change in order; after the first change that must wait, the rest wait too. `existing`: the
    /// records already there that changes create; an accepted change's creates join them. `last`: each device's
    /// last stored device seq, and whether the session's device may skip past a gap once (after a restore).
    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        session: &Session,
        info: &SpaceInfo,
        member: Option<&teisync_storage::Member>,
        space: SpaceId,
        changes: &[Envelope],
        known: &HashMap<ChangeId, KnownOutcome>,
        (last, mut skips): (&mut HashMap<DeviceId, DeviceSeq>, bool),
        existing: &mut HashSet<RecordKey>,
        policies: &Policies,
    ) -> Vec<Verdict> {
        let now = self.clock.now_ms();
        let mut verdicts = Vec::with_capacity(changes.len());
        let mut stopped = None;
        for e in changes {
            let (device, device_seq) = (e.device(), e.device_seq());
            let v = if let Some((kind, why)) = &stopped {
                Verdict::Later(*kind, format!("waiting for an earlier change: {why}"))
            } else if let Some(k) = known.get(&e.change_id()) {
                Verdict::Known(known_outcome(k))
            } else {
                let prev = last.get(&device).copied().unwrap_or_default();
                // Only the first change past the stored seq may skip.
                let skip = skips && device == session.device && device_seq > prev;
                skips &= !skip;
                if device_seq <= prev {
                    // Answered long ago and its dedupe row was pruned: the device already has the outcome's effect.
                    Verdict::Known(PushOutcome::Duplicate(info.floor))
                } else if device_seq != prev.next() && !skip {
                    Verdict::Later(ErrorKind::Conflict, format!("device sequence gap: expected {}", prev.next().0))
                } else if !within_drift(e.hlc(), now) {
                    Verdict::Later(ErrorKind::ClockAhead, "the device clock is ahead of the server's".into())
                } else if matches!(e, Envelope::Sealed(_)) && policies.min_rules > session.schema {
                    // The space's rules need a newer app (design §7.3). This space waits; the device's others sync on.
                    Verdict::Later(
                        ErrorKind::UpgradeRequired,
                        format!(
                            "the space's rules need schema version {} or later; this app writes {}",
                            policies.min_rules, session.schema
                        ),
                    )
                } else if matches!(e, Envelope::Sealed(_))
                    && info.mode == SpaceMode::Private
                    && crate::access::active(member)
                    && self.awaits_registration(session)
                {
                    // A device connects and registers side by side: its key comes, and nothing can be checked before.
                    // This space waits; the device's others sync on.
                    Verdict::Later(
                        ErrorKind::Retry,
                        "this device isn't registered yet: its signing key is missing".into(),
                    )
                } else if let Envelope::Sealed(s) = e
                    && crate::access::active(member)
                    && let Some(why) = policies.stale(s.header.epoch)
                {
                    // Sealed under a key a removed member holds (an offline device that hadn't heard of the
                    // removal, #188): refused for now, so the device seals it again under the new epoch's key.
                    Verdict::Later(ErrorKind::Conflict, why)
                } else if let Envelope::Plain(cs) = e
                    && let Some(call) = &cs.mutation
                    && let Some((kind, why, for_now)) = self.switches.refusal(session.tenant, call)
                {
                    // Turned off by the operator (design §6.4): for now the call waits on the device, holding the
                    // space's later changes; for good it goes to "Couldn't sync" with the operator's message.
                    if for_now { Verdict::Later(kind, why) } else { Verdict::refuse(kind, why) }
                } else {
                    match self.check(session, info, member, space, e, existing, policies) {
                        Ok(ops) => match e {
                            // An op newer than this server (design §14.1 G2/G3): it can neither check nor fold it
                            // into the records its snapshots serve, so the change waits for an upgraded server.
                            Envelope::Plain(cs) if ops.as_deref().unwrap_or(&cs.ops).iter().any(Op::is_unknown) => {
                                Verdict::Later(ErrorKind::Unsupported, UNKNOWN_OP.into())
                            }
                            Envelope::Plain(cs) => {
                                let made = ops.as_deref().unwrap_or(&cs.ops).iter().filter_map(|op| match op {
                                    Op::Create { coll, rec, .. } => Some(RecordKey { coll: *coll, rec: *rec }),
                                    _ => None,
                                });
                                existing.extend(made);
                                Verdict::Accept(ops)
                            }
                            Envelope::Sealed(_) => Verdict::Accept(ops),
                        },
                        Err(refused) => Verdict::Refuse(refused),
                    }
                }
            };
            match &v {
                Verdict::Accept(_) | Verdict::Refuse(..) => {
                    last.insert(device, device_seq);
                }
                Verdict::Later(kind, why) if stopped.is_none() => stopped = Some((*kind, why.clone())),
                _ => {}
            }
            verdicts.push(v);
        }

        verdicts
    }

    /// What the accepted changes of a readable or server space need to be judged against its record limits, its
    /// account's, and Trash expiry.
    #[allow(clippy::too_many_arguments)]
    async fn gates<W: SpaceWrite + Send>(
        &self,
        w: &mut W,
        stored: &mut Stored,
        info: &SpaceInfo,
        limits: &SpaceLimits,
        account: Option<&AccountHold>,
        changes: &[Envelope],
        verdicts: &[Verdict],
    ) -> Result<Gates<'_>, CoreError> {
        let Some(schema) = self.schema.as_deref().filter(|_| info.mode != SpaceMode::Private) else {
            return Ok(Gates::default());
        };
        let accepted = || {
            changes.iter().zip(verdicts).filter_map(|(e, v)| match (e, v) {
                (Envelope::Plain(cs), Verdict::Accept(_)) => Some(cs),
                _ => None,
            })
        };
        let records = RecordLimits::load(w, stored, schema, limits, account, accepted()).await?;
        let trash = TrashGate::load(w, schema, accepted()).await?;
        let refs = StrictRefs::load(w, stored, schema, accepted()).await?;
        let generations = Generations::load(w, stored, schema, accepted()).await?;
        Ok(Gates { records, trash, refs, generations, taken_before: HashSet::new() })
    }

    /// The commit for the verdicts: accepted changes, as `stored`, and remembered refusals. An accepted change over the size limit
    /// becomes a refusal (`too_large`), and so does a chunk of a series in `deleted` or deleted by an earlier
    /// change of the batch (`not_found`, design §9b). In a space with a size quota (`[limits]` for private spaces,
    /// the space's own `limits.bytes`, or its account's), the first change that doesn't fit and everything after it
    /// in its push wait (`quota`, retried; `pushes`: where each push after the first starts): nothing is lost, and the device's order holds. A change that deletes series always
    /// fits, since it frees space. A change that would take a collection past the space's or the account's record
    /// limit is refused for good (`quota`, `limit_reached`), and so is one that writes a record expired from Trash
    /// (`not_found`, design §6.5).
    #[allow(clippy::too_many_arguments)]
    fn batch(
        &self,
        mut room: Room,
        gates: &mut Gates<'_>,
        changes: &[Envelope],
        stored: &[Envelope],
        series: &[SeriesIndex],
        mut deleted: HashSet<SeriesKey>,
        verdicts: &mut [Verdict],
        pushes: &[usize],
    ) -> Result<(CommitBatch, Vec<PlanLimit>), CoreError> {
        let mut batch = CommitBatch::default();
        let mut limited = Vec::new();
        let mut full: Option<String> = None;
        for (i, (((sent, e), v), index)) in changes.iter().zip(stored).zip(verdicts.iter_mut()).zip(series).enumerate()
        {
            // A change that didn't fit holds back the rest of its own push; the next push's may fit.
            if pushes.contains(&i) {
                full = None;
            }
            if let Some(why) = &full {
                if matches!(v, Verdict::Accept(_) | Verdict::Refuse(..)) {
                    *v = Verdict::Later(ErrorKind::Quota, why.clone());
                }
                continue;
            }
            if matches!(v, Verdict::Accept(_))
                && let Some((key, _)) = index.chunk
                && deleted.contains(&key)
            {
                *v = Verdict::refuse(ErrorKind::NotFound, SERIES_DELETED);
            }
            if matches!(v, Verdict::Accept(_)) {
                let (mut admitted, mut reset) = (None, None);
                let body = encode_body(e)?;
                let size = body.len() as u64;
                // Read from what the device sent, in clear in readable and server spaces.
                let kv = kv_latest(self.schema.as_deref(), sent);
                // The limit is on what the device sent: it can't know what sealing adds.
                let sent = if std::ptr::eq(sent, e) { body.len() } else { encode_body(sent)?.len() };
                let max = self.config.limits.max_change_bytes;
                // The store's own cap is the ceiling: past it the whole commit would fail.
                if sent > max || body.len() > self.store.caps().max_value_bytes {
                    // Refused for good, like any other rule: the device keeps its other changes going.
                    let max = max.min(self.store.caps().max_value_bytes);
                    let why = format!("a {sent}-byte change; the limit is {max} (put large values in files)");
                    *v = Verdict::refuse(ErrorKind::TooLarge, why);
                } else if let Some((limit, why)) = room.full(size).filter(|_| index.deleted.is_empty()) {
                    *v = Verdict::Later(ErrorKind::Quota, why.clone());
                    limited.push(limit);
                    full = Some(why);
                    continue;
                } else if let (Some(gate), Envelope::Plain(cs)) = (&gates.trash, e)
                    && let Err(why) = gate.check(cs)
                {
                    *v = Verdict::refuse(ErrorKind::NotFound, why);
                } else if let (Some(refs), Envelope::Plain(cs)) = (&gates.refs, e)
                    && let Err(why) =
                        refs.check(cs, gates.taken_before.contains(&cs.change_id)).map(|a| admitted = Some(a))
                {
                    *v = Verdict::refuse(ErrorKind::Invalid, why);
                } else if let (Some(g), Some(schema), Envelope::Plain(cs)) =
                    (&gates.generations, self.schema.as_deref(), e)
                    && let Err(why) = g.check(schema, cs).map(|a| reset = Some(a))
                {
                    *v = Verdict::refuse(ErrorKind::Invalid, why);
                } else if let (Some(limits), Envelope::Plain(cs)) = (gates.records.as_mut(), e)
                    && let Err((limit, why)) = limits.admit(cs)
                {
                    limited.push(limit);
                    *v = Verdict::refuse(ErrorKind::Quota, why);
                } else {
                    // Strict refs' targets as this change leaves them, for the changes after it.
                    if let (Some(refs), Some(a)) = (gates.refs.as_mut(), admitted) {
                        refs.admit(a);
                    }
                    if let (Some(g), Some(a)) = (gates.generations.as_mut(), reset) {
                        g.admit(a);
                    }
                    room.take(size);
                    batch.entries.push(BatchEntry::Accept(NewChange {
                        change_id: e.change_id(),
                        device_id: e.device(),
                        device_seq: e.device_seq(),
                        hlc: e.hlc(),
                        body,
                        series: index.chunk,
                        kv,
                        // Load by recency in a private space (§6.3): read above, so it reads.
                        months: e.months_index().ok().flatten().map_or_else(Vec::new, |m| m.into_iter().collect()),
                    }));
                    for key in &index.deleted {
                        if deleted.insert(*key) {
                            batch.series_deleted.push(*key);
                        }
                    }
                    continue;
                }
            }
            if let Verdict::Refuse(r) = v {
                batch.entries.push(BatchEntry::Reject(Rejection {
                    change_id: e.change_id(),
                    device_id: e.device(),
                    device_seq: e.device_seq(),
                    code: r.kind.code().to_owned(),
                    message: r.remembered(self.schema.as_deref()),
                }));
            }
        }
        Ok((batch, limited))
    }

    /// The rules for one new change. `policies`: a private space's rules policies, by key epoch.
    #[allow(clippy::too_many_arguments)]
    fn check(
        &self,
        session: &Session,
        info: &SpaceInfo,
        member: Option<&teisync_storage::Member>,
        space: SpaceId,
        e: &Envelope,
        existing: &HashSet<RecordKey>,
        policies: &Policies,
    ) -> Result<Option<Vec<Op>>, Refused> {
        let own = if self.app_access { Refused::by_app } else { Refused::from };
        if e.space() != space {
            return Err(Refused::new(ErrorKind::Invalid, "the change is for another space"));
        }
        if e.device() != session.device {
            return Err(Refused::new(ErrorKind::Forbidden, "the change is from another device"));
        }
        if let Envelope::Plain(cs) = e {
            self.check_ops(&cs.ops)?;
        }
        // Calls with a handler check access themselves (`Access::can_call`); everything else needs an active member.
        if let Envelope::Plain(cs) = e
            && let Some(call) = &cs.mutation
            && info.mode != SpaceMode::Private
        {
            let ctx = IntentCtx {
                tenant: session.tenant,
                account: session.account,
                device: session.device,
                space,
                info,
                change: cs.change_id,
            };
            match self.intents.run(&ctx, call) {
                Some(result) => {
                    self.access.can_call(info, member, call).map_err(own)?;
                    let ops = result.map_err(Refused::by_app)?;
                    self.check_ops(&ops)?;
                    let rewritten = ChangeSet { ops, ..cs.clone() };
                    if let Some(schema) = &self.schema {
                        materialise::validate(schema, &rewritten)?;
                    }
                    return Ok(Some(rewritten.ops));
                }
                None if info.mode == SpaceMode::Server => {
                    let Some(q) = self.intents.queued(call) else {
                        let why = format!("no handler for {}@{}", call.name, call.version);
                        return Err(Refused::new(ErrorKind::Invalid, why));
                    };
                    self.access.can_call(info, member, call).map_err(own)?;
                    return Ok(self.queued_creates(q, cs, existing).map(|()| None)?);
                }
                None => {}
            }
        }
        if !member.is_some_and(|m| m.state == MemberState::Active) {
            return Err(Refused::new(ErrorKind::Forbidden, "not a member of this space"));
        }
        // The author's role must write the space kind (`write_roles`, design §7.3); in a private space members'
        // devices refuse the change otherwise, so take only what they will open. The default access policy leaves
        // the role to this check.
        if info.mode != SpaceMode::Server
            && let Some(m) = member
            && !self.schema.as_deref().map_or(DEFAULT_WRITE_ROLES, |s| s.write_roles(&info.kind)).contains(&m.role)
        {
            return Err(Refused::new(ErrorKind::Forbidden, "this role can't write here"));
        }
        self.access.can_write(info, member, e).map_err(own)?;
        // Who may create, update and delete in each collection and field group (design §14.1 Rules); devices check
        // the same before they push.
        if let (Envelope::Plain(cs), Some(schema), Some(m)) = (e, self.schema.as_deref(), member)
            && info.mode == SpaceMode::Readable
        {
            schema
                .kind_rules(Some(&info.kind))
                .permits_all(m.role, &cs.ops, &|coll, rec| existing.contains(&RecordKey { coll, rec }))
                .map_err(|why| Refused::new(ErrorKind::Forbidden, why))?;
        }
        match (info.mode, e) {
            (SpaceMode::Private, Envelope::Sealed(s)) => {
                // The admin-signed policy of the change's epoch (design §7.3): the roles that may write the
                // collection its header names, blinded under that epoch. Without one, `write_roles` alone decide.
                if let (Some(p), Some(m)) = (policies.by_epoch.get(&s.header.epoch), member)
                    && p.roles_for(&s.header.collection).is_some_and(|roles| !roles.contains(&m.role))
                {
                    return Err(Refused::new(
                        ErrorKind::Forbidden,
                        "the space's rules policy keeps this role out of that collection",
                    ));
                }
                Ok(self.check_sealed(session, s).map(|()| None)?)
            }
            (SpaceMode::Private, Envelope::Plain(_)) => {
                Err(Refused::new(ErrorKind::Invalid, "a private space takes sealed changes only"))
            }
            (_, Envelope::Sealed(_)) => {
                Err(Refused::new(ErrorKind::Invalid, "only private spaces take sealed changes"))
            }
            (_, Envelope::Plain(cs)) => {
                if let Some(schema) = &self.schema {
                    materialise::validate(schema, cs)?;
                }
                Ok(None)
            }
        }
    }

    /// What a queued call may write into a server space (design §6.4): only new records of the collections its
    /// intent names, the device's guess (an order in state `queued`); the app's backend writes the rest.
    fn queued_creates(
        &self,
        q: &Queued,
        cs: &ChangeSet,
        existing: &HashSet<RecordKey>,
    ) -> Result<(), (ErrorKind, String)> {
        let schema = self.schema.as_deref();
        for op in &cs.ops {
            let Op::Create { coll, rec, fields } = op else {
                return Err((ErrorKind::Forbidden, "a queued call may only create records here".into()));
            };
            let Some(c) = schema.and_then(|s| s.by_id(*coll)).filter(|c| q.creates.contains(&c.name)) else {
                return Err((ErrorKind::Forbidden, "a queued call may not create records of this collection".into()));
            };
            let listed = |tag| {
                c.field_by_tag(tag).is_some_and(|f| {
                    q.fields
                        .iter()
                        .any(|n| n.split_once('.').is_some_and(|(cn, fname)| cn == c.name && fname == f.name))
                })
            };
            if !q.fields.is_empty() && !fields.iter().all(|(tag, _)| listed(*tag)) {
                return Err((ErrorKind::Forbidden, "a queued call may not set this field".into()));
            }
            if existing.contains(&RecordKey { coll: *coll, rec: *rec }) {
                return Err((ErrorKind::Forbidden, "a queued call may only create new records".into()));
            }
        }
        schema.map_or(Ok(()), |schema| materialise::validate(schema, cs))
    }

    /// The changes as the log keeps them, before sealing. Rewritten calls carry the handler's ops; a call that writes
    /// encrypted fields loses its arguments ([`fields::drop_arguments`]). Accepted sealed changes that ask
    /// for franking in a franked space kind carry the server's tag (design §7.6), and a slot that doesn't read
    /// refuses the change. Stamps a device sent are dropped: only the server stamps.
    fn as_logged(
        &self,
        session: &Session,
        info: &SpaceInfo,
        changes: Vec<Envelope>,
        verdicts: &mut [Verdict],
    ) -> Vec<Envelope> {
        let franking = self.config.franking.as_ref().filter(|f| f.franks(&info.kind));
        let schema = self.schema.as_deref().filter(|_| info.mode != SpaceMode::Private);
        changes
            .into_iter()
            .zip(verdicts.iter_mut())
            .map(|(e, v)| {
                let mut s = match e {
                    Envelope::Plain(mut cs) => {
                        let rewritten = if let Verdict::Accept(Some(ops)) = v { Some(ops.as_slice()) } else { None };
                        if let Some(schema) = schema {
                            fields::drop_arguments(schema, &mut cs, rewritten);
                        }
                        if let Some(ops) = rewritten {
                            ops.clone_into(&mut cs.ops);
                        }
                        return Envelope::Plain(cs);
                    }
                    Envelope::Sealed(s) => s,
                };
                s.stamps.clear();
                if let Some(f) = franking
                    && matches!(v, Verdict::Accept(_))
                    && let Some(ext) = s.header.ext.get(&teisync_proto::EXT_FRANKING)
                {
                    match f.tag(ext, info.id, session.account) {
                        Ok(tag) => s.stamps = franking::stamps(tag),
                        Err((kind, why)) => *v = Verdict::refuse(kind, why),
                    }
                }
                Envelope::Sealed(s)
            })
            .collect()
    }

    /// The rules policies a push to a private space answers to (design §7.3): the newest one's minimum rules version,
    /// and each sealed change's epoch's policy.
    async fn policies_for(
        &self,
        session: &Session,
        space: SpaceId,
        changes: &[Envelope],
    ) -> Result<Policies, CoreError> {
        let epochs: std::collections::BTreeSet<u32> = changes
            .iter()
            .filter_map(|e| match e {
                Envelope::Sealed(s) => Some(s.header.epoch),
                Envelope::Plain(_) => None,
            })
            .collect();
        if epochs.is_empty() {
            return Ok(Policies::default());
        }
        self.policies(session.tenant, space, epochs).await
    }

    /// Whether the device never registered a signing key, though its sealed changes need one. A removed one doesn't
    /// wait: it can't register again.
    const fn awaits_registration(&self, session: &Session) -> bool {
        self.config.require_device_keys && session.sign_key.is_none() && !session.removed
    }

    /// A sealed change's signature, checked with the writer's registered key and no space key.
    fn check_sealed(&self, session: &Session, s: &SealedChange) -> Result<(), (ErrorKind, String)> {
        let bad = |_| (ErrorKind::Invalid, "the sealed change's signature doesn't verify".to_owned());
        match &session.sign_key {
            Some(key) => s.verify(key).map_err(bad),
            None if !self.config.require_device_keys => devices::well_formed(s).map_err(bad),
            None if session.removed => Err((ErrorKind::Forbidden, "this device was removed".into())),
            None => Err((ErrorKind::Forbidden, "this device has no registered signing key".into())),
        }
    }
}

/// A window's page as a subscription's parameters ask for it (design §6.4, queries): with neither
/// [`LIMIT_PARAM`](teisync_client::LIMIT_PARAM) nor [`CURSOR_PARAM`](teisync_client::CURSOR_PARAM), the whole list
/// and no cursor, as before paging; otherwise at most `limit` records (default
/// [`DEFAULT_PAGE`](teisync_client::DEFAULT_PAGE)) from where the cursor says, and the cursor of the page after it
/// (empty at the end). A cursor names the list version, the next page's offset and the last record listed before it
/// (36 bytes, opaque to devices): when the list was published again since, the page goes on after that record
/// wherever it is now, and when it left the list the page is refused (`conflict`: load the list from the start).
fn window_page<'a>(
    ids: &'a [RecordKey],
    version: u64,
    params: &BTreeMap<String, Value>,
) -> Result<WindowPage<'a>, (ErrorKind, String)> {
    let invalid = |why: &str| (ErrorKind::Invalid, why.to_owned());
    let max = teisync_client::MAX_PAGE;
    let limit = match params.get(teisync_client::LIMIT_PARAM) {
        None => None,
        Some(Value::I64(n)) if (1..=i64::from(max)).contains(n) => usize::try_from(*n).ok(),
        Some(_) => return Err(invalid(&format!("`@limit` is a number from 1 to {max}"))),
    };
    let from = match params.get(teisync_client::CURSOR_PARAM) {
        None => None,
        Some(Value::Bytes(b)) => {
            let c = PageCursor::decode(b).ok_or_else(|| invalid("`@cursor` isn't one this server gave"))?;
            if c.version == version {
                Some(usize::try_from(c.offset).unwrap_or(usize::MAX).min(ids.len()))
            } else {
                let at = ids.iter().position(|k| *k == c.last).ok_or_else(|| {
                    let why = "the list changed since the page before: load it again from the first page";
                    (ErrorKind::Conflict, why.to_owned())
                })?;
                Some(at + 1)
            }
        }
        Some(_) => return Err(invalid("`@cursor` is bytes, as `next_cursor` gave them")),
    };
    if limit.is_none() && from.is_none() {
        return Ok((ids, Vec::new()));
    }
    let from = from.unwrap_or(0).min(ids.len());
    let page = limit.unwrap_or(teisync_client::DEFAULT_PAGE as usize);
    let end = from.saturating_add(page).min(ids.len());
    let next = match end.checked_sub(1).and_then(|i| ids.get(i)) {
        Some(&last) if end < ids.len() => {
            PageCursor { version, offset: u64::try_from(end).unwrap_or(u64::MAX), last }.encode()
        }
        _ => Vec::new(),
    };
    Ok((&ids[from..end], next))
}

/// A page of a published window's ids, and the cursor of the page after it (empty at the end).
type WindowPage<'a> = (&'a [RecordKey], Vec<u8>);

/// Where the next page of a published window starts (see [`window_page`]).
struct PageCursor {
    version: u64,
    offset: u64,
    last: RecordKey,
}

impl PageCursor {
    const LEN: usize = 8 + 8 + 4 + 16;

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.last.coll.0.to_be_bytes());
        out.extend_from_slice(self.last.rec.as_bytes());
        out
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != Self::LEN {
            return None;
        }
        let (version, rest) = b.split_at(8);
        let (offset, rest) = rest.split_at(8);
        let (coll, rec) = rest.split_at(4);
        Some(Self {
            version: u64::from_be_bytes(version.try_into().ok()?),
            offset: u64::from_be_bytes(offset.try_into().ok()?),
            last: RecordKey {
                coll: CollectionId(u32::from_be_bytes(coll.try_into().ok()?)),
                rec: teisync_foundation::RecordId::from_bytes(rec.try_into().ok()?),
            },
        })
    }
}

/// The bytes a push may still add: to the space, against the smaller of `[limits]` (private spaces) and its own limit,
/// and to its account's spaces together, against the account's limit.
struct Room {
    /// (limit, bytes stored) of the space.
    space: Option<(u64, u64)>,
    /// (limit, bytes stored) of the account's spaces.
    account: Option<(u64, u64)>,
}

impl Room {
    fn new(info: &SpaceInfo, limits: &SpaceLimits, account: Option<&AccountHold>, private: Option<u64>) -> Self {
        let server = private.filter(|_| info.mode == SpaceMode::Private);
        let space = match (server, limits.bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            space: space.map(|limit| (limit, info.bytes)),
            account: account.and_then(|h| h.limits.bytes.map(|limit| (limit, h.usage.bytes))),
        }
    }

    /// Which limit `size` more bytes don't fit, and why, if they don't.
    fn full(&self, size: u64) -> Option<(PlanLimit, String)> {
        if let Some((limit, used)) = self.space.filter(|(limit, used)| used.saturating_add(size) > *limit) {
            let why = format!("the space is full: it stores {used} of {limit} bytes");
            return Some((PlanLimit { scope: "space", limit: "bytes" }, why));
        }
        let (limit, used) = self.account.filter(|(limit, used)| used.saturating_add(size) > *limit)?;
        let why = format!("the account is full: its spaces store {used} of {limit} bytes");
        Some((PlanLimit { scope: "account", limit: "bytes" }, why))
    }

    fn take(&mut self, size: u64) {
        for (_, used) in self.space.iter_mut().chain(self.account.iter_mut()) {
            *used = used.saturating_add(size);
        }
    }
}

/// What a push's accepted changes are judged against besides the rules, in readable and server spaces.
#[derive(Default)]
struct Gates<'s> {
    /// The space's record limits (design §8.3), when the changes touch a limited collection.
    records: Option<RecordLimits<'s>>,
    /// The expired records the changes write (design §6.5), when there are any.
    trash: Option<TrashGate>,
    /// The records strict refs point at (design §4.2), when the changes write any.
    refs: Option<StrictRefs<'s>>,
    /// The changes pushed again after a server restore ([`Server::taken_before`]).
    taken_before: HashSet<ChangeId>,
    /// The generations of the resettable fields the changes reset (design §4.2), when they reset any.
    generations: Option<Generations>,
}

/// The events of a pass so far.
#[derive(Default)]
struct PassEvents {
    out: Vec<teisync_storage::NewOutboxEvent>,
    /// The batch entry of the next change.
    entry: u32,
    /// The bytes of the changes' events, and how many several changes may have together (a single one's always go).
    bytes: u64,
    room: u64,
}

/// Leaves half of a pass's accepted changes for the next push, or refuses the only one for good, when what they
/// write doesn't fit one commit (`why`). Whether there was anything to leave.
fn take_less(verdicts: &mut [Verdict], why: &str) -> bool {
    let accepted: Vec<usize> =
        verdicts.iter().enumerate().filter(|(_, v)| matches!(v, Verdict::Accept(_))).map(|(i, _)| i).collect();
    match accepted.as_slice() {
        [] => return false,
        [only] => refuse_first(&mut verdicts[*only..], why.to_owned()),
        many => wait(&mut verdicts[many[many.len() / 2]..], &format!("{why}; send the rest again")),
    }
    true
}

/// The accepted changes that write records, each with the records none of them before it writes.
fn written_first(changes: &[Envelope], verdicts: &[Verdict]) -> Vec<(usize, Vec<RecordKey>)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (i, (e, v)) in changes.iter().zip(verdicts).enumerate() {
        if let (Envelope::Plain(cs), Verdict::Accept(_)) = (e, v) {
            out.push((i, cs.ops.iter().filter_map(materialise::record_op).filter(|k| seen.insert(*k)).collect()));
        }
    }
    out
}

/// Refuses the first of `rest`, the changes of one push from there on, as too large. One after it may have been refused
/// because the first was in (it took the last place under a limit, or created the same record), so those from the
/// first such refusal on wait, and are judged again without it.
fn refuse_first(rest: &mut [Verdict], why: String) {
    let Some((first, after)) = rest.split_first_mut() else { return };
    *first = Verdict::refuse(ErrorKind::TooLarge, why);
    if let Some(n) = after.iter().position(|v| matches!(v, Verdict::Refuse(..))) {
        wait(&mut after[n..], "a change before it was refused; send the rest again");
    }
}

/// Has the changes of one push from `rest` on wait for its next one. Those already answered keep their answer.
fn wait(rest: &mut [Verdict], why: &str) {
    for v in rest {
        if matches!(v, Verdict::Accept(_) | Verdict::Refuse(..)) {
            *v = Verdict::Later(ErrorKind::Quota, why.to_owned());
        }
    }
}

/// Why a chunk of a deleted series is refused.
const SERIES_DELETED: &str = "the series was deleted";

/// What each change says about series (design §7.2): from the ops of a plain change, from the authenticated
/// header of a sealed one. A sealed change whose series, kv (§5) or months (§6.3) index doesn't read is refused.
fn series_indexes(changes: &[Envelope], verdicts: &mut [Verdict]) -> Vec<SeriesIndex> {
    changes
        .iter()
        .zip(verdicts.iter_mut())
        .map(|(e, v)| {
            if e.kv_index().is_err() && matches!(v, Verdict::Accept(_)) {
                *v = Verdict::refuse(ErrorKind::Invalid, "the change's kv index doesn't read");
            }
            if e.months_index().is_err() && matches!(v, Verdict::Accept(_)) {
                *v = Verdict::refuse(ErrorKind::Invalid, "the change's months index doesn't read");
            }
            e.series_index().unwrap_or_else(|_| {
                if matches!(v, Verdict::Accept(_)) {
                    *v = Verdict::refuse(ErrorKind::Invalid, "the change's series index doesn't read");
                }
                SeriesIndex::default()
            })
        })
        .collect()
}

/// The series that accepted changes add chunks to and that the space has already deleted.
async fn deleted_series<W: SpaceWrite + Send>(
    w: &mut W,
    series: &[SeriesIndex],
    verdicts: &[Verdict],
) -> Result<HashSet<SeriesKey>, CoreError> {
    let mut keys: Vec<SeriesKey> = series
        .iter()
        .zip(verdicts)
        .filter(|(_, v)| matches!(v, Verdict::Accept(_)))
        .filter_map(|(i, _)| i.chunk.map(|(k, _)| k))
        .collect();
    if keys.is_empty() {
        return Ok(HashSet::new());
    }
    keys.sort_unstable();
    keys.dedup();
    Ok(w.series_deleted(&keys).await?.into_iter().collect())
}

/// The most records a window holds.
pub const MAX_WINDOW: usize = 1000;

/// The versions of window records a device says it holds (design §6.4): exact fingerprints, a Bloom filter of
/// them, or both.
#[derive(Clone, Debug, Default)]
pub struct Have {
    exact: HashSet<u64>,
    filter: Option<teisync_foundation::Bloom>,
}

impl Have {
    /// From a subscription's fields. A filter this server can't read counts as none (everything is sent).
    pub fn new(exact: impl IntoIterator<Item = u64>, filter: &[u8]) -> Self {
        // A window lists at most MAX_WINDOW records; fingerprints past that can't match.
        Self {
            exact: exact.into_iter().take(MAX_WINDOW).collect(),
            filter: teisync_foundation::Bloom::from_bytes(filter),
        }
    }

    /// Exactly these fingerprints.
    pub fn exact(fps: impl IntoIterator<Item = u64>) -> Self {
        Self::new(fps, &[])
    }

    /// Whether the device may hold this version (a filter can be wrong; the window's checksum catches it).
    pub fn holds(&self, fp: u64) -> bool {
        self.exact.contains(&fp) || self.filter.as_ref().is_some_and(|f| f.contains(fp))
    }
}

/// What a change that writes one key of a kv collection keeping only its latest entries tells the store (design §5):
/// the key's digest and when the entry lapses, `ttl_ms` after the change's stamp. Read from the ops of a plain change,
/// and from the authenticated header of a sealed one (the key blinded for its epoch, §7.2), which members check
/// against the body. A sealed change whose index doesn't read says nothing, so its key keeps every change.
fn kv_latest(schema: Option<&Schema>, e: &Envelope) -> Option<KvLatest> {
    let (coll, key) = match e {
        Envelope::Plain(cs) => cs.kv_key().map(|(coll, key)| (coll, kv_digest(coll, key)))?,
        Envelope::Sealed(_) => e.kv_index().ok().flatten()?,
    };
    let c = schema?.by_id(coll).filter(|c| c.latest())?;
    Some(KvLatest { key: KvKey { coll, key }, lapses_ms: c.kv_ttl_ms().map(|ttl| e.hlc().ms().saturating_add(ttl)) })
}

/// A kv key's digest in readable and server spaces, which the server indexes:
/// `SHA-256("teisync/v1/kv-key" ‖ collection (4, BE) ‖ key)`, the first 16 bytes.
fn kv_digest(coll: CollectionId, key: &[u8]) -> [u8; 16] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"teisync/v1/kv-key");
    h.update(coll.0.to_be_bytes());
    h.update(key);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// How long after a restore a device with no sequence in a space may start past a gap: as long as devices keep
/// what they pushed (14 days, `teisync_store::ACKED_RETAIN_MS`). A marked sequence may skip once at any time. As long
/// too, an account without a membership may be one the restore lost ([`Server::pull_keys`]).
const RESTORE_GRACE_MS: u64 = 14 * 86_400_000;

/// Whether the first of `device`'s changes the space hasn't seen leaves a gap after its last stored device seq. After
/// a restore the database can expect a device seq the device no longer holds (pushed after the restore point, let go
/// of since): then that change may skip ahead, once (design §6.5), which [`SpaceWrite::restored`] decides.
fn gap_first(
    device: DeviceId,
    changes: &[Envelope],
    known: &HashMap<ChangeId, KnownOutcome>,
    last: &HashMap<DeviceId, DeviceSeq>,
) -> bool {
    let prev = last.get(&device).copied().unwrap_or_default();
    changes
        .iter()
        .find(|e| !known.contains_key(&e.change_id()) && e.device() == device && e.device_seq() > prev)
        .is_some_and(|e| e.device_seq() != prev.next())
}

/// The window key for one account's own list (a personal feed). The stores tell these keys from the app's own by the
/// `account:` in front (`SyncStore::window_put`).
pub fn account_key(account: AccountId) -> String {
    format!("account:{account}")
}

/// The device id the server writes as in `tenant`: the first 16 bytes of
/// `SHA-256("teisync/v1/server-device" ‖ tenant)`. **Frozen**: devices see it in the log.
pub fn server_device(tenant: TenantId) -> DeviceId {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"teisync/v1/server-device");
    h.update(tenant.as_bytes());
    let d = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    DeviceId::from_bytes(id)
}

/// The stored body: the postcard bytes of the change set, or of the sealed change in private spaces.
/// A change as stored: postcard of the change set, or of the sealed change followed by its server stamps (postcard
/// of the map) when it has any. Bodies stored before stamps existed end with the sealed change and read the same.
fn encode_body(e: &Envelope) -> Result<Vec<u8>, CoreError> {
    match e {
        Envelope::Plain(cs) => postcard::to_allocvec(cs),
        Envelope::Sealed(s) if s.stamps.is_empty() => postcard::to_allocvec(s),
        Envelope::Sealed(s) => postcard::to_allocvec(s).and_then(|b| postcard::to_extend(&s.stamps, b)),
    }
    .map_err(|_| CoreError::Encode)
}

fn decode_body(mode: SpaceMode, body: &[u8]) -> Option<Envelope> {
    if mode == SpaceMode::Private {
        let (mut s, rest) = postcard::take_from_bytes::<SealedChange>(body).ok()?;
        if !rest.is_empty() {
            s.stamps = postcard::from_bytes(rest).ok()?;
        }
        Some(Envelope::Sealed(s))
    } else {
        // Ops an earlier build stored as unknown and this one knows read as what they are (design §4.3).
        crate::materialise::stored_change(body).map(Envelope::Plain)
    }
}

/// A space as its members' devices are told of it.
fn grant(info: SpaceInfo, role: u16) -> SpaceGrant {
    SpaceGrant {
        space: info.id,
        kind: info.kind,
        mode: info.mode,
        status: info.status,
        role: u32::from(role),
        parent: info.parent,
    }
}

/// The answer to a change pushed again.
fn known_outcome(k: &KnownOutcome) -> PushOutcome {
    match k {
        KnownOutcome::Accepted(seq) => PushOutcome::Duplicate(*seq),
        // Without a message: a refusal stored before the server kept them, or one it doesn't keep.
        KnownOutcome::Rejected { code, message } => {
            rejected(ErrorKind::from_code(code).unwrap_or(ErrorKind::Invalid), message.as_ref().unwrap_or(code).clone())
        }
    }
}

fn rejected(kind: ErrorKind, message: String) -> PushOutcome {
    PushOutcome::Rejected { kind, message, retryable: false }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_window_key_is_the_apps_or_the_accounts_own() {
        let account = AccountId::new_random();
        let named = |key: Value| {
            let params = BTreeMap::from([("key".to_owned(), key)]);
            key_param(&params, account).map(|k| k.map(str::to_owned))
        };
        assert_eq!(key_param(&BTreeMap::new(), account).unwrap(), None);
        for key in ["", "post-1", "accounts", "topic:account:1", &account_key(account)] {
            assert_eq!(named(Value::from(key)).unwrap().as_deref(), Some(key));
        }
        assert!(matches!(named(Value::from("account:x")), Err(CoreError::Refused(ErrorKind::Forbidden, _))));
        assert!(account_key(account).starts_with(ACCOUNT_KEYS));
    }
}
