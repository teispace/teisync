//! The client gateway: one task per connection, independent of the socket underneath.
//!
//! [`Gateway::serve`] runs a connection over two frame channels; [`router`] puts it behind an axum WebSocket
//! route (`GET /v1/sync`, subprotocol `teisync.v1`). Nodes keep no state between connections, so any node can
//! serve any device; the bus carries new changes between nodes.
//!
//! A connection:
//! 1. waits up to [`Timeouts::hello`] for `Hello`, authenticates its token and answers with `Welcome` and catch-up;
//! 2. subscribes to each of the account's spaces on the bus, and to the account's own topic, which carries key
//!    events for it and signals: a membership change joins or leaves a space's topic at once (a removed member
//!    gets nothing more from the space, not even what was already queued, and its presence there clears), and a
//!    removed device's connections close. Lost account events re-read the account's spaces from storage;
//! 3. answers pushes, pulls and pings; after a push, publishes the new changes (inline when small, else a poke),
//!    except in spaces that sync by rules, and pokes every sync-rule bucket the commit changed;
//! 4. forwards bus events to the device, and a poke after lost events; a poke on a bucket a sync-rule subscription
//!    reads sends the device that bucket's new rows, from where the connection last left it;
//! 5. closes with `Unauthorized` when the token expires, with `Retry` when a long-lived credential is due to sign in
//!    again ([`teisync_auth::Principal::renew_at_ms`]), after [`Timeouts::idle`] with nothing from the device,
//!    and when the server shuts down ([`Drain`]), asking the device to reconnect elsewhere.
//!
//! What a connection holds is bounded ([`Bounds`]): its outbound queue in frames and bytes, its inbound queue, its
//! live subscriptions. A device that reads too slowly is closed for `slow` instead of growing the queue.

mod contacts;
mod devices;
mod ephemeral;
mod ephemeral_http;
mod files;
mod http;
mod inspect;
mod invites;
mod ip_gate;
mod keys;
mod lifecycle;
mod links;
mod members;
pub mod openapi;
mod ops;
mod pace;
mod push;
mod queue;
mod reads;
mod records;
mod rest;
mod scheduled;
mod sessions;
mod share_live;
mod shares;
mod signal;
mod support;
mod tls;
mod waits;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
pub use contacts::contacts_router;
pub use devices::devices_router;
pub use ephemeral_http::{MAX_BATCH as MAX_EPHEMERAL_BATCH, ephemeral_router};
pub use files::{
    FilePolicy, Files, GcReport, MAX_CHUNK_BYTES, MAX_DIRECT_BYTES, MAX_OBJECTS, ObjectIn, URL_TTL, files_router,
};
pub use http::router;
pub use inspect::{
    BucketView, ConnView, DeviceSeen, EventView, Gathered, Inspect, NodeView, PosView, SubView, TargetResult,
    listen_inspect,
};
pub use ip_gate::{ClientIp, IpGate, Peer, TrustedProxies, ip_gate};
pub use keys::keys_router;
pub use lifecycle::{Drain, IdleIo, IdleListener, Sending, Timeouts, request_timeout};
pub use links::links_router;
pub use members::members_router;
pub use ops::{READY_TIMEOUT, REQUEST_ID, RequestId, observe, ops_router};
pub use push::{MAX_PER_DEVICE as MAX_PUSH_TARGETS, NotifyIn, ToIn, notify_refusal, push_router};
pub use queue::{Bounds, OutRx, OutTx, outbound};
pub use reads::{answer, held, reads_full, send_deadline};
pub use records::{read_refusal, records_router};
pub use scheduled::{armed_topic, listen_armed};
pub use sessions::{REFRESH_GRACE, SessionApi, sessions_router};
pub use share_live::{MAX_COPIES, MAX_COPY_BYTES, MAX_FOLLOWERS, MAX_FOLLOWERS_PER_LINK};
pub use shares::{shares_json, shares_router};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
pub use support::{support_router, support_shown};
pub use tls::{HANDSHAKE_TIMEOUT, MAX_HANDSHAKES, TlsFiles, TlsListener, server_config as tls_server_config};

use reads::{RulePages, SentTo};
use teisync_auth::Authenticator;
use teisync_bus::{Bus, BusEvent, Delivery, Topic};
use teisync_client::{About, Incoming, Outgoing, PushOutcome, SnapshotPos};
use teisync_foundation::{
    AccountId, BucketId, BucketPos, Clock, DeviceId, ErrorKind, Seq, SpaceGrant, SpaceId, SpaceStatus, TenantId, Value,
};
use teisync_server_core::{
    CatchUp, ConnBuckets, CoreError, GoOn, Greeting, KeyPosted, Limited, PageIn, Pushed, Ranked, ReadBudget, ReadBy,
    ReadRoom, ReadsFull, RuleAnswer, Server, Session, SpaceErased, WINDOW_ROOM, Who, WindowHeld, retry_after_ms,
};
use teisync_storage::{Member, MemberState, SyncStore};
use teisync_telemetry::{metrics, next_id};
use teisync_wire::{ClientFrame, ServerCodec, decode_frame, encode_frame};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::Instrument;
use waits::{Waited, Waits, WindowRead};

/// The shortest and longest wait a shut-down server asks of its devices, so they don't all come back at once.
const RECONNECT_SPREAD_MS: (u64, u64) = (500, 3000);
/// How long a catch-up may go on before storage is asked again whether the device is still its account's. Most end sooner.
const DEVICE_CHECK_EVERY: Duration = Duration::from_secs(1);
/// How long a connection waits before it sends the account's spaces again, so many changes at once (an account that
/// joins a family with fifty spaces) cost one list.
const REGRANT_AFTER: Duration = Duration::from_millis(50);
/// The shortest time between two lists on one connection, when changes keep coming; also the wait after one that
/// couldn't be read.
const REGRANT_EVERY: Duration = Duration::from_secs(1);

/// The gateway's parts.
pub struct Gateway<S, A, B> {
    /// The sync logic.
    pub server: Arc<Server<S>>,
    /// Checks tokens.
    pub auth: Arc<A>,
    /// Carries new changes between connections and nodes.
    pub bus: Arc<B>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// How long things may take.
    pub timeouts: Timeouts,
    /// Shutdown: readiness, and telling connections to go.
    pub drain: Drain,
    /// What one connection may hold.
    pub bounds: Bounds,
    /// The channel rates of accounts sending ephemeral messages over HTTP.
    ephemeral_rates: ephemeral_http::HttpRates,
    /// The streams following share links' live parts on this node.
    followers: share_live::Followers,
    /// What the sync inspector shows of this node's connections and recent refusals (#194).
    pub inspect: Arc<Inspect>,
}

impl<S, A, B: Bus> Gateway<S, A, B> {
    /// Ends at once the streams following share link `id` of `space` (it was revoked), on every node.
    pub async fn share_revoked(&self, tenant: TenantId, space: SpaceId, id: [u8; 16]) {
        share_live::end(&*self.bus, tenant, space, &id).await;
    }
}

impl<S, A, B> Gateway<S, A, B> {
    /// A gateway with the default timeouts.
    pub fn new(server: Arc<Server<S>>, auth: Arc<A>, bus: Arc<B>, clock: Arc<dyn Clock>) -> Self {
        reads::count(server.reads());
        Self {
            inspect: Arc::new(Inspect::new(clock.clone())),
            server,
            auth,
            bus,
            clock,
            timeouts: Timeouts::default(),
            drain: Drain::default(),
            bounds: Bounds::default(),
            ephemeral_rates: ephemeral_http::HttpRates::default(),
            followers: share_live::Followers::default(),
        }
    }

    /// Replaces the timeouts.
    #[must_use]
    pub const fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Replaces the per-connection bounds.
    #[must_use]
    pub const fn with_bounds(mut self, bounds: Bounds) -> Self {
        self.bounds = bounds;
        self
    }
}

impl<S, A, B> std::fmt::Debug for Gateway<S, A, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

/// The bus topic a window's publishes are announced on.
fn window_topic(tenant: TenantId, space: SpaceId, stream: &str) -> Topic {
    Topic::bucket(tenant, space, format!("window/{stream}"))
}

/// Whether an account event is a membership signal (joined, left, or a new role in a space it follows).
fn is_membership(d: &Delivery) -> bool {
    match d {
        Delivery::Event(BusEvent { payload: Some(p), .. }) if signal::Signal::is_signal(p) => {
            matches!(signal::Signal::decode(p), Some(signal::Signal::Joined(_) | signal::Signal::Left(_)))
        }
        _ => false,
    }
}

/// The bus topic a sync-rule bucket's changes are announced on.
fn bucket_topic(tenant: TenantId, space: SpaceId, bucket: BucketId) -> Topic {
    Topic::bucket(tenant, space, format!("rules/{}", bucket.hex()))
}

/// A connection's sync-rule subscriptions, by id, the buckets with more to send than one read brought, each once (they
/// are read again in turn, between the connection's other work), and the reads that failed.
#[derive(Default)]
struct LiveRules(HashMap<u64, LiveRule>, VecDeque<RulePoke>, FailedReads);

/// Reads of a subscription (one bucket, or `None` for all of it) that failed, with when each is tried again and how
/// often it failed in a row.
#[derive(Default)]
struct FailedReads(HashMap<FailedRead, (Instant, u32)>);

type FailedRead = (u64, Option<(SpaceId, BucketId)>);

/// How often in a row a read may fail before the connection is closed, for the device to come back later.
const MAX_FAILED_READS: u32 = 5;

impl FailedReads {
    /// Tries `read` again after a pause, twice as long each time it fails (1 s at first); `false` when it failed too
    /// often.
    fn failed(&mut self, read: FailedRead, now: Instant) -> bool {
        let (at, times) = self.0.entry(read).or_insert((now, 0));
        *at = now + Duration::from_secs(1 << (*times).min(MAX_FAILED_READS));
        *times += 1;
        *times < MAX_FAILED_READS
    }

    /// The read to try again first, and when, but for those of subscriptions that wait for room ([`Waits`]).
    fn next(&self, waits: impl Fn(u64) -> bool) -> Option<(Instant, FailedRead)> {
        self.0.iter().filter(|((id, _), _)| !waits(*id)).map(|(read, (at, _))| (*at, *read)).min_by_key(|(at, _)| *at)
    }
}

impl LiveRules {
    /// Subscription `id` ended: nothing of it is read again.
    fn forget(&mut self, id: u64) {
        self.0.remove(&id);
        self.1.retain(|p| p.0 != id);
        self.2.0.retain(|read, _| read.0 != id);
    }

    /// Keeps an ask that failed, to try it again after a pause; `false` when it failed too often.
    fn ask_again(
        &mut self,
        id: u64,
        (stream, params): (String, BTreeMap<String, Value>),
        positions: Vec<(SpaceId, BucketId, BucketPos)>,
    ) -> bool {
        self.0.entry(id).or_insert_with(|| LiveRule::new(stream, params)).ask = Some(positions);
        self.2.failed((id, None), Instant::now())
    }

    /// Subscription `id`'s device was sent these buckets up to there.
    fn at(&mut self, id: u64, sent: &[SentTo]) {
        if let Some(live) = self.0.get_mut(&id) {
            live.at(sent);
        }
    }
}

/// Where to go on with an ask from `positions` that failed after these pages: past them, but for a bucket the connection
/// goes on in from where it was before.
fn went_on(mut positions: Vec<(SpaceId, BucketId, BucketPos)>, sent: &[SentTo]) -> Vec<(SpaceId, BucketId, BucketPos)> {
    for SentTo { at, .. } in sent.iter().filter(|s| s.go != GoOn::Sent) {
        match positions.iter_mut().find(|(s, b, _)| (*s, *b) == (at.0, at.1)) {
            Some(p) => *p = *at,
            None => positions.push(*at),
        }
    }
    positions
}

/// One sync-rule subscription: its stream and parameters, how far the device has been sent each bucket, and the
/// task following each bucket's topic.
struct LiveRule {
    stream: String,
    params: BTreeMap<String, Value>,
    positions: Vec<(SpaceId, BucketId, BucketPos)>,
    follows: HashMap<(SpaceId, BucketId), JoinHandle<()>>,
    /// The positions the device last asked from, while that ask failed and is to be tried again.
    ask: Option<Vec<(SpaceId, BucketId, BucketPos)>>,
}

impl LiveRule {
    /// One the device was sent nothing of yet.
    fn new(stream: String, params: BTreeMap<String, Value>) -> Self {
        Self { stream, params, positions: Vec::new(), follows: HashMap::new(), ask: None }
    }

    /// The device was sent these buckets up to there by one answer.
    fn at(&mut self, sent: &[SentTo]) {
        for &SentTo { at: (space, bucket, pos), go } in sent {
            match self.positions.iter_mut().find(|(s, b, _)| *s == space && *b == bucket) {
                Some(p) => p.2 = go.from(p.2, pos),
                None => self.positions.push((space, bucket, pos)),
            }
        }
    }
}

impl Drop for LiveRule {
    fn drop(&mut self) {
        for h in self.follows.values() {
            h.abort();
        }
    }
}

/// A poke for one bucket of one subscription.
type RulePoke = (u64, SpaceId, BucketId);

/// A connection's subscriptions and the channels their bus followers report on.
struct Subs<'a> {
    windows: &'a mut LiveWindows,
    win_tx: &'a mpsc::Sender<u64>,
    rules: &'a mut LiveRules,
    rule_tx: &'a mpsc::Sender<RulePoke>,
    /// Where windows the app's backend ranks arrive, asked off the connection's loop (design §6.4).
    provided: &'a Provided,
}

impl Subs<'_> {
    /// Stops following subscription `id`: its window's announcements, its rule buckets, and a provider's answer
    /// still on the way.
    fn forget(&mut self, waits: &mut Waits, id: u64) {
        if let Some((_, _, h, _)) = self.windows.0.remove(&id) {
            h.abort();
        }
        waits.forget(id);
        self.rules.forget(id);
        let mut asks = self.provided.asks();
        asks.asking.remove(&id);
        asks.waiting.retain(|w| w.id != id);
    }
}

/// A subscription whose window a provider ranked, its records still to be read.
type ProvidedAnswer = (WindowAsk, Result<Ranked, CoreError>);

/// A subscription to a window: waiting its turn to ask the app's backend, or for its records to be read.
struct WindowAsk {
    id: u64,
    stream: String,
    params: BTreeMap<String, Value>,
    have: teisync_server_core::Have,
    op: &'static str,
    start: Instant,
}

/// The subscriptions of a connection the app's backend is ranking, each with the number of its ask, its stream and its
/// parameters, and those waiting their turn, in order.
#[derive(Default)]
struct ProviderAsks {
    asking: HashMap<u64, (u64, String, BTreeMap<String, Value>)>,
    waiting: VecDeque<WindowAsk>,
    /// The answers on the way ([`MAX_PROVIDED_IN_FLIGHT`] at most), also those nobody waits for any more.
    on_the_way: usize,
    last: u64,
}

impl ProviderAsks {
    /// The stream and parameters subscription `id` was last asked for, while they are being ranked or wait to be.
    fn asked(&self, id: u64) -> Option<(&String, &BTreeMap<String, Value>)> {
        let waiting = self.waiting.iter().find(|w| w.id == id).map(|w| (&w.stream, &w.params));
        waiting.or_else(|| self.asking.get(&id).map(|(_, stream, params)| (stream, params)))
    }

    /// The answer to ask `number` came; whether subscription `id` still waits for that one.
    fn answered(&mut self, id: u64, number: u64) -> bool {
        self.on_the_way = self.on_the_way.saturating_sub(1);
        let current = self.asking.get(&id).is_some_and(|(asked, ..)| *asked == number);
        if current {
            self.asking.remove(&id);
        }
        current
    }
}

/// A connection's windows being ranked by the app's backend: answers arrive on `tx`'s channel; `asks` holds the
/// subscriptions waiting for one (an unsubscribe takes its id out, and its answer is dropped).
struct Provided {
    /// Each with the number of its ask.
    tx: mpsc::Sender<(u64, ProvidedAnswer)>,
    asks: std::sync::Mutex<ProviderAsks>,
}

impl Provided {
    fn asks(&self) -> std::sync::MutexGuard<'_, ProviderAsks> {
        self.asks.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The most windows one connection waits for the app's backend to rank at once; the others wait their turn. A
/// device asks for all its subscriptions at once when it connects, and again on an open connection when it leaves a
/// space (a partial `Welcome` of the account feed, design §6.3), so a cap that refused them would leave feeds past
/// it showing an error.
const MAX_PROVIDED_IN_FLIGHT: usize = 4;

/// A connection's live windows: subscription id → (stream, params, the bus forwarder).
#[derive(Default)]
struct LiveWindows(HashMap<u64, LiveWindow>);

/// A subscription's stream, its parameters, the task forwarding its announcements, and the fingerprints of the
/// records the device holds for it (so a new list sends only what changed).
type LiveWindow = (String, BTreeMap<String, Value>, JoinHandle<()>, HashSet<u64>);

impl Drop for LiveWindows {
    fn drop(&mut self) {
        for (_, _, h, _) in self.0.values() {
            h.abort();
        }
    }
}

/// A connection's bus subscriptions: one forwarder task per topic, tagged with its space (`None`: the account's
/// topic). Dropping it aborts them all.
struct Live {
    tx: mpsc::Sender<(Option<SpaceId>, Delivery)>,
    forwarders: HashMap<Option<SpaceId>, JoinHandle<()>>,
}

impl Live {
    /// Whether the connection follows `space`.
    fn follows(&self, space: SpaceId) -> bool {
        self.forwarders.contains_key(&Some(space))
    }

    /// Stops following `space`; deliveries already queued for it are dropped on arrival.
    fn leave(&mut self, session: &mut Session, space: SpaceId) {
        if let Some(h) = self.forwarders.remove(&Some(space)) {
            h.abort();
        }
        session.spaces.retain(|s| *s != space);
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        for h in self.forwarders.values() {
            h.abort();
        }
    }
}

/// One connection's state. Once the handshake is done it counts as open in the metrics until dropped, closed
/// for `reason`.
struct Conn {
    codec: ServerCodec,
    epoch: [u8; 16],
    tx: OutTx,
    opened: bool,
    reason: &'static str,
    /// This connection's rate-limit buckets.
    buckets: ConnBuckets,
    /// The device's address, when known (for the IP scope of rate limits).
    ip: Option<IpAddr>,
    /// Signed in with a read-only credential: only reading frames are answered.
    read_only: bool,
    /// Where the inspector learns what happens on the connection.
    ins: Arc<Inspect>,
    /// Who signed in (the device, once named), so refusals reach their account's recent events.
    who: Option<(TenantId, AccountId, Option<DeviceId>)>,
    /// The connection as the inspector shows it, once open.
    cell: Option<Arc<inspect::ConnCell>>,
    /// The request being answered, for the inspector.
    op: &'static str,
    /// The error being sent is a routine end of the connection, not a refusal for the inspector.
    quiet: bool,
    /// When the connection opened (the server's wall clock, Unix milliseconds).
    since_ms: u64,
    /// Whether the server shuts down. Held for the connection's life: the drain counts it.
    stop: tokio::sync::watch::Receiver<bool>,
    /// When the token expires, once signed in.
    expires: Option<Instant>,
    /// Its windows that wait for room to be read.
    waits: Waits,
    /// How large its snapshots' pages may be.
    pace: pace::Pace,
}

/// What ends a connection while it reads.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Ended {
    /// The device is gone, or too slow.
    Gone,
    /// The server shuts down.
    Stopping,
    /// The token expired.
    Expired,
}

/// Close reasons that end a connection in the normal course (the device reconnects), not refusals.
const ROUTINE_CLOSES: [&str; 5] = ["idle", "expired", "renew", "reauth", "devices"];

impl Conn {
    /// Room for a read of at most `bytes`, unless the connection ends while it waits. Its windows step aside meanwhile.
    async fn room(&mut self, reads: &ReadBudget, by: ReadBy, bytes: u64) -> Result<Result<ReadRoom, ReadsFull>, Ended> {
        let now = reads.reserve_now(by, bytes);
        if now.is_none() {
            self.waits.step_aside();
        }
        let expires = self.expires;
        let over = async {
            match expires {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let room = async {
            match now {
                Some(room) => Ok(room),
                None => reads.reserve(by, bytes).await,
            }
        };
        let room = tokio::select! {
            biased;
            Ok(_) = self.stop.wait_for(|stop| *stop) => Err(Ended::Stopping),
            () = over => Err(Ended::Expired),
            room = room => Ok(room),
        };
        self.waits.step_back();
        room
    }

    /// Sends messages; `false` when the device is gone.
    async fn send(&mut self, msgs: Vec<Incoming>) -> bool {
        self.send_held(msgs, None).await
    }

    /// Sends messages read in `room`, which shrinks to their frames and goes back as the socket takes them.
    async fn send_held(&mut self, msgs: Vec<Incoming>, mut room: Option<ReadRoom>) -> bool {
        for m in &msgs {
            self.note(m);
        }
        let paged = pace::Pace::paged(&msgs);
        let mut frames = Vec::with_capacity(msgs.len());
        let mut bytes = 0;
        for m in msgs {
            let Ok(frame) = self.codec.encode(m, self.epoch) else { continue };
            if paged.is_some() {
                bytes += prost::Message::encoded_len(&frame);
            }
            frames.push(encode_frame(&frame));
        }
        if let Some(space) = paged {
            self.pace.sent(space, bytes, frames.iter().map(Vec::len).sum());
        }
        if let Some(room) = &mut room {
            room.settle(frames.iter().map(Vec::len).sum());
        }
        for frame in frames {
            let held = room.as_mut().map(|r| r.split(frame.len()));
            if !self.raw(frame, held).await {
                return false;
            }
        }
        true
    }

    /// Answers a request that failed.
    async fn failed(&mut self, op: &'static str, e: &CoreError, about: Option<About>) {
        if let CoreError::ReadsFull(full) = e {
            return self.reads_full(full, about).await;
        }
        log_failure(op, e);
        self.error_about(e.kind(), e.to_string(), about).await;
    }

    /// Ends a connection whose reads keep failing, for the device to come back later; `false`.
    async fn reads_failed(&mut self, e: &CoreError) -> bool {
        if let CoreError::ReadsFull(full) = e {
            self.reason = "reads";
            self.reads_full(full, None).await;
            return false;
        }
        self.close("error", ErrorKind::Retry, "the server is busy").await
    }

    /// Refuses a request for want of room to read; the device asks again after the wait.
    async fn reads_full(&mut self, full: &ReadsFull, about: Option<About>) {
        self.reply_error(ErrorKind::Quota, full.to_string(), about, full.retry_after_ms).await;
    }

    /// Sends an encoded frame; `false` when the device is gone, or reads so slowly that the queue stayed full
    /// for [`Bounds::slow_send`] (then the connection closes for `slow`).
    async fn raw(&mut self, frame: Vec<u8>, held: Option<ReadRoom>) -> bool {
        metrics().frame("out", frame.len());
        if let Some(c) = &self.cell {
            c.sent(self.ins.now());
        }
        // A device that takes its messages slowly keeps no room from the account's others meanwhile.
        if !self.tx.has_room(frame.len()) {
            self.waits.step_aside();
        }
        let sent = self.tx.send_held(frame, held).await;
        self.waits.step_back();
        match sent {
            Ok(()) => true,
            Err(queue::SendError::Slow) => {
                self.reason = "slow";
                tracing::info!("the device reads too slowly; closing");
                false
            }
            Err(queue::SendError::Closed) => false,
        }
    }

    async fn error(&mut self, kind: ErrorKind, message: impl Into<String>) {
        self.reply_error(kind, message, None, 0).await;
    }

    /// An error about one request (`None`: the connection as a whole); the connection stays open.
    async fn error_about(&mut self, kind: ErrorKind, message: impl Into<String>, about: Option<About>) {
        self.reply_error(kind, message, about, 0).await;
    }

    /// An error that also asks the device to wait `retry_after_ms` before trying again.
    async fn reply_error(
        &mut self,
        kind: ErrorKind,
        message: impl Into<String>,
        about: Option<About>,
        retry_after_ms: u64,
    ) {
        metrics().error(kind);
        let message = message.into();
        let what = if kind == ErrorKind::Quota && retry_after_ms > 0 { "rate_limited" } else { "error" };
        self.happened(&inspect::Happened {
            what,
            op: self.op,
            kind: Some(kind),
            space: about.map(about_space),
            message: Some(message.clone()),
            retry_after_ms,
        });
        let retry_after_ms = u32::try_from(retry_after_ms).unwrap_or(u32::MAX);
        self.send(vec![Incoming::Error { kind, message, about, retry_after_ms }]).await;
    }

    /// What the inspector learns from a request of the device: where it is in a space's logs, a subscription it ended.
    /// Returns the request's name.
    fn asked(&mut self, msg: &Outgoing) -> &'static str {
        self.op = op_name(msg);
        if let Some(c) = &self.cell {
            match msg {
                Outgoing::Pull { space, after } => c.cursor(*space, *after),
                Outgoing::PullKeys { space, after } => c.keys(*space, *after),
                Outgoing::Unsubscribe { id } => c.unsubscribed(*id),
                _ => {}
            }
        }
        self.op
    }

    /// Tells the inspector, when the account is known.
    fn happened(&self, h: &inspect::Happened) {
        if self.quiet {
            return;
        }
        if let Some((tenant, account, device)) = self.who {
            self.ins.happened(tenant, account, device, h);
        }
    }

    /// What the inspector learns from a message to the device: how far it was served, and refusals.
    fn note(&self, m: &Incoming) {
        match m {
            Incoming::Changes { space, after, changes } => {
                if let Some(c) = &self.cell {
                    c.served(*space, changes.last().map_or(*after, |(s, _)| *s));
                }
            }
            // Not a poke: it only tells the device to pull, which is what a stuck device doesn't do.
            Incoming::PushResult { space, results } => {
                for (_, o) in results {
                    if let PushOutcome::Rejected { kind, message, retryable } = o {
                        self.happened(&inspect::Happened {
                            what: if *retryable { "push_waiting" } else { "push_rejected" },
                            op: "push",
                            kind: Some(*kind),
                            space: Some(*space),
                            message: Some(message.clone()),
                            retry_after_ms: 0,
                        });
                    }
                }
            }
            Incoming::StreamError { kind, message, .. } => self.happened(&inspect::Happened {
                what: "stream_error",
                op: "subscribe",
                kind: Some(*kind),
                space: None,
                message: Some(message.clone()),
                retry_after_ms: 0,
            }),
            _ => {}
        }
    }

    /// Ends the session of a device that isn't registered any more ([`Server::still_registered`]); `false`.
    async fn session_over(&mut self, e: &CoreError) -> bool {
        if matches!(e, CoreError::DeviceRevoked) {
            return self.revoked().await;
        }
        self.close("erased", e.kind(), e.to_string()).await
    }

    /// Ends the session of a device removed from its account, telling it so (design §8b): an `unauthorized` error
    /// marked `device_revoked`, which a device that predates the mark takes as a plain one. Returns `false` (the
    /// connection ends).
    async fn revoked(&mut self) -> bool {
        self.reason = "removed";
        self.quiet = false;
        let message = "this device was removed";
        metrics().error(ErrorKind::Unauthorized);
        self.happened(&inspect::Happened {
            what: "error",
            op: self.op,
            kind: Some(ErrorKind::Unauthorized),
            space: None,
            message: Some(message.into()),
            retry_after_ms: 0,
        });
        self.send(vec![Incoming::DeviceRevoked { message: message.into() }]).await;
        false
    }

    /// Sends a last error and ends the connection for `reason`; always `false`.
    async fn close(&mut self, reason: &'static str, kind: ErrorKind, message: impl Into<String>) -> bool {
        self.reason = reason;
        // A routine end is no refusal: the inspector keeps it only as the close reason.
        self.quiet = ROUTINE_CLOSES.contains(&reason);
        self.error(kind, message).await;
        false
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // The socket pump may have found the device too slow and stopped this task.
        let reason = if self.tx.is_slow() { "slow" } else { self.reason };
        if self.opened {
            metrics().connection_closed(reason);
            tracing::debug!(reason, "connection closed");
        }
        if let Some(c) = &self.cell {
            self.ins.closed(c, reason);
        }
    }
}

/// The space a request is about.
const fn about_space(a: About) -> SpaceId {
    match a {
        About::Push(s) | About::Pull(s) | About::PullKeys(s) | About::Ephemeral(s) => s,
    }
}

/// The metric name of a client message.
/// The rate limit a message counts against, if any.
const fn limited_op(msg: &Outgoing) -> Option<Limited> {
    match msg {
        Outgoing::Push { .. } => Some(Limited::Push),
        Outgoing::Pull { .. } | Outgoing::PullKeys { .. } => Some(Limited::Pull),
        // Not `Watch`: a refusal would name no request and so close the connection; a connection's watches are
        // capped instead.
        Outgoing::Subscribe { .. } => Some(Limited::Subscribe),
        _ => None,
    }
}

/// Whether a message only reads, so a read-only credential may send it. Anything else, a message kind added later
/// included, is refused to one.
const fn reads(msg: &Outgoing) -> bool {
    matches!(
        msg,
        Outgoing::Pull { .. }
            | Outgoing::PullSnapshot { .. }
            | Outgoing::PullKeys { .. }
            | Outgoing::Ping
            | Outgoing::Watch { .. }
            | Outgoing::Unwatch { .. }
            | Outgoing::Subscribe { .. }
            | Outgoing::Unsubscribe { .. }
    )
}

/// The `route` label of a refused sync request in `teisync_rate_limited_total`.
const fn sync_route(op: Limited) -> &'static str {
    match op {
        Limited::Push => "sync:push",
        Limited::Pull => "sync:pull",
        Limited::Subscribe => "sync:subscribe",
        Limited::Connect => "sync:connect",
        _ => "sync:other",
    }
}

fn op_name(msg: &Outgoing) -> &'static str {
    match msg {
        Outgoing::Push { .. } => "push",
        Outgoing::Pull { .. } => "pull",
        Outgoing::PullKeys { .. } => "pull_keys",
        Outgoing::Ping => "ping",
        Outgoing::Subscribe { .. } => "subscribe",
        Outgoing::Unsubscribe { .. } => "unsubscribe",
        Outgoing::Hello { .. } => "hello",
        Outgoing::Ephemeral { .. } => "ephemeral",
        Outgoing::Watch { .. } => "watch",
        Outgoing::Unwatch { .. } => "unwatch",
        _ => "other",
    }
}

/// Counts each pushed change's outcome, and how many pushes shared the push's commit.
fn count_push(p: &Pushed) {
    metrics().push_group(p.group);
    let Incoming::PushResult { results, .. } = &p.reply else { return };
    for (_, o) in results {
        metrics().push_change(match o {
            PushOutcome::Accepted(_) => "accepted",
            PushOutcome::Rewritten(..) => "rewritten",
            PushOutcome::Duplicate(_) => "duplicate",
            PushOutcome::Rejected { retryable: true, .. } => "later",
            PushOutcome::Rejected { .. } => "rejected",
        });
    }
}

/// Counts the bootstrap pages among `replies`.
fn count_snapshots(replies: &[Incoming]) {
    for r in replies {
        if let Incoming::Snapshot { records, kv, .. } = r {
            metrics().snapshot_page(records.len() + kv.len());
        }
    }
}

/// Logs a failed request when the server, not the client, is at fault.
fn log_failure(op: &'static str, e: &teisync_server_core::CoreError) {
    let kind = e.kind();
    if matches!(kind, ErrorKind::Internal | ErrorKind::Io | ErrorKind::Corrupt | ErrorKind::Retry) {
        tracing::warn!(op, kind = kind.code(), error = %e, "request failed");
    }
}

/// The account feed a `Welcome` answered with, if any.
fn feed_of(welcome: Option<&Incoming>) -> Option<&teisync_client::WelcomeFeed> {
    match welcome {
        Some(Incoming::Welcome { feed: Some(f), .. }) => Some(f),
        _ => None,
    }
}

/// The spaces a feed `Welcome` lists that aren't archived.
fn listed_awake(welcome: Option<&Incoming>) -> Vec<SpaceId> {
    match welcome {
        Some(Incoming::Welcome { spaces, .. }) => {
            spaces.iter().filter(|g| g.status != SpaceStatus::Archived).map(|g| g.space).collect()
        }
        _ => Vec::new(),
    }
}

/// Whose room a session's reads take.
const fn reads_as(session: &Session) -> ReadBy {
    ReadBy::Account(session.tenant, session.account)
}

/// Whether two `Welcome`s list the same spaces, with the same roles and statuses, in any order.
fn same_grants(a: Option<&Incoming>, b: &Incoming) -> bool {
    let list = |m: &Incoming| match m {
        Incoming::Welcome { spaces, .. } => {
            let mut spaces = spaces.clone();
            spaces.sort_by_key(|g| g.space);
            spaces
        }
        _ => Vec::new(),
    };
    a.is_some_and(|a| list(a) == list(b))
}

/// How far a handshake's catch-up brought the device: per space, the last change seq and key seq it named.
#[derive(Default)]
struct Covered {
    changes: HashMap<SpaceId, teisync_foundation::Seq>,
    keys: HashMap<SpaceId, teisync_foundation::Seq>,
}

/// Where a handshake's catch-up is.
struct CatchingUp {
    /// What it told the device.
    covered: Covered,
    /// When the device was last known to be one of its account's.
    checked: Instant,
}

impl Covered {
    /// Counts what `catch_up` told the device.
    fn see(&mut self, catch_up: &[Incoming]) {
        let raise = |m: &mut HashMap<SpaceId, teisync_foundation::Seq>, space, seq| {
            let e = m.entry(space).or_default();
            *e = (*e).max(seq);
        };
        for msg in catch_up {
            match msg {
                Incoming::Changes { space, after, changes } => {
                    raise(&mut self.changes, *space, changes.last().map_or(*after, |(s, _)| *s));
                }
                Incoming::Poke { space, seq } => raise(&mut self.changes, *space, *seq),
                Incoming::KeyPoke { space, seq } => raise(&mut self.keys, *space, *seq),
                _ => {}
            }
        }
    }
}

impl<S: SyncStore, A: Authenticator, B: Bus> Gateway<S, A, B> {
    /// Serves one connection until either side closes it. `rx` brings the device's frames, `tx` (from
    /// [`outbound`] with [`Gateway::bounds`]) takes the server's. Everything it logs is inside a `conn` span with a
    /// process-unique id.
    pub async fn serve(&self, rx: mpsc::Receiver<Vec<u8>>, tx: OutTx) {
        self.serve_from(None, rx, tx).await;
    }

    /// [`Gateway::serve`] for a device at `ip` (the client's address, for the IP scope of rate limits).
    pub async fn serve_from(&self, ip: Option<IpAddr>, rx: mpsc::Receiver<Vec<u8>>, tx: OutTx) {
        let span = tracing::info_span!("conn", id = next_id());
        self.run(ip, rx, tx).instrument(span).await;
    }

    #[allow(clippy::too_many_lines)] // the connection's life, in order
    async fn run(&self, ip: Option<IpAddr>, mut rx: mpsc::Receiver<Vec<u8>>, tx: OutTx) {
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let mut conn = Conn {
            codec: ServerCodec::new(),
            epoch: epoch.0,
            tx,
            opened: false,
            reason: "client",
            buckets: ConnBuckets::default(),
            ip,
            read_only: false,
            ins: self.inspect.clone(),
            who: None,
            cell: None,
            op: "hello",
            quiet: false,
            since_ms: self.clock.now_ms(),
            stop: self.drain.watch(),
            expires: None,
            waits: Waits::default(),
            pace: pace::Pace::default(),
        };

        // 1. Hello.
        let first = tokio::select! {
            r = tokio::time::timeout(self.timeouts.hello, rx.recv()) => match r {
                Ok(Some(bytes)) => {
                    metrics().frame("in", bytes.len());
                    decode_frame(&bytes).map_err(|_| ()).and_then(|f| conn.codec.decode(f).map_err(|_| ()))
                }
                Ok(None) | Err(_) => return,
            },
            // Shutting down: not signed in yet, so the close code says it all.
            Ok(_) = conn.stop.wait_for(|d| *d) => return,
        };
        let start = Instant::now();
        let Ok(Some(ClientFrame::Hello { msg, auth_token, .. })) = first else {
            conn.error(ErrorKind::Invalid, "the first message must be hello").await;
            return;
        };
        let principal = match self.auth.authenticate(&auth_token, self.clock.now_ms()).await {
            Ok(p) => p,
            Err(e) => {
                metrics().request("hello", false, start.elapsed());
                return conn.error(e.kind(), e.to_string()).await;
            }
        };
        conn.read_only = principal.read_only;
        let expires = tokio::time::Instant::now()
            + Duration::from_millis(principal.expires_at_ms.saturating_sub(self.clock.now_ms()));
        conn.expires = Some(expires);
        // The device's connects (its address's were counted at the upgrade), before the catch-up is read: the device
        // its token is bound to, else the one it names (counted within its account, so naming another account's
        // device drains nothing of theirs).
        let device = match &msg {
            Outgoing::Hello { device, .. } => principal.device.or(Some(*device)),
            _ => principal.device,
        };
        let who = Who::signed_in(principal.tenant, principal.account, device);
        conn.who = Some((principal.tenant, principal.account, device));
        conn.op = "connect";
        if let Err(r) = self.server.limiter().check(Limited::Connect, None, &who).await {
            metrics().request("hello", false, start.elapsed());
            metrics().limited(Limited::Connect.name(), r.scope);
            metrics().rate_limited(r.scope, "sync:connect".into());
            conn.reply_error(ErrorKind::Quota, r.message(), None, r.retry_after_ms).await;
            return;
        }
        conn.op = "hello";
        let greeting = match self.server.greet(principal.tenant, principal.account, &msg).await {
            Ok(r) => r,
            Err(CoreError::DeviceRevoked) => {
                metrics().request("hello", false, start.elapsed());
                conn.revoked().await;
                return;
            }
            Err(e) => {
                metrics().request("hello", false, start.elapsed());
                log_failure("hello", &e);
                return conn.error(e.kind(), e.to_string()).await;
            }
        };
        let Greeting { mut session, welcome, catch_up } = greeting;
        if principal.device.is_some_and(|d| d != session.device) {
            metrics().request("hello", false, start.elapsed());
            return conn.error(ErrorKind::Forbidden, "the token is for another device").await;
        }

        // 2. Subscribe before sending catch-up, so nothing committed in between is missed: each space, and the
        //    account's own topic (key events for it).
        let (bus_tx, mut bus_rx) = mpsc::channel::<(Option<SpaceId>, Delivery)>(self.bounds.send_frames);
        let mut live = Live { tx: bus_tx, forwarders: HashMap::new() };
        // Archived spaces of a feed session sleep: not followed until they move (design §6.3).
        let awake = session.spaces.iter().copied().filter(|s| !session.asleep.as_ref().is_some_and(|a| a.contains(s)));
        let topics = std::iter::once(None).chain(awake.map(Some));
        for space in topics.collect::<Vec<_>>() {
            if !self.forward(session.tenant, session.account, space, &mut live).await {
                metrics().request("hello", false, start.elapsed());
                return conn.error(ErrorKind::Retry, "the server is busy").await;
            }
        }
        metrics().request("hello", true, start.elapsed());
        metrics().connection_opened();
        conn.opened = true;
        conn.who = Some((session.tenant, session.account, Some(session.device)));
        if let Outgoing::Hello { schema, cursors, .. } = &msg {
            let who = (session.tenant, session.account, session.device);
            conn.cell = Some(self.inspect.opened(who, conn.read_only, *schema, &session.spaces, cursors));
        }
        tracing::debug!("connection open");
        let granted = welcome.first().cloned();
        // The account feed's cursor, once the device reads it: what moved since is sent as a partial list.
        let mut feed_cursor = feed_of(granted.as_ref()).map(|f| f.cursor.clone());
        if !conn.send(welcome).await {
            return;
        }
        // The catch-up, a page at a time: each is read once the one before is queued.
        let mut catching = CatchingUp { covered: Covered::default(), checked: Instant::now() };
        for step in catch_up {
            if !self.catch_up(&mut conn, &session, step, &mut catching).await {
                return;
            }
        }
        let covered = catching.covered;
        // The handshake was read before the subscriptions above: what was committed in between reached neither.
        if let Some(cursor) = &mut feed_cursor {
            if !self.feed_past(&mut conn, &session, cursor, granted.as_ref()).await {
                return;
            }
        } else if !self.poke_past(&mut conn, &session, &covered).await {
            return;
        }
        let (win_tx, mut win_rx) = mpsc::channel::<u64>(self.bounds.send_frames);
        let mut windows = LiveWindows::default();
        let (provided_tx, mut provided_rx) = mpsc::channel::<(u64, ProvidedAnswer)>(MAX_PROVIDED_IN_FLIGHT);
        let provided = Provided { tx: provided_tx, asks: std::sync::Mutex::default() };
        let (rule_tx, mut rule_rx) = mpsc::channel::<RulePoke>(self.bounds.send_frames);
        let mut rules = LiveRules::default();
        let mut eph =
            ephemeral::Ephemerals::new(self.bus.clone(), session.tenant, session.device, session.account, conn.epoch);

        // 3–5.
        let renew = principal
            .renew_at_ms
            .map(|at| tokio::time::Instant::now() + Duration::from_millis(at.saturating_sub(self.clock.now_ms())));
        let mut idle_at = Instant::now() + self.timeouts.idle;
        // When to send the account's list of spaces again, after something about them changed.
        let mut regrant_at: Option<Instant> = None;
        // A change between the handshake's reads and the subscriptions above reached neither (a feed session
        // heard of it above).
        let mut regranted = match self.server.regrant(&session).await {
            _ if feed_cursor.is_some() => Instant::now(),
            Ok(now) if same_grants(granted.as_ref(), &now) => Instant::now(),
            Ok(now) => {
                if !conn.send(vec![now]).await {
                    return;
                }
                Instant::now()
            }
            Err(_) => {
                regrant_at = Some(Instant::now() + REGRANT_EVERY);
                Instant::now()
            }
        };
        // What the connection watches is refreshed, and the watcher counts of channels it speaks on are checked.
        let mut refresh = tokio::time::interval(ephemeral::REFRESH);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        if *conn.stop.borrow_and_update() {
            return self.go_elsewhere(&mut conn).await;
        }
        loop {
            let again = rules.2.next(|id| conn.waits.has(id));
            tokio::select! {
                frame = rx.recv() => {
                    let Some(bytes) = frame else { return };
                    idle_at = Instant::now() + self.timeouts.idle;
                    if let Some(c) = &conn.cell {
                        c.heard(self.inspect.now());
                    }
                    metrics().frame("in", bytes.len());
                    let mut subs = Subs {
                        windows: &mut windows,
                        win_tx: &win_tx,
                        rules: &mut rules,
                        rule_tx: &rule_tx,
                        provided: &provided,
                    };
                    if !self.on_frame(&mut conn, &session, &bytes, &mut subs, &mut eph).await {
                        return;
                    }
                }
                Some((id, space, bucket)) = rule_rx.recv() => {
                    // A bucket the device reads changed: send its new rows from where the device got to. One waiting
                    // its turn, or to be tried again, is read to the end anyway.
                    if rules.1.contains(&(id, space, bucket)) || rules.2.0.contains_key(&(id, Some((space, bucket)))) {
                        continue;
                    }
                    if !self.reread_rules(&mut conn, &session, &mut rules, &rule_tx, id, Some((space, bucket))).await {
                        return;
                    }
                }
                () = std::future::ready(()), if !rules.1.is_empty() => {
                    let Some((id, space, bucket)) = rules.1.pop_front() else { continue };
                    if !self.reread_rules(&mut conn, &session, &mut rules, &rule_tx, id, Some((space, bucket))).await {
                        return;
                    }
                }
                () = tokio::time::sleep_until(again.map_or(expires, |(at, _)| at)), if again.is_some() => {
                    let Some((_, read @ (id, only))) = again else { continue };
                    let ok = if rules.0.contains_key(&id) {
                        self.reread_rules(&mut conn, &session, &mut rules, &rule_tx, id, only).await
                    } else if windows.0.contains_key(&id) && only.is_none() {
                        self.reread_window(&mut conn, &session, id, &mut windows, &mut rules.2).await
                    } else {
                        // Nobody's any more.
                        rules.2.0.remove(&read);
                        true
                    };
                    if !ok {
                        return;
                    }
                }
                waited = conn.waits.next(self.server.reads(), reads_as(&session), self.bounds.window_wait) => {
                    if !self.window_waited(&mut conn, &session, waited, &mut windows, &win_tx, &mut rules.2).await {
                        return;
                    }
                }
                Some((number, (ask, ranked))) = provided_rx.recv() => {
                    // The app's backend ranked a window the device subscribed to; the next one waiting asks now.
                    let asked = provided.asks().answered(ask.id, number);
                    self.ask_waiting(&session, &provided);
                    if !asked {
                        continue;
                    }
                    if !self.window(&mut conn, &session, ask, Some(ranked), &mut windows, &win_tx).await {
                        return;
                    }
                }
                Some(id) = win_rx.recv() => {
                    // The window was published again: send the new list. One waiting to be tried again is read then.
                    if rules.2.0.contains_key(&(id, None)) {
                        continue;
                    }
                    if !self.reread_window(&mut conn, &session, id, &mut windows, &mut rules.2).await {
                        return;
                    }
                }
                Some((tag, d)) = bus_rx.recv() => {
                    let ok = match tag {
                        // Queued before the connection left the space: dropped.
                        Some(space) if !live.follows(space) => true,
                        Some(space) => self.on_space_event(&mut conn, &session, space, d).await,
                        None => {
                            if signal::changes_grants(&d) {
                                let soon = (Instant::now() + REGRANT_AFTER).max(regranted + REGRANT_EVERY);
                                regrant_at.get_or_insert(soon);
                            }
                            let before = session.spaces.clone();
                            let membership = is_membership(&d);
                            let ok = self.on_account_event(&mut conn, &mut session, d, &mut live, &mut eph).await;
                            if let Some(c) = conn.cell.as_ref().filter(|_| before != session.spaces) {
                                c.spaces(&session.spaces);
                            }
                            // Joined or left a space, or a role changed: every sync-rule subscription resolves
                            // again, so the device drops what it held of a space it left, and moves to the
                            // visibility buckets of its new role (design §6.3.2).
                            if ok && (before != session.spaces || membership) {
                                let ids: Vec<u64> = rules.0.keys().copied().collect();
                                let mut ok = true;
                                for id in ids {
                                    ok = ok && self.reread_rules(&mut conn, &session, &mut rules, &rule_tx, id, None).await;
                                }
                                // Windows cut restricted records by role too: each is sent again for the new one.
                                if membership {
                                    let ids: Vec<u64> = windows.0.keys().copied().collect();
                                    for id in ids {
                                        ok = ok && self.reread_window(&mut conn, &session, id, &mut windows, &mut rules.2).await;
                                    }
                                }
                                ok
                            } else {
                                ok
                            }
                        }
                    };
                    if !ok {
                        return;
                    }
                }
                _ = refresh.tick(), if eph.active() => {
                    for (space, channel) in eph.pending() {
                        if self.server.may_watch(&session, space, &channel).await.is_ok() {
                            eph.watch(space, channel).await;
                        }
                    }
                    let told = eph.refresh(None).await;
                    if !told.is_empty() && !conn.send(told).await {
                        return;
                    }
                }
                () = tokio::time::sleep_until(regrant_at.unwrap_or(expires)), if regrant_at.is_some() => {
                    regranted = Instant::now();
                    regrant_at = None;
                    if let Some(cursor) = &mut feed_cursor {
                        match self.server.feed_since(&session, cursor).await {
                            Ok(Some(list)) => {
                                if let Some(f) = feed_of(list.first()) {
                                    cursor.clone_from(&f.cursor);
                                }
                                let moved = listed_awake(list.first());
                                if !conn.send(list).await {
                                    return;
                                }
                                // A sleeping space that moved (made active again) is followed from now on.
                                if moved.iter().any(|s| !live.follows(*s))
                                    && !self.refollow(&mut conn, &mut session, &mut live, &mut eph).await
                                {
                                    return;
                                }
                            }
                            Ok(None) => {}
                            Err(_) => regrant_at = Some(regranted + REGRANT_EVERY),
                        }
                        continue;
                    }
                    match self.server.regrant(&session).await {
                        Ok(list) => {
                            if !conn.send(vec![list]).await {
                                return;
                            }
                        }
                        Err(_) => regrant_at = Some(regranted + REGRANT_EVERY),
                    }
                }
                () = tokio::time::sleep_until(expires) => {
                    self.ended(&mut conn, Ended::Expired).await;
                    return;
                }
                () = tokio::time::sleep_until(renew.unwrap_or(expires)), if renew.is_some() => {
                    conn.close("renew", ErrorKind::Retry, "sign in again").await;
                    return;
                }
                () = tokio::time::sleep_until(idle_at) => {
                    conn.close("idle", ErrorKind::Retry, "nothing heard from the device").await;
                    return;
                }
                Ok(()) = conn.stop.changed() => {
                    if *conn.stop.borrow_and_update() {
                        return self.go_elsewhere(&mut conn).await;
                    }
                }
            }
        }
    }

    /// Sends one step of the handshake's catch-up; `false` ends the connection (the device comes back, from where these
    /// pages brought it).
    async fn catch_up(&self, conn: &mut Conn, session: &Session, step: CatchUp, at: &mut CatchingUp) -> bool {
        if *conn.stop.borrow() {
            return self.ended(conn, Ended::Stopping).await;
        }
        let (msgs, room) = match step {
            CatchUp::Say(msg) => (vec![msg], None),
            CatchUp::Pull { space, after } => {
                let room = conn.room(self.server.reads(), reads_as(session), self.server.pull_room()).await;
                let mut room = match room {
                    Ok(Ok(room)) => room,
                    Ok(Err(full)) => {
                        conn.reason = "reads";
                        conn.reads_full(&full, None).await;
                        return false;
                    }
                    Err(ended) => return self.ended(conn, ended).await,
                };
                // The account's own topic is read once the catch-up is sent: storage says meanwhile whether the
                // device is still one of the account's.
                if at.checked.elapsed() >= DEVICE_CHECK_EVERY {
                    at.checked = Instant::now();
                    match self.server.still_registered(session).await {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::Unauthorized => return conn.session_over(&e).await,
                        Err(e) => return self.catch_up_failed(conn, &e).await,
                    }
                }
                let page = PageIn { room: &mut room, snapshot: conn.pace.page() };
                match self.server.pull_in(session, space, after, Some(page)).await {
                    Ok(msgs) => (msgs, Some(room)),
                    // Left or deleted since the handshake listed it: the account's own topic says so next.
                    Err(e) if matches!(e.kind(), ErrorKind::Forbidden | ErrorKind::NotFound) => return true,
                    Err(e) => return self.catch_up_failed(conn, &e).await,
                }
            }
        };
        at.covered.see(&msgs);
        conn.send_held(msgs, room).await
    }

    /// Ends a connection whose catch-up couldn't be read. It says when to come back: the device has its `Welcome`, after
    /// which its own waits start from the shortest again.
    async fn catch_up_failed(&self, conn: &mut Conn, e: &CoreError) -> bool {
        log_failure("hello", e);
        conn.reply_error(e.kind(), e.to_string(), None, retry_after_ms()).await;
        false
    }

    /// Ends a connection, telling the device why where it can; `false`.
    async fn ended(&self, conn: &mut Conn, why: Ended) -> bool {
        match why {
            Ended::Gone => false,
            Ended::Stopping => {
                self.go_elsewhere(conn).await;
                false
            }
            Ended::Expired => conn.close("expired", ErrorKind::Unauthorized, "the token expired").await,
        }
    }

    /// The server is shutting down: asks the device to reconnect after a short, spread-out wait (to another node).
    async fn go_elsewhere(&self, conn: &mut Conn) {
        let wait = teisync_server_core::spread_ms(RECONNECT_SPREAD_MS);
        conn.reason = "shutdown";
        conn.quiet = true;
        conn.reply_error(ErrorKind::Retry, "the server is restarting; connect again", None, wait).await;
    }

    /// A delivery on a space's topic; `false` ends the connection.
    async fn on_space_event(&self, conn: &mut Conn, session: &Session, space: SpaceId, d: Delivery) -> bool {
        match d {
            Delivery::Event(BusEvent { payload: Some(p), seq, .. }) => {
                if let Some(c) = &conn.cell {
                    c.served(space, seq);
                }
                conn.raw(p.to_vec(), None).await
            }
            Delivery::Event(ev) => conn.send(vec![Incoming::Poke { space, seq: ev.seq }]).await,
            Delivery::Lagged { .. } => {
                metrics().bus_lagged("space");
                match self.server.store().space_head(session.tenant, space).await {
                    Ok(h) => conn.send(vec![Incoming::Poke { space, seq: h.seq }]).await,
                    Err(_) => true,
                }
            }
        }
    }

    /// A delivery on the account's topic: a key event for it (sent on to the device) or a signal. A lost event
    /// re-reads the account's spaces and pokes every space's key log. `false` ends the connection.
    async fn on_account_event(
        &self,
        conn: &mut Conn,
        session: &mut Session,
        d: Delivery,
        live: &mut Live,
        eph: &mut ephemeral::Ephemerals<B>,
    ) -> bool {
        match d {
            Delivery::Event(BusEvent { payload: Some(p), .. }) if signal::Signal::is_signal(&p) => {
                match signal::Signal::decode(&p) {
                    // It may have brought the space's children too.
                    Some(signal::Signal::Joined(_)) => self.refollow(conn, session, live, eph).await,
                    // Fail closed: leaving needs no lookup. The account may still be in the space through its parent,
                    // and is out of the space's children unless it is in them itself: storage says.
                    Some(signal::Signal::Left(space)) => {
                        live.leave(session, space);
                        eph.leave(space).await;
                        self.refollow(conn, session, live, eph).await
                    }
                    Some(signal::Signal::Reauthenticate(device)) if device == session.device => {
                        conn.close("reauth", ErrorKind::Retry, "the credential changed: connect again").await
                    }
                    Some(signal::Signal::DeviceRemoved(device)) if device == session.device => conn.revoked().await,
                    Some(signal::Signal::AccountErased(account)) if account == session.account => {
                        conn.close("erased", ErrorKind::Unauthorized, "this account was erased").await
                    }
                    Some(signal::Signal::SignedOut(account)) if account == session.account => {
                        conn.close("signed_out", ErrorKind::Unauthorized, "signed out everywhere: sign in again").await
                    }
                    // Another device of the account was removed: reconnecting has this device check the account's
                    // devices and move its keys on if the removed one still holds them (design §7.3).
                    Some(signal::Signal::DeviceRemoved(_)) => {
                        conn.close("devices", ErrorKind::Retry, "a device of this account was removed").await
                    }
                    // After `Regranted` the list of spaces goes out again soon ([`REGRANT_AFTER`]).
                    Some(
                        signal::Signal::Regranted(_)
                        | signal::Signal::AccountErased(_)
                        | signal::Signal::SignedOut(_)
                        | signal::Signal::Reauthenticate(_),
                    )
                    | None => true,
                }
            }
            Delivery::Event(BusEvent { payload: Some(p), .. }) => conn.raw(p.to_vec(), None).await,
            Delivery::Event(_) => self.resync(conn, session, live, eph).await,
            Delivery::Lagged { .. } => {
                metrics().bus_lagged("account");
                self.resync(conn, session, live, eph).await
            }
        }
    }

    /// Follows exactly the spaces the account is an active member of now, itself or through a parent (signals are hints;
    /// storage decides), and pokes the device to pull each one it joined. When storage can't say, the connection ends
    /// (fail closed); the device reconnects. `false` ends the connection.
    async fn refollow(
        &self,
        conn: &mut Conn,
        session: &mut Session,
        live: &mut Live,
        eph: &mut ephemeral::Ephemerals<B>,
    ) -> bool {
        let Ok(now) = self.server.store().account_space_infos(session.tenant, session.account).await else {
            return conn.close("error", ErrorKind::Retry, "reconnect").await;
        };
        // A feed session leaves archived spaces asleep (design §6.3).
        let archived: Vec<SpaceId> =
            now.iter().filter(|(i, _)| i.status == SpaceStatus::Archived).map(|(i, _)| i.id).collect();
        let now: Vec<SpaceId> = now.into_iter().map(|(i, _)| i.id).collect();
        for gone in session.spaces.clone().into_iter().filter(|s| !now.contains(s)) {
            live.leave(session, gone);
            eph.leave(gone).await;
        }
        if let Some(asleep) = &mut session.asleep {
            asleep.retain(|s| now.contains(s));
        }
        for space in now {
            if live.follows(space) {
                continue;
            }
            if !session.spaces.contains(&space) {
                session.spaces.push(space);
            }
            if let Some(asleep) = &mut session.asleep {
                if archived.contains(&space) {
                    if !asleep.contains(&space) {
                        asleep.push(space);
                    }
                    continue;
                }
                asleep.retain(|s| *s != space);
            }
            if !self.forward(session.tenant, session.account, Some(space), live).await {
                return conn.close("error", ErrorKind::Retry, "the server is busy").await;
            }
            let mut pokes = Vec::new();
            if let Ok(h) = self.server.store().space_head(session.tenant, space).await {
                pokes.push(Incoming::Poke { space, seq: h.seq });
            }
            // A private space joined through its parent: nothing else tells the device of its key log.
            if let Ok(seq) = self.server.store().key_head(session.tenant, space).await
                && seq > teisync_foundation::Seq::ZERO
            {
                pokes.push(Incoming::KeyPoke { space, seq });
            }
            if !pokes.is_empty() && !conn.send(pokes).await {
                return false;
            }
        }
        true
    }

    /// For a session that reads the account feed (design §6.3): what moved after the handshake's reads, as a partial
    /// list, leaving out the spaces the handshake's list already named as they are; `cursor` moves on. Called once
    /// the connection follows its spaces, so anything later arrives as a live event; `false` ends the connection.
    async fn feed_past(
        &self,
        conn: &mut Conn,
        session: &Session,
        cursor: &mut Vec<u8>,
        granted: Option<&Incoming>,
    ) -> bool {
        let mut list = match self.server.feed_since(session, cursor).await {
            Ok(Some(list)) => list,
            Ok(None) => return true,
            Err(_) => return conn.close("error", ErrorKind::Retry, "reconnect").await,
        };
        let mut quiet = false;
        if let Some(Incoming::Welcome { spaces, feed: Some(f), .. }) = list.first_mut() {
            cursor.clone_from(&f.cursor);
            if let Some(Incoming::Welcome { spaces: had, feed: Some(had_feed), .. }) = granted {
                let sent: HashMap<SpaceId, (&SpaceGrant, (Seq, Seq))> =
                    had.iter().zip(had_feed.heads.iter().copied()).map(|(g, h)| (g.space, (g, h))).collect();
                let (mut kept, mut heads) = (Vec::new(), Vec::new());
                for (g, h) in std::mem::take(spaces).into_iter().zip(std::mem::take(&mut f.heads)) {
                    if sent.get(&g.space) != Some(&(&g, h)) {
                        kept.push(g);
                        heads.push(h);
                    }
                }
                (*spaces, f.heads) = (kept, heads);
            }
            quiet = spaces.is_empty() && f.left.is_empty();
        }
        if quiet && list.len() == 1 {
            return true;
        }
        conn.send(list).await
    }

    /// Pokes what moved on after a handshake's catch-up was read: a space's log or key log whose head is now
    /// past what the catch-up told the device. Called once the connection follows its spaces, so anything later
    /// arrives as a live event; `false` ends the connection.
    async fn poke_past(&self, conn: &mut Conn, session: &Session, covered: &Covered) -> bool {
        let mut pokes = Vec::new();
        for (&space, &seq) in &covered.changes {
            if let Ok(h) = self.server.store().space_head(session.tenant, space).await
                && h.seq > seq
            {
                pokes.push(Incoming::Poke { space, seq: h.seq });
            }
        }
        if let Ok(keys) = self.server.key_pokes(session.tenant, session.account).await {
            pokes.extend(keys.into_iter().filter(|p| match p {
                Incoming::KeyPoke { space, seq } => covered.keys.get(space).is_none_or(|had| seq > had),
                _ => false,
            }));
        }
        pokes.is_empty() || conn.send(pokes).await
    }

    /// After lost account events: does what a lost signal would have (from storage: this device removed, the
    /// account erased, another of its devices removed), follows the account's spaces from storage, and pokes every
    /// key log.
    async fn resync(
        &self,
        conn: &mut Conn,
        session: &mut Session,
        live: &mut Live,
        eph: &mut ephemeral::Ephemerals<B>,
    ) -> bool {
        // Signals lost while the bus was away: storage says what they would have. Fail closed when it can't.
        let Ok(devices) = self.server.store().account_devices(session.tenant, session.account).await else {
            return conn.close("error", ErrorKind::Retry, "reconnect").await;
        };
        let mine = devices.iter().find(|d| d.device == session.device);
        if mine.is_some_and(|d| d.revoked_ms.is_some()) {
            return conn.revoked().await;
        }
        if mine.is_none() && session.sign_key.is_some() {
            // Registered at the handshake and gone now: erasing the account removes its devices.
            return conn.close("erased", ErrorKind::Unauthorized, "this account was erased").await;
        }
        let since = i64::try_from(conn.since_ms).unwrap_or(i64::MAX);
        if devices.iter().any(|d| d.device != session.device && d.revoked_ms.is_some_and(|at| at >= since)) {
            // As for `DeviceRemoved` of another device: reconnecting has this one check where its keys are.
            return conn.close("devices", ErrorKind::Retry, "a device of this account was removed").await;
        }
        if !self.refollow(conn, session, live, eph).await {
            return false;
        }
        match self.server.key_pokes(session.tenant, session.account).await {
            Ok(pokes) => conn.send(pokes).await,
            Err(_) => true,
        }
    }

    /// Answers a `Subscribe`: a sync-rule stream's bucket pages, or a window; `false` ends the connection.
    async fn on_subscribe(
        &self,
        conn: &mut Conn,
        session: &Session,
        msg: Outgoing,
        subs: &mut Subs<'_>,
        op: &'static str,
        start: Instant,
    ) -> bool {
        // Windows the app's backend is ranking, or waiting their turn or for room, count too: each becomes a live window.
        let (held, ranking) = {
            let asks = subs.provided.asks();
            let new = |i: &u64| !subs.windows.0.contains_key(i);
            let ranking = asks.asking.keys().filter(|i| new(i)).count()
                + asks.waiting.iter().filter(|w| new(&w.id)).count()
                + conn.waits.ids().filter(new).count();
            let held = |i: &u64| asks.asked(*i).is_some() || conn.waits.has(*i);
            (if let Outgoing::Subscribe { id, .. } = &msg { held(id) } else { false }, ranking)
        };
        if let Outgoing::Subscribe { id, .. } = &msg
            && !subs.windows.0.contains_key(id)
            && !subs.rules.0.contains_key(id)
            && !held
            && subs.windows.0.len() + subs.rules.0.len() + ranking >= self.bounds.max_subscriptions
        {
            metrics().limited("subscribe", "connection");
            let message = format!("at most {} live subscriptions per connection", self.bounds.max_subscriptions);
            return conn.send(vec![Incoming::StreamError { id: *id, kind: ErrorKind::Quota, message }]).await;
        }
        let Outgoing::Subscribe { id, stream, params, have, have_filter, positions } = msg else { return true };
        let other = |s: &String, p: &BTreeMap<String, Value>| (s, p) != (&stream, &params);
        if subs.rules.0.get(&id).is_some_and(|live| other(&live.stream, &live.params))
            || subs.windows.0.get(&id).is_some_and(|(s, p, ..)| other(s, p))
            || conn.waits.asked(id).is_some_and(|ask| other(&ask.stream, &ask.params))
            || subs.provided.asks().asked(id).is_some_and(|(s, p)| other(s, p))
        {
            // The id stands for something else from now on.
            subs.forget(&mut conn.waits, id);
        }
        {
            let before = subs.rules.0.get(&id).map(|live| live.positions.clone()).unwrap_or_default();
            let mut pages = RulePages::new(conn, self.server.reads(), reads_as(session), false, before);
            let ruled = self.server.read_rules(session, id, &stream, &params, &positions, None, &mut pages).await;
            let (ended, sent) = (pages.ended, pages.sent);
            if let Some(why) = ended {
                return self.ended(conn, why).await;
            }
            if matches!(ruled, Ok(Some(_))) {
                conn.waits.forget(id);
                let (stream, params) = (stream.clone(), params.clone());
                subs.rules.0.entry(id).or_insert_with(|| LiveRule::new(stream, params));
            }
            subs.rules.at(id, &sent);
            match ruled {
                Ok(Some(answer)) => {
                    metrics().request(op, true, start.elapsed());
                    return self.took_rules(conn, session, subs.rules, subs.rule_tx, id, answer, true).await;
                }
                Ok(None) => {}
                Err(e) if e.kind() == ErrorKind::Unauthorized => return conn.session_over(&e).await,
                Err(e) => {
                    metrics().request(op, false, start.elapsed());
                    log_failure(op, &e);
                    // The device asks once: what may work later is tried again here.
                    if e.kind().is_retryable() {
                        let again = subs.rules.ask_again(id, (stream, params), went_on(positions, &sent));
                        subs.rules.at(id, &sent);
                        return again || conn.reads_failed(&e).await;
                    }
                    return conn.send(vec![Incoming::StreamError { id, kind: e.kind(), message: e.to_string() }]).await;
                }
            }
            let have = teisync_server_core::Have::new(have, &have_filter);
            if self.server.provides(&stream) {
                // The app's backend may rank it: asked off the loop, so a slow backend never holds the connection.
                self.ask_provider(session, subs.provided, WindowAsk { id, stream, params, have, op, start });
                return true;
            }
            let ask = WindowAsk { id, stream, params, have, op, start };
            self.window(conn, session, ask, None, subs.windows, subs.win_tx).await
        }
    }

    /// Asks for a window the provider may rank on a task of its own, or after those already asking; its answer comes
    /// back on `provided`. The subscription limit counts it meanwhile.
    fn ask_provider(&self, session: &Session, provided: &Provided, ask: WindowAsk) {
        {
            let mut asks = provided.asks();
            // Asked again while its answer is on the way: that answer serves both.
            if asks.asking.contains_key(&ask.id) {
                return;
            }
            // Asked again while waiting its turn: the latest ask takes its place.
            if let Some(w) = asks.waiting.iter_mut().find(|w| w.id == ask.id) {
                *w = ask;
                return;
            }
            asks.waiting.push_back(ask);
        }
        self.ask_waiting(session, provided);
    }

    /// Starts the waiting asks for the app's backend, in order, while fewer than [`MAX_PROVIDED_IN_FLIGHT`] are
    /// on the way.
    fn ask_waiting(&self, session: &Session, provided: &Provided) {
        let mut asks = provided.asks();
        while asks.on_the_way < MAX_PROVIDED_IN_FLIGHT {
            let Some(ask) = asks.waiting.pop_front() else { break };
            asks.last += 1;
            asks.on_the_way += 1;
            let number = asks.last;
            asks.asking.insert(ask.id, (number, ask.stream.clone(), ask.params.clone()));
            let (server, tx, session) = (self.server.clone(), provided.tx.clone(), session.clone());
            tokio::spawn(async move {
                let ranked = server.rank_window(&session, ask.id, &ask.stream, &ask.params).await;
                let _ = tx.send((number, (ask, ranked))).await;
            });
        }
    }

    /// Reads the window of a subscription (as the provider `ranked` it, else as it is published) and sends it; without room
    /// for it now, once there is some, beside the connection's loop.
    async fn window(
        &self,
        conn: &mut Conn,
        session: &Session,
        ask: WindowAsk,
        ranked: Option<Result<Ranked, CoreError>>,
        windows: &mut LiveWindows,
        win_tx: &mpsc::Sender<u64>,
    ) -> bool {
        let ranked = ranked.unwrap_or(Ok(Ranked::Published));
        // What it waited for before is answered by this.
        conn.waits.forget(ask.id);
        let (reads, by) = (self.server.reads(), reads_as(session));
        let room = match &ranked {
            Ok(Ranked::Refused(_)) | Err(_) => None,
            Ok(_) => reads.reserve_now(by, WINDOW_ROOM),
        };
        match ranked {
            Ok(ranked) if room.is_none() && !matches!(ranked, Ranked::Refused(_)) => {
                conn.waits.wait(ask.id, WindowRead::Ask(Box::new((ask, ranked))));
                true
            }
            ranked => self.asked_window(conn, session, (ask, ranked), room, windows, win_tx).await,
        }
    }

    /// Goes on with a window whose wait for room ended. Without any in all that time, the connection closes; `false` ends
    /// it.
    async fn window_waited(
        &self,
        conn: &mut Conn,
        session: &Session,
        waited: Waited,
        windows: &mut LiveWindows,
        win_tx: &mpsc::Sender<u64>,
        failed: &mut FailedReads,
    ) -> bool {
        match (waited.read, waited.room) {
            (WindowRead::Ask(asked), Ok(room)) => {
                let (ask, ranked) = *asked;
                self.asked_window(conn, session, (ask, Ok(ranked)), Some(room), windows, win_tx).await
            }
            (WindowRead::Again, Ok(room)) => {
                self.published_again(conn, session, waited.id, room, windows, failed).await
            }
            (read, Err(full)) => {
                if let WindowRead::Ask(asked) = read {
                    metrics().request(asked.0.op, false, asked.0.start.elapsed());
                }
                conn.reads_failed(&full.into()).await
            }
        }
    }

    /// Reads the window of a subscription in its `room`, sends it (or why there is none) and follows its announcements:
    /// also when it is refused as too large.
    async fn asked_window(
        &self,
        conn: &mut Conn,
        session: &Session,
        (WindowAsk { id, stream, params, have, op, start }, ranked): ProvidedAnswer,
        room: Option<ReadRoom>,
        windows: &mut LiveWindows,
        win_tx: &mpsc::Sender<u64>,
    ) -> bool {
        let result = async { self.server.read_window(session, id, &stream, &params, ranked?, &have).await }.await;
        metrics().request(op, result.is_ok(), start.elapsed());
        // The device said what it holds: that is what counts from now on, whatever the answer.
        if let Some(w) = windows.0.get_mut(&id) {
            w.3 = result.as_ref().map(|(_, held)| held.listed.iter().copied().collect()).unwrap_or_default();
        }
        match result {
            Ok((reply, held)) => {
                // One refused as too large is followed too: the app may publish a smaller one.
                if let Some(space) = held.space {
                    if let Some(c) = &conn.cell {
                        c.window(id, &stream);
                    }
                    self.follow_window(session, id, space, stream, params, held, windows, win_tx).await;
                }
                conn.send_held(vec![reply], room).await
            }
            Err(e) => {
                drop(room);
                log_failure("subscribe", &e);
                conn.send(vec![Incoming::StreamError { id, kind: e.kind(), message: e.to_string() }]).await
            }
        }
    }

    /// Answers one frame; `false` ends the connection.
    async fn on_frame(
        &self,
        conn: &mut Conn,
        session: &Session,
        bytes: &[u8],
        subs: &mut Subs<'_>,
        eph: &mut ephemeral::Ephemerals<B>,
    ) -> bool {
        let msg = match decode_frame(bytes).map_err(|_| ()).and_then(|f| conn.codec.decode(f).map_err(|_| ())) {
            Ok(Some(ClientFrame::Msg(m))) => m,
            Ok(Some(ClientFrame::Hello { .. })) => {
                return conn.close("protocol", ErrorKind::Invalid, "hello was already sent").await;
            }
            Ok(None) => return true,
            Err(()) => return conn.close("protocol", ErrorKind::Invalid, "unreadable frame").await,
        };
        let op = conn.asked(&msg);
        if let Some(l) = limited_op(&msg) {
            let who = Who::signed_in(session.tenant, session.account, Some(session.device)).from_ip(conn.ip);
            if let Err(r) = self.server.limiter().check(l, Some(&mut conn.buckets), &who).await {
                // The request is dropped, not queued; the device sends it again after the wait.
                metrics().limited(l.name(), r.scope);
                metrics().rate_limited(r.scope, sync_route(l).into());
                conn.reply_error(ErrorKind::Quota, r.message(), msg.about(), r.retry_after_ms).await;
                return true;
            }
        }
        if conn.read_only && !reads(&msg) {
            conn.error_about(ErrorKind::Forbidden, "this credential is read-only", msg.about()).await;
            return true;
        }
        let start = Instant::now();
        if let Outgoing::Ephemeral { space, channel, payload, ttl_ms, seq, links } = msg {
            let result = self.server.ephemeral(session, space, &channel, (payload, ttl_ms, seq)).await;
            metrics().request(op, result.is_ok(), start.elapsed());
            return match result {
                Ok((out, declared)) => {
                    // Over the channel's rate: dropped, as a radio drops a packet; the next one replaces it.
                    if eph.allow(space, &channel, declared.per_second) {
                        share_live::relay(&*self.bus, session.tenant, (&out, declared.max_bytes), links).await;
                        eph.fan_out(space, out).await;
                    }
                    // The first time it speaks there, the device hears at once how many watch.
                    let told = eph.refresh(Some((space, &channel))).await;
                    told.is_empty() || conn.send(told).await
                }
                Err(e) => {
                    log_failure(op, &e);
                    conn.error_about(e.kind(), e.to_string(), Some(About::Ephemeral(space))).await;
                    true
                }
            };
        }
        if let Outgoing::Watch { space, channel } = msg {
            let result = self.server.may_watch(session, space, &channel).await;
            metrics().request(op, result.is_ok(), start.elapsed());
            match result {
                Ok(_) => eph.watch(space, channel).await,
                // Not answered: a watch names no request, and an error about none would close the connection.
                // Nobody counts it, which is all a refusal would say. Not a member yet (an invite just accepted):
                // tried again at the next refreshes.
                Err(e) => {
                    log_failure(op, &e);
                    if e.kind() != ErrorKind::NotFound {
                        eph.watch_later(space, channel);
                    }
                }
            }
            return true;
        }
        if let Outgoing::Unwatch { space, channel } = &msg {
            eph.unwatch(*space, channel).await;
            metrics().request(op, true, start.elapsed());
            return true;
        }
        if let Outgoing::Subscribe { .. } = msg {
            return self.on_subscribe(conn, session, msg, subs, op, start).await;
        }
        if let Outgoing::Unsubscribe { id } = &msg {
            subs.forget(&mut conn.waits, *id);
        }
        self.request(conn, session, msg, op, start).await
    }

    /// Answers a push, a pull or a ping, in room of its own when it reads a page; `false` ends the connection.
    async fn request(
        &self,
        conn: &mut Conn,
        session: &Session,
        msg: Outgoing,
        op: &'static str,
        start: Instant,
    ) -> bool {
        let about = msg.about();
        if let Outgoing::PullSnapshot { space, after, .. } = &msg
            && *after != SnapshotPos::START
        {
            conn.pace.asked(*space, self.bounds.slow_send);
        }
        let snapshot = conn.pace.page();
        let (mut room, mut over) = (None, None);
        let result = async {
            if let Some(bytes) = self.server.room_for(&msg) {
                match conn.room(self.server.reads(), reads_as(session), bytes).await {
                    Ok(got) => room = Some(got?),
                    Err(why) => {
                        over = Some(why);
                        return Err(CoreError::Refused(ErrorKind::Retry, "the connection ends".into()));
                    }
                }
            }
            self.server.handle_in(session, msg, room.as_mut().map(|room| PageIn { room, snapshot })).await
        }
        .await;
        metrics().request(op, result.is_ok(), start.elapsed());
        if let Some(why) = over {
            return self.ended(conn, why).await;
        }
        match result {
            Ok((replies, pushed)) => {
                if let Some(p) = &pushed {
                    count_push(p);
                    for l in &p.limited {
                        metrics().plan_limited(l.scope, l.limit);
                    }
                }
                count_snapshots(&replies);
                let ok = conn.send_held(replies, room).await;
                if let Some(p) = pushed {
                    self.publish(session.tenant, p).await;
                }
                ok
            }
            Err(e) => {
                conn.failed(op, &e, about).await;
                true
            }
        }
    }

    /// Sends subscription `id`'s window again, as published now; without room for it now, once there is some, beside the
    /// connection's loop. `false` ends the connection.
    async fn reread_window(
        &self,
        conn: &mut Conn,
        session: &Session,
        id: u64,
        windows: &mut LiveWindows,
        failed: &mut FailedReads,
    ) -> bool {
        // One that waits is read as it is then.
        if conn.waits.has(id) {
            return true;
        }
        let (reads, by) = (self.server.reads(), reads_as(session));
        let Some(room) = reads.reserve_now(by, WINDOW_ROOM) else {
            conn.waits.wait(id, WindowRead::Again);
            return true;
        };
        self.published_again(conn, session, id, room, windows, failed).await
    }

    /// Reads subscription `id`'s window in `room` and sends what is new. Only a published one: a poke never makes every
    /// subscriber's connection call the app's backend. A read that fails is tried again later; one that keeps failing
    /// closes the connection. `false` ends the connection.
    async fn published_again(
        &self,
        conn: &mut Conn,
        session: &Session,
        id: u64,
        room: ReadRoom,
        windows: &mut LiveWindows,
        failed: &mut FailedReads,
    ) -> bool {
        let Some((stream, params, _, have)) = windows.0.get_mut(&id) else {
            failed.0.remove(&(id, None));
            return true;
        };
        let known = teisync_server_core::Have::exact(have.iter().copied());
        match self.server.published_window(session, id, stream, params, &known).await {
            Ok(window) => {
                failed.0.remove(&(id, None));
                let Some((reply, held)) = window else { return true };
                // Refused, the device keeps what it has.
                if matches!(reply, Incoming::Window { .. }) {
                    *have = held.listed.into_iter().collect();
                }
                conn.send_held(vec![reply], Some(room)).await
            }
            Err(e) => {
                drop(room);
                log_failure("subscribe", &e);
                failed.failed((id, None), Instant::now()) || conn.reads_failed(&e).await
            }
        }
    }

    /// Reads a sync-rule subscription again with the positions this connection sent the device: a few pages of one
    /// bucket (`only`, after a poke), which takes its turn again when more follow, or all of them with a new stream
    /// status (after joining or leaving a space). A read that fails, also for want of memory, is tried again later; one
    /// that keeps failing closes the connection. `false` ends the connection.
    async fn reread_rules(
        &self,
        conn: &mut Conn,
        session: &Session,
        rules: &mut LiveRules,
        rule_tx: &mpsc::Sender<RulePoke>,
        id: u64,
        only: Option<(SpaceId, BucketId)>,
    ) -> bool {
        let Some(live) = rules.0.get(&id) else {
            rules.2.0.remove(&(id, only));
            return true;
        };
        // All of it is read from where the device last asked, if that ask waits for its answer.
        let from = live.ask.as_ref().filter(|_| only.is_none()).unwrap_or(&live.positions);
        let (stream, params, positions) = (live.stream.clone(), live.params.clone(), from.clone());
        // After a poke, a page that says nothing new is noise to the device.
        let before = if only.is_some() { Vec::new() } else { live.positions.clone() };
        let mut pages = RulePages::new(conn, self.server.reads(), reads_as(session), only.is_some(), before);
        let read = self.server.read_rules(session, id, &stream, &params, &positions, only, &mut pages).await;
        let (ended, more, sent) = (pages.ended, pages.more, pages.sent);
        if let Some(why) = ended {
            return self.ended(conn, why).await;
        }
        rules.at(id, &sent);
        if read.is_ok() {
            rules.2.0.remove(&(id, only));
        }
        match read {
            Ok(Some(answer)) => {
                let ok = self.took_rules(conn, session, rules, rule_tx, id, answer, only.is_none()).await;
                if let Some((space, bucket)) = only.filter(|_| more) {
                    rules.1.push_back((id, space, bucket));
                }
                ok
            }
            // The stream is gone (a new schema): the device asks again when it reconnects.
            Ok(None) => true,
            Err(e) if e.kind() == ErrorKind::Unauthorized => conn.session_over(&e).await,
            Err(e) => {
                log_failure("subscribe", &e);
                if let Some(live) = rules.0.get_mut(&id).filter(|_| only.is_none()) {
                    live.ask = live.ask.take().map(|from| went_on(from, &sent));
                }
                rules.2.failed((id, only), Instant::now()) || conn.reads_failed(&e).await
            }
        }
    }

    /// Sends a sync-rule answer and keeps what it says: the positions sent, and (for a whole answer) the buckets
    /// to follow. `false` ends the connection.
    #[allow(clippy::too_many_arguments)]
    async fn took_rules(
        &self,
        conn: &mut Conn,
        session: &Session,
        rules: &mut LiveRules,
        rule_tx: &mpsc::Sender<RulePoke>,
        id: u64,
        answer: RuleAnswer,
        whole: bool,
    ) -> bool {
        let refused = answer.msgs.iter().any(|m| matches!(m, Incoming::StreamError { .. }));
        if refused {
            if let Some(c) = &conn.cell {
                c.unsubscribed(id);
            }
            rules.forget(id);
            return conn.send(answer.msgs).await;
        }
        let Some(live) = rules.0.get_mut(&id) else { return conn.send(answer.msgs).await };
        if whole {
            live.ask = None;
            rules.2.0.remove(&(id, None));
            let now: HashSet<(SpaceId, BucketId)> = answer.positions.iter().map(|(s, b, _)| (*s, *b)).collect();
            live.follows.retain(|k, h| {
                let keep = now.contains(k);
                if !keep {
                    h.abort();
                }
                keep
            });
            for &(space, bucket) in &now {
                if live.follows.contains_key(&(space, bucket)) {
                    continue;
                }
                let Ok(mut sub) = self.bus.subscribe(&bucket_topic(session.tenant, space, bucket)).await else {
                    return conn.close("error", ErrorKind::Retry, "the server is busy").await;
                };
                let tx = rule_tx.clone();
                let h = tokio::spawn(async move {
                    // The bucket was read before it was followed: a commit in between told nobody here.
                    if tx.send((id, space, bucket)).await.is_err() {
                        return;
                    }
                    while let Some(d) = sub.next().await {
                        if matches!(d, Delivery::Lagged { .. }) {
                            metrics().bus_lagged("bucket");
                        }
                        if tx.send((id, space, bucket)).await.is_err() {
                            break;
                        }
                    }
                });
                live.follows.insert((space, bucket), h);
            }
            // Buckets it no longer reads go; the others are where its pages brought them.
            live.positions.retain(|(s, b, _)| now.contains(&(*s, *b)));
        }
        if let Some(c) = &conn.cell {
            c.rules(id, &live.stream, &live.positions);
        }
        conn.send(answer.msgs).await
    }

    /// Follows a window's announcements for subscription `id`, so a new publish reaches the device, one since `held` was
    /// read too. `held` is what the device holds of it; later lists send only what differs from it.
    #[allow(clippy::too_many_arguments)]
    async fn follow_window(
        &self,
        session: &Session,
        id: u64,
        space: SpaceId,
        stream: String,
        params: BTreeMap<String, Value>,
        held: WindowHeld,
        windows: &mut LiveWindows,
        win_tx: &mpsc::Sender<u64>,
    ) {
        // Asked again (pull to refresh, or exact fingerprints after a checksum mismatch): followed already.
        if windows.0.contains_key(&id) {
            return;
        }
        let Ok(mut sub) = self.bus.subscribe(&window_topic(session.tenant, space, &stream)).await else { return };
        // Not known is read again, as published.
        let missed = self.server.published_since(session, &stream, &params, &held).await.unwrap_or(true);
        let tx = win_tx.clone();
        let h = tokio::spawn(async move {
            if missed && tx.send(id).await.is_err() {
                return;
            }
            while let Some(d) = sub.next().await {
                if matches!(d, Delivery::Lagged { .. }) {
                    metrics().bus_lagged("window");
                }
                if tx.send(id).await.is_err() {
                    break;
                }
            }
        });
        windows.0.insert(id, (stream, params, h, held.listed.into_iter().collect()));
    }

    /// Publishes a window ([`Server::publish_window`]) and tells subscribed connections, which get the new list.
    pub async fn publish_window(
        &self,
        tenant: TenantId,
        stream: &str,
        key: &str,
        space: SpaceId,
        ids: &[teisync_storage::RecordKey],
    ) -> Result<u64, teisync_server_core::CoreError> {
        let version = self.server.publish_window(tenant, stream, key, space, ids).await?;
        // A lost announcement only delays subscribers until they refresh or reconnect.
        self.bus_publish(BusEvent::poke(window_topic(tenant, space, stream), teisync_foundation::Seq(version))).await;
        Ok(version)
    }

    /// Subscribes to `space`'s topic (`None`: the account's) and forwards its deliveries, tagged with `space`.
    async fn forward(&self, tenant: TenantId, account: AccountId, space: Option<SpaceId>, live: &mut Live) -> bool {
        let topic = space.map_or_else(|| Topic::account(tenant, account), |s| Topic::space(tenant, s));
        let Ok(mut sub) = self.bus.subscribe(&topic).await else { return false };
        let tx = live.tx.clone();
        let task = tokio::spawn(async move {
            while let Some(d) = sub.next().await {
                if tx.send((space, d)).await.is_err() {
                    break;
                }
            }
        });
        if let Some(old) = live.forwarders.insert(space, task) {
            old.abort();
        }
        true
    }

    /// Tells the open connections of each of `members` about its membership of `space`: an active member's
    /// connections follow the space (and its children) at once, anyone else's stop following it. Call it after any
    /// membership change (the admin API, key events, a new space).
    pub async fn publish_members(&self, tenant: TenantId, space: SpaceId, members: &[Member]) {
        for m in members {
            let sig = if m.state == MemberState::Active {
                signal::Signal::Joined(space)
            } else {
                signal::Signal::Left(space)
            };
            self.signal(tenant, m.account, sig).await;
        }
    }

    /// Tells open connections that `space` has another parent now, or none (`before`: the one it had): everyone in it
    /// now or through the old parent looks up its spaces again, joining or leaving it at once. Call it after the
    /// change is stored.
    pub async fn publish_parent(&self, tenant: TenantId, space: SpaceId, before: Option<SpaceId>) {
        let mut accounts = std::collections::BTreeSet::new();
        for s in std::iter::once(space).chain(before) {
            match self.server.store().members(tenant, s).await {
                Ok(m) => accounts.extend(m.iter().filter(|m| m.state == MemberState::Active).map(|m| m.account)),
                Err(e) => tracing::warn!(%space, error = %e, "open connections weren't told of a space's new parent"),
            }
        }
        for a in accounts {
            self.signal(tenant, a, signal::Signal::Joined(space)).await;
        }
    }

    /// Sends the open connections of `space`'s active members their list of spaces again: something about the space
    /// itself changed (its status).
    pub async fn publish_space(&self, tenant: TenantId, space: SpaceId) {
        // The store enforces the change whoever hears of it; a connection that misses this learns at its next
        // handshake.
        let members = match self.server.store().members(tenant, space).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(%space, error = %e, "open connections weren't told of a space's change");
                return;
            }
        };
        for m in members.iter().filter(|m| m.state == MemberState::Active) {
            self.signal(tenant, m.account, signal::Signal::Regranted(space)).await;
        }
    }

    /// Closes the open connections of a removed device (after [`Server::revoke_device`]).
    pub async fn publish_device_removed(&self, tenant: TenantId, account: AccountId, device: DeviceId) {
        self.signal(tenant, account, signal::Signal::DeviceRemoved(device)).await;
    }

    /// Has the open connections of `device` sign in again (its credential was revoked or rotated, #191): each closes
    /// with `retry`, and the device's next `Hello` is judged by the credential as it is now. Other devices of the
    /// account are not disturbed.
    pub async fn publish_reauthenticate(&self, tenant: TenantId, account: AccountId, device: DeviceId) {
        self.signal(tenant, account, signal::Signal::Reauthenticate(device)).await;
    }

    /// Closes every open connection of an account signed out everywhere (#188): its server sessions ended.
    pub async fn publish_signed_out(&self, tenant: TenantId, account: AccountId) {
        self.signal(tenant, account, signal::Signal::SignedOut(account)).await;
    }

    /// Closes every open connection of an erased account.
    pub async fn publish_account_erased(&self, tenant: TenantId, account: AccountId) {
        self.signal(tenant, account, signal::Signal::AccountErased(account)).await;
    }

    async fn signal(&self, tenant: TenantId, account: AccountId, sig: signal::Signal) {
        let ev = BusEvent::change(Topic::account(tenant, account), teisync_foundation::Seq::ZERO, sig.encode());
        // A lost signal is caught up by the next lost-event resync or handshake; the store refuses a removed
        // member's pulls and pushes meanwhile.
        self.bus_publish(ev).await;
    }

    /// Sends each account's key events to its connections (after [`Server::post_keys`]).
    pub async fn publish_keys(&self, tenant: TenantId, posted: KeyPosted) {
        // Key events first, so a removed member's connections get the removal before they leave the space.
        self.publish_key_events(tenant, posted.deliveries).await;
        self.publish_members(tenant, posted.space, &posted.members).await;
        if let Some(before) = posted.moved {
            self.publish_parent(tenant, posted.space, before).await;
        }
    }

    /// Sends the signed `Delete` to the members' connections, then has them leave the space (after
    /// [`Server::delete_private_space`]).
    pub async fn publish_erased(&self, tenant: TenantId, erased: SpaceErased) {
        self.publish_key_events(tenant, erased.deliveries).await;
        self.publish_members(tenant, erased.space, &erased.members).await;
    }

    async fn publish_key_events(&self, tenant: TenantId, deliveries: Vec<(AccountId, Vec<Incoming>)>) {
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let mut codec = ServerCodec::new();
        for (account, msgs) in deliveries {
            let topic = Topic::account(tenant, account);
            for m in msgs {
                let seq = match &m {
                    Incoming::KeyEvent { seq, .. } => *seq,
                    _ => teisync_foundation::Seq::ZERO,
                };
                let ev = match codec.encode(m, epoch.0) {
                    Ok(frame) => BusEvent::change(topic.clone(), seq, Bytes::from(encode_frame(&frame))),
                    Err(_) => BusEvent::poke(topic.clone(), seq),
                };
                // A lost publish is found by the next key event's `prev`, or the next handshake.
                self.bus_publish(ev).await;
            }
        }
    }

    /// Tells every connection in the space about new changes: the changes themselves when small. Use it after
    /// [`Server::write_as_server`] too.
    pub async fn publish(&self, tenant: TenantId, p: Pushed) {
        let Some(first) = p.accepted.first().map(|(s, _)| *s) else { return };
        // Subscribers of each bucket the commit changed read it again (a lost poke: until they resubscribe).
        for &bucket in &p.buckets {
            self.bus_publish(BusEvent::poke(bucket_topic(tenant, p.space, bucket), p.head)).await;
        }
        if p.rules {
            // The space's log goes to nobody: its members read it through their subscriptions.
            return;
        }
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let topic = Topic::space(tenant, p.space);
        let msg =
            Incoming::Changes { space: p.space, after: teisync_foundation::Seq(first.0 - 1), changes: p.accepted };
        let ev = match ServerCodec::new().encode(msg, epoch.0) {
            Ok(frame) => BusEvent::change(topic, p.head, Bytes::from(encode_frame(&frame))),
            Err(_) => BusEvent::poke(topic, p.head),
        };
        // A lost publish only delays other devices until their next pull or ping.
        self.bus_publish(ev).await;
    }

    /// Publishes on the bus; a failure is counted and logged, never fatal (storage is the truth).
    async fn bus_publish(&self, ev: BusEvent) {
        if let Err(e) = self.bus.publish(ev).await {
            metrics().bus_publish_failed();
            tracing::warn!(error = %e, "bus publish failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use teisync_foundation::Seq;

    use super::*;

    /// What a device was sent of a bucket only grows, whatever it asks again from, until a page begins the bucket again.
    #[test]
    fn a_buckets_position_goes_back_only_when_it_begins_again() {
        let (space, bucket) = (SpaceId::new_v7(1), BucketId([1; 16]));
        let mut live = LiveRule::new(String::new(), BTreeMap::new());
        let mut at = |seq, go| {
            live.at(&[SentTo { at: (space, bucket, BucketPos::at(Seq(seq))), go }]);
            live.positions.iter().map(|p| p.2.seq.0).collect::<Vec<_>>()
        };
        assert_eq!([at(7, GoOn::Answer), at(3, GoOn::Further), at(9, GoOn::Further)], [[7], [7], [9]]);
        assert_eq!([at(2, GoOn::Answer), at(4, GoOn::Further), at(6, GoOn::Sent)], [[2], [4], [4]]);
    }

    /// An ask that failed part of the way goes on after the pages it sent, but for a bucket the connection goes on in
    /// from an earlier answer's place: its first page has to be fitted to that one again.
    #[test]
    fn a_failed_ask_goes_on_after_its_pages() {
        let space = SpaceId::new_v7(1);
        let at = |bucket, seq| (space, BucketId([bucket; 16]), BucketPos::at(Seq(seq)));
        let sent = |bucket, seq, go| SentTo { at: at(bucket, seq), go };
        let pages = [sent(1, 5, GoOn::Further), sent(2, 6, GoOn::Sent), sent(3, 7, GoOn::Answer)];
        assert_eq!(went_on(vec![at(1, 2), at(4, 1)], &pages), [at(1, 5), at(4, 1), at(3, 7)]);
    }

    /// A read that failed is tried again after 1, 2, 4 and 8 s; the fifth failure in a row is the last.
    #[test]
    fn a_failed_read_is_tried_again_ever_later_and_not_for_ever() {
        let mut failed = FailedReads::default();
        let mut now = Instant::now();
        for pause in [1, 2, 4, 8] {
            assert!(failed.failed((1, None), now));
            let (at, read) = failed.next(|_| false).unwrap();
            assert_eq!((at.duration_since(now).as_secs(), read), (pause, (1, None)));
            now = at;
        }
        assert!(!failed.failed((1, None), now));
    }

    #[test]
    fn a_catch_up_covers_its_last_change_poke_and_key_poke() {
        let (a, b, k) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3));
        let mut covered = Covered::default();
        covered.see(&[
            Incoming::Changes { space: a, after: Seq(4), changes: vec![] },
            Incoming::Changes { space: b, after: Seq(1), changes: vec![] },
            Incoming::Poke { space: b, seq: Seq(9) },
            Incoming::KeyPoke { space: k, seq: Seq(3) },
        ]);
        assert_eq!(covered.changes.get(&a), Some(&Seq(4)), "an empty page covers up to where it started");
        assert_eq!(covered.changes.get(&b), Some(&Seq(9)), "a partial page's poke names the head");
        assert_eq!(covered.changes.get(&k), None);
        assert_eq!(covered.keys.get(&k), Some(&Seq(3)));
    }
}
