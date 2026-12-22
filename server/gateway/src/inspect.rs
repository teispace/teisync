//! What the sync inspector (#194) learns on this node, for an operator debugging "my phone doesn't sync": the open
//! sync connections (device, since when, last frames each way, the spaces followed, the positions the device named and
//! the server sent, its sync-rule subscriptions and the bucket positions sent), and per account a bounded ring of
//! what went wrong lately (refusals, rate limits, rejected pushes, closed connections) with what the server last
//! knew of each device and the last result of each push target.
//!
//! Everything kept here is of a class that may be shown (docs/security-model.md §6.9): ids, words the server chose,
//! counts and times, and the server's own error messages, which name ids and kinds, never values. Never a value, a
//! payload, a token, a key, a stream's parameters or a push service's reply.
//!
//! Each node holds its own; [`Inspect::gather`] asks every other node over the bus (each answers with what it holds
//! for the account, [`listen_inspect`]) and merges the answers. Nodes count themselves with the bus's watchers, so a
//! single node never waits. The ring is memory only: a restart forgets it.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use teisync_auth::Authenticator;
use teisync_bus::{Bus, BusEvent, Delivery, Topic};
use teisync_foundation::{AccountId, BucketId, Clock, DeviceId, ErrorKind, Seq, SpaceId, TenantId};
use teisync_storage::SyncStore;
use tracing::warn;

use crate::Gateway;

/// Accounts whose recent events a node keeps; past it, the tenth touched longest ago are forgotten.
const MAX_ACCOUNTS: usize = 10_000;
/// Events kept per account (a repeat of the last like it counts instead of taking a place).
const MAX_EVENTS: usize = 64;
/// Devices and push targets remembered per account.
const MAX_DEVICES: usize = 32;
const MAX_TARGETS: usize = 64;
/// Spaces whose positions are kept per connection and per device.
const MAX_SPACES: usize = 512;
/// The longest error message kept, in characters.
const MAX_MESSAGE: usize = 300;
/// How long a node's presence lasts unless renewed, and how often it is.
const PRESENCE_TTL: Duration = Duration::from_secs(30);
const PRESENCE_EVERY: Duration = Duration::from_secs(10);
/// The bytes of a view one answer piece carries (the bus carries at most 4096 inline), and the most pieces.
const PIECE: usize = teisync_bus::MAX_INLINE_PAYLOAD - 21;
const MAX_PIECES: usize = 64;

/// What one node knows of one account.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeView {
    /// The node, a random id for the process.
    pub node: String,
    /// Its open sync connections for the account.
    pub connections: Vec<ConnView>,
    /// What it last knew of each device it served.
    pub devices: Vec<DeviceSeen>,
    /// The account's recent events here, oldest first.
    pub events: Vec<EventView>,
    /// The last result of each push target this node sent to.
    pub targets: Vec<TargetResult>,
    /// Positions and older events were left out to fit the bus.
    #[serde(default)]
    pub truncated: bool,
}

/// An open sync connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnView {
    /// The node it is on.
    pub node: String,
    /// The connection's id on that node.
    pub id: u64,
    /// The device.
    pub device: String,
    /// When it opened (Unix milliseconds).
    pub since_ms: u64,
    /// When the device last sent a frame, and the server last sent it one.
    pub last_in_ms: u64,
    /// See `last_in_ms`.
    pub last_out_ms: u64,
    /// Signed in with a read-only credential.
    pub read_only: bool,
    /// The schema version the device writes.
    pub schema: u32,
    /// The spaces it follows.
    pub spaces: Vec<String>,
    /// Per space: the positions the device named and the server sent.
    pub positions: Vec<PosView>,
    /// Its live subscriptions.
    pub subscriptions: Vec<SubView>,
}

/// Where a device is in one space's logs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PosView {
    /// The space.
    pub space: String,
    /// The last change seq the device said it had (its `Hello` cursor, then each pull).
    pub cursor: Option<u64>,
    /// The highest change seq the server sent it, in a catch-up or live.
    pub served: Option<u64>,
    /// The last key event seq it asked after.
    pub keys: Option<u64>,
}

/// A live subscription of a connection: a sync-rule stream or a window. Its parameters are never kept.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubView {
    /// The id the device gave it.
    pub id: u64,
    /// The stream's name.
    pub stream: String,
    /// `rules` or `window`.
    pub kind: String,
    /// For rules, where the server left each bucket it reads.
    pub buckets: Vec<BucketView>,
}

/// Where a sync-rule subscription is in one bucket.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BucketView {
    /// The space.
    pub space: String,
    /// The bucket, as hex.
    pub bucket: String,
    /// The commit seq the device was sent up to.
    pub seq: u64,
}

/// What a node last knew of a device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceSeen {
    /// The device.
    pub device: String,
    /// When its last connection here opened (Unix milliseconds).
    pub connected_ms: u64,
    /// When that connection closed, and why (`client`, `idle`, `slow`, `expired`, `removed`, …); `None` while open.
    pub closed_ms: Option<u64>,
    /// See `closed_ms`.
    pub close_reason: Option<String>,
    /// The schema version it wrote then.
    pub schema: u32,
    /// Its positions when it was last seen.
    pub positions: Vec<PosView>,
}

/// One kind of thing that went wrong, with how often and when.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventView {
    /// `rate_limited`, `error`, `push_rejected`, `push_waiting` or `stream_error`.
    pub what: String,
    /// The request: `hello`, `push`, `pull`, `pull_keys`, `subscribe`, `ephemeral`, …
    pub op: String,
    /// The error kind's code.
    pub kind: Option<String>,
    /// The device, when known.
    pub device: Option<String>,
    /// The space it was about.
    pub space: Option<String>,
    /// The server's message (ids and kinds, never values).
    pub message: Option<String>,
    /// How long the device was asked to wait (rate limits).
    pub retry_after_ms: u64,
    /// How many times, from `first_ms` to `last_ms`.
    pub count: u64,
    /// See `count`.
    pub first_ms: u64,
    /// See `count`.
    pub last_ms: u64,
}

/// The last result of a push to one target.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetResult {
    /// The device.
    pub device: String,
    /// The target's name on the device.
    pub target: String,
    /// `apns`, `apns_sandbox`, `fcm` or `webpush`.
    pub platform: String,
    /// `sent`, `gone`, `retry` or `failed` (never the service's reply).
    pub result: String,
    /// When (Unix milliseconds).
    pub at_ms: u64,
    /// When a push to it last went through, if one did since this node started.
    pub sent_ms: Option<u64>,
}

/// Every node's answers for one account.
#[derive(Debug, Default)]
pub struct Gathered {
    /// One per node that answered, this one first.
    pub views: Vec<NodeView>,
    /// The nodes known to be up, this one included.
    pub nodes: usize,
}

/// The node's inspector state (see the module docs).
pub struct Inspect {
    node: [u8; 16],
    clock: Arc<dyn Clock>,
    conns: Mutex<HashMap<u64, Arc<ConnCell>>>,
    accounts: Mutex<HashMap<(TenantId, AccountId), AccountLog>>,
}

impl std::fmt::Debug for Inspect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inspect").field("node", &self.node_id()).finish_non_exhaustive()
    }
}

/// One open connection, as the gateway updates it.
pub(crate) struct ConnCell {
    id: u64,
    tenant: TenantId,
    account: AccountId,
    device: DeviceId,
    since_ms: u64,
    read_only: bool,
    schema: u32,
    last_in_ms: AtomicU64,
    last_out_ms: AtomicU64,
    state: Mutex<ConnState>,
}

#[derive(Default)]
struct ConnState {
    spaces: Vec<SpaceId>,
    positions: BTreeMap<SpaceId, Pos>,
    subs: BTreeMap<u64, Sub>,
}

#[derive(Clone, Copy, Default)]
struct Pos {
    cursor: Option<u64>,
    served: Option<u64>,
    keys: Option<u64>,
}

struct Sub {
    stream: String,
    window: bool,
    buckets: Vec<(SpaceId, BucketId, u64)>,
}

#[derive(Default)]
struct AccountLog {
    touched_ms: u64,
    events: VecDeque<EventView>,
    devices: HashMap<DeviceId, DeviceSeen>,
    targets: HashMap<(DeviceId, String), TargetResult>,
}

/// Something that went wrong for a device, as the gateway reports it.
#[derive(Clone, Debug)]
pub(crate) struct Happened {
    pub what: &'static str,
    pub op: &'static str,
    pub kind: Option<ErrorKind>,
    pub space: Option<SpaceId>,
    pub message: Option<String>,
    pub retry_after_ms: u64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A message cut to [`MAX_MESSAGE`] characters.
fn short(message: &str) -> String {
    match message.char_indices().nth(MAX_MESSAGE) {
        Some((i, _)) => format!("{}…", &message[..i]),
        None => message.to_owned(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn positions(map: &BTreeMap<SpaceId, Pos>) -> Vec<PosView> {
    map.iter()
        .map(|(s, p)| PosView { space: s.to_string(), cursor: p.cursor, served: p.served, keys: p.keys })
        .collect()
}

impl Inspect {
    /// A node's empty state, with a random node id.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            node: *uuid::Uuid::new_v4().as_bytes(),
            clock,
            conns: Mutex::new(HashMap::new()),
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// This node's id, as hex.
    pub fn node_id(&self) -> String {
        hex(&self.node)
    }

    pub(crate) fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Registers an open connection; it is forgotten when the returned cell is [`Inspect::closed`].
    pub(crate) fn opened(
        &self,
        who: (TenantId, AccountId, DeviceId),
        read_only: bool,
        schema: u32,
        spaces: &[SpaceId],
        cursors: &[(SpaceId, Seq)],
    ) -> Arc<ConnCell> {
        let now = self.now();
        let mut state = ConnState { spaces: spaces.iter().copied().take(MAX_SPACES).collect(), ..ConnState::default() };
        for &(space, seq) in cursors.iter().take(MAX_SPACES) {
            state.positions.entry(space).or_default().cursor = Some(seq.0);
        }
        let cell = Arc::new(ConnCell {
            id: teisync_telemetry::next_id(),
            tenant: who.0,
            account: who.1,
            device: who.2,
            since_ms: now,
            read_only,
            schema,
            last_in_ms: AtomicU64::new(now),
            last_out_ms: AtomicU64::new(now),
            state: Mutex::new(state),
        });
        lock(&self.conns).insert(cell.id, cell.clone());
        self.with_account(who.0, who.1, |log| {
            let seen = DeviceSeen {
                device: who.2.to_string(),
                connected_ms: now,
                closed_ms: None,
                close_reason: None,
                schema,
                positions: Vec::new(),
            };
            remember(&mut log.devices, who.2, seen, MAX_DEVICES, |d| d.closed_ms.unwrap_or(u64::MAX));
        });
        cell
    }

    /// A connection closed for `reason`: what it last knew of the device is kept.
    pub(crate) fn closed(&self, cell: &ConnCell, reason: &'static str) {
        lock(&self.conns).remove(&cell.id);
        let now = self.now();
        let positions = positions(&lock(&cell.state).positions);
        self.with_account(cell.tenant, cell.account, |log| {
            let seen = DeviceSeen {
                device: cell.device.to_string(),
                connected_ms: cell.since_ms,
                closed_ms: Some(now),
                close_reason: Some(reason.to_owned()),
                schema: cell.schema,
                positions,
            };
            // Another connection of the device that opened later is the one to show.
            if log.devices.get(&cell.device).is_none_or(|d| d.connected_ms <= cell.since_ms) {
                remember(&mut log.devices, cell.device, seen, MAX_DEVICES, |d| d.closed_ms.unwrap_or(u64::MAX));
            }
        });
    }

    /// Notes that something went wrong for `account` (and `device`, when known).
    pub(crate) fn happened(&self, tenant: TenantId, account: AccountId, device: Option<DeviceId>, h: &Happened) {
        let now = self.now();
        let (device, space) = (device.map(|d| d.to_string()), h.space.map(|s| s.to_string()));
        let (kind, message) = (h.kind.map(|k| k.code().to_owned()), h.message.as_deref().map(short));
        self.with_account(tenant, account, |log| {
            let same = |e: &EventView| {
                e.what == h.what
                    && e.op == h.op
                    && e.kind == kind
                    && e.device == device
                    && e.space == space
                    && e.message == message
            };
            if let Some(i) = log.events.iter().rposition(same)
                && let Some(mut e) = log.events.remove(i)
            {
                e.count = e.count.saturating_add(1);
                e.last_ms = now;
                e.retry_after_ms = h.retry_after_ms;
                log.events.push_back(e);
                return;
            }
            if log.events.len() >= MAX_EVENTS {
                log.events.pop_front();
            }
            log.events.push_back(EventView {
                what: h.what.to_owned(),
                op: h.op.to_owned(),
                kind,
                device,
                space,
                message,
                retry_after_ms: h.retry_after_ms,
                count: 1,
                first_ms: now,
                last_ms: now,
            });
        });
    }

    /// Notes how a push to a device's target went: `sent`, `gone`, `retry` or `failed`. Never the service's reply.
    pub fn push_result(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        target: &str,
        platform: &str,
        result: &'static str,
    ) {
        let now = self.now();
        self.with_account(tenant, account, |log| {
            let key = (device, target.to_owned());
            let sent_ms = if result == "sent" { Some(now) } else { log.targets.get(&key).and_then(|t| t.sent_ms) };
            let r = TargetResult {
                device: device.to_string(),
                target: target.to_owned(),
                platform: platform.to_owned(),
                result: result.to_owned(),
                at_ms: now,
                sent_ms,
            };
            remember(&mut log.targets, key, r, MAX_TARGETS, |t| t.at_ms);
        });
    }

    fn with_account(&self, tenant: TenantId, account: AccountId, f: impl FnOnce(&mut AccountLog)) {
        let now = self.now();
        let mut accounts = lock(&self.accounts);
        if accounts.len() >= MAX_ACCOUNTS && !accounts.contains_key(&(tenant, account)) {
            // The tenth touched longest ago go at once, so a stream of new accounts doesn't sort on every one.
            let mut touched: Vec<u64> = accounts.values().map(|l| l.touched_ms).collect();
            touched.sort_unstable();
            let cut = touched[MAX_ACCOUNTS / 10];
            accounts.retain(|_, l| l.touched_ms > cut);
        }
        let log = accounts.entry((tenant, account)).or_default();
        log.touched_ms = now;
        f(log);
    }

    /// What this node knows of `account`.
    pub fn view(&self, tenant: TenantId, account: AccountId) -> NodeView {
        let node = self.node_id();
        let cells: Vec<Arc<ConnCell>> =
            lock(&self.conns).values().filter(|c| c.tenant == tenant && c.account == account).cloned().collect();
        let mut connections: Vec<ConnView> = cells.iter().map(|c| c.view(&node)).collect();
        connections.sort_by_key(|c| c.since_ms);
        let accounts = lock(&self.accounts);
        let log = accounts.get(&(tenant, account));
        let mut devices: Vec<DeviceSeen> = log.map(|l| l.devices.values().cloned().collect()).unwrap_or_default();
        devices.sort_by(|a, b| a.device.cmp(&b.device));
        let events = log.map(|l| l.events.iter().cloned().collect()).unwrap_or_default();
        let mut targets: Vec<TargetResult> = log.map(|l| l.targets.values().cloned().collect()).unwrap_or_default();
        targets.sort_by(|a, b| (&a.device, &a.target).cmp(&(&b.device, &b.target)));
        NodeView { node, connections, devices, events, targets, truncated: false }
    }

    /// What every node knows of `account`: this node's view, and the answers of the others that come within `wait`.
    pub async fn gather<B: Bus>(&self, bus: &B, tenant: TenantId, account: AccountId, wait: Duration) -> Gathered {
        let mut out = Gathered { views: vec![self.view(tenant, account)], nodes: 1 };
        let me = self.node_id();
        let others = bus.watchers(&nodes_topic(), &me).await.unwrap_or(0) as usize;
        out.nodes += others;
        if others == 0 {
            return out;
        }
        let ask = *uuid::Uuid::new_v4().as_bytes();
        let Ok(mut sub) = bus.subscribe(&reply_topic(ask)).await else { return out };
        let mut req = Vec::with_capacity(65);
        req.push(b'Q');
        req.extend_from_slice(&ask);
        req.extend_from_slice(&self.node);
        req.extend_from_slice(tenant.as_bytes());
        req.extend_from_slice(account.as_bytes());
        let ev = BusEvent { topic: requests_topic(), seq: Seq::ZERO, payload: Some(Bytes::from(req)) };
        if bus.publish(ev).await.is_err() {
            return out;
        }
        let mut pieces: HashMap<[u8; 16], Vec<Option<Bytes>>> = HashMap::new();
        let deadline = tokio::time::Instant::now() + wait;
        while out.views.len() <= others {
            let Ok(Some(d)) = tokio::time::timeout_at(deadline, sub.next()).await else { break };
            let Delivery::Event(BusEvent { payload: Some(p), .. }) = d else { continue };
            let Some((node, part, parts, body)) = piece(&p) else { continue };
            let have = pieces.entry(node).or_insert_with(|| vec![None; parts]);
            if have.len() != parts || part >= parts {
                continue;
            }
            have[part] = Some(Bytes::copy_from_slice(body));
            if have.iter().all(Option::is_some) {
                let whole: Vec<u8> = have.iter().flatten().flat_map(|b| b.iter().copied()).collect();
                if let Ok(v) = serde_json::from_slice::<NodeView>(&whole) {
                    out.views.push(v);
                }
                pieces.remove(&node);
            }
        }
        out
    }
}

/// Keeps `value` under `key`, dropping the entry `age` says is oldest when the map is full.
fn remember<K: std::hash::Hash + Eq + Clone, V>(
    map: &mut HashMap<K, V>,
    key: K,
    value: V,
    max: usize,
    age: impl Fn(&V) -> u64,
) {
    if map.len() >= max
        && !map.contains_key(&key)
        && let Some(old) = map.iter().min_by_key(|(_, v)| age(v)).map(|(k, _)| k.clone())
    {
        map.remove(&old);
    }
    map.insert(key, value);
}

impl ConnCell {
    /// The device sent a frame.
    pub(crate) fn heard(&self, now_ms: u64) {
        self.last_in_ms.store(now_ms, Ordering::Relaxed);
    }

    /// The server sent the device a frame.
    pub(crate) fn sent(&self, now_ms: u64) {
        self.last_out_ms.store(now_ms, Ordering::Relaxed);
    }

    fn pos(&self, space: SpaceId, f: impl FnOnce(&mut Pos)) {
        let mut st = lock(&self.state);
        if st.positions.len() < MAX_SPACES || st.positions.contains_key(&space) {
            f(st.positions.entry(space).or_default());
        }
    }

    /// The device said it has the space's changes up to `seq` (a pull).
    pub(crate) fn cursor(&self, space: SpaceId, seq: Seq) {
        self.pos(space, |p| p.cursor = Some(seq.0));
    }

    /// The device asked for the space's key events after `seq`.
    pub(crate) fn keys(&self, space: SpaceId, seq: Seq) {
        self.pos(space, |p| p.keys = Some(seq.0));
    }

    /// The server sent the device the space's changes up to `seq`.
    pub(crate) fn served(&self, space: SpaceId, seq: Seq) {
        self.pos(space, |p| p.served = Some(p.served.unwrap_or(0).max(seq.0)));
    }

    /// The spaces the connection follows now.
    pub(crate) fn spaces(&self, spaces: &[SpaceId]) {
        lock(&self.state).spaces = spaces.iter().copied().take(MAX_SPACES).collect();
    }

    /// A sync-rule subscription and where it left each bucket.
    pub(crate) fn rules(&self, id: u64, stream: &str, buckets: &[(SpaceId, BucketId, teisync_foundation::BucketPos)]) {
        let buckets = buckets.iter().take(MAX_SPACES).map(|(s, b, p)| (*s, *b, p.seq.0)).collect();
        lock(&self.state).subs.insert(id, Sub { stream: stream.to_owned(), window: false, buckets });
    }

    /// A window subscription.
    pub(crate) fn window(&self, id: u64, stream: &str) {
        let sub = Sub { stream: stream.to_owned(), window: true, buckets: Vec::new() };
        lock(&self.state).subs.insert(id, sub);
    }

    /// A subscription ended.
    pub(crate) fn unsubscribed(&self, id: u64) {
        lock(&self.state).subs.remove(&id);
    }

    fn view(&self, node: &str) -> ConnView {
        let st = lock(&self.state);
        let subscriptions = st
            .subs
            .iter()
            .map(|(id, s)| SubView {
                id: *id,
                stream: s.stream.clone(),
                kind: if s.window { "window" } else { "rules" }.to_owned(),
                buckets: s
                    .buckets
                    .iter()
                    .map(|(sp, b, seq)| BucketView { space: sp.to_string(), bucket: hex(&b.0), seq: *seq })
                    .collect(),
            })
            .collect();
        ConnView {
            node: node.to_owned(),
            id: self.id,
            device: self.device.to_string(),
            since_ms: self.since_ms,
            last_in_ms: self.last_in_ms.load(Ordering::Relaxed),
            last_out_ms: self.last_out_ms.load(Ordering::Relaxed),
            read_only: self.read_only,
            schema: self.schema,
            spaces: st.spaces.iter().map(ToString::to_string).collect(),
            positions: positions(&st.positions),
            subscriptions,
        }
    }
}

/// Where nodes say they are up (as watchers), and where inspector requests go: a pseudo-space of zeros, which no
/// space is, and buckets no space uses.
fn nodes_topic() -> Topic {
    Topic::bucket(TenantId::from_bytes([0; 16]), SpaceId::from_bytes([0; 16]), "inspect-nodes")
}

fn requests_topic() -> Topic {
    Topic::bucket(TenantId::from_bytes([0; 16]), SpaceId::from_bytes([0; 16]), "inspect")
}

/// Where the answers to request `ask` go.
fn reply_topic(ask: [u8; 16]) -> Topic {
    Topic::bucket(TenantId::from_bytes([0; 16]), SpaceId::from_bytes(ask), "inspect-reply")
}

/// An answer piece: `A`, the node, the piece's number and how many, then its part of the view's JSON.
fn piece(p: &[u8]) -> Option<([u8; 16], usize, usize, &[u8])> {
    let (head, body) = (p.get(..21)?, p.get(21..)?);
    if head[0] != b'A' {
        return None;
    }
    let node: [u8; 16] = head[1..17].try_into().ok()?;
    let part = usize::from(u16::from_be_bytes([head[17], head[18]]));
    let parts = usize::from(u16::from_be_bytes([head[19], head[20]]));
    (parts > 0 && parts <= MAX_PIECES).then_some((node, part, parts, body))
}

/// The pieces of an answer.
fn pieces(node: [u8; 16], view: &[u8]) -> Vec<Bytes> {
    let chunks: Vec<&[u8]> = view.chunks(PIECE).take(MAX_PIECES).collect();
    let parts = u16::try_from(chunks.len().max(1)).unwrap_or(u16::MAX);
    if chunks.is_empty() {
        return Vec::new();
    }
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut p = Vec::with_capacity(21 + c.len());
            p.push(b'A');
            p.extend_from_slice(&node);
            p.extend_from_slice(&u16::try_from(i).unwrap_or(u16::MAX).to_be_bytes());
            p.extend_from_slice(&parts.to_be_bytes());
            p.extend_from_slice(c);
            Bytes::from(p)
        })
        .collect()
}

/// Answers other nodes' inspector requests with what this node knows, and keeps this node counted among the nodes
/// that are up. Runs until the bus shuts down.
pub fn listen_inspect<S: SyncStore, A: Authenticator, B: Bus>(
    gw: Arc<Gateway<S, A, B>>,
) -> tokio::task::JoinHandle<()> {
    let presence = gw.clone();
    tokio::spawn(async move {
        let member = format!("{}/0", presence.inspect.node_id());
        loop {
            if let Err(e) = presence.bus.watch(&nodes_topic(), &member, PRESENCE_TTL).await {
                warn!("inspector: can't say this node is up; trying again: {e}");
            }
            tokio::time::sleep(PRESENCE_EVERY).await;
        }
    });
    tokio::spawn(async move {
        loop {
            let mut sub = match gw.bus.subscribe(&requests_topic()).await {
                Ok(sub) => sub,
                Err(e) => {
                    warn!("inspector: can't hear other nodes' requests; trying again: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            while let Some(d) = sub.next().await {
                let Delivery::Event(BusEvent { payload: Some(p), .. }) = d else { continue };
                if p.len() != 65 || p[0] != b'Q' || p[17..33] == gw.inspect.node {
                    continue;
                }
                let ask: [u8; 16] = p[1..17].try_into().unwrap_or_default();
                let (Some(tenant), Some(account)) =
                    (TenantId::from_slice(&p[33..49]), AccountId::from_slice(&p[49..65]))
                else {
                    continue;
                };
                let Some(view) = fit(gw.inspect.view(tenant, account)) else { continue };
                for piece in pieces(gw.inspect.node, &view) {
                    let ev = BusEvent { topic: reply_topic(ask), seq: Seq::ZERO, payload: Some(piece) };
                    if gw.bus.publish(ev).await.is_err() {
                        break;
                    }
                }
            }
            // The bus ended the subscription (a reconnect): subscribe again, since the node still says it is up.
            warn!("inspector: the bus ended this node's request subscription; subscribing again");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

/// A view as JSON that fits the bus's [`MAX_PIECES`]: without positions, then with fewer events, if it must.
fn fit(mut view: NodeView) -> Option<Vec<u8>> {
    let room = PIECE * MAX_PIECES;
    let json = serde_json::to_vec(&view).ok()?;
    if json.len() <= room {
        return Some(json);
    }
    view.truncated = true;
    view.devices.iter_mut().for_each(|d| d.positions.clear());
    view.connections.iter_mut().for_each(|c| {
        c.positions.clear();
        c.spaces.clear();
        c.subscriptions.iter_mut().for_each(|s| s.buckets.clear());
    });
    loop {
        let json = serde_json::to_vec(&view).ok()?;
        if json.len() <= room {
            return Some(json);
        }
        if view.events.is_empty() && view.targets.is_empty() {
            return None;
        }
        let keep = view.events.len() / 2;
        view.events.drain(..view.events.len() - keep);
        if keep == 0 {
            view.targets.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::many_single_char_names)]

    use super::*;
    use teisync_bus::MemoryBus;
    use teisync_foundation::SystemClock;

    fn ids() -> (TenantId, AccountId, DeviceId, SpaceId) {
        (TenantId::new_random(), AccountId::new_random(), DeviceId::new_random(), SpaceId::new_v7(1))
    }

    #[test]
    fn repeats_count_instead_of_filling_the_ring() {
        let ins = Inspect::new(Arc::new(SystemClock));
        let (t, a, d, s) = ids();
        let h = Happened {
            what: "rate_limited",
            op: "push",
            kind: Some(ErrorKind::Quota),
            space: Some(s),
            message: Some("too many pushes (device)".into()),
            retry_after_ms: 300,
        };
        for _ in 0..1000 {
            ins.happened(t, a, Some(d), &h);
        }
        for i in 0..(MAX_EVENTS + 5) {
            ins.happened(t, a, Some(d), &Happened { message: Some(format!("other {i}")), ..h.clone() });
        }
        let v = ins.view(t, a);
        assert_eq!(v.events.len(), MAX_EVENTS);
        assert!(v.events.iter().all(|e| e.message.as_deref() != Some("too many pushes (device)")), "the oldest went");
        ins.happened(t, a, Some(d), &Happened { message: Some(format!("other {}", MAX_EVENTS + 4)), ..h });
        let last = ins.view(t, a).events.pop().unwrap();
        assert_eq!(last.count, 2);
    }

    #[test]
    fn messages_are_cut() {
        assert_eq!(short(&"é".repeat(400)).chars().count(), MAX_MESSAGE + 1);
        assert_eq!(short("short"), "short");
    }

    #[test]
    fn a_closed_connection_leaves_what_the_device_had() {
        let ins = Inspect::new(Arc::new(SystemClock));
        let (t, a, d, s) = ids();
        let cell = ins.opened((t, a, d), false, 3, &[s], &[(s, Seq(4))]);
        cell.served(s, Seq(9));
        cell.cursor(s, Seq(7));
        assert_eq!(ins.view(t, a).connections.len(), 1);
        ins.closed(&cell, "idle");
        let v = ins.view(t, a);
        assert!(v.connections.is_empty());
        let seen = &v.devices[0];
        assert_eq!((seen.close_reason.as_deref(), seen.schema), (Some("idle"), 3));
        assert_eq!((seen.positions[0].cursor, seen.positions[0].served), (Some(7), Some(9)));
        assert!(ins.view(t, AccountId::new_random()).devices.is_empty(), "another account sees nothing");
    }

    #[test]
    fn answers_go_in_pieces_and_come_back_whole() {
        let node = [7; 16];
        let view: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let ps = pieces(node, &view);
        assert_eq!(ps.len(), view.len().div_ceil(PIECE));
        assert!(ps.iter().all(|p| p.len() <= teisync_bus::MAX_INLINE_PAYLOAD));
        let mut whole = Vec::new();
        for (i, p) in ps.iter().enumerate() {
            let (n, part, parts, body) = piece(p).unwrap();
            assert_eq!((n, part, parts), (node, i, ps.len()));
            whole.extend_from_slice(body);
        }
        assert_eq!(whole, view);
    }

    #[test]
    fn a_view_too_large_for_the_bus_drops_positions_first() {
        let ins = Inspect::new(Arc::new(SystemClock));
        let (t, a, _, _) = ids();
        let spaces: Vec<SpaceId> = (0..MAX_SPACES as u64).map(SpaceId::new_v7).collect();
        let cursors: Vec<(SpaceId, Seq)> = spaces.iter().map(|s| (*s, Seq(1))).collect();
        for _ in 0..10 {
            let _cell = ins.opened((t, a, DeviceId::new_random()), false, 1, &spaces, &cursors);
        }
        let view = ins.view(t, a);
        assert!(serde_json::to_vec(&view).unwrap().len() > PIECE * MAX_PIECES);
        let json = fit(view).unwrap();
        assert!(json.len() <= PIECE * MAX_PIECES);
        let back: NodeView = serde_json::from_slice(&json).unwrap();
        assert!(back.truncated);
        assert_eq!(back.connections.len(), 10, "the connections stay");
    }

    #[tokio::test]
    async fn a_single_node_answers_alone_and_two_merge() {
        let bus = MemoryBus::default();
        let (t, a, d, _) = ids();
        let mine = Inspect::new(Arc::new(SystemClock));
        let start = tokio::time::Instant::now();
        let g = mine.gather(&bus, t, a, Duration::from_secs(5)).await;
        assert_eq!((g.nodes, g.views.len()), (1, 1));
        assert!(start.elapsed() < Duration::from_secs(1), "no other node: no wait");

        // Another node, with a connection of the account: it answers over the bus.
        let other = Arc::new(Inspect::new(Arc::new(SystemClock)));
        let _cell = other.opened((t, a, d), true, 1, &[], &[]);
        let bus = Arc::new(bus);
        bus.watch(&nodes_topic(), &format!("{}/0", other.node_id()), PRESENCE_TTL).await.unwrap();
        let mut sub = bus.subscribe(&requests_topic()).await.unwrap();
        let (b2, o2) = (bus.clone(), other.clone());
        tokio::spawn(async move {
            while let Some(Delivery::Event(BusEvent { payload: Some(p), .. })) = sub.next().await {
                let ask: [u8; 16] = p[1..17].try_into().unwrap();
                let view = serde_json::to_vec(&o2.view(t, a)).unwrap();
                for piece in pieces(o2.node, &view) {
                    b2.publish(BusEvent { topic: reply_topic(ask), seq: Seq::ZERO, payload: Some(piece) })
                        .await
                        .unwrap();
                }
            }
        });
        let g = mine.gather(&*bus, t, a, Duration::from_secs(5)).await;
        assert_eq!((g.nodes, g.views.len()), (2, 2));
        assert_eq!(g.views[1].connections[0].device, d.to_string());
        assert!(g.views[1].connections[0].read_only);
    }
}
