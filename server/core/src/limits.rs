//! Rate limits and quotas (design §8.3, §8.4, §12: "floods and oversized writes").
//!
//! **Rates** are GCRA buckets ([`governor`]) per scope: each client IP, connection, device, account and tenant has
//! its own bucket per operation ([`Op`]). A bucket holds `burst` requests and gains `per_sec` a second. A request
//! takes one from every bucket that applies, narrowest first (connection, device, account, IP, tenant), and stops
//! at the first that is dry: the refusal names that scope and how long until it has room again, so the client can
//! wait that long. A request refused at its own account (or device, or connection) never draws on the IP's or the
//! tenant's bucket, so one client can't drain a bucket that others share; a request refused at a wider scope has
//! already spent its narrower tokens (governor can't give one back).
//!
//! Connection buckets live with their connection ([`ConnBuckets`]); the others live in the [`Limiter`], keyed, and
//! are forgotten once full again, so memory follows active clients only. IPv6 addresses count per /64 (what one
//! host is usually given). Each tenant may have its own rates ([`Limits::tenants`]); the IP scope is the same for
//! everyone (an address isn't a tenant's).
//!
//! **Cluster-wide:** with a [`SharedLimits`] backend (a Valkey script, set by the server binary when its bus is
//! Valkey), a request this node lets through is then judged against the cluster's buckets of the same scopes (all
//! but the connection), all or none, in one round trip. When the backend can't answer, the node's own buckets have
//! judged it: limits then hold per node (the backend counts and logs every such fallback).
//!
//! **Quotas** ([`Limits`]) cap sizes and counts: a frame, a change, the spaces an account is in when it creates
//! one, the private spaces it holds, the bytes of changes a private space stores, and the file bytes a tenant
//! stores.
//!
//! Time comes from the server's [`Clock`], so limits are deterministic in tests and simulation.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use governor::clock::Clock as GovernorClock;
use governor::middleware::NoOpMiddleware;
use governor::nanos::Nanos;
use governor::state::keyed::DashMapStateStore;
use governor::state::{InMemoryState, NotKeyed};
use governor::{NotUntil, Quota, RateLimiter};
use teisync_foundation::{AccountId, Clock, DeviceId, TenantId};

use crate::ReadLimits;

/// A rate: `per_sec` requests a second, at most `burst` saved up. `per_sec == 0` turns the limit off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Requests allowed each second.
    pub per_sec: u32,
    /// The most requests a bucket holds (and its size when new).
    pub burst: u32,
}

impl Rate {
    /// A rate of `per_sec` with room for `burst`.
    pub const fn new(per_sec: u32, burst: u32) -> Self {
        Self { per_sec, burst }
    }

    /// No limit.
    pub const OFF: Self = Self { per_sec: 0, burst: 0 };

    /// Whether it limits anything.
    pub const fn on(self) -> bool {
        self.per_sec > 0
    }

    /// The GCRA quota; `None` when off. A burst of 0 counts as 1, so a limit that is on lets something through.
    fn quota(self) -> Option<Quota> {
        let per_sec = NonZeroU32::new(self.per_sec)?;
        Some(Quota::per_second(per_sec).allow_burst(NonZeroU32::new(self.burst).unwrap_or(NonZeroU32::MIN)))
    }
}

/// One operation's rates per scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeRates {
    /// Per client IP (IPv6 per /64): off by default, since behind a proxy every request has the proxy's address
    /// until the server is told which proxies to trust.
    pub ip: Rate,
    /// Per connection (sync operations only).
    pub connection: Rate,
    /// Per device (requests with a device-bound token, and sync connections).
    pub device: Rate,
    /// Per account.
    pub account: Rate,
    /// Per tenant.
    pub tenant: Rate,
}

impl ScopeRates {
    /// Rates per account and tenant only.
    const fn account_tenant(account: Rate, tenant: Rate) -> Self {
        Self { ip: Rate::OFF, connection: Rate::OFF, device: Rate::OFF, account, tenant }
    }

    /// The rate of `scope`.
    pub const fn get(&self, scope: Scope) -> Rate {
        match scope {
            Scope::Ip => self.ip,
            Scope::Connection => self.connection,
            Scope::Device => self.device,
            Scope::Account => self.account,
            Scope::Tenant => self.tenant,
        }
    }

    /// The rate of `scope`, to change.
    pub const fn get_mut(&mut self, scope: Scope) -> &mut Rate {
        match scope {
            Scope::Ip => &mut self.ip,
            Scope::Connection => &mut self.connection,
            Scope::Device => &mut self.device,
            Scope::Account => &mut self.account,
            Scope::Tenant => &mut self.tenant,
        }
    }
}

/// Whose bucket a rate fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Scope {
    /// The client's IP address.
    Ip,
    /// One sync connection.
    Connection,
    /// One device.
    Device,
    /// One account.
    Account,
    /// One tenant.
    Tenant,
}

impl Scope {
    /// Every scope, narrowest first: the order a request is judged in.
    pub const ALL: [Self; 5] = [Self::Connection, Self::Device, Self::Account, Self::Ip, Self::Tenant];

    /// Its name in errors, settings and metrics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Connection => "connection",
            Self::Device => "device",
            Self::Account => "account",
            Self::Tenant => "tenant",
        }
    }

    /// The scopes held in the limiter (and, with a shared backend, cluster-wide), in [`Scope::ALL`]'s order.
    const KEYED: [Self; 4] = [Self::Device, Self::Account, Self::Ip, Self::Tenant];

    const fn keyed_index(self) -> Option<usize> {
        match self {
            Self::Device => Some(0),
            Self::Account => Some(1),
            Self::Ip => Some(2),
            Self::Tenant => Some(3),
            Self::Connection => None,
        }
    }
}

/// What is limited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Op {
    /// A `Push`.
    Push,
    /// A `Pull` or `PullKeys`.
    Pull,
    /// A `Subscribe`.
    Subscribe,
    /// An HTTP request to the API (devices, keys, files, sessions, spaces…), signed in or not.
    Http,
    /// A claim of an invite code (on top of `Http`), kept low so codes can't be guessed in bulk.
    Invite,
    /// A notification sent to a space's members (on top of `Http`), kept low so nobody floods their phones.
    Notify,
    /// A public read of a share link, by anyone holding it (no account): the account scope holds one bucket per
    /// link instead, and the tenant's bucket counts only reads of links that exist.
    Share,
    /// A sync connection: the WebSocket upgrade (per IP) and its `Hello` (per device, account and tenant).
    Connect,
    /// A request to the admin API (the app's backend), per IP.
    Admin,
}

/// How many operations there are.
const N_OPS: usize = 9;

impl Op {
    const ALL: [Self; N_OPS] = [
        Self::Push,
        Self::Pull,
        Self::Subscribe,
        Self::Http,
        Self::Invite,
        Self::Notify,
        Self::Share,
        Self::Connect,
        Self::Admin,
    ];

    /// Its name in errors, settings and metrics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Pull => "pull",
            Self::Subscribe => "subscribe",
            Self::Http => "http",
            Self::Invite => "invite",
            Self::Notify => "notify",
            Self::Share => "share",
            Self::Connect => "connect",
            Self::Admin => "admin",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Push => 0,
            Self::Pull => 1,
            Self::Subscribe => 2,
            Self::Http => 3,
            Self::Invite => 4,
            Self::Notify => 5,
            Self::Share => 6,
            Self::Connect => 7,
            Self::Admin => 8,
        }
    }
}

/// Every limit the server enforces. The defaults let a busy app through and stop floods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Pushes.
    pub push: ScopeRates,
    /// Pulls (changes and key events).
    pub pull: ScopeRates,
    /// Subscriptions.
    pub subscribe: ScopeRates,
    /// HTTP requests to the API (the connection scope doesn't apply; the IP scope covers every API route, the
    /// others the signed-in ones).
    pub http: ScopeRates,
    /// Claims of invite codes (the connection scope doesn't apply).
    pub invite: ScopeRates,
    /// Notifications sent (the connection scope doesn't apply).
    pub notify: ScopeRates,
    /// Public reads of share links: the account scope is per link (the connection scope doesn't apply).
    pub share: ScopeRates,
    /// Sync connections: the IP scope at the WebSocket upgrade, the device, account and tenant scopes at `Hello`.
    pub connect: ScopeRates,
    /// Admin API requests: the IP scope only.
    pub admin: ScopeRates,
    /// A tenant's own rates, in place of the ones above, per operation (the IP scope is always the one above).
    pub tenants: BTreeMap<TenantId, BTreeMap<Op, ScopeRates>>,
    /// What a node holds in memory for reads, and one account of it.
    pub reads: ReadLimits,
    /// The largest frame a device may send, in bytes.
    pub max_frame_bytes: usize,
    /// The largest change, in stored bytes; a larger one is refused with `too_large`.
    pub max_change_bytes: usize,
    /// The most ops one change may hold in a readable or server space, the backend's writes included; a longer one is
    /// refused with `too_large` before any record it touches is read. The SDK refuses a write past
    /// [`MAX_CHANGE_OPS`](teisync_merge::MAX_CHANGE_OPS) itself, whatever this is.
    pub max_change_ops: usize,
    /// The most spaces an account may be an active member of when it creates another.
    pub max_spaces_per_account: usize,
    /// The most private spaces an account may administer when it creates another (`None`: no limit beyond
    /// `max_spaces_per_account`).
    pub max_private_spaces_per_account: Option<usize>,
    /// The most bytes of changes a private space may store; a push past it waits (`quota`, retried) until there is
    /// room (`None`: no limit).
    pub max_private_space_bytes: Option<u64>,
    /// The most file bytes a tenant may store (`None`: no limit).
    pub max_tenant_file_bytes: Option<u64>,
    /// The most file bytes one space may hold (`None`: no limit).
    pub max_space_file_bytes: Option<u64>,
    /// The most file bytes an account may commit, unless the app's backend set the account its own quota
    /// (`None`: no limit).
    pub max_account_file_bytes: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        let r = Rate::new;
        let off = Rate::OFF;
        let sync =
            |conn: Rate, account, tenant| ScopeRates { ip: off, connection: conn, device: conn, account, tenant };
        Self {
            push: sync(r(20, 100), r(50, 200), r(2000, 5000)),
            pull: sync(r(50, 200), r(100, 400), r(5000, 10_000)),
            subscribe: sync(r(10, 50), r(20, 100), r(1000, 2000)),
            http: ScopeRates::account_tenant(r(20, 100), r(1000, 2000)),
            invite: ScopeRates::account_tenant(r(1, 10), r(50, 200)),
            notify: ScopeRates::account_tenant(r(1, 20), r(500, 2000)),
            share: ScopeRates::account_tenant(r(2, 20), r(200, 1000)),
            connect: ScopeRates { ip: off, connection: off, device: r(2, 20), account: r(10, 100), tenant: off },
            admin: ScopeRates::account_tenant(off, off),
            tenants: BTreeMap::new(),
            reads: ReadLimits::default(),
            max_frame_bytes: 8 << 20,
            max_change_bytes: 1 << 20,
            max_change_ops: teisync_merge::MAX_CHANGE_OPS,
            max_spaces_per_account: 10_000,
            max_private_spaces_per_account: None,
            max_private_space_bytes: None,
            max_tenant_file_bytes: None,
            max_space_file_bytes: None,
            max_account_file_bytes: None,
        }
    }
}

impl Limits {
    /// The rates of `op`, for every tenant without its own.
    pub const fn rates(&self, op: Op) -> ScopeRates {
        match op {
            Op::Push => self.push,
            Op::Pull => self.pull,
            Op::Subscribe => self.subscribe,
            Op::Http => self.http,
            Op::Invite => self.invite,
            Op::Notify => self.notify,
            Op::Share => self.share,
            Op::Connect => self.connect,
            Op::Admin => self.admin,
        }
    }

    /// The rates of `op`, to change.
    pub const fn rates_mut(&mut self, op: Op) -> &mut ScopeRates {
        match op {
            Op::Push => &mut self.push,
            Op::Pull => &mut self.pull,
            Op::Subscribe => &mut self.subscribe,
            Op::Http => &mut self.http,
            Op::Invite => &mut self.invite,
            Op::Notify => &mut self.notify,
            Op::Share => &mut self.share,
            Op::Connect => &mut self.connect,
            Op::Admin => &mut self.admin,
        }
    }

    /// The rates of `op` for `tenant`: its own when set, else everyone's.
    pub fn rates_for(&self, tenant: Option<TenantId>, op: Op) -> ScopeRates {
        tenant.and_then(|t| self.tenants.get(&t)).and_then(|o| o.get(&op).copied()).unwrap_or_else(|| self.rates(op))
    }
}

/// A request a rate limit refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// What was limited.
    pub op: Op,
    /// The scope that ran dry: `ip`, `connection`, `device`, `account` or `tenant`.
    pub scope: &'static str,
    /// How long until the request can pass, in milliseconds (at least 1).
    pub retry_after_ms: u64,
}

impl Refusal {
    /// A message for the client.
    pub fn message(&self) -> String {
        format!("too many {} requests for this {}; retry in {} ms", self.op.name(), self.scope, self.retry_after_ms)
    }
}

/// Who a request comes from, as far as it is known: a request before sign-in has only an address, a request
/// behind a proxy the server doesn't trust has none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Who {
    /// The client's address.
    pub ip: Option<IpAddr>,
    /// The tenant (needed for the device, account and tenant scopes).
    pub tenant: Option<TenantId>,
    /// The account.
    pub account: Option<AccountId>,
    /// The device.
    pub device: Option<DeviceId>,
}

impl Who {
    /// A client known only by its address.
    pub const fn ip(ip: Option<IpAddr>) -> Self {
        Self { ip, tenant: None, account: None, device: None }
    }

    /// A signed-in account (and device, when its token names one).
    pub const fn signed_in(tenant: TenantId, account: AccountId, device: Option<DeviceId>) -> Self {
        Self { ip: None, tenant: Some(tenant), account: Some(account), device }
    }

    /// The same, from `ip`.
    #[must_use]
    pub const fn from_ip(mut self, ip: Option<IpAddr>) -> Self {
        self.ip = ip;
        self
    }
}

/// One cluster-wide bucket a request takes from: its key (`teisync:rl:<op>:<scope>:<id>`) and rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedBucket {
    /// The bucket's key, the same on every node.
    pub key: String,
    /// Its rate (from this node's settings; every node should have the same).
    pub rate: Rate,
}

/// What a [`SharedLimits`] backend answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedVerdict {
    /// Every bucket had room; each gave one.
    Allowed,
    /// The bucket at this index (of those asked about) was dry, for this many more milliseconds; none gave.
    Refused {
        /// Which bucket.
        bucket: usize,
        /// How long until it has room.
        retry_after_ms: u64,
    },
    /// The backend didn't answer (in time): the node's own buckets have judged the request.
    Unavailable,
}

/// A future a [`SharedLimits`] backend answers with.
pub type SharedFuture<'a> = Pin<Box<dyn Future<Output = SharedVerdict> + Send + 'a>>;

/// Buckets shared by every node of a cluster (a Valkey script). The backend bounds its own wait, and counts and
/// logs the times it couldn't answer.
pub trait SharedLimits: Send + Sync + 'static {
    /// Takes one request from every bucket in `buckets`, or from none.
    fn take<'a>(&'a self, buckets: &'a [SharedBucket]) -> SharedFuture<'a>;
}

/// The server's clock, for governor, in nanoseconds since the Unix epoch (at millisecond steps).
#[derive(Clone)]
struct Ticks(Arc<dyn Clock>);

impl GovernorClock for Ticks {
    type Instant = Nanos;

    fn now(&self) -> Nanos {
        Nanos::from(self.0.now_ms().saturating_mul(1_000_000))
    }
}

type Keyed = RateLimiter<Key, DashMapStateStore<Key>, Ticks, NoOpMiddleware<Nanos>>;
type Direct = RateLimiter<NotKeyed, InMemoryState, Ticks, NoOpMiddleware<Nanos>>;

/// One connection's buckets, one per operation. Owned by the connection, so no locking.
#[derive(Default)]
pub struct ConnBuckets([Option<Direct>; N_OPS]);

impl std::fmt::Debug for ConnBuckets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnBuckets").field("held", &self.0.iter().flatten().count()).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Key {
    Ip(IpAddr),
    /// A device of an account: a device id a client merely claims (in `Hello`) can't drain another account's.
    Device(TenantId, AccountId, DeviceId),
    Account(TenantId, AccountId),
    Tenant(TenantId),
}

impl Key {
    /// The key of `who` in `scope`, if `who` says enough.
    fn of(scope: Scope, who: &Who) -> Option<Self> {
        match scope {
            Scope::Ip => who.ip.map(|ip| Self::Ip(per_host(ip))),
            Scope::Device => Some(Self::Device(who.tenant?, who.account?, who.device?)),
            Scope::Account => Some(Self::Account(who.tenant?, who.account?)),
            Scope::Tenant => who.tenant.map(Self::Tenant),
            Scope::Connection => None,
        }
    }

    /// Its id in a shared bucket's key.
    fn id(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Device(t, a, d) => format!("{t}:{a}:{d}"),
            Self::Account(t, a) => format!("{t}:{a}"),
            Self::Tenant(t) => t.to_string(),
        }
    }
}

/// An IPv6 address counts per /64 (one host's usual share), an IPv4 (or IPv4-mapped) address as itself.
fn per_host(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// The keyed buckets of one set of rates (everyone's, or one tenant's).
struct Table {
    rates: [ScopeRates; N_OPS],
    keyed: [[Option<Keyed>; 4]; N_OPS],
}

impl Table {
    fn new(rates: impl Fn(Op) -> ScopeRates, ticks: &Ticks) -> Self {
        let rates = Op::ALL.map(rates);
        let keyed = rates
            .map(|r| Scope::KEYED.map(|s| r.get(s).quota().map(|q| RateLimiter::dashmap_with_clock(q, ticks.clone()))));
        Self { rates, keyed }
    }

    fn limiters(&self) -> impl Iterator<Item = &Keyed> {
        self.keyed.iter().flatten().flatten()
    }
}

/// Which of a request's scopes to judge.
#[derive(Clone, Copy)]
enum Only {
    All,
    One(Scope),
}

/// How often the full buckets are forgotten, at most.
const SWEEP_EVERY_MS: u64 = 10_000;

/// The rate limits of one server node (and, with a [`SharedLimits`] backend, of the cluster).
pub struct Limiter {
    limits: Limits,
    ticks: Ticks,
    everyone: Table,
    tenants: BTreeMap<TenantId, Table>,
    shared: OnceLock<Arc<dyn SharedLimits>>,
    swept_ms: AtomicU64,
}

impl std::fmt::Debug for Limiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limiter")
            .field("limits", &self.limits)
            .field("shared", &self.shared.get().is_some())
            .finish_non_exhaustive()
    }
}

impl Limiter {
    /// A limiter enforcing `limits`, timed by `clock`.
    pub fn new(limits: Limits, clock: Arc<dyn Clock>) -> Self {
        let ticks = Ticks(clock);
        let everyone = Table::new(|op| limits.rates(op), &ticks);
        let tenants =
            limits.tenants.keys().map(|&t| (t, Table::new(|op| limits.rates_for(Some(t), op), &ticks))).collect();
        let swept_ms = AtomicU64::new(ticks.0.now_ms());
        Self { limits, ticks, everyone, tenants, shared: OnceLock::new(), swept_ms }
    }

    /// Judges requests cluster-wide too, through `shared`, from now on. Only the first call counts; `false` when a
    /// backend was already set.
    pub fn share(&self, shared: Arc<dyn SharedLimits>) -> bool {
        self.shared.set(shared).is_ok()
    }

    /// Whether requests are judged cluster-wide too.
    pub fn is_shared(&self) -> bool {
        self.shared.get().is_some()
    }

    /// The limits.
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Takes one `op` request from every bucket of `who` (and of the connection, when given) that has a rate:
    /// this node's first, then the cluster's. Refused at the first that is dry.
    pub async fn check(&self, op: Op, conn: Option<&mut ConnBuckets>, who: &Who) -> Result<(), Refusal> {
        self.judge(op, conn, who, Only::All).await
    }

    /// Takes one `op` request from the account scope's bucket of `account` only, not the tenant's: for public reads,
    /// whose account scope holds one bucket per resource and whose tenant bucket is charged only once the resource
    /// is known to exist ([`Limiter::check_tenant`]), so unknown ids can't drain the tenant's.
    pub async fn check_account(&self, op: Op, tenant: TenantId, account: AccountId) -> Result<(), Refusal> {
        let who = Who::signed_in(tenant, account, None);
        self.judge(op, None, &who, Only::One(Scope::Account)).await
    }

    /// Takes one `op` request from the tenant's bucket only (see [`Limiter::check_account`]).
    pub async fn check_tenant(&self, op: Op, tenant: TenantId) -> Result<(), Refusal> {
        let who = Who { tenant: Some(tenant), ..Who::default() };
        self.judge(op, None, &who, Only::One(Scope::Tenant)).await
    }

    async fn judge(&self, op: Op, conn: Option<&mut ConnBuckets>, who: &Who, only: Only) -> Result<(), Refusal> {
        let shared = self.local(op, conn, who, only)?;
        let Some(backend) = self.shared.get() else { return Ok(()) };
        if shared.is_empty() {
            return Ok(());
        }
        let buckets: Vec<SharedBucket> = shared.iter().map(|(_, b)| b.clone()).collect();
        match backend.take(&buckets).await {
            SharedVerdict::Allowed | SharedVerdict::Unavailable => Ok(()),
            SharedVerdict::Refused { bucket, retry_after_ms } => Err(Refusal {
                op,
                scope: shared.get(bucket).map_or("tenant", |(s, _)| s.name()),
                retry_after_ms: retry_after_ms.max(1),
            }),
        }
    }

    /// This node's judgement; when it lets the request through, the cluster-wide buckets to ask about too.
    fn local(
        &self,
        op: Op,
        conn: Option<&mut ConnBuckets>,
        who: &Who,
        only: Only,
    ) -> Result<Vec<(Scope, SharedBucket)>, Refusal> {
        self.sweep();
        let wants = |s: Scope| match only {
            Only::All => true,
            Only::One(one) => one == s,
        };
        let refuse = |scope: Scope, retry_after_ms| Refusal { op, scope: scope.name(), retry_after_ms };
        let table = who.tenant.and_then(|t| self.tenants.get(&t)).unwrap_or(&self.everyone);
        let rates = table.rates[op.index()];
        if let Some(c) = conn
            && wants(Scope::Connection)
            && let Some(quota) = rates.connection.quota()
        {
            let bucket =
                c.0[op.index()].get_or_insert_with(|| RateLimiter::direct_with_clock(quota, self.ticks.clone()));
            bucket.check().map_err(|n| refuse(Scope::Connection, self.wait(&n)))?;
        }
        let mut shared = Vec::new();
        for scope in Scope::KEYED {
            let Some(i) = scope.keyed_index() else { continue };
            // An address is nobody's tenant: the IP scope has everyone's rates.
            let table = if scope == Scope::Ip { &self.everyone } else { table };
            if !wants(scope) {
                continue;
            }
            let (Some(limiter), Some(key)) = (&table.keyed[op.index()][i], Key::of(scope, who)) else { continue };
            limiter.check_key(&key).map_err(|n| refuse(scope, self.wait(&n)))?;
            let key_name = format!("teisync:rl:{}:{}:{}", op.name(), scope.name(), key.id());
            shared.push((scope, SharedBucket { key: key_name, rate: table.rates[op.index()].get(scope) }));
        }
        Ok(shared)
    }

    /// Milliseconds until a refused bucket has room (at least 1).
    fn wait(&self, n: &NotUntil<Nanos>) -> u64 {
        let d = n.wait_time_from(self.ticks.now());
        u64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX).max(1)
    }

    /// Forgets the buckets that are full again, at most every [`SWEEP_EVERY_MS`].
    fn sweep(&self) {
        let now = self.ticks.0.now_ms();
        let last = self.swept_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SWEEP_EVERY_MS
            || self.swept_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err()
        {
            return;
        }
        for l in self.tables().flat_map(Table::limiters) {
            l.retain_recent();
            l.shrink_to_fit();
        }
    }

    fn tables(&self) -> impl Iterator<Item = &Table> {
        std::iter::once(&self.everyone).chain(self.tenants.values())
    }

    /// How many IP, device, account and tenant buckets are held (for tests and debugging).
    pub fn held(&self) -> usize {
        self.tables().flat_map(Table::limiters).map(Keyed::len).sum()
    }
}

/// Every operation, for callers that list them.
pub const OPS: [Op; N_OPS] = Op::ALL;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    use super::*;

    #[derive(Debug, Default)]
    struct Fake(AtomicU64);

    impl Clock for Fake {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn limiter_with(limits: Limits) -> (Limiter, Arc<Fake>) {
        let clock = Arc::new(Fake(AtomicU64::new(1_000_000)));
        (Limiter::new(limits, clock.clone()), clock)
    }

    fn limiter(push: ScopeRates) -> (Limiter, Arc<Fake>) {
        limiter_with(Limits { push, ..Limits::default() })
    }

    const OFF: ScopeRates =
        ScopeRates { ip: Rate::OFF, connection: Rate::OFF, device: Rate::OFF, account: Rate::OFF, tenant: Rate::OFF };

    /// Runs a future that never waits (no shared backend, or the fake one below).
    fn now<T>(f: impl Future<Output = T>) -> T {
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => unreachable!("the limiter waited"),
        }
    }

    fn who(t: TenantId, a: Option<AccountId>) -> Who {
        Who { tenant: Some(t), account: a, ..Who::default() }
    }

    #[test]
    fn buckets_refill_and_say_how_long_to_wait() {
        let (l, clock) = limiter(ScopeRates { connection: Rate::new(2, 3), ..OFF });
        let w = who(TenantId::new_random(), None);
        let mut c = ConnBuckets::default();
        for _ in 0..3 {
            now(l.check(Op::Push, Some(&mut c), &w)).unwrap();
        }
        let r = now(l.check(Op::Push, Some(&mut c), &w)).unwrap_err();
        assert_eq!((r.scope, r.retry_after_ms), ("connection", 500));
        assert!(r.message().contains("push"));
        clock.0.fetch_add(499, Ordering::Relaxed);
        assert_eq!(now(l.check(Op::Push, Some(&mut c), &w)).unwrap_err().retry_after_ms, 1);
        clock.0.fetch_add(1, Ordering::Relaxed);
        now(l.check(Op::Push, Some(&mut c), &w)).unwrap();
        // Other connections and other operations have their own buckets.
        now(l.check(Op::Push, Some(&mut ConnBuckets::default()), &w)).unwrap();
        assert_eq!(l.held(), 0, "connection buckets aren't shared");
        now(l.check(Op::Pull, Some(&mut c), &w)).unwrap();
    }

    #[test]
    fn narrowest_first_so_a_refused_account_spends_nothing_wider() {
        let rates = ScopeRates { account: Rate::new(1, 2), tenant: Rate::new(1, 4), ..OFF };
        let (l, _) = limiter(rates);
        let t = TenantId::new_random();
        let (noisy, quiet) = (AccountId::new_random(), AccountId::new_random());
        for _ in 0..2 {
            now(l.check(Op::Push, None, &who(t, Some(noisy)))).unwrap();
        }
        // The noisy account is dry: its refusals leave the tenant's bucket alone, so the quiet one still gets in.
        for _ in 0..100 {
            assert_eq!(now(l.check(Op::Push, None, &who(t, Some(noisy)))).unwrap_err().scope, "account");
        }
        now(l.check(Op::Push, None, &who(t, Some(quiet)))).unwrap();
        now(l.check(Op::Push, None, &who(t, Some(quiet)))).unwrap();
        // Now the tenant is dry (2 + 2 of 4).
        let other = AccountId::new_random();
        assert_eq!(now(l.check(Op::Push, None, &who(t, Some(other)))).unwrap_err().scope, "tenant");
    }

    #[test]
    fn every_scope_has_its_own_bucket() {
        let one = Rate::new(1, 1);
        let rates = ScopeRates { ip: one, device: one, ..OFF };
        let (l, _) = limiter(rates);
        let t = TenantId::new_random();
        let (d1, d2) = (DeviceId::new_random(), DeviceId::new_random());
        let a = AccountId::new_random();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let from = |d, addr| Who { ip: addr, ..Who::signed_in(t, a, Some(d)) };
        now(l.check(Op::Push, None, &from(d1, ip("192.0.2.1")))).unwrap();
        assert_eq!(now(l.check(Op::Push, None, &from(d1, ip("192.0.2.2")))).unwrap_err().scope, "device");
        assert_eq!(now(l.check(Op::Push, None, &from(d2, ip("192.0.2.1")))).unwrap_err().scope, "ip");
        // A device counts within its account: another account naming the same device id drains nothing of it.
        let impostor = Who::signed_in(t, AccountId::new_random(), Some(d1));
        now(l.check(Op::Push, None, &impostor)).unwrap();
        assert!(now(l.check(Op::Push, None, &impostor)).is_err());
        // An IPv6 host counts per /64; an IPv4-mapped address as the IPv4 one.
        now(l.check(Op::Push, None, &from(DeviceId::new_random(), ip("2001:db8:1:2::1")))).unwrap();
        let same_64 = now(l.check(Op::Push, None, &from(DeviceId::new_random(), ip("2001:db8:1:2:ffff::9"))));
        assert_eq!(same_64.unwrap_err().scope, "ip");
        now(l.check(Op::Push, None, &from(DeviceId::new_random(), ip("2001:db8:1:3::1")))).unwrap();
        let mapped = now(l.check(Op::Push, None, &from(DeviceId::new_random(), ip("::ffff:192.0.2.1"))));
        assert_eq!(mapped.unwrap_err().scope, "ip");
        // No address (a proxy nobody trusts), no device: those scopes don't apply.
        for _ in 0..5 {
            now(l.check(Op::Push, None, &Who::signed_in(t, a, None))).unwrap();
        }
    }

    #[test]
    fn a_tenant_may_have_its_own_rates() {
        let t = TenantId::new_random();
        let mut limits = Limits { push: ScopeRates { account: Rate::new(1, 1), ..OFF }, ..Limits::default() };
        limits.tenants.insert(t, [(Op::Push, ScopeRates { account: Rate::new(1, 3), ..OFF })].into());
        let (l, _) = limiter_with(limits);
        let a = AccountId::new_random();
        for _ in 0..3 {
            now(l.check(Op::Push, None, &who(t, Some(a)))).unwrap();
        }
        assert!(now(l.check(Op::Push, None, &who(t, Some(a)))).is_err());
        let other = TenantId::new_random();
        now(l.check(Op::Push, None, &who(other, Some(a)))).unwrap();
        assert!(now(l.check(Op::Push, None, &who(other, Some(a)))).is_err());
        assert_eq!(l.limits().rates_for(Some(t), Op::Pull), l.limits().pull, "other operations keep everyone's");
    }

    #[test]
    fn off_limits_never_refuse_and_full_buckets_are_forgotten() {
        let (l, clock) = limiter(ScopeRates { account: Rate::new(10, 10), ..OFF });
        let t = TenantId::new_random();
        for _ in 0..100 {
            now(l.check(Op::Push, Some(&mut ConnBuckets::default()), &who(t, None))).unwrap();
        }
        for _ in 0..50 {
            now(l.check(Op::Push, None, &who(t, Some(AccountId::new_random())))).unwrap();
        }
        assert_eq!(l.held(), 50);
        clock.0.fetch_add(SWEEP_EVERY_MS, Ordering::Relaxed);
        for _ in 0..200 {
            now(l.check(Op::Push, None, &who(t, Some(AccountId::new_random())))).unwrap();
        }
        assert!(l.held() < 250, "full buckets were swept: {}", l.held());
        assert_eq!(OPS.len(), 9);
    }

    /// A cluster that refuses the second bucket asked about, or isn't there.
    struct Cluster {
        answer: SharedVerdict,
        asked: Mutex<Vec<Vec<String>>>,
    }

    impl SharedLimits for Cluster {
        fn take<'a>(&'a self, buckets: &'a [SharedBucket]) -> SharedFuture<'a> {
            self.asked.lock().unwrap().push(buckets.iter().map(|b| b.key.clone()).collect());
            Box::pin(std::future::ready(self.answer))
        }
    }

    #[test]
    fn the_cluster_judges_what_the_node_lets_through() {
        let rates = ScopeRates { device: Rate::new(5, 5), account: Rate::new(5, 5), tenant: Rate::new(5, 5), ..OFF };
        let t = TenantId::new_random();
        let (a, d) = (AccountId::new_random(), DeviceId::new_random());
        let caller = Who::signed_in(t, a, Some(d));
        let refusing = SharedVerdict::Refused { bucket: 1, retry_after_ms: 0 };
        for (answer, want) in [
            (SharedVerdict::Allowed, Ok(())),
            (SharedVerdict::Unavailable, Ok(())),
            (refusing, Err(Refusal { op: Op::Push, scope: "account", retry_after_ms: 1 })),
        ] {
            let (l, _) = limiter(rates);
            let cluster = Arc::new(Cluster { answer, asked: Mutex::new(Vec::new()) });
            assert!(l.share(cluster.clone()));
            assert!(!l.share(cluster.clone()), "set once");
            assert_eq!(now(l.check(Op::Push, None, &caller)), want);
            let asked = cluster.asked.lock().unwrap().clone();
            assert_eq!(
                asked,
                vec![vec![
                    format!("teisync:rl:push:device:{t}:{a}:{d}"),
                    format!("teisync:rl:push:account:{t}:{a}"),
                    format!("teisync:rl:push:tenant:{t}"),
                ]]
            );
        }
        // What the node refuses never reaches the cluster; nor does a request with no shared scope.
        let (l, _) = limiter(ScopeRates { device: Rate::new(1, 1), ..OFF });
        let cluster = Arc::new(Cluster { answer: SharedVerdict::Allowed, asked: Mutex::new(Vec::new()) });
        l.share(cluster.clone());
        now(l.check(Op::Push, None, &caller)).unwrap();
        assert!(now(l.check(Op::Push, None, &caller)).is_err());
        now(l.check(Op::Pull, None, &Who::ip(None))).unwrap();
        assert_eq!(cluster.asked.lock().unwrap().len(), 1);
    }
}
