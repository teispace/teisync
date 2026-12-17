//! Rate limits and quotas (design §8.3, §12: "floods and oversized writes").
//!
//! **Rates** are token buckets per scope: each connection, each account and each tenant has its own bucket per
//! operation ([`Op`]). A request takes one token from every bucket that applies, or none: a refusal names the
//! scope that ran dry and how long until it has a token again, so the client can wait that long. Buckets refill
//! continuously at `per_sec` up to `burst`. Connection buckets live with their connection ([`ConnBuckets`]);
//! account and tenant buckets live in the [`Limiter`], sharded, and are forgotten once full again, so memory
//! follows active users only. Limits hold per node; a cluster-wide limit is the per-node limit times the nodes.
//!
//! **Quotas** ([`Limits`]) cap sizes and counts: a frame, a change, the spaces an account is in when it creates
//! one, the private spaces it holds, the bytes of changes a private space stores, and the file bytes a tenant
//! stores.
//!
//! Time comes from the server's [`Clock`], so limits are deterministic in tests and simulation.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};
use std::sync::{Arc, Mutex, PoisonError};

use teisync_foundation::{AccountId, Clock, TenantId};

/// A rate: `per_sec` tokens a second, at most `burst` saved up. `per_sec == 0` turns the limit off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Tokens added each second.
    pub per_sec: u32,
    /// The most tokens a bucket holds (and its size when new).
    pub burst: u32,
}

impl Rate {
    /// A rate of `per_sec` with room for `burst`.
    pub const fn new(per_sec: u32, burst: u32) -> Self {
        Self { per_sec, burst }
    }

    /// No limit.
    pub const OFF: Self = Self { per_sec: 0, burst: 0 };

    const fn on(self) -> bool {
        self.per_sec > 0
    }
}

/// One operation's rates per scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeRates {
    /// Per connection (sync operations only).
    pub connection: Rate,
    /// Per account.
    pub account: Rate,
    /// Per tenant.
    pub tenant: Rate,
}

/// What is limited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Op {
    /// A `Push`.
    Push,
    /// A `Pull` or `PullKeys`.
    Pull,
    /// A `Subscribe`.
    Subscribe,
    /// An authenticated HTTP request (devices, keys, files).
    Http,
    /// A claim of an invite code (on top of `Http`), kept low so codes can't be guessed in bulk.
    Invite,
    /// A notification sent to a space's members (on top of `Http`), kept low so nobody floods their phones.
    Notify,
    /// A public read of a share link, by anyone holding it (no account): the account scope holds one bucket per
    /// link instead, and the tenant's bucket counts only reads of links that exist.
    Share,
}

impl Op {
    const ALL: [Self; 7] =
        [Self::Push, Self::Pull, Self::Subscribe, Self::Http, Self::Invite, Self::Notify, Self::Share];

    /// Its name in errors and metrics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Pull => "pull",
            Self::Subscribe => "subscribe",
            Self::Http => "http",
            Self::Invite => "invite",
            Self::Notify => "notify",
            Self::Share => "share",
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
    /// Authenticated HTTP requests (the connection scope doesn't apply).
    pub http: ScopeRates,
    /// Claims of invite codes (the connection scope doesn't apply).
    pub invite: ScopeRates,
    /// Notifications sent (the connection scope doesn't apply).
    pub notify: ScopeRates,
    /// Public reads of share links: the account scope is per link (the connection scope doesn't apply).
    pub share: ScopeRates,
    /// The largest frame a device may send, in bytes.
    pub max_frame_bytes: usize,
    /// The largest change, in stored bytes; a larger one is refused with `too_large`.
    pub max_change_bytes: usize,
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
        Self {
            push: ScopeRates { connection: r(20, 100), account: r(50, 200), tenant: r(2000, 5000) },
            pull: ScopeRates { connection: r(50, 200), account: r(100, 400), tenant: r(5000, 10_000) },
            subscribe: ScopeRates { connection: r(10, 50), account: r(20, 100), tenant: r(1000, 2000) },
            http: ScopeRates { connection: Rate::OFF, account: r(20, 100), tenant: r(1000, 2000) },
            invite: ScopeRates { connection: Rate::OFF, account: r(1, 10), tenant: r(50, 200) },
            notify: ScopeRates { connection: Rate::OFF, account: r(1, 20), tenant: r(500, 2000) },
            share: ScopeRates { connection: Rate::OFF, account: r(2, 20), tenant: r(200, 1000) },
            max_frame_bytes: 8 << 20,
            max_change_bytes: 1 << 20,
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
    /// The rates of `op`.
    pub const fn rates(&self, op: Op) -> ScopeRates {
        match op {
            Op::Push => self.push,
            Op::Pull => self.pull,
            Op::Subscribe => self.subscribe,
            Op::Http => self.http,
            Op::Invite => self.invite,
            Op::Notify => self.notify,
            Op::Share => self.share,
        }
    }
}

/// A request a rate limit refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// What was limited.
    pub op: Op,
    /// The scope that ran dry: `connection`, `account` or `tenant`.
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

/// A token bucket, counted in thousandths of a token so refills are exact integers: `per_sec` tokens a second is
/// `per_sec` thousandths a millisecond.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    milli: u64,
    at_ms: u64,
}

const ONE: u64 = 1000;

impl Bucket {
    fn full(rate: Rate, now: u64) -> Self {
        Self { milli: cap(rate), at_ms: now }
    }

    fn refill(&mut self, rate: Rate, now: u64) {
        let gained = now.saturating_sub(self.at_ms).saturating_mul(u64::from(rate.per_sec));
        self.milli = self.milli.saturating_add(gained).min(cap(rate));
        self.at_ms = self.at_ms.max(now);
    }

    /// Takes a token, or says how many milliseconds until there is one.
    fn take(&mut self, rate: Rate, now: u64) -> Result<(), u64> {
        self.refill(rate, now);
        if self.milli >= ONE {
            self.milli -= ONE;
            Ok(())
        } else {
            Err((ONE - self.milli).div_ceil(u64::from(rate.per_sec)).max(1))
        }
    }

    fn give_back(&mut self, rate: Rate) {
        self.milli = (self.milli + ONE).min(cap(rate));
    }

    /// Whether it would be full now (so it can be forgotten).
    fn is_full(&self, rate: Rate, now: u64) -> bool {
        let mut b = *self;
        b.refill(rate, now);
        b.milli >= cap(rate)
    }
}

/// A full bucket; at least one token, so a limit that is on always lets something through.
fn cap(rate: Rate) -> u64 {
    u64::from(rate.burst.max(1)) * ONE
}

/// One connection's buckets, one per operation. Owned by the connection, so no locking.
#[derive(Clone, Debug, Default)]
pub struct ConnBuckets([Option<Bucket>; 7]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Key {
    Account(TenantId, AccountId, Op),
    Tenant(TenantId, Op),
}

impl Key {
    const fn op(self) -> Op {
        match self {
            Self::Account(_, _, op) | Self::Tenant(_, op) => op,
        }
    }
}

#[derive(Debug, Default)]
struct Shard {
    buckets: HashMap<Key, Bucket>,
    swept_ms: u64,
}

const SHARDS: usize = 16;
/// How often a shard forgets its full buckets, at most.
const SWEEP_EVERY_MS: u64 = 10_000;

/// The account and tenant buckets of one server node.
pub struct Limiter {
    limits: Limits,
    clock: Arc<dyn Clock>,
    shards: [Mutex<Shard>; SHARDS],
    hasher: std::collections::hash_map::RandomState,
}

impl std::fmt::Debug for Limiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limiter").field("limits", &self.limits).finish_non_exhaustive()
    }
}

impl Limiter {
    /// A limiter enforcing `limits`, timed by `clock`.
    pub fn new(limits: Limits, clock: Arc<dyn Clock>) -> Self {
        Self {
            limits,
            clock,
            shards: std::array::from_fn(|_| Mutex::new(Shard::default())),
            hasher: std::collections::hash_map::RandomState::new(),
        }
    }

    /// The limits.
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Takes one `op` token from the connection's bucket (when given), the account's (when given) and the
    /// tenant's; all or none.
    pub fn check(
        &self,
        op: Op,
        conn: Option<&mut ConnBuckets>,
        tenant: TenantId,
        account: Option<AccountId>,
    ) -> Result<(), Refusal> {
        let rates = self.limits.rates(op);
        let now = self.clock.now_ms();
        let refuse = |scope, retry_after_ms| Refusal { op, scope, retry_after_ms };
        let mut conn_bucket = None;
        if let Some(c) = conn
            && rates.connection.on()
        {
            let b = c.0[op.index()].get_or_insert_with(|| Bucket::full(rates.connection, now));
            b.take(rates.connection, now).map_err(|ms| refuse("connection", ms))?;
            conn_bucket = Some(b);
        }
        let give_back = |b: Option<&mut Bucket>| {
            if let Some(b) = b {
                b.give_back(rates.connection);
            }
        };
        let account = account.filter(|_| rates.account.on()).map(|a| Key::Account(tenant, a, op));
        if let Some(key) = account
            && let Err(ms) = self.take(key, rates.account, now)
        {
            give_back(conn_bucket);
            return Err(refuse("account", ms));
        }
        if rates.tenant.on()
            && let Err(ms) = self.take(Key::Tenant(tenant, op), rates.tenant, now)
        {
            give_back(conn_bucket);
            if let Some(key) = account {
                self.give_back(key, rates.account);
            }
            return Err(refuse("tenant", ms));
        }
        Ok(())
    }

    /// Takes one `op` token from the account scope's bucket of `account` only, not the tenant's: for public reads,
    /// whose account scope holds one bucket per resource and whose tenant bucket is charged only once the resource
    /// is known to exist ([`Limiter::check_tenant`]), so unknown ids can't drain the tenant's.
    pub fn check_account(&self, op: Op, tenant: TenantId, account: AccountId) -> Result<(), Refusal> {
        let rates = self.limits.rates(op);
        if !rates.account.on() {
            return Ok(());
        }
        self.take(Key::Account(tenant, account, op), rates.account, self.clock.now_ms())
            .map_err(|retry_after_ms| Refusal { op, scope: "account", retry_after_ms })
    }

    /// Takes one `op` token from the tenant's bucket only (see [`Limiter::check_account`]).
    pub fn check_tenant(&self, op: Op, tenant: TenantId) -> Result<(), Refusal> {
        let rates = self.limits.rates(op);
        if !rates.tenant.on() {
            return Ok(());
        }
        self.take(Key::Tenant(tenant, op), rates.tenant, self.clock.now_ms()).map_err(|retry_after_ms| Refusal {
            op,
            scope: "tenant",
            retry_after_ms,
        })
    }

    fn shard(&self, key: &Key) -> &Mutex<Shard> {
        &self.shards[(self.hasher.hash_one(key) as usize) % SHARDS]
    }

    fn take(&self, key: Key, rate: Rate, now: u64) -> Result<(), u64> {
        // Every critical section leaves the map consistent, so a poisoned lock is still usable.
        let mut shard = self.shard(&key).lock().unwrap_or_else(PoisonError::into_inner);
        if now.saturating_sub(shard.swept_ms) >= SWEEP_EVERY_MS {
            shard.swept_ms = now;
            let limits = &self.limits;
            shard.buckets.retain(|k, b| {
                let r = limits.rates(k.op());
                let rate = if matches!(k, Key::Account(..)) { r.account } else { r.tenant };
                !b.is_full(rate, now)
            });
        }
        shard.buckets.entry(key).or_insert_with(|| Bucket::full(rate, now)).take(rate, now)
    }

    fn give_back(&self, key: Key, rate: Rate) {
        let mut shard = self.shard(&key).lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(b) = shard.buckets.get_mut(&key) {
            b.give_back(rate);
        }
    }

    /// How many account and tenant buckets are held (for tests and debugging).
    pub fn held(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).buckets.len()).sum()
    }
}

/// Every operation, for callers that list them.
pub const OPS: [Op; 7] = Op::ALL;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[derive(Debug, Default)]
    struct Fake(AtomicU64);

    impl Clock for Fake {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn limiter(push: ScopeRates) -> (Limiter, Arc<Fake>) {
        let clock = Arc::new(Fake(AtomicU64::new(1_000_000)));
        (Limiter::new(Limits { push, ..Limits::default() }, clock.clone()), clock)
    }

    #[test]
    fn buckets_refill_and_say_how_long_to_wait() {
        let rates = ScopeRates { connection: Rate::new(2, 3), account: Rate::OFF, tenant: Rate::OFF };
        let (l, clock) = limiter(rates);
        let t = TenantId::new_random();
        let mut c = ConnBuckets::default();
        for _ in 0..3 {
            l.check(Op::Push, Some(&mut c), t, None).unwrap();
        }
        let r = l.check(Op::Push, Some(&mut c), t, None).unwrap_err();
        assert_eq!((r.scope, r.retry_after_ms), ("connection", 500));
        assert!(r.message().contains("push"));
        clock.0.fetch_add(499, Ordering::Relaxed);
        assert_eq!(l.check(Op::Push, Some(&mut c), t, None).unwrap_err().retry_after_ms, 1);
        clock.0.fetch_add(1, Ordering::Relaxed);
        l.check(Op::Push, Some(&mut c), t, None).unwrap();
        // Other connections and other operations have their own buckets.
        l.check(Op::Push, Some(&mut ConnBuckets::default()), t, None).unwrap();
        assert_eq!(l.held(), 0, "connection buckets aren't shared");
        l.check(Op::Pull, Some(&mut c), t, None).unwrap();
    }

    #[test]
    fn all_or_none_across_scopes() {
        let rates = ScopeRates { connection: Rate::new(1, 5), account: Rate::new(1, 5), tenant: Rate::new(1, 2) };
        let (l, _) = limiter(rates);
        let t = TenantId::new_random();
        let (a, other) = (AccountId::new_random(), AccountId::new_random());
        let mut c = ConnBuckets::default();
        l.check(Op::Push, Some(&mut c), t, Some(a)).unwrap();
        l.check(Op::Push, None, t, Some(other)).unwrap();
        // The tenant is dry: the refusal gives the connection's and the account's tokens back.
        assert_eq!(l.check(Op::Push, Some(&mut c), t, Some(a)).unwrap_err().scope, "tenant");
        let roomy = ScopeRates { tenant: Rate::new(100, 100), ..rates };
        let (l, _) = limiter(roomy);
        for _ in 0..4 {
            l.check(Op::Push, Some(&mut c), t, Some(a)).unwrap();
        }
        // Four here plus the one before: the connection is dry, its account (fresh in this limiter) is not.
        assert_eq!(l.check(Op::Push, Some(&mut c), t, Some(a)).unwrap_err().scope, "connection");
        l.check(Op::Push, None, t, Some(a)).unwrap();
        assert_eq!(l.check(Op::Push, None, t, Some(a)).unwrap_err().scope, "account");
    }

    #[test]
    fn off_limits_never_refuse_and_full_buckets_are_forgotten() {
        let (l, clock) = limiter(ScopeRates { connection: Rate::OFF, account: Rate::new(10, 10), tenant: Rate::OFF });
        let t = TenantId::new_random();
        for _ in 0..100 {
            l.check(Op::Push, Some(&mut ConnBuckets::default()), t, None).unwrap();
        }
        for _ in 0..50 {
            l.check(Op::Push, None, t, Some(AccountId::new_random())).unwrap();
        }
        assert_eq!(l.held(), 50);
        clock.0.fetch_add(SWEEP_EVERY_MS, Ordering::Relaxed);
        for _ in 0..200 {
            l.check(Op::Push, None, t, Some(AccountId::new_random())).unwrap();
        }
        assert!(l.held() < 250, "full buckets were swept: {}", l.held());
        assert_eq!(OPS.len(), 7);
    }
}
