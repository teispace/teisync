//! What a node holds in memory for reads (design §8.4).
//!
//! A read reserves room before it asks the database: [`ROOM_PAGES`] times the bytes its page may hold, for the rows as
//! stored, the same decoded, and the answer. Once the answer is made the reservation shrinks to the answer's size
//! ([`ReadRoom::settle`]), goes with it to the socket and ends when the socket has taken it. So what a node holds for
//! reads stays within [`ReadLimits::node_bytes`], however many are asked for at once and however slowly they are taken.
//!
//! **Shares.** An account holds at most [`ReadLimits::account_bytes`]; its next read waits for its own earlier ones. A
//! quarter of the node's bytes is the app's backend's (the admin API, exports), which so never waits for accounts, nor
//! they for it. Background work (retention, the search build, event delivery) reads a page at a time per task and
//! reserves nothing.
//!
//! **Order.** A read that finds no room waits, at most [`ReadLimits::wait`], and is then refused ([`ReadsFull`]:
//! retryable). An account's reads go in the order they came. Accounts take turns, one read each: an account goes to the
//! back of the line when its read got room or gave up. So a read's account comes to the front before the read's wait
//! ends, whatever the others ask for, unless the account's own reads hold its share. At the front it gets the bytes as
//! they come back, passed by none of its size; when too few come back in the time left, it is refused.
//!
//! **Small reads.** The pages a sync connection reads (changes, key events, a snapshot's records) have a line of their
//! own, and an eighth of the accounts' bytes that larger reads never take: a device catches up while windows and pages of
//! the read API fill the rest. While a large read waits, small ones keep to that part, so neither holds the other up.
//!
//! **No deadlock.** A read reserves once, before its first query, for the most it will hold: nothing waits for room
//! while it holds some that ends only after it, nor while it holds a database connection.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use teisync_foundation::{AccountId, TenantId};
use teisync_storage::PAGE_BYTES;
use tokio::sync::oneshot;
use tokio::time::Instant;

/// How many times a page's byte limit a read reserves: its rows as stored, decoded, and the answer made of them.
pub const ROOM_PAGES: u64 = 3;

/// What a read of stored rows reserves (records, key events, feed events: pages of 8 MiB at most).
pub const PAGE_ROOM: u64 = ROOM_PAGES * PAGE_BYTES as u64;

/// What reading a window reserves: the records of the largest frame a device takes, decoded and encoded. The largest
/// reservation there is.
pub const WINDOW_ROOM: u64 = 2 * teisync_proto::MAX_FRAME_BYTES as u64;

/// The node's bytes are split in this many parts; one is the app's backend's.
const BACKEND_PART: u64 = 4;

/// The accounts' bytes are split in this many parts; one is for small reads only.
const SMALL_PART: u64 = 8;

/// The shortest and longest a refused read is asked to stay away, in milliseconds (it has waited [`ReadLimits::wait`]
/// already): spread, so those refused together don't come back together.
const RETRY_AFTER_MS: (u64, u64) = (5_000, 15_000);

/// A wait between `lo` and `hi` milliseconds, picked at random.
pub fn spread_ms((lo, hi): (u64, u64)) -> u64 {
    let random = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), lo);
    lo + random % hi.saturating_sub(lo).max(1)
}

/// How long to ask a device to stay away whose reads could not be done now: 5 to 15 s.
pub fn retry_after_ms() -> u64 {
    spread_ms(RETRY_AFTER_MS)
}

/// How much a node holds for reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadLimits {
    /// The bytes a node holds for all reads. A quarter is the app's backend's.
    pub node_bytes: u64,
    /// The bytes one account's reads hold.
    pub account_bytes: u64,
    /// How long a read waits for room before it is refused.
    pub wait: Duration,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self { node_bytes: 512 << 20, account_bytes: 64 << 20, wait: Duration::from_secs(10) }
    }
}

impl ReadLimits {
    /// The bytes that are the app's backend's.
    const fn backend_bytes(&self) -> u64 {
        self.node_bytes / BACKEND_PART
    }

    /// Whether every read fits: an account's share holds [`WINDOW_ROOM`] at least and the backend's [`PAGE_ROOM`], and
    /// an account has no more than all accounts do. With less, a large read would hold more than was reserved for it.
    pub const fn hold_every_read(&self) -> bool {
        self.account_bytes >= WINDOW_ROOM
            && self.backend_bytes() >= PAGE_ROOM
            && self.account_bytes <= self.node_bytes - self.backend_bytes()
    }
}

/// Whose read it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReadBy {
    /// An account, on any of its connections and requests.
    Account(TenantId, AccountId),
    /// The app's backend (the admin API).
    Backend,
}

/// A read refused because there was no room for it in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("too many large reads at once for this {scope}; retry in {retry_after_ms} ms")]
pub struct ReadsFull {
    /// Whose bytes were taken: `account` (its own reads hold its share), `node` (all accounts together) or `backend`.
    pub scope: &'static str,
    /// How long to stay away, in milliseconds: 5 to 15 s, at random.
    pub retry_after_ms: u64,
}

/// Hears what the reads of a node hold and wait for (metrics).
pub trait ReadObserver: Send + Sync {
    /// The bytes held now by accounts (`accounts`) or the app's backend (`backend`).
    fn held(&self, pool: &'static str, bytes: u64);
    /// A read waited this long for room, and got it or not.
    fn waited(&self, took: Duration);
    /// A read was refused, for want of room in this scope.
    fn refused(&self, scope: &'static str);
}

/// The bytes a node holds for reads (see the module docs).
#[derive(Clone)]
pub struct ReadBudget(Arc<Shared>);

struct Shared {
    limits: ReadLimits,
    /// A read of at most this many bytes is a small one.
    small: u64,
    accounts: Mutex<Pool>,
    backend: Mutex<Pool>,
    observer: OnceLock<Arc<dyn ReadObserver>>,
}

/// The two lines reads wait in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Size {
    Small,
    Large,
}

/// Bytes that several readers share.
struct Pool {
    name: &'static str,
    /// The bytes there are, those of them only small reads take, and the most one reader holds.
    bytes: u64,
    slice: u64,
    share: u64,
    /// What small and large reads hold.
    small: u64,
    large: u64,
    /// Readers that hold bytes or wait for some.
    readers: HashMap<ReadBy, Reading>,
    /// Readers whose next read fits their share, in turn: those whose next read is small, and the others.
    small_turns: VecDeque<ReadBy>,
    large_turns: VecDeque<ReadBy>,
}

#[derive(Default)]
struct Reading {
    held: u64,
    waiting: VecDeque<Waiting>,
    /// The line it is in, if any.
    in_turn: Option<Size>,
}

struct Waiting {
    size: Size,
    bytes: u64,
    room: oneshot::Sender<ReadRoom>,
}

/// A read that got its room: to be told once the pool is unlocked.
type Granted = (ReadBy, Waiting);

/// Whether `bytes` more fit `limit`. Something larger than the limit goes alone.
const fn fits(held: u64, bytes: u64, limit: u64) -> bool {
    held == 0 || held.saturating_add(bytes) <= limit
}

impl Pool {
    fn new(name: &'static str, bytes: u64, slice: u64, share: u64) -> Mutex<Self> {
        Mutex::new(Self {
            name,
            bytes,
            slice,
            share,
            small: 0,
            large: 0,
            readers: HashMap::new(),
            small_turns: VecDeque::new(),
            large_turns: VecDeque::new(),
        })
    }

    const fn held(&self) -> u64 {
        self.small.saturating_add(self.large)
    }

    const fn turns(&mut self, size: Size) -> &mut VecDeque<ReadBy> {
        match size {
            Size::Small => &mut self.small_turns,
            Size::Large => &mut self.large_turns,
        }
    }

    /// Whether there is room for a read of `size`, at the front of its line.
    fn has(&self, size: Size, bytes: u64) -> bool {
        let part = match size {
            Size::Large => fits(self.large, bytes, self.bytes - self.slice),
            Size::Small => self.large_turns.is_empty() || fits(self.small, bytes, self.slice),
        };
        part && fits(self.held(), bytes, self.bytes)
    }

    /// `by` holds `now` in place of `before` of its bytes.
    fn change(&mut self, by: ReadBy, size: Size, before: u64, now: u64) {
        let held = match size {
            Size::Small => &mut self.small,
            Size::Large => &mut self.large,
        };
        *held = held.saturating_sub(before).saturating_add(now);
        let r = self.readers.entry(by).or_default();
        r.held = r.held.saturating_sub(before).saturating_add(now);
    }

    /// Takes `bytes` for `by` when nobody waits before it and they fit.
    fn take(&mut self, by: ReadBy, size: Size, bytes: u64) -> bool {
        let (held, waiting) = self.readers.get(&by).map_or((0, false), |r| (r.held, !r.waiting.is_empty()));
        let ok = !waiting && self.turns(size).is_empty() && fits(held, bytes, self.share) && self.has(size, bytes);
        if ok {
            self.change(by, size, 0, bytes);
        }
        ok
    }

    /// Gives `by` a turn when its next read fits its share, and forgets it when it neither holds nor waits. When the
    /// read whose turn it was gave up, the next one starts at the back.
    fn turn(&mut self, by: ReadBy) {
        let Some(r) = self.readers.get_mut(&by) else { return };
        let gone = r.waiting.front().is_none_or(|w| w.room.is_closed());
        let left = if gone { r.in_turn.take() } else { None };
        r.waiting.retain(|w| !w.room.is_closed());
        let next = match r.waiting.front() {
            Some(w) if r.in_turn.is_none() && fits(r.held, w.bytes, self.share) => Some(w.size),
            _ => None,
        };
        r.in_turn = r.in_turn.or(next);
        let idle = r.held == 0 && r.waiting.is_empty();
        if let Some(size) = left {
            self.turns(size).retain(|b| *b != by);
        }
        if let Some(size) = next {
            self.turns(size).push_back(by);
        }
        if idle {
            self.readers.remove(&by);
        }
    }

    /// Gives room to the reads whose turn it is, in each line until the next one doesn't fit.
    fn grant(&mut self) -> Vec<Granted> {
        let mut out = Vec::new();
        // A read that got room may put its account's next one in the other line, or free that line to take more.
        while self.grant_line(Size::Large, &mut out) | self.grant_line(Size::Small, &mut out) {}
        out
    }

    /// [`Pool::grant`] for one line; whether anything moved in it.
    fn grant_line(&mut self, size: Size, out: &mut Vec<Granted>) -> bool {
        let mut moved = false;
        while let Some(&by) = self.turns(size).front() {
            let next = self.readers.get(&by).and_then(|r| {
                r.waiting.front().filter(|w| !w.room.is_closed()).map(|w| (w.bytes, fits(r.held, w.bytes, self.share)))
            });
            let given = match next {
                Some((bytes, true)) if !self.has(size, bytes) => break,
                Some((bytes, true)) => Some(bytes),
                // It gave up, or its account's share filled meanwhile.
                _ => None,
            };
            moved = true;
            self.turns(size).pop_front();
            if let Some(r) = self.readers.get_mut(&by) {
                r.in_turn = None;
                if given.is_some()
                    && let Some(w) = r.waiting.pop_front()
                {
                    out.push((by, w));
                }
            }
            if let Some(bytes) = given {
                self.change(by, size, 0, bytes);
            }
            self.turn(by);
        }
        moved
    }
}

impl Shared {
    fn pool(&self, by: ReadBy) -> MutexGuard<'_, Pool> {
        let pool = match by {
            ReadBy::Account(..) => &self.accounts,
            ReadBy::Backend => &self.backend,
        };
        pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the pool of `by`, then gives room to those whose turn it is.
    fn with<T>(self: &Arc<Self>, by: ReadBy, f: impl FnOnce(&mut Pool) -> T) -> T {
        let (out, granted) = {
            let mut pool = self.pool(by);
            let out = f(&mut pool);
            pool.turn(by);
            let granted = pool.grant();
            if let Some(o) = self.observer.get() {
                o.held(pool.name, pool.held());
            }
            (out, granted)
        };
        for (by, w) in granted {
            // One that gave up meanwhile drops its room here, with the pool unlocked.
            let _ = w.room.send(ReadRoom { shared: self.clone(), by, size: w.size, bytes: w.bytes });
        }
        out
    }
}

impl fmt::Debug for ReadBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadBudget").field("limits", &self.0.limits).field("held", &self.held()).finish()
    }
}

impl ReadBudget {
    /// A budget of `limits`, in which an account's reads of at most `small` bytes are small ones (see the module docs).
    pub fn new(limits: ReadLimits, small: u64) -> Self {
        let backend = limits.backend_bytes();
        let accounts = limits.node_bytes.saturating_sub(backend);
        let slice = if small == 0 { 0 } else { accounts / SMALL_PART };
        Self(Arc::new(Shared {
            limits,
            small,
            accounts: Pool::new("accounts", accounts, slice, limits.account_bytes.min(accounts)),
            backend: Pool::new("backend", backend, 0, backend),
            observer: OnceLock::new(),
        }))
    }

    /// Tells `observer` what reads hold and wait for from now on; the first one set stays.
    pub fn observe(&self, observer: Arc<dyn ReadObserver>) {
        let _ = self.0.observer.set(observer);
    }

    /// The bytes held now, for accounts and the app's backend.
    pub fn held(&self) -> u64 {
        let backend = self.0.pool(ReadBy::Backend).held();
        self.0.accounts.lock().unwrap_or_else(PoisonError::into_inner).held() + backend
    }

    /// Room for a read of `by` that holds at most `bytes` at once; waits for it in turn, at most
    /// [`ReadLimits::wait`]. Dropping the future gives its place up.
    pub async fn reserve(&self, by: ReadBy, bytes: u64) -> Result<ReadRoom, ReadsFull> {
        self.reserve_within(by, bytes, self.0.limits.wait).await
    }

    /// [`ReadBudget::reserve`] with a wait of its own (an export, which is under way and can't be refused).
    pub async fn reserve_within(&self, by: ReadBy, bytes: u64, wait: Duration) -> Result<ReadRoom, ReadsFull> {
        let size = match by {
            ReadBy::Account(..) if bytes <= self.0.small => Size::Small,
            _ => Size::Large,
        };
        let (bytes, now) = {
            let mut pool = self.0.pool(by);
            let bytes = bytes.min(pool.share);
            let now = pool.take(by, size, bytes);
            if let Some(o) = self.0.observer.get().filter(|_| now) {
                o.held(pool.name, pool.held());
            }
            (bytes, now)
        };
        if now {
            return Ok(ReadRoom { shared: self.0.clone(), by, size, bytes });
        }
        let start = Instant::now();
        let (tx, rx) = oneshot::channel();
        let mut place = Place { shared: &self.0, by, rx };
        self.0.with(by, |p| p.readers.entry(by).or_default().waiting.push_back(Waiting { size, bytes, room: tx }));
        let got = tokio::time::timeout(wait, &mut place.rx).await;
        if let Some(o) = self.0.observer.get() {
            o.waited(start.elapsed());
        }
        if let Ok(Ok(room)) = got {
            return Ok(room);
        }
        let scope = {
            let pool = self.0.pool(by);
            let own = pool.readers.get(&by).map_or(0, |r| r.held);
            match by {
                ReadBy::Backend => "backend",
                ReadBy::Account(..) if !fits(own, bytes, pool.share) => "account",
                ReadBy::Account(..) => "node",
            }
        };
        if let Some(o) = self.0.observer.get() {
            o.refused(scope);
        }
        Err(ReadsFull { scope, retry_after_ms: retry_after_ms() })
    }
}

/// A waiting read's place in line, given up when dropped.
struct Place<'a> {
    shared: &'a Arc<Shared>,
    by: ReadBy,
    rx: oneshot::Receiver<ReadRoom>,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.rx.close();
        // Room that came too late goes back (nothing is there once the read has it).
        drop(self.rx.try_recv());
        self.shared.with(self.by, |_| ());
    }
}

/// Room one read holds; it goes back when dropped.
pub struct ReadRoom {
    shared: Arc<Shared>,
    by: ReadBy,
    size: Size,
    bytes: u64,
}

impl fmt::Debug for ReadRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadRoom").field("by", &self.by).field("bytes", &self.bytes).finish_non_exhaustive()
    }
}

impl ReadRoom {
    /// The bytes it holds.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The read holds `bytes` from now on. Never waits: an answer larger than its reservation (a single record of
    /// more than a page) counts in full, and other reads wait until it is gone.
    pub fn settle(&mut self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let before = std::mem::replace(&mut self.bytes, bytes);
        self.shared.with(self.by, |p| p.change(self.by, self.size, before, bytes));
    }

    /// Takes `bytes` of it (all, when it has less) as room of its own: an answer that goes out in parts.
    #[must_use]
    pub fn split(&mut self, bytes: usize) -> Self {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX).min(self.bytes);
        self.bytes -= bytes;
        Self { shared: self.shared.clone(), by: self.by, size: self.size, bytes }
    }
}

impl Drop for ReadRoom {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.shared.with(self.by, |p| p.change(self.by, self.size, self.bytes, 0));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const MIB: u64 = 1 << 20;

    fn budget(node: u64, account: u64, wait_ms: u64) -> ReadBudget {
        budget_of(node, account, wait_ms, 0)
    }

    /// One in which reads of at most `small` MiB are small.
    fn budget_of(node: u64, account: u64, wait_ms: u64, small: u64) -> ReadBudget {
        let wait = Duration::from_millis(wait_ms);
        let limits = ReadLimits { node_bytes: node * MIB, account_bytes: account * MIB, wait };
        ReadBudget::new(limits, small * MIB)
    }

    fn account(n: u8) -> ReadBy {
        ReadBy::Account(TenantId::from_bytes([0; 16]), AccountId::from_bytes([n; 16]))
    }

    /// Lets the tasks that can run do so.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn the_defaults_hold_every_read() {
        const { assert!(WINDOW_ROOM >= PAGE_ROOM) };
        assert!(ReadLimits::default().hold_every_read());
        let small = ReadLimits { account_bytes: WINDOW_ROOM - 1, ..ReadLimits::default() };
        assert!(!small.hold_every_read());
    }

    #[tokio::test(start_paused = true)]
    async fn an_account_stops_at_its_share_and_others_go_on() {
        let b = budget(400, 60, 100);
        let first = b.reserve(account(1), 24 * MIB).await.unwrap();
        let _second = b.reserve(account(1), 24 * MIB).await.unwrap();
        let full = b.reserve(account(1), 24 * MIB).await.unwrap_err();
        assert_eq!(full.scope, "account");
        assert_eq!(b.held(), 48 * MIB, "the refused read left nothing behind");
        // Another account, and the backend, aren't held up while it waits.
        let waits = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(1), 24 * MIB).await }
        });
        settle().await;
        let other = b.reserve(account(2), 24 * MIB).await.unwrap();
        let backend = b.reserve(ReadBy::Backend, 24 * MIB).await.unwrap();
        drop(first);
        assert!(waits.await.unwrap().is_ok());
        drop((other, backend));
        assert_eq!(b.held(), 24 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn accounts_never_take_the_backends_part_nor_it_theirs() {
        let b = budget(400, 60, 100);
        let mut held = Vec::new();
        for n in 0..5 {
            held.push(b.reserve(account(n), 60 * MIB).await.unwrap());
        }
        assert_eq!(b.reserve(account(9), MIB).await.unwrap_err().scope, "node");
        let backend = b.reserve(ReadBy::Backend, 100 * MIB).await.unwrap();
        assert_eq!(b.reserve(ReadBy::Backend, MIB).await.unwrap_err().scope, "backend");
        held.clear();
        assert_eq!(b.held(), 100 * MIB);
        assert!(b.reserve(account(9), MIB).await.is_ok());
        drop(backend);
        assert_eq!(b.held(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn accounts_take_turns_and_a_large_read_is_not_passed() {
        // 300 MiB for accounts, all held by one read.
        let b = budget(400, 300, 60_000);
        let all = b.reserve(account(0), 300 * MIB).await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        // Account 1 asks for three reads, then account 2 for one large and account 3 for a small one.
        for (who, bytes) in [(1, 100), (1, 100), (1, 100), (2, 300), (3, 1)] {
            let (b, order) = (b.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                let room = b.reserve(account(who), bytes * MIB).await.unwrap();
                order.lock().unwrap().push(who);
                tokio::time::sleep(Duration::from_millis(10)).await;
                drop(room);
            }));
            settle().await;
        }
        drop(all);
        for t in tasks {
            t.await.unwrap();
        }
        let order = order.lock().unwrap().clone();
        assert_eq!(&order[..3], &[1, 2, 3], "one each, and the small read after the large one it came after");
        assert_eq!(b.held(), 0);
    }

    /// Account 1 asks for more than is free every 5 s, so one of its reads always waits when another gives up; the
    /// reads of others that came after still get their turn, before their wait ends.
    #[tokio::test(start_paused = true)]
    async fn an_account_whose_reads_overlap_does_not_keep_the_others_out() {
        let b = budget(400, 300, 10_000);
        let _most = b.reserve(account(0), 260 * MIB).await.unwrap();
        let greedy = tokio::spawn({
            let b = b.clone();
            async move {
                loop {
                    let b = b.clone();
                    tokio::spawn(async move { b.reserve(account(1), 60 * MIB).await.map(drop) });
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        for n in 0..20 {
            assert!(b.reserve(account(2), 24 * MIB).await.is_ok(), "read {n}");
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        greedy.abort();
    }

    /// Of 300 MiB for accounts, 37.5 are for reads of 3 MiB and less.
    #[tokio::test(start_paused = true)]
    async fn small_reads_have_a_part_and_a_line_of_their_own() {
        let b = budget_of(400, 60, 10_000, 3);
        // Large reads never take it, and one waits at the front of their line.
        let mut large = Vec::new();
        for n in 0..10 {
            large.push(b.reserve(account(n), 26 * MIB).await.unwrap());
        }
        let waits = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(10), 26 * MIB).await }
        });
        settle().await;
        let mut small = Vec::new();
        for n in 0..12 {
            small.push(b.reserve(account(20 + n), 3 * MIB).await.unwrap());
        }
        // The next small one waits, for a small one.
        let next = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(40), 3 * MIB).await }
        });
        settle().await;
        assert!(!next.is_finished());
        small.pop();
        let next = next.await.unwrap().unwrap();
        // Room that a large one gives back is the waiting large one's.
        large.pop();
        let last = waits.await.unwrap().unwrap();
        // With no large read waiting, small ones take what is free of the rest too.
        large.truncate(5);
        for n in 0..24 {
            small.push(b.reserve(account(50 + n), 3 * MIB).await.unwrap());
        }
        // Until one waits: then they keep to their part, and it gets the bytes that come back.
        large.push(b.reserve(account(1), 26 * MIB).await.unwrap());
        let waits = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(2), 26 * MIB).await }
        });
        settle().await;
        assert!(!waits.is_finished());
        assert_eq!(b.reserve(account(90), 3 * MIB).await.unwrap_err().scope, "node");
        assert!(waits.await.unwrap().is_err());
        let waits = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(2), 26 * MIB).await }
        });
        settle().await;
        small.truncate(20);
        assert!(waits.await.unwrap().is_ok());
        drop((large, small, next, last));
        assert_eq!(b.held(), 0);
        assert!(b.0.pool(account(1)).readers.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn refused_reads_are_told_different_times_to_come_back() {
        let b = budget(400, 60, 100);
        let _all = b.reserve(account(1), 60 * MIB).await.unwrap();
        let mut waits = Vec::new();
        for _ in 0..50 {
            waits.push(b.reserve(account(1), MIB).await.unwrap_err().retry_after_ms);
        }
        assert!(waits.iter().all(|w| (5_000..15_000).contains(w)), "{waits:?}");
        waits.sort_unstable();
        waits.dedup();
        assert!(waits.len() > 40, "{waits:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_given_up_leaves_its_place() {
        let b = budget(400, 60, 60_000);
        let first = b.reserve(account(1), 60 * MIB).await.unwrap();
        let gone = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(1), 60 * MIB).await }
        });
        settle().await;
        let next = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(1), MIB).await }
        });
        settle().await;
        gone.abort();
        assert!(gone.await.unwrap_err().is_cancelled());
        drop(first);
        drop(next.await.unwrap().unwrap());
        assert_eq!(b.held(), 0);
        assert!(b.0.pool(account(1)).readers.is_empty(), "nothing is kept of an account that reads nothing");
    }

    #[tokio::test(start_paused = true)]
    async fn room_shrinks_to_the_answer_and_goes_out_in_parts() {
        let b = budget(400, 60, 100);
        let mut room = b.reserve(account(1), 60 * MIB).await.unwrap();
        room.settle(1000);
        assert_eq!(b.held(), 1000);
        let part = room.split(300);
        assert_eq!((part.bytes(), room.bytes()), (300, 700));
        drop(room);
        assert_eq!(b.held(), 300);
        drop(part);
        assert_eq!(b.held(), 0);
        // One record larger than the share counts in full, and its account waits for it.
        let mut room = b.reserve(account(1), 60 * MIB).await.unwrap();
        room.settle(100 << 20);
        assert_eq!(b.held(), 100 * MIB);
        assert!(b.reserve(account(1), 1).await.is_err());
        drop(room);
        assert_eq!(b.held(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn many_at_once_stay_within_the_bytes_and_all_get_through() {
        let b = budget_of(400, 60, 60_000, 3);
        let most = Arc::new(Mutex::new(0));
        let mut tasks = Vec::new();
        for i in 0..400u32 {
            let (b, most) = (b.clone(), most.clone());
            tasks.push(tokio::spawn(async move {
                let who = if i % 4 == 0 { account((i / 4 % 7) as u8 + 1) } else { account(0) };
                let mut room = b.reserve(who, if i % 3 == 0 { 3 } else { 24 } * MIB).await.unwrap();
                {
                    let mut most = most.lock().unwrap();
                    *most = b.held().max(*most);
                }
                room.settle(5000);
                tokio::task::yield_now().await;
                // Some are cancelled while they wait or hold.
                if i % 5 == 0 {
                    let again = b.reserve(who, 60 * MIB);
                    let _ = tokio::time::timeout(Duration::from_micros(50), again).await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(*most.lock().unwrap() <= 300 * MIB);
        assert_eq!(b.held(), 0);
        assert!(b.0.accounts.lock().unwrap().readers.is_empty());
    }
}
