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
//! retryable). An account's reads go in the order they came, but a small and a large one (below) pass each other when
//! both fit its share. Accounts take turns, one read each: an account goes to the back of the line when its read got
//! room or gave up. So a read's account comes to the front before the read's wait ends, whatever the others ask for,
//! unless the account's own reads hold its share. At the front it gets the bytes as they come back, passed by none of
//! its size; when too few come back in the time left, it is refused.
//!
//! **Slow clients.** What an account holds in answers made and not taken yet holds its next large read up from
//! [`UNTAKEN_BYTES`] on, long before its share is full: clients that ask and don't read, or slowly, keep the others'
//! bytes only by the dozen of accounts.
//!
//! **Stepping aside.** Room must not wait for somebody who waits for room. One who can't take it as soon as it comes, for
//! being held up by something that may need room itself, gives up its claim meanwhile and keeps its place in line
//! ([`ReadPlace::step_aside`]).
//!
//! **Small reads.** The pages a sync connection reads (changes, key events, a snapshot's records) have a line of their
//! own, and an eighth of the accounts' bytes that larger reads never take: a device catches up while windows and pages of
//! the read API fill the rest. While a large read waits, small ones keep to that part, so neither holds the other up.
//!
//! **No deadlock.** A read reserves once, before its first query, for the most it will hold: nothing waits for room
//! while it holds some that ends only after it, nor while it holds a database connection.

use std::collections::{HashMap, HashSet, VecDeque};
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

/// What an account's large reads hold in answers its clients haven't taken, before its next one waits for them. A read
/// under way counts as an answer of a page; two pages fit, with what wraps their rows.
const UNTAKEN_BYTES: u64 = 2 * PAGE_BYTES as u64 + (1 << 20);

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    /// The reads that waited so far.
    tickets: u64,
    /// What small and large reads hold.
    small: u64,
    large: u64,
    /// Readers that hold bytes or wait for some.
    readers: HashMap<ReadBy, Reading>,
    /// Readers with a next read that fits their share, in turn: a small one, and a large one.
    small_turns: VecDeque<ReadBy>,
    large_turns: VecDeque<ReadBy>,
}

#[derive(Default)]
struct Reading {
    held: u64,
    /// What of it large reads hold.
    large: u64,
    /// What of it is, or will be, answers of large reads ([`Holds`]).
    answers: u64,
    /// In the order they came.
    waiting: VecDeque<Waiting>,
    /// The lines it is in.
    in_turn: HashSet<Size>,
}

impl Reading {
    /// Whether a read of `bytes` that waits behind the first `before` may be next of its `size`: it fits the reader's
    /// `share`, together with an earlier one of the other size, so that one keeps its room, and a large one's answer goes
    /// with those not taken yet. No room is kept for a large one that waits for other large ones to end.
    fn may(&self, before: usize, size: Size, bytes: u64, share: u64) -> bool {
        let taken = |bytes| fits(self.answers, Holds::asked(Size::Large, bytes).answer, UNTAKEN_BYTES);
        if size == Size::Large && !taken(bytes) {
            return false;
        }
        let keeps = |w: &&Waiting| w.size == Size::Small || (taken(w.bytes) && fits(self.large, w.bytes, share));
        match self.waiting.iter().take(before).filter(|w| w.waits()).find(keeps) {
            Some(first) => self.held.saturating_add(first.bytes).saturating_add(bytes) <= share,
            None => fits(self.held, bytes, share),
        }
    }

    /// The next read of `size`, when it may have room: its place among those waiting, and its bytes.
    fn next(&self, size: Size, share: u64) -> Option<(usize, u64)> {
        let at = self.waiting.iter().position(|w| w.size == size && w.waits())?;
        let bytes = self.waiting.get(at)?.bytes;
        self.may(at, size, bytes, share).then_some((at, bytes))
    }

    /// Whether a read of `size` waits, but for those that stepped aside.
    fn waits(&self, size: Size) -> bool {
        self.waiting.iter().any(|w| w.size == size && w.waits())
    }
}

/// What a read holds: bytes, and what of them is an answer to be taken. Small reads' answers aren't counted.
#[derive(Clone, Copy, Default)]
struct Holds {
    bytes: u64,
    answer: u64,
}

impl Holds {
    /// By a read of at most `bytes` under way.
    fn asked(size: Size, bytes: u64) -> Self {
        let answer = (bytes / ROOM_PAGES).min(PAGE_BYTES.into());
        Self { bytes, answer: if size == Size::Large { answer } else { 0 } }
    }

    /// By an answer of `bytes`.
    fn made(size: Size, bytes: u64) -> Self {
        Self { bytes, answer: if size == Size::Large { bytes } else { 0 } }
    }
}

struct Waiting {
    /// Its place among its reader's: the order they came in.
    ticket: u64,
    size: Size,
    bytes: u64,
    room: oneshot::Sender<ReadRoom>,
    /// It keeps its place and gets no room there ([`ReadPlace::step_aside`]).
    aside: bool,
}

impl Waiting {
    /// Whether it takes room when its turn comes: not once it gave up, nor while it is aside.
    fn waits(&self) -> bool {
        !self.aside && !self.room.is_closed()
    }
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
            tickets: 0,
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

    /// Whether anybody is in the line of `size`, but for those whose reads all stepped aside.
    fn lined(&self, size: Size) -> bool {
        let turns = match size {
            Size::Small => &self.small_turns,
            Size::Large => &self.large_turns,
        };
        turns.iter().any(|by| self.readers.get(by).is_some_and(|r| r.waits(size)))
    }

    /// Whether there is room for a read of `size`, at the front of its line.
    fn has(&self, size: Size, bytes: u64) -> bool {
        let part = match size {
            Size::Large => fits(self.large, bytes, self.bytes - self.slice),
            Size::Small => !self.lined(Size::Large) || fits(self.small, bytes, self.slice),
        };
        part && fits(self.held(), bytes, self.bytes)
    }

    /// `by` holds `now` in place of `before`.
    fn change(&mut self, by: ReadBy, size: Size, before: Holds, now: Holds) {
        let held = match size {
            Size::Small => &mut self.small,
            Size::Large => &mut self.large,
        };
        *held = held.saturating_sub(before.bytes).saturating_add(now.bytes);
        let r = self.readers.entry(by).or_default();
        r.held = r.held.saturating_sub(before.bytes).saturating_add(now.bytes);
        if size == Size::Large {
            r.large = r.large.saturating_sub(before.bytes).saturating_add(now.bytes);
        }
        // The backend's exports are taken as slowly as whoever asked for them likes.
        if matches!(by, ReadBy::Account(..)) {
            r.answers = r.answers.saturating_sub(before.answer).saturating_add(now.answer);
        }
    }

    /// Takes `bytes` for `by` when nobody waits before it and they fit.
    fn take(&mut self, by: ReadBy, size: Size, bytes: u64) -> bool {
        let next =
            self.readers.get(&by).is_none_or(|r| !r.waits(size) && r.may(r.waiting.len(), size, bytes, self.share));
        let ok = next && !self.lined(size) && self.has(size, bytes);
        if ok {
            self.change(by, size, Holds::default(), Holds::asked(size, bytes));
        }
        ok
    }

    /// Has a read of `by` wait at the back.
    fn wait(&mut self, by: ReadBy, size: Size, bytes: u64, room: oneshot::Sender<ReadRoom>) -> u64 {
        self.tickets += 1;
        let ticket = self.tickets;
        let waiting = &mut self.readers.entry(by).or_default().waiting;
        waiting.push_back(Waiting { ticket, size, bytes, room, aside: false });
        ticket
    }

    /// Has a read of `by` wait aside, in the place it has or had when it got room.
    fn aside(&mut self, by: ReadBy, read: Waiting) {
        let r = self.readers.entry(by).or_default();
        if let Some(w) = r.waiting.iter_mut().find(|w| w.ticket == read.ticket) {
            *w = read;
            return;
        }
        let (size, at) = (read.size, r.waiting.partition_point(|w| w.ticket < read.ticket));
        r.waiting.insert(at, read);
        // It had its account's turn, which comes back with it.
        r.in_turn.insert(size);
        let turns = self.turns(size);
        turns.retain(|b| *b != by);
        turns.push_front(by);
    }

    /// Gives `by` a turn in each line where its next read fits its share, and forgets it when it neither holds nor
    /// waits. When the read whose turn it was gave up, the next one starts at the back.
    fn turn(&mut self, by: ReadBy) {
        let Some(r) = self.readers.get_mut(&by) else { return };
        for (size, turns) in [(Size::Small, &mut self.small_turns), (Size::Large, &mut self.large_turns)] {
            let gone = r.waiting.iter().find(|w| w.size == size).is_none_or(|w| w.room.is_closed());
            if gone && r.in_turn.remove(&size) {
                turns.retain(|b| *b != by);
            }
        }
        r.waiting.retain(|w| !w.room.is_closed());
        for (size, turns) in [(Size::Small, &mut self.small_turns), (Size::Large, &mut self.large_turns)] {
            if r.next(size, self.share).is_some() && r.in_turn.insert(size) {
                turns.push_back(by);
            }
        }
        if r.held == 0 && r.waiting.is_empty() {
            self.readers.remove(&by);
        }
    }

    /// Gives room to the reads whose turn it is, in each line until the next one doesn't fit.
    fn grant(&mut self) -> Vec<Granted> {
        let mut out = Vec::new();
        // A read that got room may bring its account's next one to a line, or let the other line take more.
        while self.grant_line(Size::Large, &mut out) | self.grant_line(Size::Small, &mut out) {}
        out
    }

    /// [`Pool::grant`] for one line; whether anything moved in it.
    fn grant_line(&mut self, size: Size, out: &mut Vec<Granted>) -> bool {
        let (mut moved, mut at) = (false, 0);
        while let Some(&by) = self.turns(size).get(at) {
            // None: it gave up, or its account's share filled meanwhile.
            let next = self.readers.get(&by).and_then(|r| r.next(size, self.share));
            if next.is_none()
                && self.readers.get(&by).is_some_and(|r| r.waiting.iter().any(|w| w.size == size && w.aside))
            {
                // Passed by, in its place.
                at += 1;
                continue;
            }
            if next.is_some_and(|(_, bytes)| !self.has(size, bytes)) {
                break;
            }
            moved = true;
            self.turns(size).remove(at);
            if let Some(r) = self.readers.get_mut(&by) {
                r.in_turn.remove(&size);
                out.extend(next.and_then(|(at, _)| r.waiting.remove(at)).map(|w| (by, w)));
            }
            if let Some((_, bytes)) = next {
                self.change(by, size, Holds::default(), Holds::asked(size, bytes));
            }
            self.turn(by);
        }
        moved
    }
}

impl Shared {
    /// The line of a read of `by` that holds at most `bytes`.
    const fn size(&self, by: ReadBy, bytes: u64) -> Size {
        match by {
            ReadBy::Account(..) if bytes <= self.small => Size::Small,
            _ => Size::Large,
        }
    }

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
            let _ =
                w.room.send(ReadRoom { shared: self.clone(), by, size: w.size, holds: Holds::asked(w.size, w.bytes) });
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

    /// Room for a read of `by` that holds at most `bytes`, if there is some at once and nobody waits for it. Without it the
    /// read waits, or does with less, so it doesn't count as refused.
    pub fn reserve_now(&self, by: ReadBy, bytes: u64) -> Option<ReadRoom> {
        let size = self.0.size(by, bytes);
        let mut pool = self.0.pool(by);
        let bytes = bytes.min(pool.share);
        if !pool.take(by, size, bytes) {
            return None;
        }
        if let Some(o) = self.0.observer.get() {
            o.held(pool.name, pool.held());
        }
        Some(ReadRoom { shared: self.0.clone(), by, size, holds: Holds::asked(size, bytes) })
    }

    /// [`ReadBudget::reserve`] with a wait of its own (an export, which is under way and can't be refused).
    pub async fn reserve_within(&self, by: ReadBy, bytes: u64, wait: Duration) -> Result<ReadRoom, ReadsFull> {
        if let Some(room) = self.reserve_now(by, bytes) {
            return Ok(room);
        }
        let mut place = self.wait(by, bytes);
        tokio::time::timeout(wait, place.room()).await.map_err(|_| place.refuse())
    }

    /// A place in line for a read of `by` that holds at most `bytes`, whoever could have room at once. Only for one who
    /// takes the room as soon as it comes, or steps aside meanwhile.
    pub fn wait(&self, by: ReadBy, bytes: u64) -> ReadPlace {
        let (tx, rx) = oneshot::channel();
        let size = self.0.size(by, bytes);
        let (ticket, bytes) = self.0.with(by, |p| {
            let bytes = bytes.min(p.share);
            (p.wait(by, size, bytes, tx), bytes)
        });
        ReadPlace { shared: self.0.clone(), by, size, bytes, ticket, rx, since: Instant::now() }
    }
}

/// A read's place in line ([`ReadBudget::wait`]), given up when dropped.
pub struct ReadPlace {
    shared: Arc<Shared>,
    by: ReadBy,
    size: Size,
    bytes: u64,
    ticket: u64,
    rx: oneshot::Receiver<ReadRoom>,
    since: Instant,
}

impl fmt::Debug for ReadPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadPlace").field("by", &self.by).field("bytes", &self.bytes).finish_non_exhaustive()
    }
}

impl ReadPlace {
    /// The room, once it is this read's turn and there is some; the place is used up then. Until then it may be asked again
    /// when the future was dropped: the room waits with the place.
    pub async fn room(&mut self) -> ReadRoom {
        let Ok(room) = (&mut self.rx).await else { return std::future::pending().await };
        self.rx = oneshot::channel().1;
        self.waited();
        room
    }

    /// Lets others pass while whoever waits here is held up by something that may need room itself: room that came goes
    /// back, and none comes until [`ReadPlace::step_back`]. The read keeps its place in line, and its account its turn.
    pub fn step_aside(&mut self) {
        let (room, rx) = oneshot::channel();
        let read = Waiting { ticket: self.ticket, size: self.size, bytes: self.bytes, room, aside: true };
        self.shared.with(self.by, |p| p.aside(self.by, read));
        // Nobody sends to the old one any more, or in vain.
        let mut before = std::mem::replace(&mut self.rx, rx);
        before.close();
        drop(before.try_recv());
    }

    /// Takes part again after [`ReadPlace::step_aside`].
    pub fn step_back(&mut self) {
        self.shared.with(self.by, |p| {
            let mut waiting = p.readers.get_mut(&self.by).into_iter().flat_map(|r| &mut r.waiting);
            if let Some(w) = waiting.find(|w| w.ticket == self.ticket) {
                w.aside = false;
            }
        });
    }

    /// Why no room came in time, for a read that gives up.
    pub fn refuse(&self) -> ReadsFull {
        self.waited();
        let scope = {
            let pool = self.shared.pool(self.by);
            let fits = pool.readers.get(&self.by).is_none_or(|r| r.may(0, self.size, self.bytes, pool.share));
            match self.by {
                ReadBy::Backend => "backend",
                ReadBy::Account(..) if !fits => "account",
                ReadBy::Account(..) => "node",
            }
        };
        if let Some(o) = self.shared.observer.get() {
            o.refused(scope);
        }
        ReadsFull { scope, retry_after_ms: retry_after_ms() }
    }

    fn waited(&self) {
        if let Some(o) = self.shared.observer.get() {
            o.waited(self.since.elapsed());
        }
    }
}

impl Drop for ReadPlace {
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
    holds: Holds,
}

impl fmt::Debug for ReadRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadRoom").field("by", &self.by).field("bytes", &self.holds.bytes).finish_non_exhaustive()
    }
}

impl ReadRoom {
    /// The bytes it holds.
    pub const fn bytes(&self) -> u64 {
        self.holds.bytes
    }

    /// The answer is made: the read holds its `bytes` from now on. Never waits: an answer larger than its reservation (a
    /// single record of more than a page) counts in full, and other reads wait until it is gone.
    pub fn settle(&mut self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let now = Holds::made(self.size, bytes);
        let before = std::mem::replace(&mut self.holds, now);
        self.shared.with(self.by, |p| p.change(self.by, self.size, before, now));
    }

    /// Takes `bytes` of an answer made ([`ReadRoom::settle`]), or all when it has less, as room of its own: it goes out in
    /// parts.
    #[must_use]
    pub fn split(&mut self, bytes: usize) -> Self {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX).min(self.holds.bytes);
        let part = Holds { bytes, answer: bytes.min(self.holds.answer) };
        self.holds = Holds { bytes: self.holds.bytes - bytes, answer: self.holds.answer - part.answer };
        Self { shared: self.shared.clone(), by: self.by, size: self.size, holds: part }
    }
}

impl Drop for ReadRoom {
    fn drop(&mut self) {
        if self.holds.bytes > 0 {
            self.shared.with(self.by, |p| p.change(self.by, self.size, self.holds, Holds::default()));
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

    /// What `f` comes to without waiting.
    async fn here<T>(f: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            t = f => Some(t),
            () = std::future::ready(()) => None,
        }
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

    /// An account's small read doesn't wait for its own large one that waits for others, as long as both fit its share.
    #[tokio::test(start_paused = true)]
    async fn an_accounts_small_reads_pass_its_large_one_when_both_fit() {
        let b = budget_of(400, 60, 10_000, 3);
        let others: Vec<_> = at_once((0..10).map(|n| b.reserve(account(n), 26 * MIB))).await;
        let ask = |bytes| {
            let b = b.clone();
            tokio::spawn(async move { b.reserve(account(20), bytes * MIB).await })
        };
        let large = ask(50);
        settle().await;
        let small: Vec<_> = at_once((0..3).map(|_| b.reserve(account(20), 3 * MIB))).await;
        // A fourth would take room the large one, which came before it, needs.
        let fourth = ask(3);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!large.is_finished() && !fourth.is_finished());
        drop(others);
        let large = large.await.unwrap().unwrap();
        settle().await;
        assert!(!fourth.is_finished(), "59 of 60 MiB are held");
        // And a large one that comes after it doesn't take the room it needs.
        let next = ask(50);
        settle().await;
        drop(large);
        let fourth = fourth.await.unwrap().unwrap();
        settle().await;
        assert!(!next.is_finished());
        drop((small, fourth));
        drop(next.await.unwrap().unwrap());
        assert_eq!(b.held(), 0);
        assert!(b.0.pool(account(20)).readers.is_empty());
    }

    /// The rooms of `asks`, all of which are there at once.
    async fn at_once(asks: impl Iterator<Item = impl Future<Output = Result<ReadRoom, ReadsFull>>>) -> Vec<ReadRoom> {
        let mut rooms = Vec::new();
        for ask in asks {
            rooms.push(tokio::time::timeout(Duration::from_millis(1), ask).await.unwrap().unwrap());
        }
        rooms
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

    /// Answers nobody takes hold up their account's next large read, long before they fill its share: not its small ones,
    /// nor another account's reads. The next goes once one of them is taken.
    #[tokio::test(start_paused = true)]
    async fn answers_nobody_takes_hold_up_their_account() {
        let b = budget_of(512, 64, 1000, 3);
        let mut answers = Vec::new();
        for _ in 0..2 {
            let mut room = b.reserve(account(1), PAGE_ROOM).await.unwrap();
            room.settle(8 << 20);
            answers.push(room);
        }
        assert!(b.reserve_now(account(1), PAGE_ROOM).is_none());
        let full = b.reserve(account(1), PAGE_ROOM).await.unwrap_err();
        assert_eq!(full.scope, "account");
        let small = b.reserve(account(1), 3 * MIB).await.unwrap();
        let other = b.reserve(account(2), WINDOW_ROOM).await.unwrap();
        assert_eq!(b.held(), (16 + 3 + 32) * MIB);

        // An answer of a few bytes counts for no more.
        let next = tokio::spawn({
            let b = b.clone();
            async move { b.reserve(account(1), WINDOW_ROOM).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!next.is_finished());
        drop(answers.pop());
        let mut next = next.await.unwrap();
        next.settle(1000);
        drop(b.reserve_now(account(1), PAGE_ROOM).unwrap_or_else(|| panic!("two answers fit")));
        // One larger than all of that goes, too.
        drop((answers, next, small, other));
        let mut huge = b.reserve(account(1), PAGE_ROOM).await.unwrap();
        huge.settle(40 << 20);
        assert_eq!(b.held(), 40 * MIB);
        assert!(b.reserve_now(account(1), PAGE_ROOM).is_none());
        assert!(b.reserve_now(account(1), 3 * MIB).is_some(), "a small one doesn't wait for it");
        drop(huge);
        assert_eq!(b.held(), 0);
        assert!(b.0.pool(account(1)).readers.is_empty());
    }

    /// The app's backend isn't held up by its exports, however slowly they are taken.
    #[tokio::test(start_paused = true)]
    async fn slow_exports_do_not_hold_up_the_backend() {
        let b = budget_of(512, 64, 10, 3);
        let mut answers = Vec::new();
        for _ in 0..12 {
            let mut room = b.reserve(ReadBy::Backend, PAGE_ROOM).await.unwrap();
            room.settle(8 << 20);
            answers.push(room);
        }
        assert_eq!(b.held(), 96 * MIB);
    }

    /// A read that steps aside gives back the room that came, gets none meanwhile and holds nobody up; then it is where it
    /// was, before its account's later reads and with its account's turn.
    #[tokio::test(start_paused = true)]
    async fn a_read_that_steps_aside_keeps_its_place() {
        let b = budget_of(128, 32, 10_000, 3);
        // 96 MiB for accounts, 84 for large reads: two windows at once.
        let taken: Vec<_> = (0..2).map(|n| b.reserve_now(account(10 + n), WINDOW_ROOM).unwrap()).collect();
        let mut first = b.wait(account(1), WINDOW_ROOM);
        let mut later = b.wait(account(1), WINDOW_ROOM);
        let mut other = b.wait(account(2), WINDOW_ROOM);
        assert!(here(first.room()).await.is_none());
        drop(taken);
        // The first one's room came, and nobody took it yet.
        assert_eq!(b.held(), 64 * MIB);
        first.step_aside();
        // Now it is the account's second read's, for which the account keeps its turn.
        assert!(here(first.room()).await.is_none());
        let second = here(later.room()).await.unwrap();
        let theirs = here(other.room()).await.unwrap();
        drop(second);
        // Small reads of its account and large ones of others go meanwhile.
        assert_eq!(b.held(), 32 * MIB);
        drop(b.reserve_now(account(1), 3 * MIB).unwrap());
        drop(b.reserve_now(account(3), WINDOW_ROOM).unwrap());
        // Back again before what came later, of its own account and of others.
        let full = b.reserve_now(account(3), WINDOW_ROOM).unwrap();
        let mut later = b.wait(account(1), WINDOW_ROOM);
        let mut last = b.wait(account(4), WINDOW_ROOM);
        first.step_back();
        drop(full);
        let room = here(first.room()).await.unwrap();
        assert!(here(later.room()).await.is_none());
        assert!(here(last.room()).await.is_none());
        drop((room, theirs));
        assert!(here(later.room()).await.is_some());
        // Given up while aside, nothing is left of it.
        let mut gone = b.wait(account(5), WINDOW_ROOM);
        gone.step_aside();
        drop((gone, last, later, first, other));
        assert_eq!(b.held(), 0);
        assert!(b.0.pool(account(1)).readers.is_empty() && b.0.pool(account(1)).large_turns.is_empty());
    }

    /// Of a share for one window, answers that are taken slowly keep a waiting window out, and it keeps no small read out
    /// for that.
    #[tokio::test(start_paused = true)]
    async fn a_large_read_that_waits_for_large_ones_keeps_no_room() {
        let b = budget_of(128, 32, 10, 3);
        let mut slow = b.reserve(account(1), PAGE_ROOM).await.unwrap();
        slow.settle(8 << 20);
        let mut window = b.wait(account(1), WINDOW_ROOM);
        let small: Vec<_> = (0..8).map_while(|_| b.reserve_now(account(1), 3 * MIB)).collect();
        assert_eq!(small.len(), 8);
        drop(slow);
        // Only small ones hold it up now: no more of them, until it had its turn.
        assert!(b.reserve_now(account(1), 3 * MIB).is_none());
        drop(small);
        assert_eq!(window.room().await.bytes(), WINDOW_ROOM);
    }

    /// Nineteen accounts that take none of their answers leave the twentieth room for any read.
    #[tokio::test(start_paused = true)]
    async fn a_few_accounts_cannot_fill_the_node_with_answers() {
        let b = budget_of(512, 64, 10, 3);
        let mut answers = Vec::new();
        for n in 1..=19 {
            while let Ok(mut room) = b.reserve(account(n), PAGE_ROOM).await {
                room.settle(8 << 20);
                answers.push(room);
            }
        }
        assert_eq!(b.held(), 19 * 16 * MIB);
        assert!(b.reserve_now(account(20), WINDOW_ROOM).is_some());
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
        let pool = b.0.accounts.lock().unwrap();
        assert!(pool.readers.is_empty() && pool.small_turns.is_empty() && pool.large_turns.is_empty());
        assert_eq!((pool.small, pool.large), (0, 0));
    }
}
