//! The state machine.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use teisync_foundation::{AccountId, ChangeId, DeviceId, ErrorKind, Seq, SpaceGrant, SpaceId, SpaceMode, SpaceStatus};
use teisync_merge::{ChangeSet, Record};
use teisync_store::{Contents, FeedList, Franked, Opened, Quarantined, SnapshotTook, Store, StoreError};

use crate::msg::{About, Incoming, Outgoing, PushOutcome, SnapshotPos, WelcomeFeed};
use crate::seal::{CaughtUp, Envelope, HeldRules, Keyring, NoKeys, Writers, franked, open_private, seal};

const PING_EVERY_MS: u64 = 30_000;
const DEAD_AFTER_MS: u64 = 75_000;
const BACKOFF_MIN_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 60_000;
/// How early a reconnect tick may come and still count as on time.
const RECONNECT_SLACK_MS: u64 = 50;
/// The most change sets one `Push` carries.
pub const PUSH_BATCH: usize = 100;
/// The most stored bytes one `Push` carries (a single larger change still goes, alone). Well under the server's
/// default frame limit (8 MiB), so a full batch is never refused as too large a frame.
pub const PUSH_BATCH_BYTES: usize = 1 << 20;
const RETRY_MIN_MS: u64 = 2_000;
const RETRY_MAX_MS: u64 = 60_000;

/// Something that happened.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Event {
    /// Start syncing (the app is signed in and wants sync).
    Start,
    /// Stop syncing and close the connection.
    Stop,
    /// The transport connected.
    Connected,
    /// The transport closed or failed.
    Disconnected,
    /// A server message arrived.
    Received(Incoming),
    /// Time passed. The host ticks at [`SyncEngine::next_tick_ms`] (it may tick more often; an early tick does
    /// nothing).
    Tick,
    /// A local write committed in this space.
    LocalWrite(SpaceId),
    /// The keyring gained keys: quarantined changes are opened again and waiting private changes are pushed.
    KeysChanged,
    /// A subscription was added to the store ([`Store::subscribe`]), or should be asked for again (pull to refresh).
    Subscribed(u64),
    /// A subscription was removed from the store.
    Unsubscribed(u64),
    /// Send an ephemeral message (presence, typing, live location). Dropped when not live: it would be stale.
    Ephemeral {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
        /// The payload, plain; the engine seals it in private spaces.
        payload: Vec<u8>,
        /// How long receivers keep it; 0 for the channel's own.
        ttl_ms: u32,
        /// Rising per channel on this device, so receivers drop late messages.
        seq: u64,
        /// Copies already sealed for the share links that follow the channel: `(link id, sealed copy)`.
        links: Vec<([u8; 16], Vec<u8>)>,
    },
    /// The app opened a space that sleeps (an archived space, design §6.3): its log and key log are pulled now, or on
    /// connecting, and kept up while the engine runs. Does nothing for a space that syncs by rules.
    Wake(SpaceId),
    /// Asks the server for what the space's log has past this device now, on a live connection: a host that waits for
    /// this device to catch up ([`Store::is_behind`]) needn't wait for the next poke. Does nothing for a space that
    /// syncs by rules, or while its log is being read.
    CatchUp(SpaceId),
    /// This device shows an ephemeral channel (a map that is open): told to the server now and on every connection
    /// until [`Event::Unwatch`], so devices sending on it learn someone watches.
    Watch {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
    },
    /// This device no longer shows the channel.
    Unwatch {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
    },
}

/// Something the host must do.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Action {
    /// Open the transport now.
    Connect,
    /// Open the transport after a delay.
    ConnectAfter(u64),
    /// Close the transport.
    Close,
    /// Send a message.
    Send(Outgoing),
    /// The status shown to the user changed.
    Status(SyncStatus),
    /// Another device's ephemeral message, opened. An empty payload with `expires_at_ms` now means it left.
    Ephemeral {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
        /// The sending device.
        device: DeviceId,
        /// The sending account.
        account: AccountId,
        /// The payload, plain.
        payload: Vec<u8>,
        /// When to forget it (device clock, Unix milliseconds).
        expires_at_ms: u64,
        /// The sender's order (0: none): the host drops a message not above the last it kept from that device.
        seq: u64,
    },
    /// How many other devices watch a channel this device sends on.
    Watchers {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
        /// How many other devices watch it.
        watchers: u32,
    },
    /// The server says this device was removed from its account (design §8b): stop the host's other sync work for
    /// good before the status turns [`SyncStatus::Revoked`]. The engine stays stopped from now on; the data stays
    /// until the app erases it.
    Revoked,
}

/// The status shown to the user.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SyncStatus {
    /// Not syncing (signed out or stopped).
    Stopped,
    /// Offline or connecting; local writes wait in the outbox.
    Offline,
    /// Connected and handshaking.
    Connecting,
    /// Live: changes flow both ways.
    Live,
    /// This device was removed from its account (design §8b), by another of its devices or the app's backend. Sync
    /// stays off for good and the data stays on the device: the app tells the person and erases it when it chooses
    /// (the SDK's `wipe`), then removes the account root key and the sign-in from the platform key store.
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conn {
    Stopped,
    Waiting,
    Connecting,
    Handshaking,
    Live,
}

/// The client's sync state for one account.
#[derive(Debug)]
pub struct SyncEngine {
    conn: Conn,
    status: SyncStatus,
    spaces: BTreeSet<SpaceId>,
    in_flight: BTreeMap<SpaceId, usize>,
    /// Spaces whose log this device asked for and has yet to get, with the snapshot page it asked for last when they
    /// come that way: a change that arrives meanwhile starts no second read.
    pulling: BTreeMap<SpaceId, Option<(Seq, SnapshotPos)>>,
    /// Spaces whose snapshot this device asked for on this connection, though their log is there: a schema update
    /// lifted a visibility restriction ([`Store::due_snapshots`]).
    resnapshot: BTreeSet<SpaceId>,
    key_pulls: BTreeSet<SpaceId>,
    key_wanted: BTreeMap<SpaceId, Seq>,
    /// Private spaces whose pushes wait, on a new connection, until their key log caught up: a device back online
    /// seals nothing under a key a member removed meanwhile still holds (#188).
    key_gate: BTreeSet<SpaceId>,
    /// Spaces whose next change the server asked us to push again later (`clock_ahead`, `retry_after`, a busy
    /// server): when, and how many refusals in a row.
    retry: BTreeMap<SpaceId, (u64, u32)>,
    failures: u32,
    /// The last error the server ended a session with, until the next handshake succeeds.
    last_error: Option<(ErrorKind, String)>,
    /// How many such errors the server sent, and how many handshakes succeeded: a host that copies the error
    /// elsewhere tells a repeat of the same one, and the end of it, by these.
    error_seq: u64,
    handshakes: u64,
    /// While waiting to reconnect: not before this time (ms), whoever ticks the engine.
    reconnect_at_ms: u64,
    jitter_seed: u64,
    last_heard_ms: u64,
    last_ping_ms: u64,
    now_ms: u64,
    keyring: Arc<dyn Keyring>,
    /// Subscriptions asked for again with exact fingerprints, after a window's checksum showed the device's filter
    /// let the server skip a record it doesn't hold. Asked once per mismatch, so a lasting difference can't loop.
    exact_windows: BTreeSet<u64>,
    /// Sync-rule subscriptions to ask for again after their stream status: a page said more follow, or a page
    /// didn't follow on from what the device has.
    resubscribe: BTreeSet<u64>,
    /// The ephemeral channels this device shows, told to the server on every connection.
    watching: BTreeSet<(SpaceId, String)>,
    /// The private spaces kept although the server's whole list left them out: a restore may have lost the account's
    /// membership (design §6.5).
    kept: Vec<SpaceId>,
    /// Sleeping spaces the app opened ([`Event::Wake`]): pulled like any other while the engine runs.
    woken: BTreeSet<SpaceId>,
    /// The connection's hello sent an account-feed cursor (and no positions).
    sent_cursor: bool,
    /// Spaces the server last said take no writes (read-only, frozen, archived, being deleted). It refuses their
    /// changes for now, so they are tried again with growing pauses, and at once when it lists the space as active.
    closed: BTreeSet<SpaceId>,
    /// The server said this device was removed: stopped for good.
    revoked: bool,
    /// Failures of the local database that followed each other closely, and when the last one was.
    store_failures: (u32, u64),
}

impl SyncEngine {
    /// A stopped engine. `jitter_seed` makes reconnect jitter reproducible in tests and the simulator.
    pub fn new(jitter_seed: u64) -> Self {
        Self {
            conn: Conn::Stopped,
            status: SyncStatus::Stopped,
            spaces: BTreeSet::new(),
            in_flight: BTreeMap::new(),
            pulling: BTreeMap::new(),
            resnapshot: BTreeSet::new(),
            key_pulls: BTreeSet::new(),
            key_wanted: BTreeMap::new(),
            key_gate: BTreeSet::new(),
            retry: BTreeMap::new(),
            failures: 0,
            last_error: None,
            error_seq: 0,
            handshakes: 0,
            store_failures: (0, 0),
            reconnect_at_ms: 0,
            jitter_seed,
            last_heard_ms: 0,
            last_ping_ms: 0,
            now_ms: 0,
            keyring: Arc::new(NoKeys),
            exact_windows: BTreeSet::new(),
            resubscribe: BTreeSet::new(),
            watching: BTreeSet::new(),
            kept: Vec::new(),
            woken: BTreeSet::new(),
            sent_cursor: false,
            closed: BTreeSet::new(),
            revoked: false,
        }
    }

    /// Seals and opens private spaces' changes with `keyring` (the default has no private spaces).
    #[must_use]
    pub fn with_keyring(mut self, keyring: Arc<dyn Keyring>) -> Self {
        self.keyring = keyring;
        self
    }

    /// The last error the server ended a session with (a refused token, an upgrade needed, a rate limit), until a
    /// handshake succeeds again. Changes the server refused are kept apart, in the store's `couldnt_sync`.
    pub fn last_error(&self) -> Option<(ErrorKind, &str)> {
        self.last_error.as_ref().map(|(k, m)| (*k, m.as_str()))
    }

    /// Grows by one with each error the server ends a session with, also one the same as the last.
    pub fn error_seq(&self) -> u64 {
        self.error_seq
    }

    /// Grows by one with each handshake that succeeds (a connection that went live).
    pub fn handshakes(&self) -> u64 {
        self.handshakes
    }

    /// The current status.
    pub fn status(&self) -> SyncStatus {
        self.status
    }

    /// When the engine next needs an [`Event::Tick`], in the clock's milliseconds; `None` when nothing is due
    /// until another event (stopped, or a connect under way). It is the earliest of: the reconnect deadline while
    /// offline; the next ping and the dead-connection check while connected; a refused change due to go up again
    /// while live. A host sleeps until then instead of ticking on a fixed timer, so an idle device stays asleep.
    pub fn next_tick_ms(&self) -> Option<u64> {
        match self.conn {
            Conn::Waiting => Some(self.reconnect_at_ms),
            Conn::Handshaking | Conn::Live => {
                let ping = self.last_ping_ms.saturating_add(PING_EVERY_MS);
                let dead = self.last_heard_ms.saturating_add(DEAD_AFTER_MS);
                // A retry at 0 has gone up already (it waits for the server's answer, not for time).
                let retry = (self.conn == Conn::Live)
                    .then(|| self.retry.values().map(|(at, _)| *at).filter(|at| *at > 0).min())
                    .flatten();
                Some(retry.map_or(ping.min(dead), |r| r.min(ping).min(dead)))
            }
            Conn::Stopped | Conn::Connecting => None,
        }
    }

    /// Handles one event at `now_ms` and returns what the host must do, in order.
    ///
    /// `now_ms` is a wall clock and may go back (the user sets the time, NTP corrects a fast clock). When it is
    /// below the last event's, every deadline moves back by as much, so a reconnect, a ping, the dead-connection
    /// check and a refused change's next try each come after the time they still had to wait, not that plus the jump.
    /// (The engine can't tell how much real time passed between the two events: it counts as none.)
    pub fn handle(&mut self, store: &mut Store, now_ms: u64, ev: Event) -> Result<Vec<Action>, StoreError> {
        if now_ms < self.now_ms {
            self.clock_went_back(self.now_ms - now_ms);
        }
        self.now_ms = now_ms;
        let mut out = Vec::new();
        match ev {
            Event::Start => {
                // A removed device's data is gone: nothing starts it again.
                if self.conn == Conn::Stopped && !self.revoked {
                    self.conn = Conn::Connecting;
                    out.push(Action::Connect);
                }
            }
            Event::Stop => {
                if self.conn != Conn::Stopped {
                    self.reset_session();
                    self.conn = Conn::Stopped;
                    out.push(Action::Close);
                }
            }
            Event::Connected => {
                if self.conn == Conn::Connecting {
                    self.conn = Conn::Handshaking;
                    self.last_heard_ms = now_ms;
                    self.last_ping_ms = now_ms;
                    self.spaces.extend(store.push_spaces()?);
                    let hello = self.hello(store)?;
                    out.push(Action::Send(hello));
                } else {
                    // A link nobody asked for (a stale timer, a stop meanwhile): it never says hello, so close it.
                    out.push(Action::Close);
                }
            }
            Event::Disconnected => self.lost(&mut out),
            Event::Received(msg) => {
                self.last_heard_ms = now_ms;
                self.receive(store, msg, &mut out)?;
            }
            Event::Tick => self.tick(store, &mut out)?,
            Event::LocalWrite(space) => {
                self.spaces.insert(space);
                if self.conn == Conn::Live {
                    self.push_next(store, space, &mut out)?;
                }
            }
            Event::Subscribed(id) => {
                if self.conn == Conn::Live
                    && let Some(sub) = store.subscriptions()?.into_iter().find(|s| s.id == id)
                {
                    out.push(Action::Send(self.subscribe_msg(sub)));
                }
            }
            Event::Unsubscribed(id) => {
                if self.conn == Conn::Live {
                    out.push(Action::Send(Outgoing::Unsubscribe { id }));
                }
            }
            Event::KeysChanged => self.keys_changed(store, &mut out)?,
            Event::Ephemeral { space, channel, payload, ttl_ms, seq, links } => {
                if self.conn == Conn::Live {
                    let payload = if self.keyring.is_private(space) || store.only_sealed(space)? {
                        // No key yet: nothing to say to members we can't reach.
                        let Some(key) = self.keyring.current(space) else { return Ok(out) };
                        let me = store.device_id();
                        match teisync_crypto::ephemeral::seal_ephemeral_at(&key, &channel, me, seq, &payload) {
                            Ok(p) => p,
                            Err(_) => return Ok(out),
                        }
                    } else {
                        payload
                    };
                    out.push(Action::Send(Outgoing::Ephemeral { space, channel, payload, ttl_ms, seq, links }));
                }
            }
            Event::Watch { space, channel } => {
                if self.watching.insert((space, channel.clone())) && self.conn == Conn::Live {
                    out.push(Action::Send(Outgoing::Watch { space, channel }));
                }
            }
            Event::Unwatch { space, channel } => {
                if self.watching.remove(&(space, channel.clone())) && self.conn == Conn::Live {
                    out.push(Action::Send(Outgoing::Unwatch { space, channel }));
                }
            }
            Event::Wake(space) => self.wake(store, space, &mut out)?,
            Event::CatchUp(space) => {
                if self.conn == Conn::Live && !self.resnapshot.contains(&space) && !store.syncs_by_rules(space)? {
                    let have = store.applied_seq(space)?;
                    self.pull(space, have, &mut out);
                }
            }
        }
        self.update_status(&mut out);
        Ok(out)
    }

    /// [`Self::handle`] failed: the local database did, partway through an event. Returns what the host must do. The
    /// connection is closed, as what it brought may be missing here, and the next handshake catches up. That is after
    /// a pause of 1 s, growing to 60 s while the database keeps failing, also when every handshake between succeeds.
    pub fn store_failed(&mut self) -> Vec<Action> {
        let (n, at) = self.store_failures;
        let close = self.now_ms.saturating_sub(at) <= 2 * BACKOFF_MAX_MS;
        let n = if close { n.saturating_add(1) } else { 1 };
        self.store_failures = (n, self.now_ms);
        let mut out = vec![Action::Close];
        self.lost_for(&mut out, BACKOFF_MIN_MS.saturating_mul(1 << (n - 1).min(6)).min(BACKOFF_MAX_MS));
        self.update_status(&mut out);
        out
    }

    /// The clock went back by `back` ms: the times the engine keeps move back with it, so each wait left is as long
    /// as before (a server's `retry_after` too). The first event never counts: the engine starts at 0.
    fn clock_went_back(&mut self, back: u64) {
        self.reconnect_at_ms = self.reconnect_at_ms.saturating_sub(back);
        self.last_heard_ms = self.last_heard_ms.saturating_sub(back);
        self.last_ping_ms = self.last_ping_ms.saturating_sub(back);
        self.store_failures.1 = self.store_failures.1.saturating_sub(back);
        for (at, _) in self.retry.values_mut() {
            // 0 means it has gone up and waits for the answer; a time stays a time (above 0) so it is still ticked for.
            if *at > 0 {
                *at = at.saturating_sub(back).max(1);
            }
        }
    }

    fn reset_session(&mut self) {
        self.retry.clear();
        self.in_flight.clear();
        self.pulling.clear();
        self.resnapshot.clear();
        self.key_pulls.clear();
        self.key_wanted.clear();
        self.key_gate.clear();
        self.resubscribe.clear();
    }

    /// Opens what the new keys open and pushes private changes that were waiting for a key.
    fn keys_changed(&mut self, store: &mut Store, out: &mut Vec<Action>) -> Result<(), StoreError> {
        self.reopen_quarantined(store)?;
        if self.conn == Conn::Live {
            self.spaces.extend(store.push_spaces()?);
            let spaces: Vec<_> = self.spaces.iter().copied().collect();
            for s in spaces {
                self.push_next(store, s, out)?;
            }
        }
        Ok(())
    }

    /// Back online with private changes waiting in `spaces`: their key log is read to the end first (a removal while
    /// offline starts a new epoch), then they are sealed and pushed (#188).
    fn gate_on_keys(&mut self, store: &Store, spaces: &[SpaceId], out: &mut Vec<Action>) -> Result<(), StoreError> {
        for &s in spaces {
            if self.keyring.is_private(s)
                && let Some(have) = self.keyring.key_cursor(s)
                && !store.pending(s, 1)?.is_empty()
            {
                self.key_gate.insert(s);
                self.pull_keys(s, have, Seq::ZERO, out);
            }
        }
        Ok(())
    }

    /// Asks for a space's key events after what we have, unless a pull is already out; remembers `upto` so the
    /// pull is repeated if its answer stops short of it.
    fn pull_keys(&mut self, space: SpaceId, have: Seq, upto: Seq, out: &mut Vec<Action>) {
        let w = self.key_wanted.entry(space).or_default();
        *w = (*w).max(upto);
        if self.key_pulls.insert(space) {
            out.push(Action::Send(Outgoing::PullKeys { space, after: have }));
        }
    }

    /// One key event: applied when everything before it for this account is here (`prev`), else a pull.
    fn key_event(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        seq: Seq,
        prev: Seq,
        payload: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        let Some(have) = self.keyring.key_cursor(space) else { return Ok(()) };
        if seq > have {
            if prev > have {
                // The end of a pull's answer that began before the device took a restored server's log, which it reads
                // from the start: that pull is over, and the next one goes out.
                if payload.is_empty() && self.keyring.resyncing().contains(&space) {
                    self.key_pulls.remove(&space);
                }
                self.pull_keys(space, have, seq, out);
                return Ok(());
            }
            if self.keyring.receive(store, space, seq, payload)? {
                self.keys_changed(store, out)?;
            }
            // The device took a restored server's branch of the log: it reads it again for its keys.
            if !self.key_pulls.contains(&space)
                && self.keyring.resyncing().contains(&space)
                && self.keyring.key_cursor(space) == Some(Seq::ZERO)
            {
                self.key_gate.insert(space);
                self.pull_keys(space, Seq::ZERO, Seq::ZERO, out);
                return Ok(());
            }
        }
        // An empty event ends a pull's answer.
        if payload.is_empty() && self.key_pulls.remove(&space) {
            let have = self.keyring.key_cursor(space).unwrap_or(seq);
            if self.key_wanted.get(&space).is_some_and(|w| *w > have) {
                self.pull_keys(space, have, Seq::ZERO, out);
            } else {
                self.key_wanted.remove(&space);
                // Read again after a restore up to the server's head: it settles, or reads once more on a fork.
                match self.keyring.caught_up(store, space)? {
                    CaughtUp::Reread => {
                        self.pull_keys(space, Seq::ZERO, Seq::ZERO, out);
                        return Ok(());
                    }
                    CaughtUp::Changed => self.keys_changed(store, out)?,
                    _ => {}
                }
                if self.key_gate.remove(&space) {
                    self.push_next(store, space, out)?;
                }
            }
        }
        Ok(())
    }

    /// The server refused one request for good (not a member any more, the space is gone, a malformed change):
    /// that request fails and everything else keeps syncing on this connection.
    fn refused(
        &mut self,
        store: &mut Store,
        about: About,
        kind: ErrorKind,
        message: &str,
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        match about {
            About::Push(space) => {
                // The batch in flight goes to "Couldn't sync" with the reason; later changes follow their own fate.
                let n = self.in_flight.remove(&space).unwrap_or(0);
                for cs in store.pending_within(space, n, usize::MAX)? {
                    store.reject(cs.change_id, kind.code(), message)?;
                }
                self.push_next(store, space, out)?;
            }
            About::Pull(space) => {
                // A snapshot asked for after a lifted restriction that the server can't send (an older one, under a
                // schema with key-value or series collections): the space goes on from its log as before.
                if self.resnapshot.remove(&space) {
                    store.forget_due_snapshot(space)?;
                    if kind == ErrorKind::Unsupported {
                        // The log was held for the snapshot: it goes on from what is applied.
                        self.pulling.remove(&space);
                        let have = store.applied_seq(space)?;
                        self.pull(space, have, out);
                        self.push_next(store, space, out)?;
                        return Ok(());
                    }
                }
                // Stop following the space on this connection; the next handshake says whether it's ours again.
                self.pulling.remove(&space);
                self.spaces.remove(&space);
            }
            About::PullKeys(space) => {
                self.key_pulls.remove(&space);
                // Not a member there (now): a space read again after a restore waits for the account to be let back
                // in, and the next whole list that leaves it out drops it. Unless the server doesn't know the account
                // there (`not_found`): the restore lost its addition, so the space stays, and each list asks again.
                if kind != ErrorKind::NotFound {
                    self.keyring.key_refused(store, space)?;
                }
                if self.key_gate.remove(&space) {
                    self.push_next(store, space, out)?;
                }
            }
            // An undeclared channel, a payload too large, or not a member: the app's bug to see, nothing to undo.
            About::Ephemeral(_) => {}
        }
        Ok(())
    }

    fn lost(&mut self, out: &mut Vec<Action>) {
        self.lost_for(out, 0);
    }

    /// The connection is gone; reconnect after the backoff, and not before `at_least_ms`.
    fn lost_for(&mut self, out: &mut Vec<Action>, at_least_ms: u64) {
        if matches!(self.conn, Conn::Stopped | Conn::Waiting) {
            return;
        }
        self.reset_session();
        self.failures = self.failures.saturating_add(1);
        self.conn = Conn::Waiting;
        let wait = self.backoff_ms().max(at_least_ms);
        self.reconnect_at_ms = self.now_ms.saturating_add(wait);
        out.push(Action::ConnectAfter(wait));
    }

    /// 1 s, 2 s, 4 s … up to 60 s, each with up to 25 % jitter so many devices don't reconnect at once.
    fn backoff_ms(&mut self) -> u64 {
        let base = BACKOFF_MIN_MS.saturating_mul(1 << self.failures.saturating_sub(1).min(6)).min(BACKOFF_MAX_MS);
        // xorshift: reproducible, no dependency.
        self.jitter_seed ^= self.jitter_seed << 13;
        self.jitter_seed ^= self.jitter_seed >> 7;
        self.jitter_seed ^= self.jitter_seed << 17;
        base + self.jitter_seed % (base / 4 + 1)
    }

    fn tick(&mut self, store: &mut Store, out: &mut Vec<Action>) -> Result<(), StoreError> {
        // Spaces whose refused change is due to go up again.
        if self.conn == Conn::Live {
            let due: Vec<SpaceId> =
                self.retry.iter().filter(|(_, (at, _))| *at <= self.now_ms).map(|(s, _)| *s).collect();
            for space in due {
                if let Some(r) = self.retry.get_mut(&space) {
                    r.0 = 0;
                }
                self.push_next(store, space, out)?;
            }
        }
        match self.conn {
            // The host ticks at the ConnectAfter deadline, and may tick more often: never reconnect before it (a
            // server's retry_after is a promise). The slack covers a host timer and clock a few ms apart.
            Conn::Waiting if self.now_ms.saturating_add(RECONNECT_SLACK_MS) >= self.reconnect_at_ms => {
                self.conn = Conn::Connecting;
                out.push(Action::Connect);
            }
            Conn::Handshaking | Conn::Live => {
                if self.now_ms.saturating_sub(self.last_heard_ms) >= DEAD_AFTER_MS {
                    out.push(Action::Close);
                    self.lost(out);
                } else if self.now_ms.saturating_sub(self.last_ping_ms) >= PING_EVERY_MS {
                    self.last_ping_ms = self.now_ms;
                    out.push(Action::Send(Outgoing::Ping));
                }
            }
            Conn::Waiting | Conn::Stopped | Conn::Connecting => {}
        }
        Ok(())
    }

    /// Another device's ephemeral message: opened (in a private space) and handed to the host. One we can't open
    /// (no key yet, or forged) is dropped; it's short-lived anyway. In a private space a `seq` counts only when the
    /// seal binds it: one sealed without (an older device) is opened as unordered, so nobody can raise a replayed
    /// message's order.
    fn heard(
        &self,
        space: SpaceId,
        channel: String,
        (device, account): (DeviceId, AccountId),
        payload: Vec<u8>,
        (ttl_ms, seq): (u32, u64),
        out: &mut Vec<Action>,
    ) {
        let mut seq = seq;
        let opened = if payload.is_empty() || !self.keyring.is_private(space) {
            Some(payload)
        } else {
            teisync_crypto::ephemeral::ephemeral_epoch(&payload).and_then(|e| self.keyring.epoch(space, e)).and_then(
                |k| {
                    use teisync_crypto::ephemeral::open_ephemeral_at as open;
                    open(&k, &channel, device, seq, &payload).ok().or_else(|| {
                        let unordered = open(&k, &channel, device, 0, &payload).ok();
                        seq = 0;
                        unordered
                    })
                },
            )
        };
        if let Some(payload) = opened {
            let expires_at_ms = self.now_ms.saturating_add(u64::from(ttl_ms));
            out.push(Action::Ephemeral { space, channel, device, account, payload, expires_at_ms, seq });
        }
    }

    /// The server's answer to a push: acks, rewrites and rejections; a change refused for now waits behind a
    /// growing pause, holding the space's later changes (FIFO).
    fn push_result(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        results: Vec<(ChangeId, PushOutcome)>,
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        self.in_flight.remove(&space);
        // Answered as not taken (for now): they didn't go into the server's log on this push (#445).
        let not_taken: Vec<ChangeId> = results
            .iter()
            .filter(|(_, o)| matches!(o, PushOutcome::Rejected { retryable: true, .. }))
            .map(|(c, _)| *c)
            .collect();
        store.not_taken(&not_taken)?;
        let mut retry_later = false;
        // Whether the server answered any of the batch for good (took it, or refused it for good): then a change
        // refused for now (the server takes so many per push) goes up again at once, in the next push, without a
        // pause, and once the queue has drained the subscriptions are read again for the own writes it holds.
        let mut progress = false;
        for (change, outcome) in results {
            match outcome {
                PushOutcome::Accepted(seq) => {
                    progress = true;
                    store.ack(change, seq)?;
                }
                PushOutcome::Duplicate(seq) => {
                    progress = true;
                    store.ack_duplicate(change, seq)?;
                }
                PushOutcome::Rewritten(seq, ops) => {
                    progress = true;
                    store.rewritten(change, seq, ops)?;
                }
                PushOutcome::Rejected { retryable: true, .. } if progress => break,
                PushOutcome::Rejected { retryable: true, kind, .. } => {
                    // FIFO: later changes of this space wait behind this one, and it goes up again after a
                    // growing pause (the server's clock catches up with ours, a busy server recovers).
                    retry_later = true;
                    // A private space's conflict may be a key epoch this device hasn't heard of (#188): its key log
                    // is read again before the change is sealed anew.
                    if kind == ErrorKind::Conflict
                        && self.keyring.is_private(space)
                        && let Some(have) = self.keyring.key_cursor(space)
                    {
                        self.pull_keys(space, have, Seq::ZERO, out);
                    }
                    // A sealed change is told to try again for one reason: the server can't check its signature yet.
                    if kind == ErrorKind::Retry && self.keyring.is_private(space) {
                        self.keyring.unregistered();
                    }
                    let n = self.retry.get(&space).map_or(0, |r| r.1).saturating_add(1);
                    let wait = RETRY_MIN_MS.saturating_mul(1 << (n - 1).min(5)).min(RETRY_MAX_MS);
                    self.retry.insert(space, (self.now_ms.saturating_add(wait), n));
                    break;
                }
                PushOutcome::Rejected { kind, message, retryable: false } => {
                    // The queue moved on: a last batch the server only refused still ends it.
                    progress = true;
                    store.reject(change, kind.code(), &message)?;
                }
            }
        }
        if !retry_later {
            self.retry.remove(&space);
            self.push_next(store, space, out)?;
        }
        // A space synced by rules, or own writes to a restricted collection (design §6.3.2): once its queue has
        // drained, read the subscriptions again. The answer holds every own write a stream selects, and its
        // StreamStatus is the checkpoint that lets go of the rest (design §6.3).
        let by_rules = progress && store.syncs_by_rules(space)?;
        let own = progress && !by_rules && store.holds_own(space)?;
        if (by_rules || own) && !self.in_flight.contains_key(&space) {
            for sub in store.subscriptions()? {
                // A visibility stream may hold no position in the space yet (nothing was in its bucket there).
                let visible = own && sub.stream.starts_with(teisync_schema::visibility::VISIBLE_PREFIX);
                if visible || sub.positions.iter().any(|(s, _, _)| *s == space) {
                    out.push(Action::Send(self.subscribe_msg(sub)));
                }
            }
        }
        Ok(())
    }

    /// Takes a page of a space's bootstrap snapshot: the log below this device's position is gone, so the space's
    /// records come instead, and the change each key of a latest kv collection keeps, opened like pulled changes
    /// (design §6.5).
    #[allow(clippy::too_many_arguments)]
    fn snapshot(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        upto: Seq,
        after: SnapshotPos,
        next: SnapshotPos,
        records: &[Record],
        kv: Vec<(Seq, Envelope)>,
        more: bool,
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        let (opened, held) = if kv.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let (schema, kind) = (store.shared_schema(), store.space_kind(space)?);
            let run = {
                let there = |c, r, by: &Contents<'_>, made| store.was_there(space, c, r, by, made).unwrap_or(true);
                let writers = HeldRules::new(schema.kind_rules(kind.as_deref()), &there);
                self.open_run(space, &writers, kv.into_iter())
            };
            store.put_franking(space, &run.franks)?;
            // A page of a readable or server space holds plain changes, one of a private space sealed ones.
            let opened = run.opened.into_iter().map(|(seq, o)| (seq, o.change));
            (run.plain.into_iter().chain(opened).collect(), run.held)
        };
        let (a, n) = (after.encode(), next.encode());
        match store.apply_snapshot_page(space, upto, after.is_start(), &a, &n, records, &opened, &held, more)? {
            SnapshotTook::More => {
                // The handshake's snapshot too, which this device didn't ask for: from its first page on it is read.
                self.pulling.insert(space, Some((upto, next)));
                out.push(Action::Send(Outgoing::PullSnapshot { space, upto, after: next }));
            }
            SnapshotTook::Done => {
                let held = self.resnapshot.remove(&space);
                self.pulling.remove(&space);
                self.pull(space, upto, out);
                if held {
                    self.push_next(store, space, out)?;
                }
            }
            SnapshotTook::Stale => {
                // A run this device asked for itself (a lifted restriction) met another (the log's floor passed it
                // too): only one of them can follow on. The page that doesn't is let go of, rather than start over,
                // so the two can't keep restarting each other; the other run's last page settles both.
                if self.resnapshot.contains(&space) {
                    return Ok(());
                }
                // A page of a run another one took the place of: that one goes on, so the two don't keep restarting
                // each other.
                if self.pulling.get(&space).is_some_and(|asked| *asked != Some((upto, after))) {
                    return Ok(());
                }
                // The page asked for doesn't follow on: ask again from what is applied, which starts the snapshot over.
                self.pulling.remove(&space);
                let have = store.applied_seq(space)?;
                self.pull(space, have, out);
            }
        }
        Ok(())
    }

    /// The account's spaces, then pushes and subscriptions go out: the handshake's answer, or the list again on an
    /// open connection because something about the spaces changed.
    fn welcome(
        &mut self,
        store: &mut Store,
        server_ms: u64,
        account: AccountId,
        spaces: &[SpaceGrant],
        (feed, backend_epoch): (Option<&WelcomeFeed>, [u8; 16]),
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        store.set_server_time(server_ms);
        let handshake = self.conn != Conn::Live;
        // A space the last list had and this one doesn't: the account lost access (design §8b). The store dropped
        // it, so nothing of it is followed here any more, except the empty changes that keep its pending changes'
        // turns: the server takes them (refusing each for good), so a later change there has no gap before it.
        // With the account feed the list may be only the spaces that moved: the store merges it into the whole list.
        // A restored server: the pushes go first, the changes it lost among them, then the spaces are read again.
        let restored = self.restored(store, backend_epoch)?;
        let settling = self.settling_grants(store, spaces, feed)?;
        let spaces = settling.as_slice();
        let (dropped, whole, matches) = granted(store, account, (spaces, &self.kept), feed, handshake)?;
        let listed: BTreeSet<SpaceId> = spaces.iter().map(|g| g.space).collect();
        let spaces = whole.as_deref().unwrap_or(spaces);
        // Archived spaces sleep (design §6.3): nothing pulls them until they move (a partial list names them) or the
        // app wakes one.
        let asleep: BTreeSet<SpaceId> = spaces
            .iter()
            .filter(|g| g.status == SpaceStatus::Archived && !self.woken.contains(&g.space))
            .filter(|g| !(feed.is_some_and(|f| f.partial) && listed.contains(&g.space)))
            .map(|g| g.space)
            .collect();
        for &space in &dropped {
            // Out of the space for good: its key log isn't waited for any more.
            self.keyring.resync_dropped(store, space)?;
            self.pulling.remove(&space);
            self.resnapshot.remove(&space);
            self.key_pulls.remove(&space);
            self.key_wanted.remove(&space);
            self.key_gate.remove(&space);
            self.retry.remove(&space);
            if store.pending_within(space, 1, usize::MAX)?.is_empty() {
                self.spaces.remove(&space);
            }
        }
        self.keyring.granted(store, spaces)?;
        // The server didn't take the cursor (another database, too old, or it keeps no feed), or the merged list
        // isn't the server's (the store forgot the cursor): connect again, saying where the device is in each space,
        // for the whole list and the changes the device lacks.
        let refused = handshake && self.sent_cursor && !feed.is_some_and(|f| f.partial);
        if refused || !matches {
            store.forget_account_cursor()?;
            out.push(Action::Close);
            self.lost(out);
            return Ok(());
        }
        // The grants say each space's kind, and so who writes it; the app may have a new schema too. Changes
        // refused under the old answer are tried again.
        self.reopen_quarantined(store)?;
        // On an open connection the server has the subscriptions already, and follows the account's spaces itself.
        let opened = std::mem::replace(&mut self.conn, Conn::Live) != Conn::Live;
        self.failures = 0;
        self.last_error = None;
        if opened {
            self.handshakes += 1;
        }
        self.spaces.extend(spaces.iter().map(|g| g.space));
        let closed: BTreeSet<_> = spaces.iter().filter(|g| g.status != SpaceStatus::Active).map(|g| g.space).collect();
        let readable: BTreeSet<_> = spaces.iter().filter(|g| g.mode != SpaceMode::Private).map(|g| g.space).collect();
        // Open again: its changes don't sit out the rest of a pause it got for being closed.
        for open in self.closed.difference(&closed) {
            self.retry.remove(open);
        }
        self.closed = closed;
        let spaces: Vec<_> = self.spaces.iter().copied().collect();
        if opened {
            self.gate_on_keys(store, &spaces, out)?;
        }
        // Key logs being read again after a restore (this handshake's, or one cut short before): their writes wait.
        // One whose pull the server refused waits to be let back in (a key poke then), without pulling again.
        for s in self.keyring.settling_spaces() {
            self.spaces.insert(s);
            self.key_gate.insert(s);
            let have = self.keyring.key_cursor(s).unwrap_or(Seq::ZERO);
            self.pull_keys(s, have, Seq::ZERO, out);
        }
        for s in spaces {
            self.push_listed(store, s, opened, out)?;
        }
        if restored {
            self.read_again(store, out)?;
        }
        if let Some(f) = feed {
            // Without a cursor the hello said where the device is, and the changes follow the list, except in
            // archived spaces: those the app woke are pulled.
            let inline = handshake && !f.partial;
            let woken: BTreeSet<SpaceId> = whole
                .iter()
                .flatten()
                .filter(|g| g.status == SpaceStatus::Archived && self.woken.contains(&g.space))
                .map(|g| g.space)
                .collect();
            self.catch_up(store, &asleep, (!inline, &woken), out)?;
        }
        if !opened {
            // A space was dropped with what windows and subscriptions held there, which the server still counts as
            // held on this connection: they are asked for again, so what the account may still read (a server
            // space's window) comes back, and a space it is back in reads from the start.
            if !dropped.is_empty() {
                for sub in store.subscriptions()? {
                    out.push(Action::Send(self.subscribe_msg(sub)));
                }
            }
            return Ok(());
        }
        // A schema update lifted a visibility restriction (design §6.3.2): the log this device read left that
        // collection's records out, so each readable or server space it syncs in full takes a snapshot, at its
        // applied seq, then the log after it as usual. Until the last page the space's log and pushes wait, so
        // nothing the device applies meanwhile is older in a page than on the device. The server answers in order,
        // so a push already out is in the pages.
        for space in store.due_snapshots()? {
            if !readable.contains(&space) || store.syncs_by_rules(space)? {
                store.forget_due_snapshot(space)?;
                continue;
            }
            self.resnapshot.insert(space);
            let upto = store.applied_seq(space)?;
            self.pulling.insert(space, Some((upto, SnapshotPos::START)));
            out.push(Action::Send(Outgoing::PullSnapshot { space, upto, after: SnapshotPos::START }));
        }
        for sub in store.subscriptions()? {
            out.push(Action::Send(self.subscribe_msg(sub)));
        }
        for (space, channel) in &self.watching {
            out.push(Action::Send(Outgoing::Watch { space: *space, channel: channel.clone() }));
        }
        Ok(())
    }

    fn receive(&mut self, store: &mut Store, msg: Incoming, out: &mut Vec<Action>) -> Result<(), StoreError> {
        match msg {
            Incoming::Welcome { server_ms, account, spaces, feed, backend_epoch } => {
                self.welcome(store, server_ms, account, &spaces, (feed.as_deref(), backend_epoch), out)?;
            }
            Incoming::Pong { server_ms } => store.set_server_time(server_ms),
            Incoming::Ephemeral { space, channel, device, account, payload, ttl_ms, seq } => {
                if device != store.device_id() {
                    self.heard(space, channel, (device, account), payload, (ttl_ms, seq), out);
                }
            }
            Incoming::Watchers { space, channel, device, watchers, .. } => {
                if device == store.device_id() {
                    out.push(Action::Watchers { space, channel, watchers });
                }
            }
            Incoming::Window { id, space, list_version, ids, records, checksum, next_cursor } => {
                store.apply_window_page(id, space, list_version, &ids, &records, &next_cursor)?;
                // The server skipped a record the device's filter wrongly claimed (or a version changed in
                // between): ask once more with exact fingerprints, which can't be wrong that way.
                if checksum != 0 && store.window_checksum(id)? != checksum && self.exact_windows.insert(id) {
                    if let Some(sub) = store.subscriptions()?.into_iter().find(|s| s.id == id) {
                        out.push(Action::Send(self.subscribe_msg(sub)));
                    }
                } else {
                    self.exact_windows.remove(&id);
                }
            }
            Incoming::StreamError { id, message, .. } => {
                // An ask with exact fingerprints is answered: the next window that doesn't match is asked for again.
                self.exact_windows.remove(&id);
                store.window_error(id, &message)?;
            }
            Incoming::Rows { id, space, bucket, after, upto, records, removed, reset, more } => {
                let took = store.apply_rows(id, space, bucket, after, upto, &records, &removed, reset)?;
                if more || took.is_none() {
                    self.resubscribe.insert(id);
                }
            }
            Incoming::Snapshot { space, upto, after, next, records, kv, more } => {
                self.snapshot(store, space, upto, after, next, &records, kv, more, out)?;
            }
            Incoming::StreamStatus { id, buckets, since } => {
                store.set_stream_buckets(id, &buckets, since)?;
                if self.resubscribe.remove(&id)
                    && let Some(sub) = store.subscriptions()?.into_iter().find(|s| s.id == id)
                {
                    out.push(Action::Send(self.subscribe_msg(sub)));
                }
            }
            Incoming::KeyPoke { space, seq } => {
                if let Some(have) = self.keyring.key_cursor(space) {
                    self.spaces.insert(space);
                    if seq > have {
                        self.pull_keys(space, have, seq, out);
                    }
                }
            }
            Incoming::KeyEvent { space, seq, prev, payload } => {
                self.key_event(store, space, seq, prev, &payload, out)?;
            }
            Incoming::PushResult { space, results } => self.push_result(store, space, results, out)?,
            // A space that syncs by rules is read through its buckets only; one taking a snapshot it asked for reads
            // its log after it.
            Incoming::Changes { space, .. } | Incoming::Poke { space, .. }
                if self.resnapshot.contains(&space) || store.syncs_by_rules(space)? => {}
            Incoming::Changes { space, after, changes } => {
                let have = store.applied_seq(space)?;
                if after > have {
                    // A gap: ask for what's missing; this run will come again.
                    self.pull(space, have, out);
                } else {
                    self.apply_run(store, space, changes.into_iter().filter(|(s, _)| *s > have).collect())?;
                    self.pulling.remove(&space);
                }
            }
            Incoming::Poke { space, seq } => {
                self.spaces.insert(space);
                let have = store.applied_seq(space)?;
                if seq > have {
                    self.pull(space, have, out);
                }
            }
            Incoming::Error { kind, message, about: Some(about), .. }
                if !kind.is_retryable() && !matches!(kind, ErrorKind::Unauthorized | ErrorKind::UpgradeRequired) =>
            {
                self.refused(store, about, kind, &message, out)?;
            }
            Incoming::DeviceRevoked { .. } => self.revoked(out),
            Incoming::Error { kind, retry_after_ms, message, .. } => {
                self.last_error = Some((kind, message));
                self.error_seq += 1;
                if matches!(kind, ErrorKind::Unauthorized | ErrorKind::UpgradeRequired) {
                    // The host must refresh the token or ask for an update; stop until told to start.
                    self.reset_session();
                    self.conn = Conn::Stopped;
                    out.push(Action::Close);
                } else {
                    out.push(Action::Close);
                    // A rate limit or a draining server says how long to stay away; the backoff never shortens it.
                    self.lost_for(out, u64::from(retry_after_ms));
                }
            }
        }
        Ok(())
    }

    /// Opens a run of a space's changes and applies what opened; what doesn't goes to quarantine.
    fn apply_run(&self, store: &mut Store, space: SpaceId, changes: Vec<(Seq, Envelope)>) -> Result<(), StoreError> {
        let (schema, kind) = (store.shared_schema(), store.space_kind(space)?);
        let run = {
            let there = |c, r, by: &Contents<'_>, made| store.was_there(space, c, r, by, made).unwrap_or(true);
            let writers = HeldRules::new(schema.kind_rules(kind.as_deref()), &there);
            self.open_run(space, &writers, changes.into_iter())
        };
        self.take_run(store, space, &run)
    }

    /// Applies an opened run, and puts what didn't open in quarantine.
    fn take_run(&self, store: &mut Store, space: SpaceId, run: &Run) -> Result<(), StoreError> {
        if self.keyring.is_private(space) {
            store.apply_remote_months(space, &run.opened, &run.held)?;
        } else {
            store.apply_remote_quarantining(space, &run.plain, &run.held)?;
        }
        store.put_franking(space, &run.franks)
    }

    /// Opens a run of a space's changes; what doesn't open goes to quarantine and the run goes on.
    fn open_run(&self, space: SpaceId, writers: &dyn Writers, changes: impl Iterator<Item = (Seq, Envelope)>) -> Run {
        let keys = self.keyring.as_ref();
        let private = keys.is_private(space);
        let mut run = Run::default();
        for (seq, env) in changes {
            let res = match env {
                Envelope::Plain(cs) if !private => {
                    run.plain.push((seq, cs));
                    continue;
                }
                env => match open_private(space, &env, keys, writers) {
                    Ok(opened) => Ok((opened, franked(&env))),
                    Err(e) => Err((e, env)),
                },
            };
            match res {
                Ok((opened, frank)) => {
                    run.franks.extend(frank);
                    run.opened.push((seq, opened));
                }
                Err((e, env)) => run.held.push(Quarantined {
                    space,
                    seq,
                    change_id: env.change_id(),
                    reason: e.to_string(),
                    body: env.to_bytes().unwrap_or_default(),
                }),
            }
        }
        run
    }

    /// Applies the quarantined changes that open now: each space's are a run, judged together in log order. The rest
    /// stay as they are.
    fn reopen_quarantined(&self, store: &mut Store) -> Result<(), StoreError> {
        let schema = store.shared_schema();
        let mut runs: Vec<(SpaceId, Vec<(Seq, Envelope)>)> = Vec::new();
        for q in store.quarantined()? {
            let Ok(env) = Envelope::from_bytes(&q.body) else { continue };
            match runs.last_mut() {
                Some((space, run)) if *space == q.space => run.push((q.seq, env)),
                _ => runs.push((q.space, vec![(q.seq, env)])),
            }
        }
        for (space, changes) in runs {
            let kind = store.space_kind(space)?;
            let mut run = {
                let there = |c, r, by: &Contents<'_>, made| store.was_there(space, c, r, by, made).unwrap_or(true);
                let writers = HeldRules::new(schema.kind_rules(kind.as_deref()), &there);
                self.open_run(space, &writers, changes.into_iter())
            };
            run.held.clear();
            // (Plain ones: the space was private here for a while.)
            if !run.opened.is_empty() || !run.plain.is_empty() {
                self.take_run(store, space, &run)?;
            }
        }
        Ok(())
    }

    /// A subscription as sent: what the device holds as exact fingerprints or a filter.
    fn subscribe_msg(&self, sub: teisync_store::Subscription) -> Outgoing {
        let (have, have_filter) = sub.have(self.exact_windows.contains(&sub.id));
        let positions = sub.positions;
        Outgoing::Subscribe { id: sub.id, stream: sub.stream, params: sub.params, have, have_filter, positions }
    }

    /// The handshake's list, plus the private spaces still reading their key log after a restore that a whole list
    /// leaves out: those aren't dropped yet, as the restore may have lost the account's membership, which a member's
    /// device posts again when it is back (design §6.5).
    fn settling_grants(
        &mut self,
        store: &Store,
        spaces: &[SpaceGrant],
        feed: Option<&WelcomeFeed>,
    ) -> Result<Vec<SpaceGrant>, StoreError> {
        let mut out = spaces.to_vec();
        if feed.is_none_or(|f| !f.partial) {
            let settling = self.keyring.settling_spaces();
            let held = store.grants()?.into_iter();
            out.extend(held.filter(|g| settling.contains(&g.space) && !spaces.iter().any(|l| l.space == g.space)));
            self.kept = out.iter().skip(spaces.len()).map(|g| g.space).collect();
        } else {
            self.kept.retain(|k| !spaces.iter().any(|l| l.space == *k));
        }
        Ok(out)
    }

    /// Notes the server's database id from a handshake; `true` when it changed (a restore, design §6.5), and then
    /// reads and snapshots in progress are let go of.
    fn restored(&mut self, store: &mut Store, backend_epoch: [u8; 16]) -> Result<bool, StoreError> {
        let restored = store.note_backend_epoch(backend_epoch)?;
        if restored {
            self.pulling.clear();
            self.resnapshot.clear();
            self.exact_windows.clear();
            self.key_pulls.clear();
            self.key_wanted.clear();
        }
        // Private spaces' key logs too: read again from the start, nothing sealed until they settle. Due until done,
        // so a crash between the new epoch and this doesn't skip it.
        if store.key_restore_due()? {
            self.keyring.restore(store)?;
            store.key_restore_done()?;
        }
        Ok(restored)
    }

    /// After a handshake with a server whose database id changed (it was restored from a backup or to a point in
    /// time, design §6.5): the store has queued the changes this device pushed lately to go again and set every
    /// space to be read from the start; this asks for each log (a space that syncs by rules reads its subscriptions
    /// again, from no positions, as the handshake sends them).
    fn read_again(&mut self, store: &mut Store, out: &mut Vec<Action>) -> Result<(), StoreError> {
        let spaces: Vec<_> = self.spaces.iter().copied().collect();
        for s in spaces {
            if !store.syncs_by_rules(s)? {
                self.pull(s, Seq::ZERO, out);
            }
        }
        Ok(())
    }

    /// Pulls what the account feed says this device is behind on (design §6.3): each space whose log or key log
    /// head, as the feed's handshakes listed it, is past what the device holds, except the spaces in `asleep`.
    /// The handshake's first message. With an account-feed cursor (design §6.3) the server lists only the spaces
    /// that moved, so it carries no positions and stays the same size however many spaces the account has. Without
    /// one (the first time, or a server without the feed) it says where the device is in each space. Spaces that
    /// sync by rules have no log position: their buckets come through subscriptions.
    fn hello(&mut self, store: &Store) -> Result<Outgoing, StoreError> {
        let account = store.account_cursor()?;
        self.sent_cursor = account.is_some();
        let mut cursors = Vec::new();
        if account.is_none() {
            for s in &self.spaces {
                if !store.syncs_by_rules(*s)? {
                    cursors.push((*s, store.applied_seq(*s)?));
                }
            }
        }
        Ok(Outgoing::Hello {
            device: store.device_id(),
            schema: store.schema().version,
            cursors,
            account: Some(account.unwrap_or_default()),
        })
    }

    /// The app opened `space`: pulled now if live (on connecting otherwise), and kept up from then on.
    fn wake(&mut self, store: &mut Store, space: SpaceId, out: &mut Vec<Action>) -> Result<(), StoreError> {
        if self.woken.insert(space) && self.conn == Conn::Live {
            let heads = store.noted_heads()?.into_iter().find(|(s, ..)| *s == space);
            let (head, keys) = heads.map_or((Seq::ZERO, Seq::ZERO), |(_, h, k)| (h, k));
            // Past what was noted too: an archived space isn't followed live.
            let have = store.applied_seq(space)?;
            self.catch_up_one(store, space, (head.max(Seq(have.0 + 1)), keys), out)?;
        }
        Ok(())
    }

    /// With `data` false, only key logs and the logs of the spaces in `also`: the other changes come with the
    /// handshake.
    fn catch_up(
        &mut self,
        store: &mut Store,
        asleep: &BTreeSet<SpaceId>,
        (data, also): (bool, &BTreeSet<SpaceId>),
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        for (space, head, keys) in store.noted_heads()? {
            if asleep.contains(&space) {
                continue;
            }
            let head = if data || also.contains(&space) { head } else { Seq::ZERO };
            self.catch_up_one(store, space, (head, keys), out)?;
        }
        Ok(())
    }

    /// Pulls one space's log and key log up to `heads`, if the device is behind them.
    fn catch_up_one(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        (head, keys): (Seq, Seq),
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        let have = store.applied_seq(space)?;
        if head > have && !self.resnapshot.contains(&space) && !store.syncs_by_rules(space)? {
            self.spaces.insert(space);
            self.pull(space, have, out);
        }
        if let Some(have) = self.keyring.key_cursor(space)
            && keys > have
        {
            self.pull_keys(space, have, keys, out);
        }
        Ok(())
    }

    fn pull(&mut self, space: SpaceId, after: Seq, out: &mut Vec<Action>) {
        if let Entry::Vacant(e) = self.pulling.entry(space) {
            e.insert(None);
            out.push(Action::Send(Outgoing::Pull { space, after }));
        }
    }

    /// [`Self::push_next`] after a list of the account's spaces, the first of a connection when `opened`.
    fn push_listed(
        &mut self,
        store: &mut Store,
        space: SpaceId,
        opened: bool,
        out: &mut Vec<Action>,
    ) -> Result<(), StoreError> {
        // Written since it was dropped, in a private space the account is out of: nothing seals it, so no server would
        // answer it. It waited until this list, as the account may have been let back in meanwhile.
        if opened && self.keyring.is_private(space) && self.keyring.out_of(space) {
            store.refuse_left(space)?;
        }
        self.push_next(store, space, out)
    }

    fn push_next(&mut self, store: &mut Store, space: SpaceId, out: &mut Vec<Action>) -> Result<(), StoreError> {
        let waiting = self.retry.get(&space).is_some_and(|(at, _)| *at > self.now_ms);
        if self.conn != Conn::Live
            || self.in_flight.contains_key(&space)
            || waiting
            || self.resnapshot.contains(&space)
            || self.key_gate.contains(&space)
            || self.keyring.is_private(space) && !self.keyring.registered()
            // The keyring knows the spaces a list had as private ([`Keyring::granted`]), but an app without account keys
            // has none: its writes there wait, as nothing seals them.
            || !self.keyring.is_private(space) && store.only_sealed(space)?
        {
            return Ok(());
        }
        // In a private space, a change this account's role may not make (design §14.1 Rules) goes to "Couldn't sync":
        // no server can read it to refuse it, and members' devices would refuse it.
        let role = self.keyring.own_role(space);
        let pending = loop {
            let (mut ok, mut refused, mut made) = (Vec::new(), false, BTreeSet::new());
            for cs in store.pending_within(space, PUSH_BATCH, PUSH_BATCH_BYTES)? {
                match store.own_write_refusal(space, &cs, role, &mut made)? {
                    Some(why) => {
                        store.reject(cs.change_id, ErrorKind::Forbidden.code(), &why)?;
                        refused = true;
                    }
                    None => ok.push(cs),
                }
            }
            // A batch refused whole: the next one goes instead.
            if !ok.is_empty() || !refused {
                break ok;
            }
        };
        // A private change that can't be sealed yet (no key) waits, and the ones after it too (FIFO).
        let changes: Vec<Envelope> =
            pending.into_iter().map_while(|cs| seal(cs, self.keyring.as_ref(), store.schema()).ok()).collect();
        if !changes.is_empty() {
            // The queue's changes going again after a server restore come first (design §6.5).
            let mut again = 0;
            for e in &changes {
                if !store.pushed_again(e.change_id())? {
                    break;
                }
                again += 1;
            }
            store.pushed(&changes.iter().map(Envelope::change_id).collect::<Vec<_>>())?;
            self.in_flight.insert(space, changes.len());
            out.push(Action::Send(Outgoing::Push { space, changes, again }));
        }
        Ok(())
    }

    /// The server said this device was removed: the engine stays stopped for good.
    fn revoked(&mut self, out: &mut Vec<Action>) {
        self.reset_session();
        self.conn = Conn::Stopped;
        self.revoked = true;
        out.push(Action::Close);
        out.push(Action::Revoked);
    }

    fn update_status(&mut self, out: &mut Vec<Action>) {
        let s = match self.conn {
            Conn::Stopped if self.revoked => SyncStatus::Revoked,
            Conn::Stopped => SyncStatus::Stopped,
            Conn::Waiting => SyncStatus::Offline,
            Conn::Connecting | Conn::Handshaking => SyncStatus::Connecting,
            Conn::Live => SyncStatus::Live,
        };
        if s != self.status {
            self.status = s;
            out.push(Action::Status(s));
        }
    }
}

/// A run of a space's changes, opened in log order.
#[derive(Default)]
struct Run {
    /// The changes of a readable or server space.
    plain: Vec<(Seq, ChangeSet)>,
    /// Those of a private space that opened.
    opened: Vec<(Seq, Opened)>,
    /// What didn't open.
    held: Vec<Quarantined>,
    /// The franking the server stamped on the messages that opened.
    franks: Vec<Franked>,
}

/// The grants of a `Welcome` taken: the spaces dropped, the whole list when the account feed sent only part of it,
/// and whether the merged list matches the server's. `kept`: the spaces held that the server's whole list left out.
#[allow(clippy::type_complexity)]
fn granted(
    store: &mut Store,
    account: AccountId,
    (spaces, kept): (&[SpaceGrant], &[SpaceId]),
    feed: Option<&WelcomeFeed>,
    handshake: bool,
) -> Result<(Vec<SpaceId>, Option<Vec<SpaceGrant>>, bool), StoreError> {
    if let Some(f) = feed {
        let list = FeedList {
            grants: spaces,
            heads: &f.heads,
            partial: f.partial,
            left: &f.left,
            digest: f.digest,
            kept,
            cursor: &f.cursor,
        };
        let done = store.apply_feed(account, &list)?;
        // The next handshake asks for the whole list again: a partial one wouldn't say that it still lacks them.
        if !kept.is_empty() {
            store.forget_account_cursor()?;
        }
        Ok((done.dropped, Some(done.grants), done.matches))
    } else {
        // A handshake answered without the feed: the next one says where the device is in each space.
        if handshake {
            store.forget_account_cursor()?;
        }
        Ok((store.set_grants(account, spaces)?, None, true))
    }
}
