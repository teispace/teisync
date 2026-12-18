//! Messages that extend silence timers (design §14.2 B6): a timer armed with a channel stays quiet while the account
//! keeps speaking on that channel of its space, from any of its devices, over a socket or `POST /v1/ephemeral`.
//!
//! The message path must stay cheap, so it never waits on storage: it notes in memory when this node last heard each
//! account on each space and channel ([`Server::hear`]). A task of the timer loop ([`Server::flush_heard`], every
//! [`FLUSH_EVERY`] and before each lease) writes the timers' heard time ([`SyncStore::scheduled_heard`]), at most
//! once per [`window`] of their shortest silence, so the last message before a silence counts too. The write leaves
//! the timers' due time and generation alone; the timer loop reads the heard time when one comes due (see
//! [`Server::fire_scheduled`]).
//!
//! The write is also how a node learns whether there are timers to write to: it answers with their shortest
//! silence. A key with none is written again only after [`NO_TIMER_MS`], unless arming a timer with a channel says
//! otherwise ([`Server::forget_heard`]: on the arming node at once, on the others through the bus). A write that
//! started before such word doesn't count as an answer. A write that fails is tried again after [`RETRY_MS`].
//!
//! [`Server::fire_scheduled`]: crate::Server::fire_scheduled

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_storage::SyncStore;
use tracing::debug;

use crate::Server;

/// How long a node takes "no timer here" for a space and channel before writing again: the fallback should it miss
/// the bus's word that a timer was armed.
pub(crate) const NO_TIMER_MS: u64 = 30_000;
/// How often the timer loop writes what this node heard: the most a message waits before it can count.
pub const FLUSH_EVERY: Duration = Duration::from_millis(250);
/// How long after a failed write it is tried again.
const RETRY_MS: u64 = 1_000;
/// The longest a message waits to be written: an hour-long silence is written every 30 s, not every 15 minutes.
const MAX_WINDOW_MS: u64 = 30_000;
/// How long a node remembers a space and channel it heard nothing new on.
const IDLE_MS: u64 = 300_000;

/// The shortest time between two writes for timers whose shortest silence is `silence_ms`: a quarter of it, so a
/// message is written well before the timer could come due, and at most [`MAX_WINDOW_MS`].
pub(crate) const fn window(silence_ms: u64) -> u64 {
    let w = silence_ms / 4;
    if w < MAX_WINDOW_MS { w } else { MAX_WINDOW_MS }
}

/// What a node knows about the timers of one space and channel of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    /// Nothing yet, or forgotten since a timer was armed: written at the next flush.
    Unknown,
    /// None there, as of the last write.
    None,
    /// Timers whose shortest silence is this.
    Shortest(u64),
}

/// One space and channel of an account, on this node.
#[derive(Clone, Copy, Debug)]
struct Ear {
    known: Known,
    /// When it was last written (or a write started), by the server clock; 0 never, or forgotten.
    written_ms: u64,
    /// The latest time heard that isn't written yet; 0 none.
    pending_ms: u64,
    /// When it was last heard.
    heard_ms: u64,
    /// How often it was forgotten: a write that started before the last time doesn't tell what is there now.
    forgotten: u64,
}

impl Ear {
    /// Whether what is pending should be written at `now`.
    fn due(&self, now: u64) -> bool {
        let wait = match self.known {
            Known::Unknown => RETRY_MS,
            Known::None => NO_TIMER_MS,
            Known::Shortest(s) => window(s),
        };
        self.pending_ms > 0 && (self.written_ms == 0 || now >= self.written_ms.saturating_add(wait))
    }
}

type Account = (TenantId, AccountId);
type Channel = (SpaceId, String);

/// A write [`Heard::due`] took: who, where, the time heard, and how often the ear was forgotten then.
type Write = (Account, Channel, u64, u64);

/// What this node heard, per account and then per space and channel.
#[derive(Debug, Default)]
pub(crate) struct Heard(Mutex<HashMap<Account, HashMap<Channel, Ear>>>);

impl Heard {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Account, HashMap<Channel, Ear>>> {
        // Every critical section leaves the maps consistent, so a poisoned lock is still usable.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes `who` on `channel` at `now`.
    fn hear(&self, who: Account, channel: Channel, now: u64) {
        let mut all = self.lock();
        let ear = all.entry(who).or_default().entry(channel).or_insert(Ear {
            known: Known::Unknown,
            written_ms: 0,
            pending_ms: 0,
            heard_ms: 0,
            forgotten: 0,
        });
        ear.heard_ms = ear.heard_ms.max(now);
        ear.pending_ms = ear.pending_ms.max(now);
    }

    /// The writes due at `now`, taken (another message meanwhile waits for the window); forgets what was quiet for
    /// long, and what was heard only where there are no timers.
    fn due(&self, now: u64) -> Vec<Write> {
        let mut all = self.lock();
        let mut out = Vec::new();
        all.retain(|who, channels| {
            channels.retain(|channel, ear| {
                if ear.due(now) {
                    ear.written_ms = now;
                    out.push((*who, channel.clone(), std::mem::take(&mut ear.pending_ms), ear.forgotten));
                }
                (ear.pending_ms > 0 && ear.known != Known::None) || now.saturating_sub(ear.heard_ms) < IDLE_MS
            });
            !channels.is_empty()
        });
        out
    }

    /// What a write found: the shortest silence of the timers there, if any. Not an answer when the ear was
    /// forgotten since the write started: what it wrote is pending again, for the next flush.
    fn wrote(&self, w: &Write, shortest: Option<u64>) {
        let (who, channel, at, forgotten) = w;
        if let Some(ear) = self.lock().get_mut(who).and_then(|c| c.get_mut(channel)) {
            if ear.forgotten == *forgotten {
                ear.known = shortest.map_or(Known::None, Known::Shortest);
            } else {
                ear.pending_ms = ear.pending_ms.max(*at);
            }
        }
    }

    /// A write failed: what it took is pending again, tried after [`RETRY_MS`] (or the window).
    fn failed(&self, w: &Write) {
        let (who, channel, at, _) = w;
        if let Some(ear) = self.lock().get_mut(who).and_then(|c| c.get_mut(channel)) {
            ear.pending_ms = ear.pending_ms.max(*at);
        }
    }

    /// Timers may have been armed for `who` (or for anyone, with `None`): what this node knows of them goes, and
    /// what it heard from them is written at the next flush.
    pub(crate) fn forget(&self, who: Option<Account>) {
        let mut all = self.lock();
        let forget = |channels: &mut HashMap<Channel, Ear>| {
            for ear in channels.values_mut() {
                ear.known = Known::Unknown;
                ear.written_ms = 0;
                ear.forgotten += 1;
            }
        };
        match who {
            Some(who) => all.get_mut(&who).into_iter().for_each(forget),
            None => all.values_mut().for_each(forget),
        }
    }

    #[cfg(test)]
    fn held(&self) -> usize {
        self.lock().values().map(HashMap::len).sum()
    }
}

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl<S: SyncStore> Server<S> {
    /// `account` spoke on `channel` in `space` (an ephemeral message that passed the checks): counts as an extend
    /// for the account's silence timers that name the channel, once [`Server::flush_heard`] writes it. Memory
    /// only; never waits on storage.
    pub(crate) fn hear(&self, tenant: TenantId, account: AccountId, space: SpaceId, channel: &str) {
        if self.config.notify {
            self.heard.hear((tenant, account), (space, channel.to_owned()), self.clock.now_ms());
        }
    }

    /// Writes what this node heard and hasn't written yet, as each one's window allows; the timer loop calls this
    /// every [`FLUSH_EVERY`] and before it looks for due timers.
    pub async fn flush_heard(&self) {
        if !self.config.notify {
            return;
        }
        for w in self.heard.due(self.clock.now_ms()) {
            let ((tenant, account), (space, channel), at, _) = &w;
            match self.store.scheduled_heard(*tenant, *account, *space, channel, ms(*at)).await {
                Ok(shortest) => self.heard.wrote(&w, shortest.and_then(|s| u64::try_from(s).ok())),
                Err(e) => {
                    debug!("scheduled: couldn't note a message for its timers; tried again: {e}");
                    self.heard.failed(&w);
                }
            }
        }
    }

    /// A timer with a channel was armed for `account` (on any node), or with `None`, maybe for anyone (the bus
    /// lost word): this node's "no timer here" for them no longer holds, so what it heard from them is written at
    /// the next flush.
    pub fn forget_heard(&self, account: Option<(TenantId, AccountId)>) {
        self.heard.forget(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who() -> Account {
        (TenantId::new_random(), AccountId::new_random())
    }

    fn loc(space: SpaceId) -> Channel {
        (space, "location".to_owned())
    }

    #[test]
    fn windows_are_a_quarter_of_the_silence_up_to_30_s() {
        assert_eq!(window(5_000), 1_250);
        assert_eq!(window(60_000), 15_000);
        assert_eq!(window(3_600_000), 30_000);
    }

    #[test]
    fn the_first_message_is_written_at_the_next_flush_then_one_per_window() {
        let (h, a, s) = (Heard::default(), who(), SpaceId::new_v7(1));
        h.hear(a, loc(s), 1_000);
        let w = h.due(1_100);
        assert_eq!(w, vec![(a, loc(s), 1_000, 0)], "unknown: written at once");
        h.wrote(&w[0], Some(60_000));
        h.hear(a, loc(s), 2_000);
        h.hear(a, loc(s), 9_000);
        assert_eq!(h.due(16_099), vec![], "within the window");
        assert_eq!(h.due(16_100), vec![(a, loc(s), 9_000, 0)], "the last message heard");
        assert_eq!(h.due(40_000), vec![], "nothing new");
    }

    #[test]
    fn no_timer_is_written_again_after_a_while_or_once_one_is_armed() {
        let (h, a, b, s) = (Heard::default(), who(), who(), SpaceId::new_v7(1));
        h.hear(a, loc(s), 1_000);
        h.hear(b, loc(s), 1_000);
        for w in h.due(1_000) {
            h.wrote(&w, None);
        }
        h.hear(a, loc(s), 2_000);
        h.hear(b, loc(s), 2_000);
        assert_eq!(h.due(30_999), vec![], "none: not written again for a while");
        h.forget(Some(a));
        assert_eq!(h.due(31_000 - 1), vec![(a, loc(s), 2_000, 1)], "armed: at once, and only for that account");
        assert_eq!(h.due(31_000), vec![(b, loc(s), 2_000, 0)], "the other one, after a while");
    }

    #[test]
    fn a_write_that_raced_an_arming_is_no_answer() {
        let (h, a, s) = (Heard::default(), who(), SpaceId::new_v7(1));
        h.hear(a, loc(s), 1_000);
        let w = h.due(1_000);
        // A timer is armed while the write is under way; the write found none.
        h.forget(Some(a));
        h.wrote(&w[0], None);
        assert_eq!(h.due(1_001), vec![(a, loc(s), 1_000, 1)], "written again at once");
    }

    #[test]
    fn a_failed_write_waits_then_is_tried_again_and_quiet_channels_are_forgotten() {
        let (h, a, b, s) = (Heard::default(), who(), who(), SpaceId::new_v7(1));
        h.hear(a, loc(s), 1_000);
        let taken = h.due(1_000);
        h.failed(&taken[0]);
        assert_eq!(h.due(1_999), vec![], "not before the retry");
        let again = h.due(2_000);
        assert_eq!(again, vec![(a, loc(s), 1_000, 0)]);
        h.wrote(&again[0], Some(8_000));
        // One heard where there are no timers, again just after: forgotten when quiet, pending or not.
        h.hear(b, loc(s), 1_000);
        for write in h.due(1_000) {
            h.wrote(&write, None);
        }
        h.hear(b, loc(s), 1_500);
        assert_eq!(h.held(), 2);
        assert_eq!(h.due(1_500 + IDLE_MS), vec![(b, loc(s), 1_500, 0)], "looked at once more on the way out");
        assert_eq!(h.held(), 0, "quiet for long");
    }
}
