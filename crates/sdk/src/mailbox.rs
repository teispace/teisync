//! What the app hands the background task faster than it may be carried out: local writes and ephemeral messages.
//!
//! Both are coalesced, so the mailbox stays small however long the task is busy (a slow or stalled connection):
//! a write only says "this space has something to push", and an ephemeral message replaces the one still waiting
//! on the same space and channel (the newer one is what receivers want; the older would arrive stale).

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError};

use teisync_foundation::SpaceId;
use tokio::sync::Notify;

/// The most (space, channel) pairs with a message waiting; a message for another pair is dropped meanwhile.
pub(crate) const MAX_WAITING_CHANNELS: usize = 64;

/// An ephemeral message waiting to go.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Waiting {
    pub(crate) space: SpaceId,
    pub(crate) channel: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) ttl_ms: u32,
    pub(crate) seq: u64,
    /// Copies sealed for the share links that follow the channel.
    pub(crate) links: Vec<([u8; 16], Vec<u8>)>,
}

#[derive(Default, Debug)]
struct Inner {
    wrote: BTreeSet<SpaceId>,
    /// In the order their channels first got a message.
    ephemeral: VecDeque<Waiting>,
}

/// Shared by the app's handles and the background task.
#[derive(Default, Debug)]
pub(crate) struct Mailbox {
    inner: Mutex<Inner>,
    ready: Notify,
}

impl Mailbox {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A local write committed in `space`.
    pub(crate) fn wrote(&self, space: SpaceId) {
        if self.lock().wrote.insert(space) {
            self.ready.notify_one();
        }
    }

    /// An ephemeral message to send; replaces one still waiting on the same space and channel. `false` when it
    /// was dropped because too many channels are waiting.
    pub(crate) fn ephemeral(&self, w: Waiting) -> bool {
        let mut inner = self.lock();
        if let Some(old) = inner.ephemeral.iter_mut().find(|o| o.space == w.space && o.channel == w.channel) {
            *old = w;
            return true;
        }
        if inner.ephemeral.len() >= MAX_WAITING_CHANNELS {
            return false;
        }
        inner.ephemeral.push_back(w);
        drop(inner);
        self.ready.notify_one();
        true
    }

    /// Waits until something is waiting.
    pub(crate) async fn ready(&self) {
        self.ready.notified().await;
    }

    /// Everything waiting, oldest first.
    pub(crate) fn take(&self) -> (Vec<SpaceId>, Vec<Waiting>) {
        let mut inner = self.lock();
        (std::mem::take(&mut inner.wrote).into_iter().collect(), inner.ephemeral.drain(..).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(space: SpaceId, channel: &str, n: u8) -> Waiting {
        Waiting { space, channel: channel.into(), payload: vec![n], ttl_ms: 0, seq: u64::from(n), links: Vec::new() }
    }

    #[test]
    fn writes_and_messages_coalesce() {
        let m = Mailbox::default();
        let (a, b) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        for _ in 0..10_000 {
            m.wrote(a);
        }
        m.wrote(b);
        for n in 0..=200u8 {
            assert!(m.ephemeral(msg(a, "location", n)));
        }
        assert!(m.ephemeral(msg(a, "typing", 1)));
        let (wrote, eph) = m.take();
        assert_eq!(wrote.len(), 2);
        assert_eq!(eph, vec![msg(a, "location", 200), msg(a, "typing", 1)], "the latest per channel, in order");
        assert_eq!(m.take(), (vec![], vec![]));
    }

    #[test]
    fn waiting_channels_are_capped() {
        let m = Mailbox::default();
        let s = SpaceId::new_v7(1);
        for i in 0..MAX_WAITING_CHANNELS {
            assert!(m.ephemeral(msg(s, &format!("c{i}"), 0)));
        }
        assert!(!m.ephemeral(msg(s, "one-more", 0)));
        assert!(m.ephemeral(msg(s, "c0", 1)), "a waiting channel still takes its newer message");
        assert_eq!(m.take().1.len(), MAX_WAITING_CHANNELS);
    }
}
