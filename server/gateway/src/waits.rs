//! Reads of windows that wait for room ([`ReadBudget`]) beside whatever else their connection does. They wait one at a
//! time, in the order asked.
//!
//! Nobody may hold room while waiting for somebody who needs room. A window's room is taken by the connection's loop, so
//! the loop waits for it itself, and whenever something else holds the loop up (a pull that waits for room of its own, a
//! device that takes its messages slowly) the window steps aside: room that came goes back, and it keeps its place.

use std::collections::VecDeque;
use std::time::Duration;

use teisync_server_core::{Ranked, ReadBudget, ReadBy, ReadPlace, ReadRoom, ReadsFull, WINDOW_ROOM};
use tokio::time::Instant;

use crate::WindowAsk;

/// What a window is read for.
pub(crate) enum WindowRead {
    /// The device asked for it; its list as ranked.
    Ask(Box<(WindowAsk, Ranked)>),
    /// It was published again.
    Again,
}

/// The end of a wait: the room, or that there was none in time.
pub(crate) struct Waited {
    pub(crate) id: u64,
    pub(crate) read: WindowRead,
    pub(crate) room: Result<ReadRoom, ReadsFull>,
}

/// A connection's waiting reads, by subscription. Dropping it gives its place up.
#[derive(Default)]
pub(crate) struct Waits {
    waiting: VecDeque<(u64, WindowRead)>,
    /// Where the first of them waits, once asked for.
    line: Option<Line>,
}

struct Line {
    place: ReadPlace,
    until: Instant,
    /// Since when it is aside.
    aside: Option<Instant>,
}

impl Waits {
    /// Has `read` wait for room, in place of what subscription `id` waited for.
    pub(crate) fn wait(&mut self, id: u64, read: WindowRead) {
        self.forget(id);
        self.waiting.push_back((id, read));
    }

    /// The end of the first one's wait, `limit` at most; pending while none waits. It loses nothing when the future is dropped.
    pub(crate) async fn next(&mut self, reads: &ReadBudget, by: ReadBy, limit: Duration) -> Waited {
        if self.waiting.is_empty() {
            std::future::pending::<()>().await;
        }
        let Line { place, until, .. } = self.line.get_or_insert_with(|| Line {
            place: reads.wait(by, WINDOW_ROOM),
            until: Instant::now() + limit,
            aside: None,
        });
        let room = tokio::select! {
            biased;
            room = place.room() => Ok(room),
            () = tokio::time::sleep_until(*until) => Err(place.refuse()),
        };
        self.line = None;
        match self.waiting.pop_front() {
            Some((id, read)) => Waited { id, read, room },
            None => std::future::pending().await,
        }
    }

    /// Something holds the connection's loop up: no window has room until [`Waits::step_back`].
    pub(crate) fn step_aside(&mut self) {
        if let Some(line) = self.line.as_mut().filter(|l| l.aside.is_none()) {
            line.place.step_aside();
            line.aside = Some(Instant::now());
        }
    }

    /// The loop goes on.
    pub(crate) fn step_back(&mut self) {
        if let Some(line) = &mut self.line
            && let Some(since) = line.aside.take()
        {
            line.until += since.elapsed();
            line.place.step_back();
        }
    }

    /// The subscriptions that wait.
    pub(crate) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.waiting.iter().map(|(id, _)| *id)
    }

    /// What subscription `id` asked for and waits to be sent.
    pub(crate) fn asked(&self, id: u64) -> Option<&WindowAsk> {
        self.waiting.iter().find(|(w, _)| *w == id).and_then(|(_, read)| match read {
            WindowRead::Ask(asked) => Some(&asked.0),
            WindowRead::Again => None,
        })
    }

    /// Whether subscription `id` waits.
    pub(crate) fn has(&self, id: u64) -> bool {
        self.ids().any(|w| w == id)
    }

    /// Subscription `id` waits no more.
    pub(crate) fn forget(&mut self, id: u64) {
        if self.waiting.front().is_some_and(|(first, _)| *first == id) {
            self.line = None;
        }
        self.waiting.retain(|(w, _)| *w != id);
    }
}
