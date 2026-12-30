//! Reads of windows that wait for room ([`ReadBudget`]) beside the connection's loop, which goes on meanwhile. One read
//! of a connection waits at a time, in the order asked; one refused is tried again after a pause, as other reads of the
//! connection are.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use teisync_server_core::{Ranked, ReadBudget, ReadBy, ReadRoom, ReadsFull, WINDOW_ROOM};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::{MAX_FAILED_READS, WindowAsk};

/// What a window is read for.
pub(crate) enum WindowRead {
    /// The device asked for it; its list as ranked.
    Ask(Box<(WindowAsk, Ranked)>),
    /// It was published again.
    Again,
}

/// The end of a wait: the room, or that there was none however often it was tried.
pub(crate) struct Waited {
    pub(crate) id: u64,
    pub(crate) read: WindowRead,
    pub(crate) room: Result<ReadRoom, ReadsFull>,
    /// Which wait of its subscription it was.
    wait: u64,
}

/// A connection's waiting reads, by subscription. Dropping it gives their places up.
pub(crate) struct Waits {
    tx: mpsc::Sender<Waited>,
    waiting: HashMap<u64, (u64, JoinHandle<()>)>,
    turn: Arc<Semaphore>,
    last: u64,
}

impl Waits {
    /// None yet; ended waits arrive on `tx`'s channel.
    pub(crate) fn new(tx: mpsc::Sender<Waited>) -> Self {
        Self { tx, waiting: HashMap::new(), turn: Arc::new(Semaphore::new(1)), last: 0 }
    }

    /// Has `read` wait for room, in place of what subscription `id` waited for.
    pub(crate) fn wait(&mut self, reads: ReadBudget, by: ReadBy, id: u64, read: WindowRead) {
        self.forget(id);
        self.last += 1;
        let (wait, tx, turn) = (self.last, self.tx.clone(), self.turn.clone());
        let task = tokio::spawn(async move {
            let room = room(&reads, by, &turn).await;
            let _ = tx.send(Waited { id, read, room, wait }).await;
        });
        self.waiting.insert(id, (wait, task));
    }

    /// Whether `waited` is what its subscription waits for; not when it was let go of or asked again meanwhile.
    pub(crate) fn ended(&mut self, waited: &Waited) -> bool {
        let current = self.waiting.get(&waited.id).is_some_and(|(wait, _)| *wait == waited.wait);
        if current {
            self.waiting.remove(&waited.id);
        }
        current
    }

    /// The subscriptions that wait.
    pub(crate) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.waiting.keys().copied()
    }

    /// Whether subscription `id` waits.
    pub(crate) fn has(&self, id: u64) -> bool {
        self.waiting.contains_key(&id)
    }

    /// Subscription `id` waits no more.
    pub(crate) fn forget(&mut self, id: u64) {
        if let Some((_, task)) = self.waiting.remove(&id) {
            task.abort();
        }
    }
}

impl Drop for Waits {
    fn drop(&mut self) {
        for (_, task) in self.waiting.values() {
            task.abort();
        }
    }
}

/// Room for a window, tried [`MAX_FAILED_READS`] times.
async fn room(reads: &ReadBudget, by: ReadBy, turn: &Semaphore) -> Result<ReadRoom, ReadsFull> {
    let mut failed = 0;
    loop {
        let full = {
            // Never closed.
            let _turn = turn.acquire().await;
            match reads.reserve(by, WINDOW_ROOM).await {
                Ok(room) => return Ok(room),
                Err(full) => full,
            }
        };
        failed += 1;
        if failed == MAX_FAILED_READS {
            return Err(full);
        }
        tokio::time::sleep(Duration::from_secs(1 << (failed - 1))).await;
    }
}
