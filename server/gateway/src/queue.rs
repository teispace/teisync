//! Back-pressure between a connection and its socket (design §8.4).
//!
//! [`Bounds`] caps what one connection may hold in server memory. The outbound queue ([`outbound`]) is bounded
//! twice: in frames and in bytes. A connection that can't queue a frame within [`Bounds::slow_send`] (the device
//! reads too slowly, or not at all) is closed for `slow`, and the socket pump gives up the same way when one write
//! takes longer than that, so a slow reader never grows the server's memory and never holds a task for long.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use teisync_server_core::ReadRoom;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, timeout_at};

/// What one sync connection may hold, and how long it may stall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Frames waiting to go to the device.
    pub send_frames: usize,
    /// Bytes waiting to go to the device. A frame larger than this takes the whole budget, so it still goes,
    /// alone.
    pub send_bytes: usize,
    /// How long a frame may wait for room in the queue, or for the socket to take it, before the connection is
    /// closed as too slow.
    pub slow_send: Duration,
    /// Frames read from the socket and waiting for the connection: a device that sends faster than the server
    /// answers waits on TCP instead.
    pub receive_frames: usize,
    /// Live subscriptions (windows) per connection; more are refused with `quota`.
    pub max_subscriptions: usize,
    /// How long a window waits for room to be read before the connection is closed. It holds up nothing meanwhile. What
    /// its account's clients take slowest is taken or cut by then: two answers of the HTTP API, 60 s for each started
    /// 8 MiB of them.
    pub window_wait: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            send_frames: 256,
            send_bytes: 8 << 20,
            slow_send: Duration::from_secs(15),
            receive_frames: 8,
            max_subscriptions: 128,
            window_wait: Duration::from_secs(300),
        }
    }
}

/// Why a frame wasn't queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    /// The socket side is gone.
    Closed,
    /// The queue stayed full for [`Bounds::slow_send`].
    Slow,
}

/// The connection's end of the outbound queue.
#[derive(Debug)]
pub struct OutTx {
    tx: mpsc::Sender<Queued>,
    bytes: Arc<Semaphore>,
    budget: usize,
    wait: Duration,
    slow: Arc<AtomicBool>,
}

/// The socket's end of the outbound queue.
#[derive(Debug)]
pub struct OutRx {
    rx: mpsc::Receiver<Queued>,
    bytes: Arc<Semaphore>,
    budget: usize,
    slow: Arc<AtomicBool>,
    /// What the frame last taken holds of the node's room for reads, until the next is asked for: by then the socket
    /// has it.
    writing: Option<ReadRoom>,
}

/// A frame, and the node's room for reads it holds when it answers one.
type Queued = (Vec<u8>, Option<ReadRoom>);

/// A queue bounded by `bounds.send_frames` and `bounds.send_bytes`.
pub fn outbound(bounds: &Bounds) -> (OutTx, OutRx) {
    let budget = bounds.send_bytes.clamp(1, Semaphore::MAX_PERMITS);
    let (tx, rx) = mpsc::channel(bounds.send_frames.max(1));
    let bytes = Arc::new(Semaphore::new(budget));
    let slow = Arc::new(AtomicBool::new(false));
    (
        OutTx { tx, bytes: bytes.clone(), budget, wait: bounds.slow_send, slow: slow.clone() },
        OutRx { rx, bytes, budget, slow, writing: None },
    )
}

/// The permits a frame of `len` bytes takes.
fn cost(len: usize, budget: usize) -> u32 {
    u32::try_from(len.clamp(1, budget)).unwrap_or(u32::MAX)
}

impl OutTx {
    #[cfg(test)]
    pub(crate) async fn send(&self, frame: Vec<u8>) -> Result<(), SendError> {
        self.send_held(frame, None).await
    }

    /// Queues `frame`, waiting at most [`Bounds::slow_send`] for room in the queue; what it holds of the node's room
    /// for reads goes with it.
    pub(crate) async fn send_held(&self, frame: Vec<u8>, held: Option<ReadRoom>) -> Result<(), SendError> {
        let deadline = Instant::now() + self.wait;
        let permit = match timeout_at(deadline, self.bytes.acquire_many(cost(frame.len(), self.budget))).await {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Err(SendError::Closed),
            Err(_) => return Err(self.slow()),
        };
        match timeout_at(deadline, self.tx.send((frame, held))).await {
            Ok(Ok(())) => {
                // The receiver gives the bytes back when it takes the frame.
                permit.forget();
                Ok(())
            }
            Ok(Err(_)) => Err(SendError::Closed),
            Err(_) => Err(self.slow()),
        }
    }

    /// Whether a frame of `len` bytes is queued at once.
    pub(crate) fn has_room(&self, len: usize) -> bool {
        self.tx.capacity() > 0 && self.bytes.available_permits() >= cost(len, self.budget) as usize
    }

    /// Whether either end found the device too slow.
    pub(crate) fn is_slow(&self) -> bool {
        self.slow.load(Ordering::Relaxed)
    }

    fn slow(&self) -> SendError {
        self.slow.store(true, Ordering::Relaxed);
        SendError::Slow
    }
}

impl OutRx {
    /// The next frame, once the one before is written; `None` once the connection is done, or at once when it was closed as too slow (what is
    /// still queued would only reach a device that can't keep up).
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.writing = None;
        if self.is_slow() {
            return None;
        }
        let (frame, held) = self.rx.recv().await?;
        self.writing = held;
        self.bytes.add_permits(cost(frame.len(), self.budget) as usize);
        if self.is_slow() { None } else { Some(frame) }
    }

    /// Whether the connection was closed because the device read too slowly.
    pub fn is_slow(&self) -> bool {
        self.slow.load(Ordering::Relaxed)
    }

    /// Marks the connection too slow (the socket didn't take a frame in time).
    pub fn set_slow(&self) {
        self.slow.store(true, Ordering::Relaxed);
    }
}

impl Drop for OutRx {
    fn drop(&mut self) {
        // A sender waiting for bytes learns at once that nobody will read them.
        self.bytes.close();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn bounds(frames: usize, bytes: usize) -> Bounds {
        Bounds { send_frames: frames, send_bytes: bytes, slow_send: Duration::from_millis(50), ..Bounds::default() }
    }

    #[tokio::test]
    async fn bytes_bound_the_queue_before_frames_do() {
        let (tx, mut rx) = outbound(&bounds(100, 1000));
        tx.send(vec![0; 600]).await.unwrap();
        // 600 + 600 > 1000: the second frame waits, then the connection counts as slow.
        assert_eq!(tx.send(vec![0; 600]).await, Err(SendError::Slow));
        assert!(rx.is_slow());
        assert_eq!(rx.recv().await, None, "a slow connection's queue is dropped, not drained");
    }

    #[tokio::test]
    async fn frames_bound_the_queue() {
        let (tx, _rx) = outbound(&bounds(2, 1 << 20));
        tx.send(vec![1]).await.unwrap();
        tx.send(vec![2]).await.unwrap();
        assert_eq!(tx.send(vec![3]).await, Err(SendError::Slow));
    }

    #[tokio::test]
    async fn reading_makes_room_and_a_large_frame_goes_alone() {
        let (tx, mut rx) = outbound(&bounds(4, 1000));
        tx.send(vec![0; 900]).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(f) = rx.recv().await {
                got.push(f.len());
            }
            got
        });
        // Larger than the whole budget: it waits for the queue to empty, then goes.
        tx.send(vec![0; 5000]).await.unwrap();
        tx.send(vec![0; 10]).await.unwrap();
        drop(tx);
        assert_eq!(reader.await.unwrap(), vec![900, 5000, 10]);
    }

    #[tokio::test]
    async fn a_gone_reader_fails_fast() {
        let (tx, rx) = outbound(&bounds(1, 10));
        tx.send(vec![0; 10]).await.unwrap();
        drop(rx);
        assert_eq!(tx.send(vec![0; 10]).await, Err(SendError::Closed));
    }
}
