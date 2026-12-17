//! The teisync fan-out bus: after a push commits, the node that committed it publishes one [`BusEvent`] per space
//! (design §4.5 step 3), and every node holding sockets for that space hands it to them.
//!
//! - **Small changes travel inline.** An event carries the change itself when it is at most
//!   [`MAX_INLINE_PAYLOAD`] (4096) bytes, and is otherwise a *poke* ("space S has reached seq N") that makes the
//!   receiver pull from storage. [`BusEvent::change`] picks the right form, and every [`Bus::publish`] enforces it.
//! - **At most once.** Storage is the truth; the bus only makes delivery fast. A subscriber that falls behind gets
//!   [`Delivery::Lagged`] instead of slowing the publisher, and must re-read the space from storage (its seq gap
//!   check would find the hole anyway). Nodes stay stateless with no sticky sessions (§8.1).
//! - **One upstream subscription per topic per node.** Any number of local [`Subscription`]s to one [`Topic`] share
//!   one channel (and, for `ValkeyBus`, one Valkey subscription); dropping the last one unsubscribes.
//! - **Reused later** for presence and ephemeral channels (§14.2 B6): a [`Topic`] has an optional bucket string.
//! - **Watchers** ([`Bus::watch`], [`Bus::watchers`]): who shows an ephemeral channel now, shared by every node. Each
//!   entry lapses at its TTL unless refreshed, so a node that stops leaves its watchers to expire.

//!
//! Backends: [`MemoryBus`] for a single node and tests; `ValkeyBus` (feature `valkey`) for clusters.

mod error;
mod event;
mod hub;
mod memory;
#[cfg(feature = "valkey")]
mod valkey;

use std::future::Future;
use std::time::Duration;

pub use error::BusError;
pub use event::{BusEvent, Delivery, FRAME_VERSION, MAX_INLINE_PAYLOAD, Topic};
pub use hub::Subscription;
pub use memory::{DEFAULT_CAPACITY, MemoryBus};
pub use teisync_foundation::ErrorKind;
#[cfg(feature = "valkey")]
pub use valkey::{ValkeyBus, ValkeyOptions};

/// A publish/subscribe fan-out between server nodes. Delivery is at most once and best effort: a subscriber that
/// sees [`Delivery::Lagged`] re-reads from storage.
///
/// Servers use it through static dispatch (`ServerCore<S: SyncStore, B: Bus>`).
pub trait Bus: Send + Sync + 'static {
    /// Publishes `ev` to every subscriber of `ev.topic`, on this node and (for a shared backend) on every other.
    /// A payload over [`MAX_INLINE_PAYLOAD`] is dropped and the event goes out as a poke. Publishing to a topic
    /// nobody subscribes to succeeds and does nothing.
    fn publish(&self, ev: BusEvent) -> impl Future<Output = Result<(), BusError>> + Send;

    /// Subscribes to `topic`. Events published after this returns are delivered; dropping the [`Subscription`]
    /// unsubscribes.
    fn subscribe(&self, topic: &Topic) -> impl Future<Output = Result<Subscription, BusError>> + Send;

    /// Checks the backend answers (readiness probes).
    fn ping(&self) -> impl Future<Output = Result<(), BusError>> + Send;

    /// Notes that `member` watches `topic` for the next `ttl`, on every node; call again before it lapses to keep
    /// watching. A member is `who/instance` (a device and one of its connections): instances of one `who` count
    /// once, and each comes and goes on its own.
    fn watch(&self, topic: &Topic, member: &str, ttl: Duration) -> impl Future<Output = Result<(), BusError>> + Send;

    /// `member` no longer watches `topic`.
    fn unwatch(&self, topic: &Topic, member: &str) -> impl Future<Output = Result<(), BusError>> + Send;

    /// How many `who`s watch `topic` now, but `except` (the asking device), on every node.
    fn watchers(&self, topic: &Topic, except: &str) -> impl Future<Output = Result<u32, BusError>> + Send;
}

/// The `who` of a watcher `who/instance`.
pub(crate) fn who(member: &str) -> &str {
    member.split_once('/').map_or(member, |(who, _)| who)
}
