//! The single-node bus: per-topic tokio broadcast channels inside the process.

use std::future::{Future, ready};
use std::sync::Arc;

use crate::hub::Hub;
use crate::{Bus, BusError, BusEvent, Subscription, Topic};

/// How many events a topic's channel holds for its slowest subscriber before that subscriber gets
/// [`Delivery::Lagged`](crate::Delivery::Lagged).
pub const DEFAULT_CAPACITY: usize = 1024;

/// A bus inside one process, for a single-node server and for tests. Publishing never blocks: a subscriber more than
/// `capacity` events behind loses the oldest and sees [`Delivery::Lagged`](crate::Delivery::Lagged). Topics without
/// subscribers are removed. Clones share the same bus.
#[derive(Clone, Debug)]
pub struct MemoryBus {
    hub: Arc<Hub>,
}

impl MemoryBus {
    /// A bus with [`DEFAULT_CAPACITY`] per topic.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// A bus holding `capacity` events per topic (at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        Self { hub: Hub::new(capacity) }
    }

    /// How many topics have subscribers.
    pub fn topic_count(&self) -> usize {
        self.hub.len()
    }
}

impl Default for MemoryBus {
    fn default() -> Self {
        Self::new()
    }
}

impl Bus for MemoryBus {
    fn publish(&self, ev: BusEvent) -> impl Future<Output = Result<(), BusError>> + Send {
        self.hub.send(ev.bounded());
        ready(Ok(()))
    }

    fn subscribe(&self, topic: &Topic) -> impl Future<Output = Result<Subscription, BusError>> + Send {
        ready(Ok(self.hub.subscribe(topic, None).0))
    }

    fn ping(&self) -> impl Future<Output = Result<(), BusError>> + Send {
        ready(Ok(()))
    }
}
