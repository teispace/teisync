//! The node-local fan-out every backend shares: one broadcast channel per topic, refcounted by its receivers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(feature = "valkey")]
use tokio::sync::oneshot;
use tokio::sync::{broadcast, mpsc};

use crate::{BusEvent, Delivery, Topic};

/// What travels on a topic's local channel.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "valkey"), allow(dead_code))] // only backends with reconnects inject `Lagged`
pub(crate) enum Item {
    Event(BusEvent),
    /// Injected by a backend that may have missed events (after a reconnect).
    Lagged,
}

/// Requests to a backend's upstream subscription, in the order local subscriptions came and went.
#[derive(Debug)]
#[cfg_attr(not(feature = "valkey"), allow(dead_code))] // read only by the Valkey task
pub(crate) enum Upstream {
    /// The first local subscriber of a topic arrived; answer once the backend is subscribed.
    #[cfg(feature = "valkey")]
    Subscribe(Topic, oneshot::Sender<Result<(), crate::BusError>>),
    /// The last local subscriber of a topic left. The backend checks [`Hub::contains`] before unsubscribing, since a
    /// new subscriber may have arrived since.
    Unsubscribe(Topic),
}

/// Topics with at least one local subscriber, and their channels.
#[derive(Debug)]
pub(crate) struct Hub {
    capacity: usize,
    topics: Mutex<HashMap<Topic, broadcast::Sender<Item>>>,
}

impl Hub {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self { capacity: capacity.max(1), topics: Mutex::new(HashMap::new()) })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Topic, broadcast::Sender<Item>>> {
        // The map stays consistent even if a holder panicked: every critical section is a single map operation.
        self.topics.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new local subscription to `topic`, and whether it is the topic's first (so the backend must subscribe
    /// upstream). `upstream` is told when the last subscription to the topic is dropped.
    pub(crate) fn subscribe(
        self: &Arc<Self>,
        topic: &Topic,
        upstream: Option<mpsc::UnboundedSender<Upstream>>,
    ) -> (Subscription, bool) {
        let mut topics = self.lock();
        let (rx, first) = if let Some(tx) = topics.get(topic) {
            (tx.subscribe(), false)
        } else {
            let (tx, rx) = broadcast::channel(self.capacity);
            topics.insert(topic.clone(), tx);
            (rx, true)
        };
        drop(topics);
        (Subscription { topic: topic.clone(), rx: Some(rx), hub: Arc::clone(self), upstream }, first)
    }

    /// Hands `ev` to this node's subscribers of its topic; does nothing when there are none.
    pub(crate) fn send(&self, ev: BusEvent) {
        let topics = self.lock();
        if let Some(tx) = topics.get(&ev.topic) {
            // Fails only without receivers, which the drop path is about to clean up.
            let _ = tx.send(Item::Event(ev));
        }
    }

    /// Tells every subscriber of `topic` that events were lost.
    #[cfg(feature = "valkey")]
    pub(crate) fn lag(&self, topic: &Topic) {
        if let Some(tx) = self.lock().get(topic) {
            let _ = tx.send(Item::Lagged);
        }
    }

    /// Tells every subscriber of every topic that events were lost.
    #[cfg(feature = "valkey")]
    pub(crate) fn lag_all(&self) {
        for tx in self.lock().values() {
            let _ = tx.send(Item::Lagged);
        }
    }

    /// Topics with local subscribers right now.
    #[cfg(feature = "valkey")]
    pub(crate) fn topics(&self) -> Vec<Topic> {
        self.lock().keys().cloned().collect()
    }

    /// Whether `topic` has local subscribers.
    #[cfg(feature = "valkey")]
    pub(crate) fn contains(&self, topic: &Topic) -> bool {
        self.lock().contains_key(topic)
    }

    /// How many topics have local subscribers.
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

/// A live subscription to one [`Topic`]. Read it with [`Subscription::next`]; drop it to unsubscribe (the last
/// local subscription to a topic releases the topic and the backend's upstream subscription).
#[derive(Debug)]
pub struct Subscription {
    topic: Topic,
    rx: Option<broadcast::Receiver<Item>>,
    hub: Arc<Hub>,
    upstream: Option<mpsc::UnboundedSender<Upstream>>,
}

impl Subscription {
    /// The topic this subscription listens to.
    pub fn topic(&self) -> &Topic {
        &self.topic
    }

    /// The next delivery: an event, or [`Delivery::Lagged`] when events were dropped because this subscriber fell
    /// more than the bus capacity behind or the backend reconnected. `None` once the bus has shut down.
    pub async fn next(&mut self) -> Option<Delivery> {
        let rx = self.rx.as_mut()?;
        match rx.recv().await {
            Ok(Item::Event(ev)) => Some(Delivery::Event(ev)),
            Ok(Item::Lagged) | Err(broadcast::error::RecvError::Lagged(_)) => {
                Some(Delivery::Lagged { topic: self.topic.clone() })
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut topics = self.hub.lock();
        // Drop the receiver under the lock so a concurrent subscribe sees a consistent count.
        drop(self.rx.take());
        let last = topics.get(&self.topic).is_some_and(|tx| tx.receiver_count() == 0);
        if last {
            topics.remove(&self.topic);
        }
        drop(topics);
        if last && let Some(up) = &self.upstream {
            // The backend may already be gone; then there is nothing to unsubscribe from.
            let _ = up.send(Upstream::Unsubscribe(self.topic.clone()));
        }
    }
}
