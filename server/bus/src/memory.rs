//! The single-node bus: per-topic tokio broadcast channels inside the process.

use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
    watching: Arc<Mutex<Watching>>,
}

/// Who watches each topic, until when.
#[derive(Debug)]
struct Watching {
    topics: HashMap<Topic, HashMap<String, Instant>>,
    swept: Instant,
}

/// How often the watchers that lapsed are forgotten, at most.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

impl MemoryBus {
    /// A bus with [`DEFAULT_CAPACITY`] per topic.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// A bus holding `capacity` events per topic (at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        let watching = Watching { topics: HashMap::new(), swept: Instant::now() };
        Self { hub: Hub::new(capacity), watching: Arc::new(Mutex::new(watching)) }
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

    fn watch(&self, topic: &Topic, member: &str, ttl: Duration) -> impl Future<Output = Result<(), BusError>> + Send {
        let now = Instant::now();
        // Every critical section leaves the map consistent, so a poisoned lock is still usable.
        let mut w = self.watching.lock().unwrap_or_else(PoisonError::into_inner);
        if now.duration_since(w.swept) >= SWEEP_EVERY {
            w.swept = now;
            w.topics.retain(|_, members| {
                members.retain(|_, until| *until > now);
                !members.is_empty()
            });
        }
        w.topics.entry(topic.clone()).or_default().insert(member.to_owned(), now + ttl);
        ready(Ok(()))
    }

    fn unwatch(&self, topic: &Topic, member: &str) -> impl Future<Output = Result<(), BusError>> + Send {
        let mut w = self.watching.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(members) = w.topics.get_mut(topic) {
            members.remove(member);
            if members.is_empty() {
                w.topics.remove(topic);
            }
        }
        ready(Ok(()))
    }

    fn watchers(&self, topic: &Topic, except: &str) -> impl Future<Output = Result<u32, BusError>> + Send {
        let now = Instant::now();
        let w = self.watching.lock().unwrap_or_else(PoisonError::into_inner);
        let n = w.topics.get(topic).map_or(0, |m| {
            let who: HashSet<&str> = m
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(k, _)| crate::who(k))
                .filter(|w| *w != except)
                .collect();
            who.len()
        });
        ready(Ok(u32::try_from(n).unwrap_or(u32::MAX)))
    }
}
