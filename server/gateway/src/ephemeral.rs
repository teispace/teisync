//! Ephemeral messages on one connection (design §6.6): a token bucket per space and channel, fan-out over the
//! space's bus topic, and a "left" message for every channel the connection spoke on when it closes, so presence
//! disappears at once instead of waiting for the TTL.
//!
//! Watchers: a connection that watches a channel (`Watch`) holds an entry on the bus, refreshed every
//! [`REFRESH`] and lapsing after [`WATCH_TTL`]; one that spoke on a channel in the last [`SPOKEN`] is told how many
//! other devices watch it when it first speaks there and whenever the count changes (checked every [`REFRESH`]),
//! so the count reaches it within a few seconds.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use teisync_bus::{Bus, BusEvent, Topic};
use teisync_client::Incoming;
use teisync_foundation::{AccountId, DeviceId, Seq, SpaceId, TenantId};
use teisync_proto::encode_frame;
use teisync_wire::ServerCodec;
use tokio::time::Instant;

/// How often a connection refreshes what it watches and checks the watcher counts of the channels it speaks on.
pub(crate) const REFRESH: Duration = Duration::from_secs(2);
/// How long a watch lasts on the bus without a refresh (a node that stops leaves its watchers to lapse).
pub(crate) const WATCH_TTL: Duration = Duration::from_secs(5);
/// How long after it last spoke on a channel a connection keeps hearing its watcher count.
const SPOKEN: Duration = Duration::from_secs(300);

/// A channel's allowance on this connection: refills at `per_second`, holds up to twice that. Also when the
/// connection last spoke there, and the watcher count it was last told.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
    told: Option<u32>,
}

/// The bus topic that holds who watches `channel` in `space`.
pub(crate) fn watch_topic(tenant: TenantId, space: SpaceId, channel: &str) -> Topic {
    Topic::bucket(tenant, space, format!("watch:{channel}"))
}

/// One connection's ephemeral state.
pub(crate) struct Ephemerals<B: Bus> {
    bus: Arc<B>,
    tenant: TenantId,
    device: DeviceId,
    account: AccountId,
    epoch: [u8; 16],
    buckets: HashMap<(SpaceId, String), Bucket>,
    watching: HashSet<(SpaceId, String)>,
}

impl<B: Bus> std::fmt::Debug for Ephemerals<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ephemerals")
            .field("channels", &self.buckets.len())
            .field("watching", &self.watching.len())
            .finish_non_exhaustive()
    }
}

impl<B: Bus> Ephemerals<B> {
    pub(crate) fn new(bus: Arc<B>, tenant: TenantId, device: DeviceId, account: AccountId, epoch: [u8; 16]) -> Self {
        Self { bus, tenant, device, account, epoch, buckets: HashMap::new(), watching: HashSet::new() }
    }

    /// Whether the connection may send one more message on `channel` in `space` now.
    pub(crate) fn allow(&mut self, space: SpaceId, channel: &str, per_second: u32) -> bool {
        let now = Instant::now();
        let rate = f64::from(per_second);
        let b = self.buckets.entry((space, channel.to_owned())).or_insert(Bucket {
            tokens: rate * 2.0,
            at: now,
            told: None,
        });
        b.tokens = (b.tokens + now.duration_since(b.at).as_secs_f64() * rate).min(rate * 2.0);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Starts watching `channel` in `space` (the caller checked the device may).
    pub(crate) async fn watch(&mut self, space: SpaceId, channel: String) {
        let topic = watch_topic(self.tenant, space, &channel);
        self.watching.insert((space, channel));
        // Lost: the next refresh puts it back.
        let _ = self.bus.watch(&topic, &self.device.to_string(), WATCH_TTL).await;
    }

    /// Stops watching `channel` in `space`.
    pub(crate) async fn unwatch(&mut self, space: SpaceId, channel: &str) {
        if self.watching.remove(&(space, channel.to_owned())) {
            let _ = self.bus.unwatch(&watch_topic(self.tenant, space, channel), &self.device.to_string()).await;
        }
    }

    /// Whether there is anything to refresh or check every [`REFRESH`].
    pub(crate) fn active(&self) -> bool {
        !self.watching.is_empty() || !self.buckets.is_empty()
    }

    /// Refreshes what this connection watches, and answers with the watcher count of each channel it spoke on
    /// lately whose count it hasn't been told (`only`: just that channel, when it first speaks there).
    pub(crate) async fn refresh(&mut self, only: Option<(SpaceId, &str)>) -> Vec<Incoming> {
        let me = self.device.to_string();
        if only.is_none() {
            for (space, channel) in &self.watching {
                let _ = self.bus.watch(&watch_topic(self.tenant, *space, channel), &me, WATCH_TTL).await;
            }
        }
        let now = Instant::now();
        let mut out = Vec::new();
        for ((space, channel), b) in &mut self.buckets {
            let wanted = match only {
                Some((s, c)) => *space == s && channel == c && b.told.is_none(),
                None => now.duration_since(b.at) < SPOKEN,
            };
            if !wanted {
                continue;
            }
            // Can't tell now: asked again at the next refresh.
            let Ok(n) = self.bus.watchers(&watch_topic(self.tenant, *space, channel), &me).await else { continue };
            if b.told != Some(n) {
                b.told = Some(n);
                out.push(Incoming::Watchers {
                    space: *space,
                    channel: channel.clone(),
                    device: self.device,
                    account: self.account,
                    watchers: n,
                });
            }
        }
        out
    }

    /// The connection left `space` (its member was removed): tells the space at once that this device is gone from
    /// every channel it spoke on there, instead of leaving its presence until the TTL, and forgets those channels
    /// and what it watched there.
    pub(crate) async fn leave(&mut self, space: SpaceId) {
        let watched: Vec<String> =
            self.watching.iter().filter(|(s, _)| *s == space).map(|(_, channel)| channel.clone()).collect();
        for channel in watched {
            self.unwatch(space, &channel).await;
        }
        let spoken: Vec<String> =
            self.buckets.keys().filter(|(s, _)| *s == space).map(|(_, channel)| channel.clone()).collect();
        for channel in spoken {
            self.buckets.remove(&(space, channel.clone()));
            let gone = gone(space, channel, self.device, self.account);
            if let Some(ev) = event(self.tenant, space, gone, self.epoch) {
                // Lossy by design, as every ephemeral: receivers drop it at the TTL anyway.
                let _ = self.bus.publish(ev).await;
            }
        }
    }

    /// Sends `msg` to every connection following its space (this one drops its own).
    pub(crate) async fn fan_out(&self, space: SpaceId, msg: Incoming) {
        if let Some(ev) = event(self.tenant, space, msg, self.epoch) {
            // Lossy by design: a lost message is replaced by the next one or expires.
            let _ = self.bus.publish(ev).await;
        }
    }
}

/// The message that clears a device's state on a channel: empty, with no TTL.
fn gone(space: SpaceId, channel: String, device: DeviceId, account: AccountId) -> Incoming {
    Incoming::Ephemeral { space, channel, device, account, payload: Vec::new(), ttl_ms: 0 }
}

/// `msg` as an event on the space's topic, framed for its connections.
pub(crate) fn event(tenant: TenantId, space: SpaceId, msg: Incoming, epoch: [u8; 16]) -> Option<BusEvent> {
    let frame = ServerCodec::new().encode(msg, epoch).ok()?;
    // Seq 0: receivers never treat an ephemeral as news about the space's changes.
    Some(BusEvent::change(Topic::space(tenant, space), Seq::ZERO, Bytes::from(encode_frame(&frame))))
}

impl<B: Bus> Drop for Ephemerals<B> {
    fn drop(&mut self) {
        if !self.active() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let (bus, tenant, device, account, epoch) =
            (self.bus.clone(), self.tenant, self.device, self.account, self.epoch);
        let spoken: Vec<(SpaceId, String)> = self.buckets.drain().map(|(k, _)| k).collect();
        let watched: Vec<(SpaceId, String)> = self.watching.drain().collect();
        rt.spawn(async move {
            for (space, channel) in watched {
                // Lost: it lapses at its TTL.
                let _ = bus.unwatch(&watch_topic(tenant, space, &channel), &device.to_string()).await;
            }
            for (space, channel) in spoken {
                if let Some(ev) = event(tenant, space, gone(space, channel, device, account), epoch) {
                    let _ = bus.publish(ev).await;
                }
            }
        });
    }
}
