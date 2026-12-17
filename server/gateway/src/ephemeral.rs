//! Ephemeral messages on one connection (design §6.6): a token bucket per space and channel, fan-out over the
//! space's bus topic, and a "left" message for every channel the connection spoke on when it closes, so presence
//! disappears at once instead of waiting for the TTL.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use teisync_bus::{Bus, BusEvent, Topic};
use teisync_client::Incoming;
use teisync_foundation::{AccountId, DeviceId, Seq, SpaceId, TenantId};
use teisync_proto::encode_frame;
use teisync_wire::ServerCodec;
use tokio::time::Instant;

/// A channel's allowance on this connection: refills at `per_second`, holds up to twice that.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// One connection's ephemeral state.
pub(crate) struct Ephemerals<B: Bus> {
    bus: Arc<B>,
    tenant: TenantId,
    device: DeviceId,
    account: AccountId,
    epoch: [u8; 16],
    buckets: HashMap<(SpaceId, String), Bucket>,
}

impl<B: Bus> std::fmt::Debug for Ephemerals<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ephemerals").field("channels", &self.buckets.len()).finish_non_exhaustive()
    }
}

impl<B: Bus> Ephemerals<B> {
    pub(crate) fn new(bus: Arc<B>, tenant: TenantId, device: DeviceId, account: AccountId, epoch: [u8; 16]) -> Self {
        Self { bus, tenant, device, account, epoch, buckets: HashMap::new() }
    }

    /// Whether the connection may send one more message on `channel` in `space` now.
    pub(crate) fn allow(&mut self, space: SpaceId, channel: &str, per_second: u32) -> bool {
        let now = Instant::now();
        let rate = f64::from(per_second);
        let b = self.buckets.entry((space, channel.to_owned())).or_insert(Bucket { tokens: rate * 2.0, at: now });
        b.tokens = (b.tokens + now.duration_since(b.at).as_secs_f64() * rate).min(rate * 2.0);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// The connection left `space` (its member was removed): tells the space at once that this device is gone from
    /// every channel it spoke on there, instead of leaving its presence until the TTL, and forgets those channels.
    pub(crate) async fn leave(&mut self, space: SpaceId) {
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
        if self.buckets.is_empty() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let (bus, tenant, device, account, epoch) =
            (self.bus.clone(), self.tenant, self.device, self.account, self.epoch);
        let spoken: Vec<(SpaceId, String)> = self.buckets.drain().map(|(k, _)| k).collect();
        rt.spawn(async move {
            for (space, channel) in spoken {
                if let Some(ev) = event(tenant, space, gone(space, channel, device, account), epoch) {
                    let _ = bus.publish(ev).await;
                }
            }
        });
    }
}
