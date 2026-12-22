//! Ephemeral messages over HTTP (design §6.6), for a device the system keeps in the background, where it can't
//! hold a socket open (live location from a phone in a pocket):
//!
//! - `POST /v1/ephemeral` `{"messages": [{"space", "channel", "payload": "<hex>", "ttl_ms"?, "seq"?, "links"?}]}`: sends a batch of
//!   at most [`MAX_BATCH`] messages to the members connected to each space, as `Ephemeral` frames stamped with the
//!   token's device and account. Answers `200 {"results": [{"status", "watchers"?, "kind"?, "error"?}]}`, one per
//!   message in the order sent; `watchers` (on `sent` and `dropped`) is how many other devices watch the channel
//!   now, so a phone can post less often while nobody does. `status` is:
//!   - `sent`: handed to the space's connections;
//!   - `superseded`: a newer message in the batch on the same space and channel (a higher `seq`, or the same and
//!     later in the batch) was sent or dropped, and only the newest goes (this one would arrive stale);
//!   - `dropped`: over the channel's rate, dropped as on a socket (the next one replaces it);
//!   - `refused`: the message is wrong (`kind` and `error` say how): an undeclared channel, a payload over the
//!     channel's size or not sealed in a private space, or a space the account isn't an active member of.
//!
//! `links` (`[{"id": "<hex16>", "payload": "<hex>"}]`) carries copies of the message sealed for the share links
//! that follow the channel; a message that goes relays them to those links' followers ([`crate::share_live`]).
//!
//! The token must be bound to a device (server-issued sessions are), since the server stamps the sending device
//! and a receiver keys presence by it; a token without one gets `403`, and one bound to a removed device `401`.
//! In a private space the payload is sealed by the device, as on a socket. Only the newest message per space and
//! channel that passes the checks goes and counts against the channel's rate, held per account on this node (shared
//! by its devices, whose ids the client picks) and refilled as on a connection (`per_second`, bursts up to twice
//! that). No "left" message follows: an HTTP sender's presence lapses at its TTL.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::json;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, ErrorKind, SpaceId, TenantId};
use teisync_server_core::{CoreError, Sender};
use teisync_storage::SyncStore;
use teisync_telemetry::metrics;

use crate::Gateway;
use crate::rest::{fail, fail_kind, principal, unhex, unhex_vec};

/// The most messages one batch carries.
pub const MAX_BATCH: usize = 64;
/// The most rate buckets a node holds for HTTP senders. When it is full, buckets that are full again are forgotten
/// (at most once a second), and a sender that would need a new one meanwhile is answered `dropped`.
const MAX_BUCKETS: usize = 100_000;
/// How often the buckets that are full again are forgotten, at most.
const SWEEP_EVERY_MS: u64 = 10_000;

/// A batch of ephemeral messages.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EphemeralBatch)]
struct BatchIn {
    /// At most 64.
    messages: Vec<MessageIn>,
}

/// One ephemeral message.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EphemeralMessage)]
struct MessageIn {
    /// The space whose connected members get it.
    space: String,
    /// A channel the schema declares.
    channel: String,
    /// The payload, hex (sealed by the device in a private space).
    #[serde(default)]
    payload: String,
    /// How long it holds (milliseconds).
    #[serde(default)]
    ttl_ms: u32,
    /// The sender's sequence number: of messages on the same space and channel, only the newest goes.
    #[serde(default)]
    seq: u64,
    /// Copies sealed for the share links that follow the channel.
    #[serde(default)]
    links: Vec<LinkIn>,
}

/// A copy of the message sealed for a share link that follows the channel.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EphemeralLinkCopy)]
struct LinkIn {
    /// The share link's id: 16 bytes, hex.
    id: String,
    /// The copy, sealed for the link, hex.
    payload: String,
}

type Key = (TenantId, AccountId, SpaceId, String);

/// A channel's allowance for one account: refills at `per_second`, holds up to twice that. In thousandths of a
/// message, so refills are exact.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    milli: u64,
    at_ms: u64,
}

impl Bucket {
    fn cap(per_second: u32) -> u64 {
        u64::from(per_second.max(1)) * 2 * 1000
    }

    fn refill(&mut self, per_second: u32, now: u64) {
        let gained = now.saturating_sub(self.at_ms).saturating_mul(u64::from(per_second));
        self.milli = self.milli.saturating_add(gained).min(Self::cap(per_second));
        self.at_ms = self.at_ms.max(now);
    }
}

#[derive(Debug, Default)]
struct Rates {
    buckets: HashMap<Key, (Bucket, u32)>,
    swept_ms: u64,
}

/// The channel rates of accounts sending over HTTP, on this node, shared by the account's devices (device ids are
/// the client's to pick, so a rate per device could be multiplied). Memory follows active senders: a bucket that is
/// full again is the same as none, so it is forgotten.
#[derive(Debug, Default)]
pub(crate) struct HttpRates(Mutex<Rates>);

impl HttpRates {
    /// Whether the account may send one more message on `channel` in `space` at `now` (ms).
    pub(crate) fn allow(&self, key: Key, per_second: u32, now: u64) -> bool {
        // Every critical section leaves the map consistent, so a poisoned lock is still usable.
        let mut r = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let due = SWEEP_EVERY_MS / if r.buckets.len() >= MAX_BUCKETS { 10 } else { 1 };
        if now.saturating_sub(r.swept_ms) >= due {
            r.swept_ms = now;
            r.buckets.retain(|_, (b, rate)| {
                let mut b = *b;
                b.refill(*rate, now);
                b.milli < Bucket::cap(*rate)
            });
        }
        if !r.buckets.contains_key(&key) && r.buckets.len() >= MAX_BUCKETS {
            return false;
        }
        let (b, rate) =
            r.buckets.entry(key).or_insert((Bucket { milli: Bucket::cap(per_second), at_ms: now }, per_second));
        *rate = per_second;
        b.refill(per_second, now);
        if b.milli >= 1000 {
            b.milli -= 1000;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    fn held(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).buckets.len()
    }
}

/// The route, on the gateway's state.
pub fn ephemeral_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new().route("/v1/ephemeral", post(publish::<S, A, B>)).with_state(gw)
}

fn refused(kind: ErrorKind, why: &str) -> serde_json::Value {
    json!({ "status": "refused", "kind": kind.code(), "error": why })
}

/// Sends a batch of ephemeral messages.
///
/// `POST /v1/ephemeral`: for a device the system keeps in the background, where it can't hold a socket open (live
/// location from a phone in a pocket): sends a batch of at most 64 messages to the members connected to each space,
/// as `Ephemeral` frames stamped with the token's device and account. One result per message, in the order sent;
/// `watchers` (on `sent` and `dropped`) is how many other devices watch the channel now, so a phone can post less
/// often while nobody does. `status` is `sent` (handed to the space's connections), `superseded` (a newer message
/// in the batch on the same space and channel went instead), `dropped` (over the channel's rate) or `refused` (the
/// message is wrong: `kind` and `error` say how). The token must be bound to a device (server-issued sessions are);
/// a token without one gets 403.
#[utoipa::path(
    post,
    path = "/v1/ephemeral",
    operation_id = "sendEphemeral",
    tag = "ephemeral",
    request_body = BatchIn,
    responses(
        (status = 200, description = "One result per message, in the order sent", body = EphemeralResults),
        (status = 403, description = "The token isn't bound to a device", body = crate::openapi::Error),
        (
            status = 413, description = "More than 64 messages (JSON), or the body is over the server's limit (text)",
            content((crate::openapi::Error = "application/json"), (String = "text/plain")),
        ),
    ),
    security(("device" = [])),
)]
async fn publish<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<BatchIn>,
) -> Response {
    let start = std::time::Instant::now();
    let store = &**gw.server.store();
    let p = match principal(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(device) = p.device else {
        return fail(StatusCode::FORBIDDEN, "ephemeral messages over HTTP need a token bound to a device");
    };
    if body.messages.len() > MAX_BATCH {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, &format!("at most {MAX_BATCH} messages per batch"));
    }
    let epoch = match store.backend_epoch().await {
        Ok(e) => e.0,
        Err(e) => return fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable"),
    };
    let sender = Sender { tenant: p.tenant, account: p.account, device };
    // Newest first (by `seq`, then by place in the batch): the newest message per space and channel that passes
    // the checks goes; the older ones would arrive stale. A refused message doesn't hide an older good one.
    let mut done = HashSet::new();
    let mut results = vec![serde_json::Value::Null; body.messages.len()];
    let mut order: Vec<(usize, MessageIn)> = body.messages.into_iter().enumerate().collect();
    order.sort_by_key(|(i, m)| std::cmp::Reverse((m.seq, *i)));
    for (i, m) in order {
        let slot = &mut results[i];
        let Ok(space) = m.space.parse::<SpaceId>() else {
            *slot = refused(ErrorKind::Invalid, "space is not a valid id");
            continue;
        };
        if done.contains(&(space, m.channel.clone())) {
            *slot = json!({ "status": "superseded" });
            continue;
        }
        let Some(payload) = unhex_vec(&m.payload) else {
            *slot = refused(ErrorKind::Invalid, "payload must be hex");
            continue;
        };
        match gw.server.ephemeral_from(sender, space, &m.channel, (payload, m.ttl_ms, m.seq)).await {
            Ok((out, declared)) => {
                done.insert((space, m.channel.clone()));
                let watching = crate::ephemeral::watch_topic(p.tenant, space, &m.channel);
                let key = (p.tenant, p.account, space, m.channel);
                let mut result = if gw.ephemeral_rates.allow(key, declared.per_second, gw.clock.now_ms()) {
                    // Copies that aren't hex are dropped, as any copy the followers couldn't use.
                    let copies = m.links.iter().filter_map(|l| Some((unhex::<16>(&l.id)?, unhex_vec(&l.payload)?)));
                    crate::share_live::relay(&*gw.bus, p.tenant, (&out, declared.max_bytes), copies.collect()).await;
                    if let Some(ev) = crate::ephemeral::event(p.tenant, space, out, epoch) {
                        // Lossy by design, as on a socket: a lost message is replaced by the next one or expires.
                        let _ = gw.bus.publish(ev).await;
                    }
                    json!({ "status": "sent" })
                } else {
                    json!({ "status": "dropped" })
                };
                // Left out when the bus can't say: the device keeps its pace until the next answer.
                if let Ok(n) = gw.bus.watchers(&watching, &device.to_string()).await {
                    result["watchers"] = n.into();
                }
                *slot = result;
            }
            Err(CoreError::Refused(kind, why)) => *slot = refused(kind, &why),
            Err(e) if e.kind() == ErrorKind::NotFound => *slot = refused(ErrorKind::NotFound, "no such space"),
            // Storage can't say who may hear it: the device sends the batch again (the newest wins anyway).
            Err(e) => {
                metrics().request("ephemeral_http", false, start.elapsed());
                return fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable");
            }
        }
    }
    metrics().request("ephemeral_http", true, start.elapsed());
    Json(json!({ "results": results })).into_response()
}

/// What became of each message of a batch.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `publish` writes it with `json!`
struct EphemeralResults {
    /// One per message, in the order sent.
    results: Vec<EphemeralResult>,
}

/// What became of one message.
#[derive(Debug, utoipa::ToSchema)]
#[allow(dead_code)] // a description: `publish` writes it with `json!`
struct EphemeralResult {
    /// `sent`, `superseded`, `dropped` or `refused`.
    status: String,
    /// With `sent` and `dropped`, when the bus can say: how many other devices watch the channel now.
    watchers: Option<u64>,
    /// With `refused`: the error's kind.
    kind: Option<String>,
    /// With `refused`: why.
    error: Option<String>,
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(publish))]
pub(crate) struct Doc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_gets_twice_the_rate_then_the_rate_and_full_buckets_are_forgotten() {
        let rates = HttpRates::default();
        let key = |c: &str| (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1), c.to_owned());
        let k = key("location");
        let sent = (0..10).filter(|_| rates.allow(k.clone(), 2, 1000)).count();
        assert_eq!(sent, 4, "a burst of twice the rate");
        assert!(!rates.allow(k.clone(), 2, 1100));
        assert!(rates.allow(k.clone(), 2, 1500), "half a second refills one at 2 a second");
        assert_eq!(rates.held(), 1);
        // Another channel is its own bucket; once both are full again they are forgotten.
        assert!(rates.allow(key("typing"), 5, 1500));
        assert_eq!(rates.held(), 2);
        assert!(rates.allow(key("other"), 5, 1500 + SWEEP_EVERY_MS));
        assert_eq!(rates.held(), 1, "only the bucket just used is held");
    }
}
