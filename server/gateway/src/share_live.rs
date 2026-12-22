//! A share link's live part (#173, design §14.2 B4): its holders follow an ephemeral channel of the link's space
//! without an account, for as long as the link stands.
//!
//! Devices sending on the channel attach a copy of each message sealed for each live link that follows it
//! (`Ephemeral.links` on a socket, `links` in `POST /v1/ephemeral`). The server can't open the copies: they are
//! sealed under a key derived from the link's secret, which never reaches it. It publishes each copy on the link's
//! bus topic in the sender's space, after the message itself passed its checks and the channel's rate; a copy for a
//! link of another space or channel reaches nobody, since followers listen on their link's space and keep only
//! their link's channel.
//!
//! - `POST /v1/shares/{tenant}/{id}/live` `{"proof": "<hex32>"}` follows the link: `proof` is
//!   `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`, which only someone who opened the link computes. The
//!   answer is a stream of server-sent events (`text/event-stream`), read with `fetch`:
//!   - `live` `{"channel", "expires_ms"}` first;
//!   - `message` `{"device": "<hex16>", "account": "<hex16>", "seq": "<decimal>", "ttl_ms": n, "payload":
//!     "<base64>"}` for each copy, sealed as the sender sealed it;
//!   - `end` `{"reason"}` last: `revoked` (at once), `expired` (at the link's expiry), `gone` (it lapsed, was
//!     locked by wrong PINs, or its maker is no longer an admin: checked every [`RECHECK`]) or `restart` (this
//!     node is shutting down; follow again).
//!
//!   A comment every [`KEEPALIVE`] keeps proxies from closing a quiet stream. 404 as for an open, 403 for a wrong
//!   proof, 429 past the link's rate or past [`MAX_FOLLOWERS_PER_LINK`] streams of one link or [`MAX_FOLLOWERS`]
//!   on this node.
//! - Each stream counts as a watcher of the channel (design §6.6), so the sending phone posts more often while
//!   someone follows.
//! - Max opens caps who follows (each follower opened the link), not how long: a holder whose open was the last
//!   keeps following until the link ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::Deserialize;
use teisync_auth::Authenticator;
use teisync_bus::{Bus, BusEvent, Delivery, Topic};
use teisync_client::Incoming;
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceId, TenantId};
use teisync_server_core::{CoreError, Limited};
use teisync_storage::SyncStore;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};

use crate::Gateway;
use crate::ephemeral::{REFRESH, WATCH_TTL, watch_topic};
use crate::rest::{fail, fail_kind, hex, limited, unhex};
use crate::shares::{public, share_refusal};

/// How often a stream checks that its link still stands (a revoke through the APIs ends it at once).
pub(crate) const RECHECK: Duration = Duration::from_secs(5);
/// How often a quiet stream sends a comment, so proxies keep it open.
const KEEPALIVE: Duration = Duration::from_secs(15);
/// The most streams following one link on a node.
pub const MAX_FOLLOWERS_PER_LINK: u32 = 32;
/// The most streams following links on a node.
pub const MAX_FOLLOWERS: u32 = 10_000;
/// The most copies one message carries; more are dropped.
pub const MAX_COPIES: usize = 8;
/// The largest sealed copy relayed on any channel; a larger one is dropped. Keeps the bus event inline (4 KiB). A
/// channel's own cap is smaller when it declares a small `max_bytes`
/// ([`teisync_crypto::share_proof::max_copy_bytes`]).
pub const MAX_COPY_BYTES: usize = 3584;

/// A copy on the bus: `1 ‖ device (16) ‖ account (16) ‖ seq (8) ‖ ttl_ms (4) ‖ channel length (1) ‖ channel ‖
/// sealed copy`.
const KIND_COPY: u8 = 1;
/// The link was revoked: `2`.
const KIND_END: u8 = 2;

/// The bus topic a link's copies and its end go on, in its space.
fn topic(tenant: TenantId, space: SpaceId, id: &[u8; 16]) -> Topic {
    Topic::bucket(tenant, space, format!("share:{}", hex(id)))
}

/// Relays the copies `msg` carried (an `Ephemeral` the server stamped with its sender, on a channel that declares
/// `max_bytes`) to the followers of each link they name: at most [`MAX_COPIES`], each within the channel's size
/// ([`teisync_crypto::share_proof::max_copy_bytes`], at most [`MAX_COPY_BYTES`]); others are dropped, as a radio
/// drops a packet.
pub(crate) async fn relay<B: Bus>(
    bus: &B,
    tenant: TenantId,
    (msg, max_bytes): (&Incoming, u32),
    copies: Vec<([u8; 16], Vec<u8>)>,
) {
    let Incoming::Ephemeral { space, channel, device, account, ttl_ms, seq, .. } = msg else { return };
    let Ok(len) = u8::try_from(channel.len()) else { return };
    let room = teisync_crypto::share_proof::max_copy_bytes(max_bytes).min(MAX_COPY_BYTES);
    for (id, sealed) in copies.into_iter().take(MAX_COPIES) {
        if sealed.is_empty() || sealed.len() > room {
            continue;
        }
        let mut frame = Vec::with_capacity(46 + channel.len() + sealed.len());
        frame.push(KIND_COPY);
        frame.extend_from_slice(device.as_bytes());
        frame.extend_from_slice(account.as_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ttl_ms.to_be_bytes());
        frame.push(len);
        frame.extend_from_slice(channel.as_bytes());
        frame.extend_from_slice(&sealed);
        // Lossy by design, as every ephemeral: the next message replaces it.
        let _ = bus.publish(BusEvent::change(topic(tenant, *space, &id), Seq::ZERO, Bytes::from(frame))).await;
    }
}

/// Tells the followers of link `id` of `space` that it was revoked, so their streams end at once (on every node).
pub(crate) async fn end<B: Bus>(bus: &B, tenant: TenantId, space: SpaceId, id: &[u8; 16]) {
    // Lost: the streams notice within RECHECK.
    let _ = bus.publish(BusEvent::change(topic(tenant, space, id), Seq::ZERO, Bytes::from_static(&[KIND_END]))).await;
}

/// A copy read back from the bus.
struct Copy<'a> {
    device: [u8; 16],
    account: [u8; 16],
    seq: u64,
    ttl_ms: u32,
    channel: &'a [u8],
    sealed: &'a [u8],
}

enum Event<'a> {
    Copy(Copy<'a>),
    End,
}

fn decode(frame: &[u8]) -> Option<Event<'_>> {
    let (&kind, rest) = frame.split_first()?;
    if kind == KIND_END {
        return Some(Event::End);
    }
    if kind != KIND_COPY || rest.len() < 45 {
        return None;
    }
    let device = rest[..16].try_into().ok()?;
    let account = rest[16..32].try_into().ok()?;
    let seq = u64::from_be_bytes(rest[32..40].try_into().ok()?);
    let ttl_ms = u32::from_be_bytes(rest[40..44].try_into().ok()?);
    let len = usize::from(rest[44]);
    let channel = rest.get(45..45 + len)?;
    let sealed = rest.get(45 + len..)?;
    Some(Event::Copy(Copy { device, account, seq, ttl_ms, channel, sealed }))
}

/// How many streams follow each link on this node, and in all.
#[derive(Debug, Default)]
pub(crate) struct Followers(Mutex<Counts>);

#[derive(Debug, Default)]
struct Counts {
    per_link: HashMap<(TenantId, [u8; 16]), u32>,
    all: u32,
}

/// One stream's place, given back when it ends.
struct Place {
    followers: Arc<dyn Fn() + Send + Sync>,
}

impl Drop for Place {
    fn drop(&mut self) {
        (self.followers)();
    }
}

impl Followers {
    /// Takes a place for one more stream of `link`, unless the link or the node is full.
    fn take(&self, link: (TenantId, [u8; 16])) -> bool {
        let mut c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if c.all >= MAX_FOLLOWERS || c.per_link.get(&link).is_some_and(|n| *n >= MAX_FOLLOWERS_PER_LINK) {
            return false;
        }
        *c.per_link.entry(link).or_default() += 1;
        c.all += 1;
        true
    }

    fn give_back(&self, link: (TenantId, [u8; 16])) {
        let mut c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        c.all = c.all.saturating_sub(1);
        if let Some(n) = c.per_link.get_mut(&link) {
            *n -= 1;
            if *n == 0 {
                c.per_link.remove(&link);
            }
        }
    }
}

/// A request to follow a share link's live part.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ShareFollow)]
struct FollowIn {
    /// `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`, 32 bytes, hex: only someone who opened the link
    /// computes it.
    proof: String,
}

/// One server-sent event.
fn sse(event: &str, data: &serde_json::Value) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}

/// Follows a share link's live part, as server-sent events.
///
/// `POST /v1/shares/{tenant}/{id}/live`: its holders follow an ephemeral channel of the link's space without an
/// account, for as long as the link stands. The answer is a stream of server-sent events (`text/event-stream`),
/// read with `fetch`: `live` `{"channel", "expires_ms"}` first; `message` `{"device": "<hex16>", "account":
/// "<hex16>", "seq": "<decimal>", "ttl_ms": n, "payload": "<base64>"}` for each copy, sealed as the sender sealed it;
/// `end` `{"reason"}` last: `revoked`, `expired`, `gone` or `restart` (this node is shutting down; follow again). A
/// comment every 15 s keeps proxies from closing a quiet stream. 404 as for an open, 403 for a wrong proof, 429
/// past the link's rate or past 32 streams of one link or 10,000 on the node. Anyone holding the link may call it,
/// without an account; answers are `Cache-Control: no-store` and allow any origin.
#[utoipa::path(
    post,
    path = "/v1/shares/{tenant}/{id}/live",
    operation_id = "followShare",
    tag = "shares",
    params(
        ("tenant" = String, Path, description = "The tenant, from the link"),
        ("id" = String, Path, description = "The link's id: 16 bytes, hex"),
    ),
    request_body = FollowIn,
    responses(
        (status = 200, description = "Server-sent events: `live`, then `message`s, then `end`", body = String, content_type = "text/event-stream"),
        (status = 403, description = "A wrong proof", body = crate::openapi::Error),
        (status = 404, description = "No such share link, or it has no live part", body = crate::openapi::Error),
        (status = 429, description = "Over the link's or the tenant's rate, or too many follow the link", body = crate::openapi::Error),
    ),
    security(()),
)]
pub(crate) async fn follow<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path((tenant, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let (Ok(tenant), Some(id)) = (tenant.parse::<TenantId>(), unhex::<16>(&id)) else {
        return public(fail(StatusCode::NOT_FOUND, "no such share link"));
    };
    // The account scope holds one bucket per link, as for the link's other public routes.
    if let Err(r) = gw.server.limiter().check_account(Limited::Share, tenant, AccountId::from_bytes(id)).await {
        return public(limited(&r));
    }
    let Some(proof) = serde_json::from_slice::<FollowIn>(&body).ok().and_then(|f| unhex::<32>(&f.proof)) else {
        return public(fail(StatusCode::BAD_REQUEST, "expected {\"proof\": \"<hex32>\"}"));
    };
    let link = match gw.server.follow_share(tenant, id, &proof).await {
        Ok(l) => l,
        Err(e) => return public(share_refusal(&e)),
    };
    // Charged only for links that exist, so made-up ids can't use up a tenant's reads.
    if let Err(r) = gw.server.limiter().check_tenant(Limited::Share, tenant).await {
        return public(limited(&r));
    }
    let Some(channel) = link.live.map(|l| l.channel) else {
        return public(fail(StatusCode::NOT_FOUND, "no such share link"));
    };
    if !gw.followers.take((tenant, id)) {
        return public(fail_kind(StatusCode::TOO_MANY_REQUESTS, ErrorKind::Quota, "too many follow this link now"));
    }
    let place = {
        let gw = gw.clone();
        Place { followers: Arc::new(move || gw.followers.give_back((tenant, id))) }
    };
    // Subscribed before answering, so nothing sent after the answer is missed.
    let sub = match gw.bus.subscribe(&topic(tenant, link.space, &id)).await {
        Ok(s) => s,
        Err(e) => return public(fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "the bus is unavailable")),
    };
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    let stream = Stream { gw: gw.clone(), tenant, space: link.space, id, channel, expires_ms: link.expires_ms };
    tokio::spawn(async move {
        let _place = place;
        stream.run(sub, tx).await;
    });
    let body = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<_, std::convert::Infallible>(b), rx))
    });
    let mut res = Body::from_stream(body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    // Proxies that buffer would hold the stream back.
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    public(res)
}

/// One follower's stream.
struct Stream<S, A, B> {
    gw: Arc<Gateway<S, A, B>>,
    tenant: TenantId,
    space: SpaceId,
    id: [u8; 16],
    channel: String,
    expires_ms: i64,
}

impl<S: SyncStore, A: Authenticator, B: Bus> Stream<S, A, B> {
    async fn run(self, mut sub: teisync_bus::Subscription, tx: mpsc::Sender<Bytes>) {
        let first = serde_json::json!({ "channel": self.channel, "expires_ms": self.expires_ms });
        if tx.send(sse("live", &first)).await.is_err() {
            return;
        }
        // Counted as a watcher of the channel: one per stream.
        let n = teisync_telemetry::next_id();
        let (watching, member) = (watch_topic(self.tenant, self.space, &self.channel), format!("share-{n}/{n}"));
        let _ = self.gw.bus.watch(&watching, &member, WATCH_TTL).await;
        let reason = self.follow(&mut sub, &tx, &watching, &member).await;
        let _ = self.gw.bus.unwatch(&watching, &member).await;
        if let Some(reason) = reason {
            let _ = tx.send(sse("end", &serde_json::json!({ "reason": reason }))).await;
        }
    }

    /// Relays copies until the link ends (the reason) or the follower goes (`None`).
    async fn follow(
        &self,
        sub: &mut teisync_bus::Subscription,
        tx: &mpsc::Sender<Bytes>,
        watching: &Topic,
        member: &str,
    ) -> Option<&'static str> {
        let mut stop = self.gw.drain.watch();
        let left_ms = self.expires_ms.saturating_sub(i64::try_from(self.gw.clock.now_ms()).unwrap_or(i64::MAX));
        let expiry = Instant::now() + Duration::from_millis(u64::try_from(left_ms).unwrap_or(0));
        let mut refresh = tokio::time::interval(REFRESH);
        refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK, RECHECK);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut keepalive = tokio::time::interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        loop {
            tokio::select! {
                d = sub.next() => match d {
                    Some(Delivery::Event(ev)) => match ev.payload.as_deref().and_then(decode) {
                        Some(Event::End) => return Some("revoked"),
                        Some(Event::Copy(c)) if c.channel == self.channel.as_bytes() => {
                            let out = serde_json::json!({
                                "device": hex(&c.device),
                                "account": hex(&c.account),
                                "seq": c.seq.to_string(),
                                "ttl_ms": c.ttl_ms,
                                "payload": base64::engine::general_purpose::STANDARD.encode(c.sealed),
                            });
                            if tx.send(sse("message", &out)).await.is_err() {
                                return None;
                            }
                            keepalive.reset();
                        }
                        // Another channel's copies never leave the server; a poke carries nothing.
                        _ => {}
                    },
                    // Lossy by design: what was missed is replaced by the next message.
                    Some(Delivery::Lagged { .. }) => {}
                    None => return Some("restart"),
                },
                () = tokio::time::sleep_until(expiry) => return Some("expired"),
                _ = refresh.tick() => {
                    let _ = self.gw.bus.watch(watching, member, WATCH_TTL).await;
                }
                _ = recheck.tick() => {
                    // Storage can't say now: asked again at the next check.
                    if let Err(CoreError::Refused(ErrorKind::NotFound, _)) =
                        self.gw.server.share_live(self.tenant, self.id).await
                    {
                        return Some("gone");
                    }
                }
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        return None;
                    }
                }
                () = tx.closed() => return None,
                r = stop.changed() => {
                    if r.is_err() || *stop.borrow() {
                        return Some("restart");
                    }
                }
            }
        }
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(follow))]
pub(crate) struct Doc;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[tokio::test]
    async fn copies_reach_their_links_topic_whole_and_end_events_too() {
        let bus = teisync_bus::MemoryBus::default();
        let (tenant, space) = (TenantId::new_random(), SpaceId::new_v7(1));
        let mut sub = bus.subscribe(&topic(tenant, space, &[1; 16])).await.unwrap();
        let mut elsewhere = bus.subscribe(&topic(tenant, SpaceId::new_v7(2), &[1; 16])).await.unwrap();
        let (device, account) = (teisync_foundation::DeviceId::new_random(), AccountId::new_random());
        let (payload, channel) = (Vec::new(), "location".to_owned());
        let m = Incoming::Ephemeral { space, channel, device, account, payload, ttl_ms: 30_000, seq: 1_700 };
        let too_big = vec![1; teisync_crypto::share_proof::max_copy_bytes(64) + 1];
        relay(&bus, tenant, (&m, 64), vec![([1; 16], too_big), ([1; 16], vec![9, 8, 7]), ([2; 16], vec![5])]).await;
        let Some(Delivery::Event(ev)) = sub.next().await else { panic!("a copy") };
        let Some(Event::Copy(c)) = ev.payload.as_deref().and_then(decode) else { panic!("decodes") };
        assert_eq!((c.device, c.account, c.seq, c.ttl_ms), (*device.as_bytes(), *account.as_bytes(), 1_700, 30_000));
        assert_eq!((c.channel, c.sealed), (&b"location"[..], &[9, 8, 7][..]), "the one over the size was dropped");
        end(&bus, tenant, space, &[1; 16]).await;
        let Some(Delivery::Event(ev)) = sub.next().await else { panic!("the end") };
        assert!(matches!(ev.payload.as_deref().and_then(decode), Some(Event::End)));
        let quiet = tokio::time::timeout(Duration::from_millis(50), elsewhere.next()).await;
        assert!(quiet.is_err(), "the same link id in another space hears nothing");
        assert!(decode(&[KIND_COPY, 1, 2]).is_none(), "short");
        assert!(decode(&[9]).is_none());
    }

    #[test]
    fn followers_are_capped_per_link() {
        let f = Followers::default();
        let link = (TenantId::new_random(), [1; 16]);
        for _ in 0..MAX_FOLLOWERS_PER_LINK {
            assert!(f.take(link));
        }
        assert!(!f.take(link), "a link's streams are capped");
        assert!(f.take((link.0, [2; 16])), "another link has its own");
        f.give_back(link);
        assert!(f.take(link));
    }
}
