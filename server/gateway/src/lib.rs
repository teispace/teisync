//! The client gateway: one task per connection, independent of the socket underneath.
//!
//! [`Gateway::serve`] runs a connection over two frame channels; [`router`] puts it behind an axum WebSocket
//! route (`GET /v1/sync`, subprotocol `teisync.v1`). Nodes keep no state between connections, so any node can
//! serve any device; the bus carries new changes between nodes.
//!
//! A connection:
//! 1. waits up to [`HELLO_TIMEOUT`] for `Hello`, authenticates its token and answers with `Welcome` and catch-up;
//! 2. subscribes to each of the account's spaces on the bus, and to the account's own topic, which carries key
//!    events for it (and joins a space's topic when a key event for a new space arrives);
//! 3. answers pushes, pulls and pings; after a push, publishes the new changes (inline when small, else a poke);
//! 4. forwards bus events to the device, and a poke after lost events;
//! 5. closes with `Unauthorized` when the token expires.

mod devices;
mod ephemeral;
mod files;
mod http;
mod keys;
mod rest;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
pub use devices::devices_router;
pub use files::{Files, MAX_CHUNK_BYTES, MAX_DIRECT_BYTES, MAX_OBJECTS, ObjectIn, URL_TTL, files_router};
pub use http::{MAX_FRAME_BYTES, router};
pub use keys::keys_router;
use std::collections::{BTreeMap, HashMap};

use teisync_auth::Authenticator;
use teisync_bus::{Bus, BusEvent, Delivery, Topic};
use teisync_client::{About, Incoming, Outgoing};
use teisync_foundation::{Clock, ErrorKind, SpaceId, Value, fingerprint};
use teisync_server_core::{KeyPosted, Pushed, Server, Session};
use teisync_storage::{MemberState, SyncStore};
use teisync_wire::{ClientFrame, ServerCodec, decode_frame, encode_frame};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// How long a new connection may take to send `Hello`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Frames waiting to go to one device; a device that falls this far behind is disconnected.
pub const SEND_QUEUE: usize = 256;

/// The gateway's parts.
pub struct Gateway<S, A, B> {
    /// The sync logic.
    pub server: Arc<Server<S>>,
    /// Checks tokens.
    pub auth: Arc<A>,
    /// Carries new changes between connections and nodes.
    pub bus: Arc<B>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
}

impl<S, A, B> std::fmt::Debug for Gateway<S, A, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway").finish_non_exhaustive()
    }
}

/// Aborts the bus forwarders when the connection ends.
struct Forwarders(Vec<JoinHandle<()>>);

/// The bus topic a window's publishes are announced on.
fn window_topic(tenant: teisync_foundation::TenantId, space: SpaceId, stream: &str) -> Topic {
    Topic::bucket(tenant, space, format!("window/{stream}"))
}

/// A connection's live windows: subscription id → (stream, params, the bus forwarder).
#[derive(Default)]
struct LiveWindows(HashMap<u64, LiveWindow>);

/// A subscription's stream, its parameters, the task forwarding its announcements, and the fingerprints of the
/// records the device holds for it (so a new list sends only what changed).
type LiveWindow = (String, BTreeMap<String, Value>, JoinHandle<()>, HashSet<u64>);

impl Drop for LiveWindows {
    fn drop(&mut self) {
        for (_, _, h, _) in self.0.values() {
            h.abort();
        }
    }
}

impl Drop for Forwarders {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// The bus subscriptions of one connection.
struct Subs<'a> {
    set: &'a mut HashSet<SpaceId>,
    tx: &'a mpsc::Sender<(Option<SpaceId>, Delivery)>,
    forwarders: &'a mut Forwarders,
}

/// One connection's state.
struct Conn {
    codec: ServerCodec,
    epoch: [u8; 16],
    tx: mpsc::Sender<Vec<u8>>,
}

impl Conn {
    /// Sends messages; `false` when the device is gone.
    async fn send(&mut self, msgs: Vec<Incoming>) -> bool {
        for m in msgs {
            let Ok(frame) = self.codec.encode(m, self.epoch) else { continue };
            if self.tx.send(encode_frame(&frame)).await.is_err() {
                return false;
            }
        }
        true
    }

    async fn error(&mut self, kind: ErrorKind, message: impl Into<String>) {
        self.send(vec![Incoming::Error { kind, message: message.into(), about: None }]).await;
    }

    /// An error about one request; the connection stays open.
    async fn error_about(&mut self, kind: ErrorKind, message: impl Into<String>, about: Option<About>) {
        self.send(vec![Incoming::Error { kind, message: message.into(), about }]).await;
    }
}

impl<S: SyncStore, A: Authenticator, B: Bus> Gateway<S, A, B> {
    /// Serves one connection until either side closes it. `rx` brings the device's frames, `tx` takes the
    /// server's.
    pub async fn serve(&self, mut rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Vec<u8>>) {
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let mut conn = Conn { codec: ServerCodec::new(), epoch: epoch.0, tx };

        // 1. Hello.
        let first = match tokio::time::timeout(HELLO_TIMEOUT, rx.recv()).await {
            Ok(Some(bytes)) => decode_frame(&bytes).map_err(|_| ()).and_then(|f| conn.codec.decode(f).map_err(|_| ())),
            Ok(None) | Err(_) => return,
        };
        let Ok(Some(ClientFrame::Hello { msg, auth_token, .. })) = first else {
            conn.error(ErrorKind::Invalid, "the first message must be hello").await;
            return;
        };
        let principal = match self.auth.authenticate(&auth_token, self.clock.now_ms()).await {
            Ok(p) => p,
            Err(e) => return conn.error(e.kind(), e.to_string()).await,
        };
        let (session, welcome) = match self.server.hello(principal.tenant, principal.account, &msg).await {
            Ok(r) => r,
            Err(e) => return conn.error(e.kind(), e.to_string()).await,
        };
        if principal.device.is_some_and(|d| d != session.device) {
            return conn.error(ErrorKind::Forbidden, "the token is for another device").await;
        }

        // 2. Subscribe before sending catch-up, so nothing committed in between is missed: each space, and the
        //    account's own topic (key events for it).
        let (bus_tx, mut bus_rx) = mpsc::channel::<(Option<SpaceId>, Delivery)>(SEND_QUEUE);
        let mut forwarders = Forwarders(Vec::new());
        let mut subscribed = HashSet::new();
        let topics = std::iter::once((None, Topic::account(session.tenant, session.account)))
            .chain(session.spaces.iter().map(|s| (Some(*s), Topic::space(session.tenant, *s))));
        for (space, topic) in topics {
            if !self.forward(&topic, space, &bus_tx, &mut forwarders).await {
                return conn.error(ErrorKind::Retry, "the server is busy").await;
            }
            subscribed.extend(space);
        }
        if !conn.send(welcome).await {
            return;
        }
        let (win_tx, mut win_rx) = mpsc::channel::<u64>(SEND_QUEUE);
        let mut windows = LiveWindows::default();
        let mut eph =
            ephemeral::Ephemerals::new(self.bus.clone(), session.tenant, session.device, session.account, conn.epoch);

        // 3–5.
        let expires = tokio::time::Instant::now()
            + Duration::from_millis(principal.expires_at_ms.saturating_sub(self.clock.now_ms()));
        loop {
            tokio::select! {
                frame = rx.recv() => {
                    let Some(bytes) = frame else { return };
                    if !self.on_frame(&mut conn, &session, &bytes, &mut windows, &win_tx, &mut eph).await {
                        return;
                    }
                }
                Some(id) = win_rx.recv() => {
                    // The window was published again: send the new list.
                    let Some((stream, params, _, have)) = windows.0.get_mut(&id) else { continue };
                    let Ok((reply, listed)) = self.server.subscribe(&session, id, stream, params, have).await else {
                        continue;
                    };
                    *have = listed.into_iter().collect();
                    if !conn.send(vec![reply]).await {
                        return;
                    }
                }
                Some((tag, d)) = bus_rx.recv() => {
                    let ok = if let Some(space) = tag {
                        self.on_space_event(&mut conn, &session, space, d).await
                    } else {
                        let mut subs = Subs { set: &mut subscribed, tx: &bus_tx, forwarders: &mut forwarders };
                        self.on_account_event(&mut conn, &session, d, &mut subs).await
                    };
                    if !ok {
                        return;
                    }
                }
                () = tokio::time::sleep_until(expires) => {
                    return conn.error(ErrorKind::Unauthorized, "the token expired").await;
                }
            }
        }
    }

    /// A delivery on a space's topic; `false` ends the connection.
    async fn on_space_event(&self, conn: &mut Conn, session: &Session, space: SpaceId, d: Delivery) -> bool {
        match d {
            Delivery::Event(BusEvent { payload: Some(p), .. }) => conn.tx.send(p.to_vec()).await.is_ok(),
            Delivery::Event(ev) => conn.send(vec![Incoming::Poke { space, seq: ev.seq }]).await,
            Delivery::Lagged { .. } => match self.server.store().space_head(session.tenant, space).await {
                Ok(h) => conn.send(vec![Incoming::Poke { space, seq: h.seq }]).await,
                Err(_) => true,
            },
        }
    }

    /// A delivery on the account's topic: key events for it. One for a space this connection doesn't follow yet
    /// (the account was just added) subscribes to the space and pokes the device to pull it. A lost event pokes
    /// every space's key log. `false` ends the connection.
    async fn on_account_event(&self, conn: &mut Conn, session: &Session, d: Delivery, subs: &mut Subs<'_>) -> bool {
        match d {
            Delivery::Event(BusEvent { payload: Some(p), .. }) => {
                // A space this connection doesn't follow yet: follow it once the account is a member (an
                // invitation alone brings the key log, not the space's changes).
                if let Some(space) = key_event_space(&p)
                    && !subs.set.contains(&space)
                    && self
                        .server
                        .store()
                        .membership(session.tenant, space, session.account)
                        .await
                        .is_ok_and(|m| m.is_some_and(|m| m.state == MemberState::Active))
                {
                    let topic = Topic::space(session.tenant, space);
                    if self.forward(&topic, Some(space), subs.tx, subs.forwarders).await {
                        subs.set.insert(space);
                    }
                    if let Ok(h) = self.server.store().space_head(session.tenant, space).await
                        && !conn.send(vec![Incoming::Poke { space, seq: h.seq }]).await
                    {
                        return false;
                    }
                }
                conn.tx.send(p.to_vec()).await.is_ok()
            }
            Delivery::Event(_) | Delivery::Lagged { .. } => {
                match self.server.key_pokes(session.tenant, session.account).await {
                    Ok(pokes) => conn.send(pokes).await,
                    Err(_) => true,
                }
            }
        }
    }

    /// Answers one frame; `false` ends the connection.
    async fn on_frame(
        &self,
        conn: &mut Conn,
        session: &Session,
        bytes: &[u8],
        windows: &mut LiveWindows,
        win_tx: &mpsc::Sender<u64>,
        eph: &mut ephemeral::Ephemerals<B>,
    ) -> bool {
        let msg = match decode_frame(bytes).map_err(|_| ()).and_then(|f| conn.codec.decode(f).map_err(|_| ())) {
            Ok(Some(ClientFrame::Msg(m))) => m,
            Ok(Some(ClientFrame::Hello { .. })) => {
                conn.error(ErrorKind::Invalid, "hello was already sent").await;
                return false;
            }
            Ok(None) => return true,
            Err(()) => {
                conn.error(ErrorKind::Invalid, "unreadable frame").await;
                return false;
            }
        };
        if let Outgoing::Ephemeral { space, channel, payload, ttl_ms } = msg {
            return match self.server.ephemeral(session, space, &channel, payload, ttl_ms).await {
                Ok((out, declared)) => {
                    // Over the channel's rate: dropped, as a radio drops a packet; the next one replaces it.
                    if eph.allow(space, &channel, declared.per_second) {
                        eph.fan_out(space, out).await;
                    }
                    true
                }
                Err(e) => {
                    conn.error_about(e.kind(), e.to_string(), Some(About::Ephemeral(space))).await;
                    true
                }
            };
        }
        let wanted = match &msg {
            Outgoing::Subscribe { id, stream, params, have } => {
                Some((*id, stream.clone(), params.clone(), have.iter().copied().collect::<HashSet<u64>>()))
            }
            Outgoing::Unsubscribe { id } => {
                if let Some((_, _, h, _)) = windows.0.remove(id) {
                    h.abort();
                }
                None
            }
            _ => None,
        };
        let about = msg.about();
        match self.server.handle(session, msg).await {
            Ok((replies, pushed)) => {
                if let Some((id, stream, params, mut have)) = wanted
                    && let Some(Incoming::Window { space, records, .. }) = replies.first()
                    && !windows.0.contains_key(&id)
                    && let Ok(mut sub) = self.bus.subscribe(&window_topic(session.tenant, *space, &stream)).await
                {
                    let tx = win_tx.clone();
                    let h = tokio::spawn(async move {
                        while sub.next().await.is_some() {
                            if tx.send(id).await.is_err() {
                                break;
                            }
                        }
                    });
                    // What it held plus what it just got: a superset of the list, replaced by the exact set later.
                    have.extend(records.iter().filter_map(|r| postcard::to_allocvec(r).ok()).map(|b| fingerprint(&b)));
                    windows.0.insert(id, (stream, params, h, have));
                }
                let ok = conn.send(replies).await;
                if let Some(p) = pushed {
                    self.publish(session.tenant, p).await;
                }
                ok
            }
            Err(e) => {
                conn.error_about(e.kind(), e.to_string(), about).await;
                true
            }
        }
    }

    /// Publishes a window ([`Server::publish_window`]) and tells subscribed connections, which get the new list.
    pub async fn publish_window(
        &self,
        tenant: teisync_foundation::TenantId,
        stream: &str,
        key: &str,
        space: SpaceId,
        ids: &[teisync_storage::RecordKey],
    ) -> Result<u64, teisync_server_core::CoreError> {
        let version = self.server.publish_window(tenant, stream, key, space, ids).await?;
        // A lost announcement only delays subscribers until they refresh or reconnect.
        let _ = self
            .bus
            .publish(BusEvent::poke(window_topic(tenant, space, stream), teisync_foundation::Seq(version)))
            .await;
        Ok(version)
    }

    /// Subscribes to `topic` and forwards its deliveries, tagged with `space` (`None`: the account's topic).
    async fn forward(
        &self,
        topic: &Topic,
        space: Option<SpaceId>,
        tx: &mpsc::Sender<(Option<SpaceId>, Delivery)>,
        forwarders: &mut Forwarders,
    ) -> bool {
        let Ok(mut sub) = self.bus.subscribe(topic).await else { return false };
        let tx = tx.clone();
        forwarders.0.push(tokio::spawn(async move {
            while let Some(d) = sub.next().await {
                if tx.send((space, d)).await.is_err() {
                    break;
                }
            }
        }));
        true
    }

    /// Sends each account's key events to its connections (after [`Server::post_keys`]).
    pub async fn publish_keys(&self, tenant: teisync_foundation::TenantId, posted: KeyPosted) {
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let mut codec = ServerCodec::new();
        for (account, msgs) in posted.deliveries {
            let topic = Topic::account(tenant, account);
            for m in msgs {
                let seq = match &m {
                    Incoming::KeyEvent { seq, .. } => *seq,
                    _ => teisync_foundation::Seq::ZERO,
                };
                let ev = match codec.encode(m, epoch.0) {
                    Ok(frame) => BusEvent::change(topic.clone(), seq, Bytes::from(encode_frame(&frame))),
                    Err(_) => BusEvent::poke(topic.clone(), seq),
                };
                // A lost publish is found by the next key event's `prev`, or the next handshake.
                let _ = self.bus.publish(ev).await;
            }
        }
    }

    /// Tells every connection in the space about new changes: the changes themselves when small. Use it after
    /// [`Server::write_as_server`] too.
    pub async fn publish(&self, tenant: teisync_foundation::TenantId, p: Pushed) {
        let Some(first) = p.accepted.first().map(|(s, _)| *s) else { return };
        let Ok(epoch) = self.server.store().backend_epoch().await else { return };
        let topic = Topic::space(tenant, p.space);
        let msg =
            Incoming::Changes { space: p.space, after: teisync_foundation::Seq(first.0 - 1), changes: p.accepted };
        let ev = match ServerCodec::new().encode(msg, epoch.0) {
            Ok(frame) => BusEvent::change(topic, p.head, Bytes::from(encode_frame(&frame))),
            Err(_) => BusEvent::poke(topic, p.head),
        };
        // A lost publish only delays other devices until their next pull or ping.
        let _ = self.bus.publish(ev).await;
    }
}

/// The space of an encoded `KeyEvent` frame.
fn key_event_space(frame: &[u8]) -> Option<SpaceId> {
    match decode_frame(frame).ok()?.body? {
        teisync_proto::pb::frame::Body::KeyEvent(k) => SpaceId::from_slice(&k.space_id),
        _ => None,
    }
}
