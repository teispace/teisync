//! The client gateway: one task per connection, independent of the socket underneath.
//!
//! [`Gateway::serve`] runs a connection over two frame channels; [`router`] puts it behind an axum WebSocket
//! route (`GET /v1/sync`, subprotocol `teisync.v1`). Nodes keep no state between connections, so any node can
//! serve any device; the bus carries new changes between nodes.
//!
//! A connection:
//! 1. waits up to [`HELLO_TIMEOUT`] for `Hello`, authenticates its token and answers with `Welcome` and catch-up;
//! 2. subscribes to each of the account's spaces on the bus;
//! 3. answers pushes, pulls and pings; after a push, publishes the new changes (inline when small, else a poke);
//! 4. forwards bus events to the device, and a poke after lost events;
//! 5. closes with `Unauthorized` when the token expires.

mod devices;
mod files;
mod http;
mod rest;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
pub use devices::devices_router;
pub use files::{Files, MAX_CHUNK_BYTES, MAX_DIRECT_BYTES, MAX_OBJECTS, ObjectIn, URL_TTL, files_router};
pub use http::{MAX_FRAME_BYTES, router};
use teisync_auth::Authenticator;
use teisync_bus::{Bus, BusEvent, Delivery, Topic};
use teisync_client::Incoming;
use teisync_foundation::{Clock, ErrorKind, SpaceId};
use teisync_server_core::{Pushed, Server, Session};
use teisync_storage::SyncStore;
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

impl Drop for Forwarders {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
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
        self.send(vec![Incoming::Error { kind, message: message.into() }]).await;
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

        // 2. Subscribe before sending catch-up, so nothing committed in between is missed.
        let (bus_tx, mut bus_rx) = mpsc::channel::<(SpaceId, Delivery)>(SEND_QUEUE);
        let mut forwarders = Forwarders(Vec::new());
        for space in &session.spaces {
            let Ok(mut sub) = self.bus.subscribe(&Topic::space(session.tenant, *space)).await else {
                return conn.error(ErrorKind::Retry, "the server is busy").await;
            };
            let (tx, space) = (bus_tx.clone(), *space);
            forwarders.0.push(tokio::spawn(async move {
                while let Some(d) = sub.next().await {
                    if tx.send((space, d)).await.is_err() {
                        break;
                    }
                }
            }));
        }
        if !conn.send(welcome).await {
            return;
        }

        // 3–5.
        let expires = tokio::time::Instant::now()
            + Duration::from_millis(principal.expires_at_ms.saturating_sub(self.clock.now_ms()));
        loop {
            tokio::select! {
                frame = rx.recv() => {
                    let Some(bytes) = frame else { return };
                    if !self.on_frame(&mut conn, &session, &bytes).await {
                        return;
                    }
                }
                Some((space, d)) = bus_rx.recv() => {
                    let ok = match d {
                        Delivery::Event(BusEvent { payload: Some(p), .. }) => conn.tx.send(p.to_vec()).await.is_ok(),
                        Delivery::Event(ev) => conn.send(vec![Incoming::Poke { space, seq: ev.seq }]).await,
                        Delivery::Lagged { .. } => match self.server.store().space_head(session.tenant, space).await {
                            Ok(h) => conn.send(vec![Incoming::Poke { space, seq: h.seq }]).await,
                            Err(_) => true,
                        },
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

    /// Answers one frame; `false` ends the connection.
    async fn on_frame(&self, conn: &mut Conn, session: &Session, bytes: &[u8]) -> bool {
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
        match self.server.handle(session, msg).await {
            Ok((replies, pushed)) => {
                let ok = conn.send(replies).await;
                if let Some(p) = pushed {
                    self.publish(session.tenant, p).await;
                }
                ok
            }
            Err(e) => {
                conn.error(e.kind(), e.to_string()).await;
                true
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
