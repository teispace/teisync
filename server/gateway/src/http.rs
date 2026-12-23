//! The HTTP side: the WebSocket route and the probes.

use std::sync::Arc;
use std::time::Duration;

use std::net::IpAddr;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Extension, Router};
use futures_util::{SinkExt as _, StreamExt as _};
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_storage::SyncStore;
use tokio::sync::mpsc;

use crate::ip_gate::ClientIp;
use crate::{Gateway, outbound};

/// The routes: `GET /v1/sync` (WebSocket, subprotocol `teisync.v1`), `GET /healthz` and `GET /readyz`.
pub fn router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> Router {
    Router::new().route("/v1/sync", get(upgrade::<S, A, B>)).with_state(gw.clone()).merge(crate::ops::probes(gw))
}

async fn upgrade<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    ip: Option<Extension<ClientIp>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    // Its connects were judged per address by `ip_gate`; its frames are, too.
    let ip = ip.map(|Extension(ClientIp(ip))| ip);
    // Larger frames close the connection (`Limits::max_frame_bytes`).
    let max = gw.server.limiter().limits().max_frame_bytes;
    ws.protocols(["teisync.v1"])
        .max_message_size(max)
        .max_frame_size(max)
        // Most connections sit idle between pings; a large frame grows the buffer only while it arrives. The
        // default (128 KiB, allocated up front) cost each idle connection more than everything else together.
        .read_buffer_size(READ_BUFFER)
        .on_upgrade(move |socket| pump(gw, ip, socket))
}

/// The WebSocket read buffer each connection starts with.
const READ_BUFFER: usize = 8 * 1024;

/// Moves frames between the socket and the connection task: reading and writing run side by side, so a device
/// that is slow to read never stops the server from reading it, and the other way round. A write that takes longer
/// than [`Bounds::slow_send`](crate::Bounds::slow_send) ends the connection as too slow.
async fn pump<S: SyncStore, A: Authenticator, B: Bus>(
    gw: Arc<Gateway<S, A, B>>,
    ip: Option<IpAddr>,
    socket: WebSocket,
) {
    let bounds = gw.bounds;
    let (in_tx, in_rx) = mpsc::channel(bounds.receive_frames.max(1));
    let (out_tx, mut out_rx) = outbound(&bounds);
    let conn = tokio::spawn({
        let gw = gw.clone();
        async move { gw.serve_from(ip, in_rx, out_tx).await }
    });
    let (mut sink, mut stream) = socket.split();
    let read = async {
        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                // Waits while the connection is busy: the device then waits on TCP, not on our memory.
                Message::Binary(b) => {
                    if in_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    };
    let write = async {
        // Ends when the connection is done and its last frames are out, or at once when it was too slow.
        while let Some(bytes) = out_rx.recv().await {
            match tokio::time::timeout(bounds.slow_send, sink.send(Message::Binary(bytes.into()))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    out_rx.set_slow();
                    break;
                }
            }
        }
    };
    tokio::select! {
        () = read => {}
        () = write => {}
    }
    drop(in_tx);
    conn.abort();
    let close = if gw.drain.is_draining() {
        // 1012 "service restart" tells the device this node is going away, not that the device did wrong.
        Some(CloseFrame { code: close_code::RESTART, reason: "restarting".into() })
    } else if out_rx.is_slow() {
        // 1013 "try again later": the device should reconnect and catch up by pulling.
        Some(CloseFrame { code: close_code::AGAIN, reason: "too slow to read".into() })
    } else {
        None
    };
    // A device that doesn't read won't take the close frame either.
    let _ = tokio::time::timeout(Duration::from_secs(1), sink.send(Message::Close(close))).await;
}
