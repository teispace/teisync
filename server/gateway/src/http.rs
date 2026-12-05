//! The HTTP side: the WebSocket route and the probes.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::response::IntoResponse;
use axum::routing::get;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_storage::SyncStore;
use tokio::sync::mpsc;

use crate::{Gateway, SEND_QUEUE};

/// The routes: `GET /v1/sync` (WebSocket, subprotocol `teisync.v1`), `GET /healthz` and `GET /readyz`.
pub fn router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> Router {
    Router::new().route("/v1/sync", get(upgrade::<S, A, B>)).with_state(gw.clone()).merge(crate::ops::probes(gw))
}

async fn upgrade<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    // Larger frames close the connection (`Limits::max_frame_bytes`).
    let max = gw.server.limiter().limits().max_frame_bytes;
    ws.protocols(["teisync.v1"]).max_message_size(max).max_frame_size(max).on_upgrade(move |socket| pump(gw, socket))
}

/// Moves frames between the socket and the connection task.
async fn pump<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>, mut socket: WebSocket) {
    let (in_tx, in_rx) = mpsc::channel(SEND_QUEUE);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(SEND_QUEUE);
    let conn = tokio::spawn({
        let gw = gw.clone();
        async move { gw.serve(in_rx, out_tx).await }
    });
    loop {
        tokio::select! {
            out = out_rx.recv() => {
                let Some(bytes) = out else { break };
                if socket.send(Message::Binary(bytes.into())).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    if in_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
        }
    }
    drop(in_tx);
    conn.abort();
    // 1012 "service restart" tells the device this node is going away, not that the device did wrong.
    let close = gw.drain.is_draining().then(|| CloseFrame { code: close_code::RESTART, reason: "restarting".into() });
    let _ = socket.send(Message::Close(close)).await;
}
