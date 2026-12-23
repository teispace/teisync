//! How the engine reaches the server. A [`Transport`] opens a [`Link`]: two byte channels carrying whole frames.
//! Close a link by dropping it; the server side closing ends `rx`.
//!
//! Hosts with their own networking (an app's URLSession or OkHttp, a browser WebSocket) implement `Transport`
//! by pumping frames between the socket and the link's channels.

use std::future::Future;
use std::pin::Pin;

use tokio::sync::mpsc;

/// A future the transport returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One open connection.
#[derive(Debug)]
pub struct Link {
    /// Frames to the server.
    pub tx: mpsc::Sender<Vec<u8>>,
    /// Frames from the server; `None` when the connection closed.
    pub rx: mpsc::Receiver<Vec<u8>>,
}

impl Link {
    /// A link and the far end of it, for transports that pump frames themselves (and for tests).
    pub fn pair(capacity: usize) -> (Self, Self) {
        let (a_tx, a_rx) = mpsc::channel(capacity);
        let (b_tx, b_rx) = mpsc::channel(capacity);
        (Self { tx: a_tx, rx: b_rx }, Self { tx: b_tx, rx: a_rx })
    }
}

/// Opens connections to the sync server.
pub trait Transport: Send + Sync + 'static {
    /// Connects; an error means "offline, try later".
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>>;
}

#[cfg(feature = "ws")]
pub use ws::WsTransport;

#[cfg(feature = "ws")]
mod ws {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    use super::{BoxFuture, Link, Transport};

    /// Frames waiting in each direction between the socket and the engine.
    const LINK_FRAMES: usize = 64;

    /// A WebSocket to `wss://…/sync` (rustls with the web PKI roots). The token travels in `Hello`, never the URL.
    #[derive(Clone, Debug)]
    pub struct WsTransport {
        url: String,
    }

    impl WsTransport {
        /// A transport for `url`, such as `wss://sync.example.com/v1/sync`.
        pub fn new(url: impl Into<String>) -> Self {
            Self { url: url.into() }
        }
    }

    impl Transport for WsTransport {
        fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
            Box::pin(async move {
                // rustls needs a process-wide crypto provider for wss://; install ours (aws-lc-rs, post-quantum key
                // exchange first) unless the host app already installed one.
                crate::tls::install_default();
                let mut req = self.url.as_str().into_client_request().map_err(std::io::Error::other)?;
                let ua = concat!("teisync/", env!("CARGO_PKG_VERSION"));
                req.headers_mut().insert("user-agent", HeaderValue::from_static(ua));
                req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
                // Frames past the protocol's limit are refused while they arrive, never buffered whole.
                let limit = teisync_proto::MAX_FRAME_BYTES;
                let config = WebSocketConfig::default().max_message_size(Some(limit)).max_frame_size(Some(limit));
                // TCP_NODELAY: each frame leaves when it is sent. With Nagle's algorithm a small frame that follows
                // one not yet acknowledged waits for the server's delayed ACK (40 ms on Linux).
                let (socket, _) = tokio_tungstenite::connect_async_with_config(req, Some(config), true)
                    .await
                    .map_err(std::io::Error::other)?;
                let (mut sink, mut stream) = socket.split();
                let (link, mut far) = Link::pair(LINK_FRAMES);
                // Reading and writing run side by side: a server slow to read never stops this device from reading
                // it, and a busy engine never stops it from writing. Either side ending ends both.
                tokio::spawn(async move {
                    let read = async {
                        while let Some(Ok(msg)) = stream.next().await {
                            match msg {
                                // Waits while the engine is busy: the server then waits on TCP.
                                Message::Binary(b) => {
                                    if far.tx.send(b.to_vec()).await.is_err() {
                                        break;
                                    }
                                }
                                Message::Close(_) => break,
                                Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
                            }
                        }
                    };
                    let write = async {
                        while let Some(bytes) = far.rx.recv().await {
                            if sink.send(Message::Binary(bytes.into())).await.is_err() {
                                return;
                            }
                        }
                        let _ = sink.close().await;
                    };
                    tokio::select! {
                        () = read => {}
                        () = write => {}
                    }
                });
                Ok(link)
            })
        }
    }
}
