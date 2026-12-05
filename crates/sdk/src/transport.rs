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

    use super::{BoxFuture, Link, Transport};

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
                // rustls needs a process-wide crypto provider for wss://; install ring's unless the host app
                // already installed one. ring cross-builds cleanly for iOS and Android (aws-lc-rs does not link in
                // the iOS dylib yet); post-quantum key exchange comes with aws-lc-rs later.
                #[allow(deprecated)]
                let _ = rustls::crypto::ring::default_provider().install_default();
                let mut req = self.url.as_str().into_client_request().map_err(std::io::Error::other)?;
                let ua = concat!("teisync/", env!("CARGO_PKG_VERSION"));
                req.headers_mut().insert("user-agent", HeaderValue::from_static(ua));
                req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
                let (socket, _) = tokio_tungstenite::connect_async(req).await.map_err(std::io::Error::other)?;
                let (mut sink, mut stream) = socket.split();
                let (link, mut far) = Link::pair(64);
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            out = far.rx.recv() => {
                                let Some(bytes) = out else {
                                    let _ = sink.close().await;
                                    break;
                                };
                                if sink.send(Message::Binary(bytes.into())).await.is_err() {
                                    break;
                                }
                            }
                            msg = stream.next() => match msg {
                                Some(Ok(Message::Binary(b))) => if far.tx.send(b.to_vec()).await.is_err() { break },
                                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_))) => {}
                                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                            },
                        }
                    }
                });
                Ok(link)
            })
        }
    }
}
