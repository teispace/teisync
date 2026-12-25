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
    use std::io;
    use std::sync::Arc;

    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpStream;
    use tokio_rustls::client::TlsStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{HeaderValue, Uri};
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
    use tokio_util::either::Either;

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

    /// The connection under the WebSocket: TCP for `ws://`, TLS on it for `wss://`.
    type Stream = Either<TcpStream, TlsStream<TcpStream>>;

    /// Connects to `uri`'s host and port (443 for `wss://`, 80 for `ws://`), with TLS from `tls` for `wss://`.
    ///
    /// The SDK connects itself rather than through the WebSocket library's `connect_async`: that one can fall back
    /// to rustls's process-wide default provider, which links a second aws-lc-rs provider, private key loading and
    /// all, into the mobile libraries (#207).
    async fn open(uri: &Uri, tls: impl FnOnce() -> Result<rustls::ClientConfig, rustls::Error>) -> io::Result<Stream> {
        let invalid = |why: &'static str| io::Error::new(io::ErrorKind::InvalidInput, why);
        let secure = match uri.scheme_str() {
            Some("wss") => true,
            Some("ws") => false,
            _ => return Err(invalid("a sync URL is ws:// or wss://")),
        };
        let host = uri.host().ok_or_else(|| invalid("a sync URL needs a host"))?;
        // An IPv6 address without its brackets, as TCP and rustls take it.
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let tcp = TcpStream::connect((host, port)).await?;
        // TCP_NODELAY: each frame leaves when it is sent. With Nagle's algorithm a small frame that follows one not
        // yet acknowledged waits for the server's delayed ACK (40 ms on Linux).
        tcp.set_nodelay(true)?;
        if !secure {
            return Ok(Either::Left(tcp));
        }
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| invalid("a bad host"))?;
        let config = Arc::new(tls().map_err(io::Error::other)?);
        Ok(Either::Right(tokio_rustls::TlsConnector::from(config).connect(name, tcp).await?))
    }

    impl Transport for WsTransport {
        fn connect(&self) -> BoxFuture<'_, io::Result<Link>> {
            Box::pin(async move {
                let mut req = self.url.as_str().into_client_request().map_err(io::Error::other)?;
                let ua = concat!("teisync/", env!("CARGO_PKG_VERSION"));
                req.headers_mut().insert("user-agent", HeaderValue::from_static(ua));
                req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
                // Frames past the protocol's limit are refused while they arrive, never buffered whole.
                let limit = teisync_proto::MAX_FRAME_BYTES;
                let config = WebSocketConfig::default().max_message_size(Some(limit)).max_frame_size(Some(limit));
                // TLS as for HTTP (crate::tls): aws-lc-rs, post-quantum key exchange first, the web PKI roots.
                let stream = open(req.uri(), crate::tls::web_pki_client_config).await?;
                let (socket, _) = tokio_tungstenite::client_async_with_config(req, stream, Some(config))
                    .await
                    .map_err(io::Error::other)?;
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

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]

        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;

        use super::*;

        const CA: &[u8] = include_bytes!("../tests/tls/ca.pem");
        const LEAF: &[u8] = include_bytes!("../tests/tls/leaf.pem");
        const KEY: &[u8] = include_bytes!("../tests/tls/leaf.key.pem");

        /// A WebSocket server on `listener` that echoes one binary message, on TLS when `tls` is given.
        fn echo(listener: TcpListener, tls: Option<tokio_rustls::TlsAcceptor>) -> tokio::task::JoinHandle<()> {
            async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: S) {
                let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
                let msg = ws.next().await.unwrap().unwrap();
                ws.send(msg).await.unwrap();
            }
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                match tls {
                    Some(tls) => serve(tls.accept(tcp).await.unwrap()).await,
                    None => serve(tcp).await,
                }
            })
        }

        async fn round_trip(url: &str, stream: Stream) {
            let (mut ws, _) = tokio_tungstenite::client_async_with_config(url, stream, None).await.unwrap();
            ws.send(Message::Binary(vec![1, 2, 3].into())).await.unwrap();
            assert_eq!(ws.next().await.unwrap().unwrap(), Message::Binary(vec![1, 2, 3].into()));
        }

        /// `wss://` runs on the SDK's TLS config, here trusting the test CA: the handshake agrees on the hybrid
        /// post-quantum group, and frames go through.
        #[tokio::test]
        async fn wss_runs_on_the_sdks_tls() {
            let server =
                rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from_pem_slice(LEAF).unwrap()],
                        PrivateKeyDer::from_pem_slice(KEY).unwrap(),
                    )
                    .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("wss://127.0.0.1:{}/sync", listener.local_addr().unwrap().port());
            let task = echo(listener, Some(tokio_rustls::TlsAcceptor::from(Arc::new(server))));
            let roots = || {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(CertificateDer::from_pem_slice(CA).unwrap()).unwrap();
                crate::tls::client_config(roots)
            };
            let stream = open(&url.parse().unwrap(), roots).await.unwrap();
            let Either::Right(tls) = &stream else { panic!("wss:// without TLS") };
            assert_eq!(
                tls.get_ref().1.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
            round_trip(&url, stream).await;
            task.await.unwrap();
        }

        /// The web PKI roots don't trust the test CA: the handshake fails instead of falling back to anything else.
        #[tokio::test]
        async fn wss_trusts_only_the_web_pki_roots() {
            let server =
                rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from_pem_slice(LEAF).unwrap()],
                        PrivateKeyDer::from_pem_slice(KEY).unwrap(),
                    )
                    .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("wss://127.0.0.1:{}/sync", listener.local_addr().unwrap().port());
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                assert!(acceptor.accept(tcp).await.is_err());
            });
            let err = open(&url.parse().unwrap(), crate::tls::web_pki_client_config).await.err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
            task.await.unwrap();
        }

        /// `ws://` stays plain TCP, and an IPv6 address is connected to without its brackets.
        #[tokio::test]
        async fn ws_is_plain_and_takes_ipv6_addresses() {
            for host in ["127.0.0.1", "[::1]"] {
                let Ok(listener) = TcpListener::bind(format!("{host}:0")).await else { continue }; // no IPv6 here
                let url = format!("ws://{host}:{}/sync", listener.local_addr().unwrap().port());
                let task = echo(listener, None);
                let stream = open(&url.parse().unwrap(), || unreachable!("no TLS for ws://")).await.unwrap();
                assert!(matches!(stream, Either::Left(_)));
                round_trip(&url, stream).await;
                task.await.unwrap();
            }
        }

        #[tokio::test]
        async fn other_schemes_are_refused() {
            for url in ["http://127.0.0.1:1/sync", "wss:///sync"] {
                let Ok(uri) = url.parse::<Uri>() else { continue };
                let err = open(&uri, crate::tls::web_pki_client_config).await.err().unwrap();
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{url}");
            }
        }
    }
}
