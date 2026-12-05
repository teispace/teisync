//! Timeouts and graceful shutdown.
//!
//! **Timeouts** ([`Timeouts`]):
//! - `hello`: a sync connection must say `Hello` this soon;
//! - `idle`: a sync connection that sends nothing this long is closed (devices ping every 30 s);
//! - `request`: an HTTP API request must finish this soon ([`request_timeout`]), body included;
//! - `connection_idle`: a TCP connection with no bytes either way this long is closed ([`IdleListener`]), which
//!   ends idle keep-alives and clients that never finish their headers.
//!
//! **Shutdown** ([`Drain`]): on a signal the server stops reporting ready, optionally waits for load balancers to
//! notice, stops accepting, tells every sync connection to reconnect elsewhere (an `Error { kind: retry,
//! retry_after_ms }` frame, then WebSocket close code 1012, "service restart") and waits up to a deadline for
//! connections and in-flight requests to finish.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::Listener;
use teisync_foundation::ErrorKind;
use teisync_telemetry::metrics;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};

use crate::rest::fail_kind;

/// How long things may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// From the WebSocket upgrade to `Hello`.
    pub hello: Duration,
    /// A sync connection with no frame from the device this long is closed.
    pub idle: Duration,
    /// An HTTP API request, body included.
    pub request: Duration,
    /// A TCP connection with no bytes either way this long is closed.
    pub connection_idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(10),
            idle: Duration::from_secs(90),
            request: Duration::from_secs(30),
            connection_idle: Duration::from_secs(120),
        }
    }
}

/// The shutdown state the gateway's connections and probes share.
#[derive(Debug)]
pub struct Drain {
    ready: AtomicBool,
    draining: watch::Sender<bool>,
}

impl Default for Drain {
    fn default() -> Self {
        Self { ready: AtomicBool::new(true), draining: watch::Sender::new(false) }
    }
}

impl Drain {
    /// Stops reporting ready (`/readyz` answers 503), so load balancers send no more; everything else goes on.
    pub fn not_ready(&self) {
        self.ready.store(false, Ordering::Relaxed);
    }

    /// Whether `/readyz` reports ready.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Tells every open sync connection to reconnect elsewhere and close.
    pub fn start(&self) {
        self.not_ready();
        self.draining.send_replace(true);
    }

    /// Whether [`Drain::start`] was called.
    pub fn is_draining(&self) -> bool {
        *self.draining.borrow()
    }

    /// The sync connections still open.
    pub fn open(&self) -> usize {
        self.draining.receiver_count()
    }

    /// Waits until every sync connection has closed, at most `deadline`; `false` when some are still open.
    pub async fn closed(&self, deadline: Duration) -> bool {
        tokio::time::timeout(deadline, self.draining.closed()).await.is_ok()
    }

    /// One connection's view: it closes when this turns true. Held for the connection's life, so [`Drain::open`]
    /// counts it.
    pub(crate) fn watch(&self) -> watch::Receiver<bool> {
        self.draining.subscribe()
    }
}

/// A middleware bounding each HTTP request's time; add it with
/// `axum::middleware::from_fn_with_state(timeout, request_timeout)`. A request that runs out gets `503` with kind
/// `retry`.
pub async fn request_timeout(State(limit): State<Duration>, req: Request, next: Next) -> Response {
    tokio::time::timeout(limit, next.run(req)).await.unwrap_or_else(|_| {
        metrics().error(ErrorKind::Retry);
        fail_kind(StatusCode::SERVICE_UNAVAILABLE, ErrorKind::Retry, "the request took too long")
    })
}

/// A listener whose connections close after `idle` with no bytes read or written.
#[derive(Debug)]
pub struct IdleListener<L> {
    inner: L,
    idle: Duration,
}

impl<L> IdleListener<L> {
    /// Wraps `inner`.
    pub const fn new(inner: L, idle: Duration) -> Self {
        Self { inner, idle }
    }
}

impl<L: Listener> Listener for IdleListener<L> {
    type Io = IdleIo<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = self.inner.accept().await;
        (IdleIo::new(io, self.idle), addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A stream that fails with `TimedOut` once it has moved no bytes for its idle time.
#[derive(Debug)]
pub struct IdleIo<T> {
    inner: T,
    idle: Duration,
    deadline: Pin<Box<Sleep>>,
}

impl<T> IdleIo<T> {
    fn new(inner: T, idle: Duration) -> Self {
        Self { inner, idle, deadline: Box::pin(tokio::time::sleep(idle)) }
    }

    fn progressed(&mut self) {
        self.deadline.as_mut().reset(Instant::now() + self.idle);
    }

    /// `Ready(Err)` once the idle time has passed; registers the waker otherwise.
    fn expired(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        self.deadline.as_mut().poll(cx).map(|()| io::Error::new(io::ErrorKind::TimedOut, "connection idle"))
    }

    fn after<R>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        match r {
            Poll::Ready(r) => {
                self.progressed();
                Poll::Ready(r)
            }
            Poll::Pending => self.expired(cx).map(Err),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.after(cx, r)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.after(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.after(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        self.after(cx, r)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_streams_time_out_and_busy_ones_do_not() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut a = IdleIo::new(a, Duration::from_secs(10));
        let mut buf = [0u8; 4];
        // Bytes every 6 s keep it open.
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(6)).await;
            b.write_all(b"ping").await.unwrap();
            a.read_exact(&mut buf).await.unwrap();
        }
        // Then 10 s of nothing.
        let e = a.read(&mut buf).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn draining_reaches_every_connection() {
        let d = Drain::default();
        let (mut one, two) = (d.watch(), d.watch());
        assert_eq!((d.open(), d.is_ready(), d.is_draining()), (2, true, false));
        d.start();
        assert!(!d.is_ready() && d.is_draining());
        one.changed().await.unwrap();
        assert!(*one.borrow());
        drop((one, two));
        assert!(d.closed(Duration::from_secs(1)).await);
        assert_eq!(d.open(), 0);
    }
}
