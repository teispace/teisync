//! The answer of a read has a time to go out in, and gives its memory back as it goes: a client that takes it a little at
//! a time is cut off, one that takes it in time isn't, and an export has all the time it needs.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::response::IntoResponse as _;
use axum::routing::get;
use axum::serve::Listener;
use teisync_foundation::{AccountId, TenantId};
use teisync_gateway::{IdleListener, Peer, answer, held, send_deadline};
use teisync_server_core::{PAGE_ROOM, ReadBudget, ReadBy, ReadLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Connections in memory, so time can be the test's.
struct Pipes(mpsc::Receiver<DuplexStream>);

impl Listener for Pipes {
    type Io = DuplexStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (DuplexStream, SocketAddr) {
        match self.0.recv().await {
            Some(io) => (io, SocketAddr::from(([192, 0, 2, 1], 1))),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(SocketAddr::from(([192, 0, 2, 2], 1)))
    }
}

struct Served {
    connect: mpsc::Sender<DuplexStream>,
    budget: ReadBudget,
}

/// `/read/{bytes}` answers as a read does, `/export/{bytes}` as an export.
fn serve() -> Served {
    let (connect, pipes) = mpsc::channel(8);
    let budget = ReadBudget::new(ReadLimits::default(), 0);
    let by = ReadBy::Account(TenantId::new_random(), AccountId::new_random());
    let route = |export: bool| {
        let budget = budget.clone();
        get(async move |axum::extract::Path(bytes): axum::extract::Path<usize>| {
            let room = budget.reserve(by, PAGE_ROOM).await.unwrap();
            let body = vec![b'x'; bytes];
            if export { Body::from(held(body, room)).into_response() } else { answer("text/plain", body, room) }
        })
    };
    let app = Router::new()
        .route("/read/{bytes}", route(false))
        .route("/export/{bytes}", route(true))
        .layer(axum::middleware::from_fn(send_deadline));
    let listener = IdleListener::new(Pipes(pipes), Duration::from_secs(120));
    tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<Peer>()).await });
    Served { connect, budget }
}

impl Served {
    /// Asks for `path` and takes `step` bytes every second: how many came in all, and in how long.
    async fn take(&self, path: &str, step: usize) -> (usize, Duration) {
        let (mut io, server) = tokio::io::duplex(64 << 10);
        self.connect.send(server).await.unwrap();
        io.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let (start, mut got, mut buf) = (Instant::now(), 0, vec![0; step]);
        loop {
            let mut read = 0;
            while read < step {
                match io.read(&mut buf[read..]).await {
                    Ok(0) | Err(_) => return (got + read, start.elapsed()),
                    Ok(n) => read += n,
                }
            }
            got += read;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

const MIB: usize = 1 << 20;

#[tokio::test(start_paused = true)]
async fn an_answer_not_taken_in_time_ends_its_connection() {
    let s = serve();
    // 8 MiB at 100 KiB a second would take 82 s.
    let (got, took) = s.take(&format!("/read/{}", 8 * MIB), 100 << 10).await;
    assert!(got < 8 * MIB && (60..68).contains(&took.as_secs()), "{got} bytes in {took:?}");
    assert_eq!(s.budget.held(), 0);
    // At 200 KiB it comes whole; a byte past 8 MiB has twice the time.
    let (got, _) = s.take(&format!("/read/{}", 8 * MIB), 200 << 10).await;
    assert!(got > 8 * MIB, "{got}");
    let (got, took) = s.take(&format!("/read/{}", 8 * MIB + 1), 100 << 10).await;
    assert!(got > 8 * MIB && took.as_secs() > 64, "{got} bytes in {took:?}");
    // A small answer has 60 s too, and an export no such time.
    let (got, took) = s.take(&format!("/read/{MIB}"), 10 << 10).await;
    assert!(got < MIB && (60..68).contains(&took.as_secs()), "{got} bytes in {took:?}");
    let (got, took) = s.take(&format!("/export/{MIB}"), 10 << 10).await;
    assert!(got > MIB && took.as_secs() > 90, "{got} bytes in {took:?}");
    assert_eq!(s.budget.held(), 0);
}

/// The time is an answer's, not its connection's: the next one on it has its own.
#[tokio::test(start_paused = true)]
async fn each_answer_on_a_connection_has_its_own_time() {
    let s = serve();
    let (mut io, server) = tokio::io::duplex(64 << 10);
    s.connect.send(server).await.unwrap();
    for _ in 0..4 {
        io.write_all(format!("GET /read/{MIB} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(io.read_u8().await.unwrap());
        }
        assert!(String::from_utf8(head).unwrap().to_ascii_lowercase().contains(&format!("content-length: {MIB}")));
        let mut body = vec![0; MIB / 8];
        for _ in 0..8 {
            io.read_exact(&mut body).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    assert_eq!(s.budget.held(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_answer_gives_its_memory_back_as_it_goes() {
    let s = serve();
    let (mut io, server) = tokio::io::duplex(64 << 10);
    s.connect.send(server).await.unwrap();
    io.write_all(format!("GET /read/{} HTTP/1.1\r\nhost: x\r\n\r\n", 8 * MIB).as_bytes()).await.unwrap();
    let mut body = vec![0; MIB];
    for taken in 1..=7 {
        io.read_exact(&mut body).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (held, left) = (s.budget.held() as usize, (8 - taken) * MIB);
        // What is written but for the slice under way, and a few the connection has taken already.
        assert!(held <= left + (256 << 10) && held + MIB >= left, "{held} held with {left} to go");
    }
}
