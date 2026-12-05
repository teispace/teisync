//! The background task: one connection, the engine's timers and actions.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teisync_client::{Action, Event, SyncEngine, SyncStatus};
use teisync_foundation::Clock;
use teisync_store::Store;
use teisync_wire::{ClientCodec, decode_frame, encode_frame};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;

use crate::Cmd;
use crate::ephemeral::{Ephemeral, Presence, decode};
use crate::mailbox::{Mailbox, Waiting};
use crate::transport::{Link, Transport};

/// How long a connect may take before it counts as offline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a frame may wait for the connection to take it before the connection counts as gone.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Driver {
    store: Arc<Mutex<Store>>,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    engine: SyncEngine,
    codec: ClientCodec,
    link: Option<Link>,
    connect_at: Option<Instant>,
    status: watch::Sender<SyncStatus>,
    ephemeral: broadcast::Sender<Ephemeral>,
    presence: Presence,
}

async fn recv(link: &mut Option<Link>) -> Option<Vec<u8>> {
    match link {
        Some(l) => l.rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn wait_until(at: Option<Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

impl Driver {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        store: Arc<Mutex<Store>>,
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
        engine: SyncEngine,
        token: &str,
        build: &str,
        status: watch::Sender<SyncStatus>,
        (ephemeral, presence): (broadcast::Sender<Ephemeral>, Presence),
    ) -> Self {
        Self {
            store,
            transport,
            clock,
            engine,
            codec: ClientCodec::new(token, build),
            link: None,
            connect_at: None,
            status,
            ephemeral,
            presence,
        }
    }

    pub(crate) async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Cmd>, mailbox: Arc<Mailbox>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let ev = tokio::select! {
                c = cmds.recv() => match c {
                    None => break,
                    Some(Cmd::Start) => Event::Start,
                    Some(Cmd::Stop) => Event::Stop,
                    Some(Cmd::Subscribed(id)) => Event::Subscribed(id),
                    Some(Cmd::Unsubscribed(id)) => Event::Unsubscribed(id),
                    Some(Cmd::KeysChanged) => Event::KeysChanged,
                    Some(Cmd::Token(t)) => { self.codec.auth_token = t; continue }
                },
                frame = recv(&mut self.link) => match frame.map(|b| decode_frame(&b).and_then(|f| self.codec.decode(f))) {
                    Some(Ok(Some(msg))) => Event::Received(msg),
                    Some(Ok(None)) => continue,
                    Some(Err(_)) | None => { self.drop_link(); Event::Disconnected }
                },
                () = mailbox.ready() => {
                    let (wrote, ephemeral) = mailbox.take();
                    for space in wrote {
                        self.step(Event::LocalWrite(space)).await;
                    }
                    for Waiting { space, channel, payload, ttl_ms } in ephemeral {
                        self.step(Event::Ephemeral { space, channel, payload, ttl_ms }).await;
                    }
                    continue;
                }
                // The engine decides when to connect (it knows the server's wait); its deadline is a tick.
                () = wait_until(self.connect_at) => { self.connect_at = None; Event::Tick }
                _ = tick.tick() => Event::Tick,
            };
            self.step(ev).await;
        }
    }

    fn drop_link(&mut self) {
        self.link = None;
        self.codec.reset();
    }

    async fn connect(&mut self) -> Event {
        self.drop_link();
        match tokio::time::timeout(CONNECT_TIMEOUT, self.transport.connect()).await {
            Ok(Ok(link)) => {
                self.link = Some(link);
                Event::Connected
            }
            Ok(Err(_)) | Err(_) => Event::Disconnected,
        }
    }

    /// Feeds one event to the engine and carries out what it asks, until nothing follows.
    async fn step(&mut self, first: Event) {
        let mut events = VecDeque::from([first]);
        while let Some(ev) = events.pop_front() {
            let now = self.clock.now_ms();
            let actions = {
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                match self.engine.handle(&mut store, now, ev) {
                    Ok(a) => a,
                    // A local database error: drop the connection; the backoff retries.
                    Err(_) => vec![Action::Close, Action::ConnectAfter(5_000)],
                }
            };
            for a in actions {
                match a {
                    Action::Connect => events.push_back(self.connect().await),
                    Action::ConnectAfter(ms) => self.connect_at = Some(Instant::now() + Duration::from_millis(ms)),
                    Action::Close => {
                        self.drop_link();
                        self.connect_at = None;
                    }
                    Action::Send(msg) => {
                        // A connection that takes no frame for this long is as good as gone: drop it, and the
                        // engine reconnects, rather than waiting on it while the app's requests pile up.
                        let sent = match (self.codec.encode(msg), &self.link) {
                            (Ok(frame), Some(link)) => {
                                matches!(
                                    tokio::time::timeout(SEND_TIMEOUT, link.tx.send(encode_frame(&frame))).await,
                                    Ok(Ok(()))
                                )
                            }
                            _ => false,
                        };
                        if !sent && self.link.is_some() {
                            self.drop_link();
                            events.push_back(Event::Disconnected);
                        }
                    }
                    Action::Status(s) => {
                        if s != SyncStatus::Live {
                            self.presence.clear();
                        }
                        self.status.send_replace(s);
                    }
                    Action::Ephemeral { space, channel, device, account, payload, expires_at_ms } => {
                        let e = Ephemeral { space, channel, device, account, value: decode(&payload), expires_at_ms };
                        self.presence.note(&e, now);
                        let _ = self.ephemeral.send(e);
                    }
                    _ => {}
                }
            }
        }
    }
}
