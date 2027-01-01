//! The background task: one connection, the engine's timers and actions.
//!
//! **Power.** The task never polls. It sleeps until the app writes or sends something, a frame arrives, the
//! connection drops, a command comes (start, stop, token, subscriptions, keys), or the engine's next deadline
//! (a reconnect after the capped backoff, a ping, a refused change due again); while sync is on, [`SAFETY_NET`]
//! bounds the sleep. Stopped, it never wakes on its own. It ends when the client is dropped (the last command
//! sender goes).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teisync_client::{Action, Event, SyncEngine, SyncStatus};
use teisync_foundation::{Clock, ErrorKind};
use teisync_store::{Store, StoreError};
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
/// The longest the task sleeps while sync is on, whatever the engine's deadlines say: a safety net against a wall
/// clock that jumped, not a poll.
const SAFETY_NET: Duration = Duration::from_secs(5 * 60);

pub(crate) struct Driver {
    store: Arc<Mutex<Store>>,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    engine: SyncEngine,
    codec: ClientCodec,
    link: Option<Link>,
    status: watch::Sender<SyncStatus>,
    ephemeral: broadcast::Sender<Ephemeral>,
    presence: Presence,
    /// The clock's time at the engine's last event: a clock below it went back since, and the engine hasn't moved
    /// its deadlines yet.
    seen_ms: u64,
    /// How many times the task woke (for the tests that prove an idle client sleeps).
    wakes: Arc<AtomicU64>,
    /// Stops the client's other background work (keys, files) for good, when the server says the device was removed.
    on_revoked: Option<Box<dyn Fn() + Send>>,
    /// Why sync last stopped working, for [`crate::Client::sync_info`]; cleared once live again.
    last_error: crate::sync_info::LastError,
    /// The engine's error and handshake counts when `last_error` was last brought up to date: a new server error
    /// (also the same one again) replaces it, a new handshake clears it, and a newer local failure stays otherwise.
    seen: (u64, u64),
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
            status,
            ephemeral,
            presence,
            seen_ms: 0,
            wakes: Arc::default(),
            on_revoked: None,
            last_error: Arc::default(),
            seen: (0, 0),
        }
    }

    /// Where the driver keeps why sync last stopped working ([`crate::Client::sync_info`] reads it).
    pub(crate) fn last_error(&self) -> crate::sync_info::LastError {
        self.last_error.clone()
    }

    fn note_error(&self, error: Option<crate::SyncError>) {
        *self.last_error.lock().unwrap_or_else(PoisonError::into_inner) = error;
    }

    /// After each event the engine handled: a handshake that succeeded clears the last error, and an error the
    /// server sent since replaces it.
    fn track_error(&mut self) {
        let now = (self.engine.error_seq(), self.engine.handshakes());
        if now.1 != self.seen.1 {
            self.note_error(None);
        }
        if now.0 != self.seen.0
            && let Some((kind, message)) = self.engine.last_error()
        {
            let error = crate::SyncError { kind, message: message.to_owned() };
            self.note_error(Some(error));
        }
        self.seen = now;
    }

    /// A local database error: the connection is dropped, and the engine connects again after its pause. The error
    /// stays until a handshake succeeds (one that was counted while the event failed is an earlier one).
    fn store_failed(&mut self, e: &StoreError) -> Vec<Action> {
        self.track_error();
        self.note_error(Some(crate::SyncError::local(e.kind(), "the local database failed")));
        self.engine.store_failed()
    }

    /// Runs `halt` when the server says this device was removed, before the status turns [`SyncStatus::Revoked`]:
    /// it stops the client's other background work. Nothing is erased; the app decides ([`crate::Client::wipe`]).
    pub(crate) fn on_revoked(mut self, halt: impl Fn() + Send + 'static) -> Self {
        self.on_revoked = Some(Box::new(halt));
        self
    }

    /// When the engine next needs a tick, as a timer deadline: its own deadline, capped by [`SAFETY_NET`] while
    /// sync is on; `None` (sleep until an event) when stopped. A clock that went back since the engine's last event
    /// wakes it at once: the tick moves the engine's deadlines back, which a sleep measured from them would not.
    fn next_wake(&self) -> Option<Instant> {
        let (now, wall) = (Instant::now(), self.clock.now_ms());
        let due = self
            .engine
            .next_tick_ms()
            .map(|at| if wall < self.seen_ms { now } else { now + Duration::from_millis(at.saturating_sub(wall)) });
        let on = !matches!(self.engine.status(), SyncStatus::Stopped | SyncStatus::Revoked);
        let net = on.then(|| now + SAFETY_NET);
        match (due, net) {
            (Some(d), Some(n)) => Some(d.min(n)),
            (d, n) => d.or(n),
        }
    }

    /// The wake counter, shared before [`Driver::run`] takes the driver.
    #[cfg(test)]
    pub(crate) fn wakes(&self) -> Arc<AtomicU64> {
        self.wakes.clone()
    }

    pub(crate) async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Cmd>, mailbox: Arc<Mailbox>) {
        loop {
            let wake = self.next_wake();
            let ev = tokio::select! {
                c = cmds.recv() => match c {
                    None => break,
                    Some(Cmd::Start) => Some(Event::Start),
                    Some(Cmd::Stop) => Some(Event::Stop),
                    Some(Cmd::Subscribed(id)) => Some(Event::Subscribed(id)),
                    Some(Cmd::Unsubscribed(id)) => Some(Event::Unsubscribed(id)),
                    Some(Cmd::KeysChanged) => Some(Event::KeysChanged),
                    Some(Cmd::Watch(space, channel)) => Some(Event::Watch { space, channel }),
                    Some(Cmd::Unwatch(space, channel)) => Some(Event::Unwatch { space, channel }),
                    Some(Cmd::Wake(space)) => Some(Event::Wake(space)),
                    Some(Cmd::CatchUp(space)) => Some(Event::CatchUp(space)),
                    Some(Cmd::Reconnect) => {
                        self.drop_link();
                        Some(Event::Disconnected)
                    }
                    Some(Cmd::Token(t)) => { self.codec.auth_token = t; None }
                },
                frame = recv(&mut self.link) => {
                    if let Some(Ok(msg)) = frame.map(|b| decode_frame(&b).and_then(|f| self.codec.decode(f))) {
                        msg.map(Event::Received)
                    } else {
                        self.drop_link();
                        Some(Event::Disconnected)
                    }
                }
                // Carried out at once: a write goes up as soon as it commits.
                () = mailbox.ready() => {
                    let (wrote, ephemeral) = mailbox.take();
                    for space in wrote {
                        self.step(Event::LocalWrite(space)).await;
                    }
                    for Waiting { space, channel, payload, ttl_ms, seq, links } in ephemeral {
                        self.step(Event::Ephemeral { space, channel, payload, ttl_ms, seq, links }).await;
                    }
                    None
                }
                // The engine decides when it needs time to pass (a reconnect, a ping, a retry); its deadline is a tick.
                () = wait_until(wake) => Some(Event::Tick),
            };
            self.wakes.fetch_add(1, Ordering::Relaxed);
            if let Some(ev) = ev {
                self.step(ev).await;
            }
        }
    }

    fn drop_link(&mut self) {
        self.link = None;
        self.codec.reset();
    }

    async fn connect(&mut self) -> Event {
        self.drop_link();
        if let Ok(Ok(link)) = tokio::time::timeout(CONNECT_TIMEOUT, self.transport.connect()).await {
            self.link = Some(link);
            Event::Connected
        } else {
            self.note_error(Some(crate::SyncError::local(ErrorKind::Io, "couldn't reach the server")));
            Event::Disconnected
        }
    }

    /// Feeds one event to the engine and carries out what it asks, until nothing follows.
    async fn step(&mut self, first: Event) {
        let mut events = VecDeque::from([first]);
        while let Some(ev) = events.pop_front() {
            let now = self.clock.now_ms();
            self.seen_ms = now;
            let handled = {
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                self.engine.handle(&mut store, now, ev)
            };
            let actions = match handled {
                Ok(a) => {
                    self.track_error();
                    a
                }
                Err(e) => self.store_failed(&e),
            };
            for a in actions {
                match a {
                    Action::Connect => events.push_back(self.connect().await),
                    Action::Close => self.drop_link(),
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
                    Action::Ephemeral { space, channel, device, account, payload, expires_at_ms, seq } => {
                        let e = Ephemeral { space, channel, device, account, value: decode(&payload), expires_at_ms };
                        // A late one (an older seq than the last kept from that device) is dropped.
                        if self.presence.note(&e, seq, now) {
                            let _ = self.ephemeral.send(e);
                        }
                    }
                    Action::Watchers { space, channel, watchers } => self.presence.told(space, channel, watchers),
                    // Erased before the status says so (the engine's `Status(Revoked)` comes after this action).
                    // Before the status says so: nothing of the client syncs any more.
                    Action::Revoked => {
                        self.drop_link();
                        if let Some(halt) = &self.on_revoked {
                            halt();
                        }
                    }
                    // `ConnectAfter`: the engine's next deadline carries the reconnect (see `next_wake`).
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::sync::atomic::AtomicBool;

    use teisync_client::{Incoming, Keyring, Outgoing};
    use teisync_crypto::keys::{DeviceKeys, EpochKey, SignPublic};
    use teisync_foundation::{AccountId, DeviceId, Seq, SpaceGrant, SpaceId};
    use teisync_schema::Schema;
    use teisync_wire::{ClientFrame, ServerCodec};

    use super::*;
    use crate::transport::BoxFuture;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Wall time that moves with tokio's (paused) clock.
    struct Paused(Instant);

    impl Clock for Paused {
        fn now_ms(&self) -> u64 {
            1_800_000_000_000 + u64::try_from(self.0.elapsed().as_millis()).unwrap()
        }
    }

    /// Hands each connection's far end to the test; refuses to connect while `up` is false.
    struct Net {
        up: Arc<AtomicBool>,
        connects: Arc<AtomicU64>,
        links: mpsc::UnboundedSender<Link>,
    }

    impl Transport for Net {
        fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
            Box::pin(async move {
                self.connects.fetch_add(1, Ordering::Relaxed);
                if !self.up.load(Ordering::Relaxed) {
                    return Err(std::io::ErrorKind::NotConnected.into());
                }
                let (near, far) = Link::pair(64);
                self.links.send(far).unwrap();
                Ok(near)
            })
        }
    }

    /// The server's end of one connection.
    struct Far {
        link: Link,
        codec: ServerCodec,
    }

    impl Far {
        /// The next frame the client sent, if one is waiting.
        fn next(&mut self) -> Option<ClientFrame> {
            let bytes = self.link.rx.try_recv().ok()?;
            self.codec.decode(decode_frame(&bytes).unwrap()).unwrap()
        }

        async fn send(&mut self, msg: Incoming) {
            self.link.tx.send(encode_frame(&self.codec.encode(msg, [0; 16]).unwrap())).await.unwrap();
        }
    }

    /// Lets the task run what is ready (time is paused, so this moves the clock by a millisecond only).
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_client_does_no_periodic_work() {
        let schema = r#"
            version = 1
            [collections.note]
            id = 1
            fields = { body = { tag = 1, type = "text" } }
        "#;
        let clock: Arc<dyn Clock> = Arc::new(Paused(Instant::now()));
        let store = Store::open_in_memory(Arc::new(Schema::from_toml(schema).unwrap()), clock.clone()).unwrap();
        let store = Arc::new(Mutex::new(store));
        let (up, connects) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU64::new(0)));
        let (links_tx, mut links) = mpsc::unbounded_channel();
        let net = Net { up: up.clone(), connects: connects.clone(), links: links_tx };
        let (status_tx, status) = watch::channel(SyncStatus::Stopped);
        let (eph, _) = broadcast::channel(16);
        let d = Driver::new(
            store.clone(),
            Arc::new(net),
            clock,
            SyncEngine::new(1),
            "token",
            "test",
            status_tx,
            (eph, Presence::default()),
        );
        let wakes = d.wakes();
        let woke = || wakes.load(Ordering::Relaxed);
        let (cmds, rx) = mpsc::unbounded_channel();
        let mailbox = Arc::new(Mailbox::default());
        let task = tokio::spawn(d.run(rx, mailbox.clone()));
        let welcome = || Incoming::Welcome {
            server_ms: 0,
            account: AccountId::new_random(),
            spaces: vec![],
            feed: None,
            backend_epoch: [0; 16],
        };

        // Stopped: it never wakes.
        tokio::time::sleep(DAY).await;
        assert_eq!(woke(), 0, "a stopped client does no work");
        assert_eq!(connects.load(Ordering::Relaxed), 0);

        // Started and live: nothing until the next ping is due.
        cmds.send(Cmd::Start).unwrap();
        settle().await;
        let mut far = Far { link: links.try_recv().unwrap(), codec: ServerCodec::new() };
        assert!(matches!(far.next(), Some(ClientFrame::Hello { .. })));
        far.send(welcome()).await;
        settle().await;
        assert_eq!(*status.borrow(), SyncStatus::Live);
        let w = woke();
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert_eq!(woke(), w, "an idle live client sleeps between pings");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(woke(), w + 1, "one wake for the ping");
        assert!(matches!(far.next(), Some(ClientFrame::Msg(Outgoing::Ping))));
        far.send(Incoming::Pong { server_ms: 0 }).await;
        settle().await;

        // A write goes up at once, not at the next timer.
        let space = SpaceId::new_v7(1);
        store.lock().unwrap().write(space, |w| w.create("note", [("body", "hi".into())])).unwrap();
        mailbox.wrote(space);
        settle().await;
        assert!(matches!(far.next(), Some(ClientFrame::Msg(Outgoing::Push { .. }))), "the write flushed at once");

        // Stopped again: the connection closes and the task sleeps until told otherwise.
        cmds.send(Cmd::Stop).unwrap();
        settle().await;
        assert_eq!(*status.borrow(), SyncStatus::Stopped);
        let w = woke();
        tokio::time::sleep(DAY).await;
        assert_eq!(woke(), w, "a stopped client does no work, even with a connection gone");

        // Offline: reconnects back off (1 s doubling, capped at 60 s), with one wake per attempt.
        up.store(false, Ordering::Relaxed);
        let (c, w) = (connects.load(Ordering::Relaxed), woke());
        cmds.send(Cmd::Start).unwrap();
        tokio::time::sleep(Duration::from_secs(10 * 60)).await;
        let tries = connects.load(Ordering::Relaxed) - c;
        assert!((8..=16).contains(&tries), "{tries} connects in 10 minutes");
        assert_eq!(woke() - w, tries, "one wake per attempt, nothing between");

        // Back online: the next attempt connects, and a later drop retries after the first step again.
        up.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(76)).await;
        let mut far = Far { link: links.try_recv().unwrap(), codec: ServerCodec::new() };
        assert!(matches!(far.next(), Some(ClientFrame::Hello { .. })));
        far.send(welcome()).await;
        settle().await;
        assert_eq!(*status.borrow(), SyncStatus::Live);
        drop(far);
        settle().await;
        assert_eq!(*status.borrow(), SyncStatus::Offline);
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(links.try_recv().is_ok(), "the backoff starts again from 1 s after a good connection");

        // The client is gone: the task ends.
        drop(cmds);
        tokio::time::timeout(Duration::from_secs(1), task).await.unwrap().unwrap();
    }
    /// Wall time that moves with tokio's (paused) clock, less however far it was set back.
    struct SetBack(Instant, Arc<AtomicU64>);

    impl Clock for SetBack {
        fn now_ms(&self) -> u64 {
            Paused(self.0).now_ms() - self.1.load(Ordering::Relaxed)
        }
    }

    /// Regression: after the wall clock went back, a wake worked out before the engine saw the new time (here, on a
    /// token refresh) was measured from the engine's old deadlines and slept until the safety net.
    #[tokio::test(start_paused = true)]
    async fn a_clock_that_goes_back_still_pings_on_time() {
        let schema = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }";
        let back = Arc::new(AtomicU64::new(0));
        let clock: Arc<dyn Clock> = Arc::new(SetBack(Instant::now(), back.clone()));
        let store = Store::open_in_memory(Arc::new(Schema::from_toml(schema).unwrap()), clock.clone()).unwrap();
        let (links_tx, mut links) = mpsc::unbounded_channel();
        let net = Net { up: Arc::new(AtomicBool::new(true)), connects: Arc::default(), links: links_tx };
        let (status_tx, status) = watch::channel(SyncStatus::Stopped);
        let (eph, _) = broadcast::channel(16);
        let store = Arc::new(Mutex::new(store));
        let engine = SyncEngine::new(1);
        let d =
            Driver::new(store, Arc::new(net), clock, engine, "token", "test", status_tx, (eph, Presence::default()));
        let (cmds, rx) = mpsc::unbounded_channel();
        let _task = tokio::spawn(d.run(rx, Arc::new(Mailbox::default())));
        cmds.send(Cmd::Start).unwrap();
        settle().await;
        let mut far = Far { link: links.try_recv().unwrap(), codec: ServerCodec::new() };
        assert!(matches!(far.next(), Some(ClientFrame::Hello { .. })));
        far.send(Incoming::Welcome {
            server_ms: 0,
            account: AccountId::new_random(),
            spaces: vec![],
            feed: None,
            backend_epoch: [0; 16],
        })
        .await;
        settle().await;
        assert_eq!(*status.borrow(), SyncStatus::Live);

        back.store(60 * 60 * 1_000, Ordering::Relaxed);
        cmds.send(Cmd::Token("fresh".into())).unwrap();
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(matches!(far.next(), Some(ClientFrame::Msg(Outgoing::Ping))), "a ping 30 s on, not 5 min");
    }

    /// A keyring whose writes to the local database fail as told: a handshake's, or a key event's (`left` more times).
    #[derive(Debug, Default)]
    struct Failing {
        handshakes: AtomicU64,
        events: AtomicU64,
    }

    impl Failing {
        fn fail(left: &AtomicU64) -> Result<(), StoreError> {
            let one = left.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
            one.map_or(Ok(()), |_| Err(StoreError::Corrupt("test".into())))
        }
    }

    impl Keyring for Failing {
        fn is_private(&self, _: SpaceId) -> bool {
            false
        }
        fn current(&self, _: SpaceId) -> Option<EpochKey> {
            None
        }
        fn epoch(&self, _: SpaceId, _: u32) -> Option<EpochKey> {
            None
        }
        fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
            None
        }
        fn device_public(&self, _: SpaceId, _: DeviceId) -> Option<SignPublic> {
            None
        }
        fn may_write(&self, _: SpaceId, _: DeviceId, _: u32, _: &dyn Fn(u16) -> bool) -> bool {
            true
        }
        fn key_cursor(&self, _: SpaceId) -> Option<Seq> {
            Some(Seq::ZERO)
        }
        fn granted(&self, _: &mut Store, _: &[SpaceGrant]) -> Result<(), StoreError> {
            Self::fail(&self.handshakes)
        }
        fn receive(&self, _: &mut Store, _: SpaceId, _: Seq, _: &[u8]) -> Result<bool, StoreError> {
            Self::fail(&self.events).map(|()| false)
        }
    }

    /// A started client whose keyring is `ring`, and a server that greets every connection and then sends a key event.
    struct Greeted {
        status: watch::Receiver<SyncStatus>,
        error: crate::sync_info::LastError,
        connects: Arc<AtomicU64>,
        cmds: mpsc::UnboundedSender<Cmd>,
    }

    impl Greeted {
        fn new(ring: &Arc<Failing>) -> Self {
            let schema = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }";
            let clock: Arc<dyn Clock> = Arc::new(Paused(Instant::now()));
            let store = Store::open_in_memory(Arc::new(Schema::from_toml(schema).unwrap()), clock.clone()).unwrap();
            let (links_tx, mut links) = mpsc::unbounded_channel();
            let connects = Arc::new(AtomicU64::new(0));
            let net = Net { up: Arc::new(AtomicBool::new(true)), connects: connects.clone(), links: links_tx };
            let (status_tx, status) = watch::channel(SyncStatus::Stopped);
            let (eph, _) = broadcast::channel(16);
            let engine = SyncEngine::new(1).with_keyring(ring.clone());
            let (store, net) = (Arc::new(Mutex::new(store)), Arc::new(net));
            let d = Driver::new(store, net, clock, engine, "token", "test", status_tx, (eph, Presence::default()));
            let error = d.last_error();
            let (cmds, rx) = mpsc::unbounded_channel();
            tokio::spawn(d.run(rx, Arc::new(Mailbox::default())));
            tokio::spawn(async move {
                while let Some(link) = links.recv().await {
                    let mut far = Far { link, codec: ServerCodec::new() };
                    tokio::spawn(async move {
                        settle().await;
                        assert!(matches!(far.next(), Some(ClientFrame::Hello { .. })));
                        far.send(Incoming::Welcome {
                            server_ms: 0,
                            account: AccountId::from_bytes([1; 16]),
                            spaces: vec![],
                            feed: None,
                            backend_epoch: [0; 16],
                        })
                        .await;
                        settle().await;
                        let (space, payload) = (SpaceId::from_bytes([2; 16]), vec![1]);
                        far.send(Incoming::KeyEvent { space, seq: Seq(1), prev: Seq::ZERO, payload }).await;
                        // Answers nothing more, until the client closes.
                        while far.link.rx.recv().await.is_some() {}
                    });
                }
            });
            cmds.send(Cmd::Start).unwrap();
            Self { status, error, connects, cmds }
        }

        fn now(&self) -> (SyncStatus, Option<String>) {
            (*self.status.borrow(), self.error.lock().unwrap().as_ref().map(|e| e.message.clone()))
        }
    }

    const DB_FAILED: &str = "the local database failed";

    /// One local database error drops the connection: the client says so at once, and is live again after the first pause.
    #[tokio::test(start_paused = true)]
    async fn a_failed_database_write_reconnects_soon() {
        for in_handshake in [false, true] {
            let ring = Arc::new(Failing::default());
            if in_handshake { &ring.handshakes } else { &ring.events }.store(1, Ordering::Relaxed);
            let c = Greeted::new(&ring);
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(c.now(), (SyncStatus::Offline, Some(DB_FAILED.into())), "in the handshake: {in_handshake}");
            tokio::time::sleep(Duration::from_millis(1_400)).await;
            assert_eq!(c.now(), (SyncStatus::Live, None), "in the handshake: {in_handshake}");
            assert_eq!(c.connects.load(Ordering::Relaxed), 2);
        }
    }

    /// A database that keeps failing: the pauses grow up to a minute though every connection is greeted, and the app is
    /// told all along. Once it works again the client is live, and a failure much later starts from the first pause.
    #[tokio::test(start_paused = true)]
    async fn a_database_that_keeps_failing_backs_off() {
        for in_handshake in [false, true] {
            let ring = Arc::new(Failing::default());
            let left = if in_handshake { &ring.handshakes } else { &ring.events };
            left.store(u64::MAX, Ordering::Relaxed);
            let c = Greeted::new(&ring);
            let mut told = 0;
            for _ in 0..600 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                told += u32::from(c.now() == (SyncStatus::Offline, Some(DB_FAILED.into())));
            }
            let tries = c.connects.load(Ordering::Relaxed);
            assert!((8..=16).contains(&tries), "{tries} connects in 10 minutes, in the handshake: {in_handshake}");
            assert!(told >= 580, "told for {told} s of 600");

            left.store(0, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(76)).await;
            assert_eq!(c.now(), (SyncStatus::Live, None));
            tokio::time::sleep(Duration::from_secs(10 * 60)).await;
            left.store(1, Ordering::Relaxed);
            c.cmds.send(Cmd::Stop).unwrap();
            c.cmds.send(Cmd::Start).unwrap();
            tokio::time::sleep(Duration::from_millis(1_400)).await;
            assert_eq!((c.now(), left.load(Ordering::Relaxed)), ((SyncStatus::Live, None), 0), "from 1 s again");
        }
    }

    /// The engine's step, as [`Driver::step`] takes it, without the task: the error bookkeeping after it.
    fn handle(d: &mut Driver, ev: Event) {
        // Two minutes on each time: any reconnect wait is over.
        d.seen_ms += 120_000;
        let r = d.engine.handle(&mut d.store.lock().unwrap(), d.seen_ms, ev);
        match r {
            Ok(_) => d.track_error(),
            Err(e) => drop(d.store_failed(&e)),
        }
    }

    #[test]
    fn the_last_error_stays_until_a_handshake_and_a_repeat_shows_again() {
        let schema = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }";
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let clock: Arc<dyn Clock> = Arc::new(teisync_foundation::SystemClock);
        let store = Arc::new(Mutex::new(Store::open_in_memory(schema, clock.clone()).unwrap()));
        let (links, _far) = mpsc::unbounded_channel();
        let net = Net { up: Arc::default(), connects: Arc::default(), links };
        let (eph, _) = broadcast::channel(16);
        let mut d = Driver::new(
            store,
            Arc::new(net),
            clock,
            SyncEngine::new(1),
            "token",
            "test",
            watch::channel(SyncStatus::Stopped).0,
            (eph, Presence::default()),
        );
        let last = d.last_error();
        let now = || last.lock().unwrap().clone().map(|e| (e.kind, e.message));
        let welcome = || Incoming::Welcome {
            server_ms: 0,
            account: AccountId::new_random(),
            spaces: vec![],
            feed: None,
            backend_epoch: [0; 16],
        };
        let busy =
            || Incoming::Error { kind: ErrorKind::Retry, message: "draining".into(), about: None, retry_after_ms: 0 };

        handle(&mut d, Event::Start);
        handle(&mut d, Event::Connected);
        handle(&mut d, Event::Received(busy()));
        assert_eq!(now(), Some((ErrorKind::Retry, "draining".into())));

        // A local failure replaces it; the same server error again shows again.
        d.note_error(Some(crate::SyncError::local(ErrorKind::Io, "couldn't reach the server")));
        handle(&mut d, Event::Disconnected);
        assert_eq!(now().unwrap().0, ErrorKind::Io, "an event without a new error keeps the local one");
        handle(&mut d, Event::Tick);
        handle(&mut d, Event::Connected);
        handle(&mut d, Event::Received(busy()));
        assert_eq!(now(), Some((ErrorKind::Retry, "draining".into())), "a repeat of the server's error");

        // A handshake clears it.
        handle(&mut d, Event::Tick);
        handle(&mut d, Event::Connected);
        handle(&mut d, Event::Received(welcome()));
        assert_eq!(d.engine.status(), SyncStatus::Live);
        assert_eq!(now(), None);

        // A local failure while live stays: being live already is no new handshake.
        d.note_error(Some(crate::SyncError::local(ErrorKind::Internal, "the local database failed")));
        d.engine.handle(&mut d.store.lock().unwrap(), d.seen_ms + 1, Event::Tick).unwrap();
        d.track_error();
        assert_eq!(d.engine.status(), SyncStatus::Live);
        assert_eq!(now().unwrap().0, ErrorKind::Internal);
    }
}
