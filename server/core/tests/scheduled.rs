//! Silence timers extended by the account's messages on a channel (#292), on one node with a clock the test moves:
//! the messages are written at most once per window, the last one by the timer loop's flush; a timer that comes due
//! while its account is heard is moved, not fired; another account's messages, another channel's, and a timer without
//! a channel are not extended by them; arming checks the channel.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{AccountId, Clock, DeviceId, ErrorKind, SpaceId, TenantId};
use teisync_schema::Schema;
use teisync_server_core::{
    Config, CoreError, Fired, NotifyClass, NotifyRequest, Recipients, ScheduleRequest, Sender, Server, When,
};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 50
ttl_ms = 60000
[channels.typing]
max_bytes = 8
per_second = 50
ttl_ms = 5000
"#;

const T0: u64 = 1_800_000_000_000;
const SILENCE: u64 = 60_000;

#[derive(Clone)]
struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct World {
    path: std::path::PathBuf,
    server: Server<SqliteStore>,
    wall: Wall,
    tenant: TenantId,
    rider: AccountId,
    family: AccountId,
    space: SpaceId,
}

impl Drop for World {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

impl World {
    async fn new(notify: bool) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-scheduled-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let wall = Wall(Arc::new(AtomicU64::new(T0)));
        let config = Config { notify, ..Config::default() };
        let server = Server::new(Arc::new(store), Some(schema), Arc::new(wall.clone())).with_config(config);
        let (tenant, rider, family) = (TenantId::new_random(), AccountId::new_random(), AccountId::new_random());
        let space = SpaceId::new_v7(T0);
        let members = [rider, family].map(|account| Member { account, role: 1, state: MemberState::Active });
        let ns = NewSpace {
            account: None,
            capped: false,
            id: space,
            kind: "family".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: members.to_vec(),
        };
        server.store().create_space(tenant, ns).await.unwrap();
        Self { path, server, wall, tenant, rider, family, space }
    }

    fn at(&self, ms: u64) {
        self.wall.0.store(T0 + ms, Ordering::Relaxed);
    }

    async fn arm(&self, name: &str, when: When, extend_on: Option<&str>) -> Result<u64, CoreError> {
        let notify = NotifyRequest {
            space: self.space,
            to: Recipients::Members,
            class: NotifyClass::Critical,
            collapse_key: None,
            sealed: vec![1, 2, 3],
            disclosed: None,
        };
        let req = ScheduleRequest { name: name.into(), when, notify, extend_on: extend_on.map(str::to_owned) };
        self.server.schedule_notify(self.tenant, self.rider, req).await
    }

    /// A message from `account`'s device on `channel`.
    async fn say(&self, account: AccountId, channel: &str) {
        let sender = Sender { tenant: self.tenant, account, device: DeviceId::new_random() };
        self.server.ephemeral_from(sender, self.space, channel, (vec![7], 0, 0)).await.unwrap();
    }

    async fn heard_ms(&self, name: &str) -> i64 {
        self.server.store().scheduled_get(self.tenant, self.rider, name).await.unwrap().unwrap().heard_ms
    }

    /// As the timer loop does: writes what was heard, leases the timers due now and fires each; what happened to
    /// `name`, if it was due.
    async fn fire(&self, name: &str) -> Option<Fired> {
        self.server.flush_heard().await;
        let now = i64::try_from(self.wall.now_ms()).unwrap();
        let due = self.server.store().scheduled_lease(now, 30_000, 100).await.unwrap();
        let mut out = None;
        for timer in due.iter().filter(|t| t.tenant == self.tenant) {
            let fired = self.server.fire_scheduled(timer).await.unwrap();
            if timer.name == name {
                out = Some(fired);
            }
        }
        out
    }
}

#[tokio::test]
async fn messages_on_the_channel_keep_a_silence_timer_quiet_until_they_stop() {
    let w = World::new(true).await;
    assert_eq!(w.arm("ride", When::Silence(SILENCE), Some("location")).await.unwrap(), T0 + SILENCE);
    assert_eq!(w.arm("plain", When::Silence(SILENCE), None).await.unwrap(), T0 + SILENCE);

    // The first message is written at the next flush, the next ones once per window (a quarter of the silence).
    w.at(1_000);
    w.say(w.rider, "location").await;
    assert_eq!(w.heard_ms("ride").await, 0, "messages never wait on storage");
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, i64::try_from(T0 + 1_000).unwrap());
    w.at(5_000);
    w.say(w.rider, "location").await;
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, i64::try_from(T0 + 1_000).unwrap(), "within the window");
    // Every 3 s for the rest of the ride, with the timer loop's flush each second.
    for s in 2..=50 {
        w.at(s * 3_000);
        w.say(w.rider, "location").await;
        w.server.flush_heard().await;
    }
    let heard = w.heard_ms("ride").await;
    assert!(heard >= i64::try_from(T0 + 150_000 - 16_000).unwrap(), "written at least every window: {heard}");

    // The silence since the arming has passed: the timer without a channel fires, the other is moved.
    w.at(150_000);
    assert_eq!(w.fire("plain").await, Some(Fired::Sent(NotifyClass::Critical)));
    let listed = w.server.scheduled(w.tenant, w.rider).await.unwrap();
    assert_eq!(listed.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["ride"]);
    assert_eq!(listed[0].extend_on.as_deref(), Some("location"));
    assert!(listed[0].due_ms > T0 + 150_000, "listed when the messages make it due: {}", listed[0].due_ms);

    // The messages stop at 150 s; the flush writes the last one, and the timer fires a silence after it.
    w.at(150_000 + 16_000);
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, i64::try_from(T0 + 150_000).unwrap(), "the last message");
    w.at(150_000 + SILENCE - 1);
    assert_eq!(w.fire("ride").await, Some(Fired::Moved), "due by an earlier message, moved by the last");
    w.at(150_000 + SILENCE);
    assert_eq!(w.fire("ride").await, Some(Fired::Sent(NotifyClass::Critical)), "on time");
    assert_eq!(w.server.scheduled(w.tenant, w.rider).await.unwrap(), vec![]);
}

#[tokio::test]
async fn a_due_timer_heard_since_is_moved_and_other_voices_dont_count() {
    let w = World::new(true).await;
    w.arm("ride", When::Silence(SILENCE), Some("location")).await.unwrap();
    // Another account on the channel, and the rider on another channel: neither counts.
    w.at(30_000);
    w.say(w.family, "location").await;
    w.say(w.rider, "typing").await;
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, 0);
    // Due at the silence: the rider spoke just before, so it is moved to a silence after that.
    w.at(SILENCE - 500);
    w.say(w.rider, "location").await;
    w.at(SILENCE);
    assert_eq!(w.fire("ride").await, Some(Fired::Moved));
    let timer = w.server.store().scheduled_get(w.tenant, w.rider, "ride").await.unwrap().unwrap();
    assert_eq!(timer.due_ms, i64::try_from(T0 + 2 * SILENCE - 500).unwrap());
    w.at(2 * SILENCE - 501);
    assert_eq!(w.fire("ride").await, None);
    w.at(2 * SILENCE - 500);
    assert_eq!(w.fire("ride").await, Some(Fired::Sent(NotifyClass::Critical)));
}

#[tokio::test]
async fn a_timer_armed_after_the_node_took_none_counts_the_next_message() {
    let w = World::new(true).await;
    // Heard before any timer: the node takes "none" for the channel.
    w.at(1_000);
    w.say(w.rider, "location").await;
    w.server.flush_heard().await;
    // Armed now (here, or on another node that says so over the bus): the next message is written at once.
    w.at(2_000);
    w.arm("ride", When::Silence(SILENCE), Some("location")).await.unwrap();
    w.at(3_000);
    w.say(w.rider, "location").await;
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, i64::try_from(T0 + 3_000).unwrap());
    // Re-armed without the channel: messages no longer count.
    w.arm("ride", When::Silence(SILENCE), None).await.unwrap();
    w.server.forget_heard(None);
    w.at(4_000);
    w.say(w.rider, "location").await;
    w.server.flush_heard().await;
    assert_eq!(w.heard_ms("ride").await, 0);
}

#[tokio::test]
async fn arming_checks_the_channel() {
    let w = World::new(true).await;
    let kind = |r: Result<u64, CoreError>| match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refused, not {other:?}"),
    };
    assert_eq!(kind(w.arm("a", When::Silence(SILENCE), Some("nope")).await), ErrorKind::NotFound);
    assert_eq!(kind(w.arm("a", When::At(T0 + 5_000), Some("location")).await), ErrorKind::Invalid);
    assert_eq!(w.server.scheduled(w.tenant, w.rider).await.unwrap(), vec![]);
    // Without notifications, a node writes nothing for the messages it hears.
    let off = World::new(false).await;
    off.say(off.rider, "location").await;
    off.server.flush_heard().await;
}
