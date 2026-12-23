//! Events for the app's backend: what each write emits, to which feeds, with which values, in the same transaction.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as Json;
use teisync_client::{Envelope, Incoming, MemoryKeyring, Outgoing, PushOutcome, seal};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, EpochKey};
use teisync_foundation::{AccountId, Clock, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, TenantId, Value};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{
    Config, CoreError, EventLimits, Events, FeedSpec, OnFull, PersonalSpace, ROLE_ADMIN, ROLE_READER, Server, Session,
};
use teisync_storage::{
    FeedId, FeedStats, Member, MemberState, NewSpace, OutboxPos, OutboxState, SpaceMode, StoredFeed, SyncStore,
};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" }, done = { tag = 2, type = "bool" } }
[collections.secret]
id = 2
privacy = "private"
fields = { body = { tag = 1, type = "text" } }
[collections.prefs]
id = 3
kind = "kv"
[collections.person]
id = 4
[collections.person.fields]
nick = { tag = 1, type = "text", class = "c2" }
birth = { tag = 2, type = "text", class = "c3" }
code = { tag = 3, type = "text", class = "c4" }
"#;
const NOW: u64 = 1_765_000_000_000;

struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct World {
    path: std::path::PathBuf,
    server: Server<SqliteStore>,
    events: Arc<Events>,
    schema: Arc<Schema>,
    clock: Arc<AtomicU64>,
    tenant: TenantId,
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
    async fn new(config: Config) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-events-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let clock = Arc::new(AtomicU64::new(NOW));
        let events = Arc::new(Events::new(EventLimits { max_pending: 1000, max_values_bytes: 200 }));
        let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(Wall(clock.clone())))
            .with_config(config)
            .with_events(events.clone());
        Self { path, server, events, schema, clock, tenant: TenantId::new_random() }
    }

    /// Registers feeds and loads them, as the server does.
    async fn feeds(&self, feeds: &[(&str, FeedSpec)]) {
        for (name, spec) in feeds {
            spec.validate().unwrap();
            let json = serde_json::to_string(spec).unwrap();
            self.server.store().feed_put(&FeedId((*name).into()), &json, 1).await.unwrap();
        }
        let stored = self.server.store().feeds().await.unwrap();
        assert_eq!(self.events.set_feeds(&stored), vec![]);
    }

    async fn space(&self, mode: SpaceMode, kind: &str, members: Vec<Member>) -> SpaceId {
        let id = SpaceId::new_v7(NOW);
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: kind.into(),
            mode,
            parent: None,
            created_ms: 1,
            members,
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        id
    }

    fn device(&self) -> Store {
        Store::open_in_memory(self.schema.clone(), Arc::new(Wall(self.clock.clone()))).unwrap()
    }

    async fn hello(&self, account: AccountId, dev: &Store) -> Session {
        let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
        self.server.hello(self.tenant, account, &hello).await.unwrap().0
    }

    /// The pending events of a feed, as delivered.
    async fn events_of(&self, feed: &str) -> Vec<Json> {
        let f = FeedId(feed.into());
        let rows = self.server.store().outbox_read(&f, OutboxState::Pending, OutboxPos::ZERO, 1000).await.unwrap();
        rows.iter().map(|e| teisync_server_core::events::render(e, false)).collect()
    }
}

fn spec(f: impl FnOnce(&mut FeedSpec)) -> FeedSpec {
    let mut s = FeedSpec { kind: teisync_server_core::FeedKind::Pull, ..FeedSpec::default() };
    f(&mut s);
    s
}

fn kinds(events: &[Json]) -> Vec<&str> {
    events.iter().map(|e| e["kind"].as_str().unwrap()).collect()
}

fn pushed(changes: Vec<teisync_merge::ChangeSet>) -> Vec<Envelope> {
    changes.into_iter().map(Envelope::Plain).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sensitive_fields_stay_out_of_events() {
    let w = World::new(Config::default()).await;
    let alice = AccountId::new_random();
    w.feeds(&[("values", spec(|s| s.values = vec!["*".into()])), ("bare", spec(|_| {}))]).await;
    let member = Member { account: alice, role: ROLE_ADMIN, state: MemberState::Active };
    let space = w.space(SpaceMode::Readable, "team", vec![member]).await;
    let mut dev = w.device();
    let session = w.hello(alice, &dev).await;
    dev.write(space, |x| {
        x.create("person", [("nick", "Sita".into()), ("birth", "1990-04-01".into()), ("code", "PIN-4821".into())])
    })
    .unwrap();
    w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();

    let events = w.events_of("values").await;
    assert_eq!(events[0]["fields"], serde_json::json!({ "nick": "Sita" }));
    assert_eq!(events[0]["fields_withheld"], serde_json::json!(["birth", "code"]));
    let text = serde_json::to_string(&events).unwrap();
    // Ids are random hex, so look for whole values, which no id can contain.
    assert!(!text.contains("1990-04-01") && !text.contains("PIN-4821"), "{text}");
    assert_eq!(w.events_of("bare").await[0].get("fields_withheld"), None, "no values asked for, none withheld");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readable_changes_emit_record_events_with_the_values_feeds_ask_for() {
    let w = World::new(Config::default()).await;
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    w.feeds(&[
        ("all", spec(|_| {})),
        ("values", spec(|s| s.values = vec!["task".into(), "secret".into(), "prefs".into()])),
        ("deletes", spec(|s| s.kinds = vec!["record.deleted".into()])),
        ("prefs", spec(|s| s.collections = vec!["prefs".into()])),
        ("chats", spec(|s| s.space_kinds = vec!["chat".into()])),
        ("elsewhere", spec(|s| s.tenant = Some(TenantId::new_random().to_string()))),
    ])
    .await;
    let members = vec![
        Member { account: alice, role: ROLE_ADMIN, state: MemberState::Active },
        Member { account: bob, role: ROLE_READER, state: MemberState::Active },
    ];
    let space = w.space(SpaceMode::Readable, "team", members).await;
    let tenant = Some(w.tenant.to_string());
    // A feed stored before a feed of spaces had to name their tenant: it could match another tenant's space with
    // the same id, so it takes no event about a space at all.
    let stale = serde_json::to_string(&spec(|s| s.spaces = vec![space.to_string()])).unwrap();
    w.server.store().feed_put(&FeedId("stale".into()), &stale, 1).await.unwrap();
    w.feeds(&[
        ("this-space", spec(|s| (s.spaces, s.tenant) = (vec![space.to_string()], tenant.clone()))),
        ("another-space", spec(|s| (s.spaces, s.tenant) = (vec![SpaceId::new_v7(NOW).to_string()], tenant.clone()))),
    ])
    .await;
    let mut dev = w.device();
    let session = w.hello(alice, &dev).await;

    let (task, _) =
        dev.write(space, |x| x.create("task", [("title", "Buy milk".into()), ("done", false.into())])).unwrap();
    let _hidden = dev.write(space, |x| x.create("secret", [("body", "diary".into())])).unwrap();
    dev.write(space, |x| x.kv_put("prefs", b"theme", "dark", None)).unwrap();
    dev.write(space, |x| x.set("task", task, "done", true)).unwrap();
    dev.write(space, |x| x.delete("task", task)).unwrap();
    let out = w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();
    let Incoming::PushResult { results, .. } = out.reply else { panic!() };
    assert!(results.iter().all(|(_, o)| matches!(o, PushOutcome::Accepted(_))), "{results:?}");

    let all = w.events_of("all").await;
    assert_eq!(
        kinds(&all),
        vec!["record.changed", "record.changed", "entry.changed", "record.changed", "record.deleted"]
    );
    let first = &all[0];
    for (k, v) in [
        ("tenant", w.tenant.to_string()),
        ("space", space.to_string()),
        ("space_kind", "team".into()),
        ("space_mode", "readable".into()),
        ("collection", "task".into()),
        ("record", task.to_string()),
        ("account", alice.to_string()),
        ("device", dev.device_id().to_string()),
        ("source", "device".into()),
    ] {
        assert_eq!(first[k], Json::String(v), "{k}");
    }
    assert_eq!((first["seq"].as_u64(), first["at_ms"].as_u64()), (Some(1), Some(NOW)));
    assert!(first.get("fields").is_none(), "no values unless asked");
    assert_eq!(all.iter().map(|e| e["seq"].as_u64().unwrap()).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5]);
    assert_eq!(all[2]["key"], "theme");
    let ids: std::collections::HashSet<_> = all.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 5, "every event has its own id");

    // Values: the record as of the commit; never for a private collection; a kv entry's value.
    let values = w.events_of("values").await;
    assert_eq!(values[0]["fields"], serde_json::json!({ "title": "Buy milk", "done": true }));
    assert_eq!(values[0]["id"], all[0]["id"], "one id across feeds");
    assert_eq!(values[1]["collection"], "secret");
    assert!(values[1].get("fields").is_none(), "a private collection's values never leave");
    assert_eq!(values[2]["fields"], serde_json::json!({ "value": "dark" }));
    assert!(values[4].get("fields").is_none(), "a deleted record carries none");

    assert_eq!(kinds(&w.events_of("deletes").await), vec!["record.deleted"]);
    assert_eq!(kinds(&w.events_of("prefs").await), vec!["entry.changed"]);
    assert_eq!(w.events_of("chats").await, Vec::<Json>::new());
    assert_eq!(w.events_of("elsewhere").await, Vec::<Json>::new());
    assert_eq!(w.events_of("this-space").await, all, "a feed of one space takes its events");
    assert_eq!(w.events_of("another-space").await, Vec::<Json>::new());
    assert_eq!(w.events_of("stale").await, Vec::<Json>::new(), "spaces without a tenant take nothing");

    // A refused change and a retried one emit nothing; values too large for an event are left out.
    let mut reader = w.device();
    let s2 = w.hello(bob, &reader).await;
    reader.write(space, |x| x.create("task", [("title", "nope".into())])).unwrap();
    let r = w.server.push(&s2, space, pushed(reader.pending(space, 10).unwrap())).await.unwrap();
    let Incoming::PushResult { results, .. } = r.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Rejected { kind: ErrorKind::Forbidden, .. }));
    let again = w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();
    assert_eq!(again.accepted.len(), 0);
    dev.write(space, |x| x.create("task", [("title", "x".repeat(300).into())])).unwrap();
    let pending = dev.pending(space, 10).unwrap();
    w.server.push(&session, space, pushed(pending[pending.len() - 1..].to_vec())).await.unwrap();
    let values = w.events_of("values").await;
    assert_eq!(values.len(), 6);
    assert_eq!((values[5].get("fields"), &values[5]["fields_omitted"]), (None, &Json::Bool(true)));

    // The server's own writes say so.
    let rec = RecordId::new_v7(NOW);
    let ops =
        vec![Op::Create { coll: CollectionId(1), rec, fields: vec![(FieldTag(1), Value::from("from the backend"))] }];
    w.server.write_as_server(w.tenant, space, ops).await.unwrap();
    let last = w.events_of("all").await.pop().unwrap();
    assert_eq!((last["source"].as_str(), last.get("account")), (Some("server"), None));
    assert_eq!(last["device"], teisync_server_core::server_device(w.tenant).to_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_spaces_devices_and_personal_spaces_emit_metadata() {
    let personal = PersonalSpace { kind: "personal".into(), mode: SpaceMode::Readable };
    let w = World::new(Config { personal_space: Some(personal), ..Config::default() }).await;
    w.feeds(&[("all", spec(|s| s.values = vec!["*".into()]))]).await;
    let alice = AccountId::new_random();

    // A device registers: one event; registering again is not new.
    let dev = w.device();
    let keys = Arc::new(DeviceKeys::generate().unwrap());
    let cert = AccountKeys::generate().unwrap().certify(dev.device_id(), &keys.public(), 1);
    let cert = cert.to_bytes().unwrap();
    w.server.register_device(w.tenant, alice, Some(dev.device_id()), &cert).await.unwrap();
    w.server.register_device(w.tenant, alice, Some(dev.device_id()), &cert).await.unwrap();

    // The first handshake makes the personal space: created, with its member.
    let space = w
        .space(
            SpaceMode::Private,
            "journal",
            vec![Member { account: alice, role: ROLE_ADMIN, state: MemberState::Active }],
        )
        .await;
    let mut dev = dev;
    let session = w.hello(alice, &dev).await;
    let ev = w.events_of("all").await;
    assert_eq!(kinds(&ev), vec!["device.registered", "space.created", "member.changed"]);
    assert_eq!((ev[0].get("space"), &ev[0]["device"]), (None, &Json::String(dev.device_id().to_string())));
    assert_eq!(ev[1]["space"], SpaceId::personal(w.tenant, alice).to_string());
    assert_eq!(ev[2]["member"], serde_json::json!({ "account": alice.to_string(), "role": 1, "state": "active" }));
    assert_eq!((ev[2]["by"].as_str(), ev[2].get("cause")), (Some(alice.to_string().as_str()), None), "who did it");

    // A private space: one change.accepted per change, no collection, record or values.
    let ring = MemoryKeyring::new(Some(keys.clone()));
    ring.set_private(space);
    ring.add_epoch(EpochKey::generate(space, 1).unwrap());
    ring.add_device(space, dev.device_id(), keys.public().sign);
    dev.write(space, |x| x.create("task", [("title", "private".into())])).unwrap();
    let sealed: Vec<Envelope> =
        dev.pending(space, 10).unwrap().into_iter().map(|cs| seal(cs, &ring, &w.schema).unwrap()).collect();
    let r = w.server.push(&session, space, sealed).await.unwrap();
    assert_eq!(r.accepted.len(), 1);
    let ev = w.events_of("all").await;
    let last = ev.last().unwrap();
    assert_eq!(last["kind"], "change.accepted");
    assert_eq!(last["space_mode"], "private");
    for absent in ["collection", "record", "fields"] {
        assert!(last.get(absent).is_none(), "{absent}");
    }

    // Removing the device (the app's backend did): one event, naming the device and the admin.
    let admin = teisync_server_core::Actor::admin();
    assert!(w.server.revoke_device_as(w.tenant, alice, dev.device_id(), admin).await.unwrap());
    w.server.revoke_device(w.tenant, alice, dev.device_id()).await.unwrap();
    let ev = w.events_of("all").await;
    assert_eq!(kinds(&ev).iter().filter(|k| k.starts_with("device.")).count(), 2);
    let last = ev.last().unwrap();
    assert_eq!(last["kind"], "device.revoked");
    assert_eq!(last["device"], dev.device_id().to_string().as_str());
    assert_eq!(last["account"], alice.to_string().as_str());
    assert_eq!(last["source"], "admin", "{last}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_feed_drops_or_blocks() {
    let w = World::new(Config::default()).await;
    w.feeds(&[
        ("lossy", spec(|s| s.max_pending = Some(2))),
        (
            "strict",
            spec(|s| {
                s.max_pending = Some(3);
                s.on_full = OnFull::Block;
                s.kinds = vec!["record.*".into()];
            }),
        ),
    ])
    .await;
    let alice = AccountId::new_random();
    let space = w
        .space(
            SpaceMode::Readable,
            "team",
            vec![Member { account: alice, role: ROLE_ADMIN, state: MemberState::Active }],
        )
        .await;
    let mut dev = w.device();
    let session = w.hello(alice, &dev).await;
    let backlog = |lossy, strict| {
        vec![
            FeedStats { feed: FeedId("lossy".into()), pending: lossy, ..FeedStats::default() },
            FeedStats { feed: FeedId("strict".into()), pending: strict, ..FeedStats::default() },
        ]
    };
    for _ in 0..2 {
        dev.write(space, |x| x.create("task", [("title", "t".into())]).map(drop)).unwrap();
    }
    w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();

    // The lossy feed is full: it misses events, writes go on.
    w.events.set_backlog(&backlog(2, 2));
    dev.write(space, |x| x.create("task", [("title", "t".into())]).map(drop)).unwrap();
    let r = w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();
    assert_eq!(r.accepted.len(), 1);
    assert_eq!((w.events_of("lossy").await.len(), w.events_of("strict").await.len()), (2, 3));
    assert_eq!(w.events.feed(&FeedId("lossy".into())).unwrap().dropped(), 1);

    // The strict feed is full: the write is refused (retry) and nothing is written anywhere.
    w.events.set_backlog(&backlog(0, 3));
    dev.write(space, |x| x.create("task", [("title", "t".into())]).map(drop)).unwrap();
    let e = w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap_err();
    assert!(matches!(&e, CoreError::Refused(ErrorKind::Retry, _)), "{e:?}");
    assert_eq!(w.server.store().space_head(w.tenant, space).await.unwrap().seq.0, 3);
    // Events the strict feed doesn't take go through.
    w.server.revoke_device(w.tenant, alice, dev.device_id()).await.unwrap();

    // Drained: writes go on.
    w.events.set_backlog(&backlog(0, 0));
    let r = w.server.push(&session, space, pushed(dev.pending(space, 10).unwrap())).await.unwrap();
    assert_eq!(r.accepted.len(), 1);
    assert_eq!(w.events_of("strict").await.len(), 4);

    // A stored definition that doesn't parse is reported and left out.
    let bad = StoredFeed { feed: FeedId("bad".into()), spec: "{\"kind\":\"carrier-pigeon\"}".into(), updated_ms: 1 };
    let left_out = w.events.set_feeds(&[bad]);
    assert_eq!(left_out.len(), 1);
    assert!(w.events.is_empty());
}

#[test]
fn feed_definitions_are_checked() {
    use teisync_server_core::FeedKind::{Pull, Webhook};
    let hook = |url: &str, secret: &str| FeedSpec {
        kind: Webhook,
        url: Some(url.into()),
        secret: Some(secret.into()),
        ..FeedSpec::default()
    };
    assert!(hook("https://backend.example/hooks", "0123456789abcdef").validate().is_ok());
    assert!(hook("ftp://backend.example", "0123456789abcdef").validate().is_err());
    assert!(hook("https://backend.example", "short").validate().is_err());
    assert!(FeedSpec { kind: Pull, ..FeedSpec::default() }.validate().is_ok());
    assert!(FeedSpec { kind: Pull, url: Some("https://x".into()), ..FeedSpec::default() }.validate().is_err());
    assert!(FeedSpec { kind: Pull, tenant: Some("nope".into()), ..FeedSpec::default() }.validate().is_err());
    assert!(FeedSpec { kind: Pull, kinds: vec![String::new()], ..FeedSpec::default() }.validate().is_err());
    assert!(FeedSpec { kind: Pull, spaces: vec!["not-a-space".into()], ..FeedSpec::default() }.validate().is_err());
    let one = FeedSpec { kind: Pull, spaces: vec![SpaceId::new_v7(NOW).to_string()], ..FeedSpec::default() };
    assert!(one.validate().is_err(), "space ids are per tenant: a feed of spaces names its tenant");
    assert!(one.validate_as_stored().is_ok(), "one stored before can still rotate its secret");
    let tenant = Some(TenantId::new_random().to_string());
    assert!(FeedSpec { tenant, ..one }.validate().is_ok());
    assert!(teisync_server_core::events::valid_feed_name("search-index_1.v2"));
    for bad in ["", "has space", "slash/", &"x".repeat(65)] {
        assert!(!teisync_server_core::events::valid_feed_name(bad), "{bad}");
    }
    // Unknown fields are refused, so a typo doesn't silently widen a filter.
    assert!(serde_json::from_str::<FeedSpec>("{\"kind\":\"pull\",\"kindz\":[\"x\"]}").is_err());
}
