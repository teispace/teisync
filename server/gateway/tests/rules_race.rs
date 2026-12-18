//! A commit that lands between a subscription's first read and its place on the bus still reaches the device.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, Value, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::{Bus, BusError, BusEvent, MemoryBus, Subscription, Topic};
use teisync_foundation::{Clock, CollectionId, FieldTag, RecordId, SystemClock, TenantId};
use teisync_gateway::{Gateway, router};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" } }
[spaces.team]
sync = "rules"
[streams.tasks]
collection = "task"
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

/// The memory bus, with one write to the space just before the first bucket is followed. The write is announced, as
/// the node that commits it does, to a bucket nobody follows yet.
struct Late {
    bus: MemoryBus,
    server: Arc<Server<SqliteStore>>,
    tenant: TenantId,
    space: SpaceId,
    written: OnceLock<RecordId>,
}

impl Bus for Late {
    async fn publish(&self, ev: BusEvent) -> Result<(), BusError> {
        self.bus.publish(ev).await
    }

    async fn subscribe(&self, topic: &Topic) -> Result<Subscription, BusError> {
        let rules = topic.bucket.as_ref().is_some_and(|b| b.starts_with("rules/"));
        let rec = RecordId::new_v7(7);
        if rules && self.written.set(rec).is_ok() {
            let fields = vec![(FieldTag(1), Value::from("in between"))];
            let ops = vec![Op::Create { coll: CollectionId(1), rec, fields }];
            let pushed = self.server.write_as_server(self.tenant, self.space, ops).await.unwrap();
            self.bus.publish(BusEvent::poke(topic.clone(), pushed.head)).await?;
        }
        self.bus.subscribe(topic).await
    }

    async fn ping(&self) -> Result<(), BusError> {
        self.bus.ping().await
    }

    async fn watch(&self, topic: &Topic, member: &str, ttl: Duration) -> Result<(), BusError> {
        self.bus.watch(topic, member, ttl).await
    }

    async fn unwatch(&self, topic: &Topic, member: &str) -> Result<(), BusError> {
        self.bus.unwatch(topic, member).await
    }

    async fn watchers(&self, topic: &Topic, except: &str) -> Result<u32, BusError> {
        self.bus.watchers(topic, except).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_before_the_bucket_is_followed_reaches_the_device() {
    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), clock.clone()));
    let tenant = TenantId::new_random();
    let space = SpaceId::new_v7(1);
    let member = Member { account: account_id(tenant, ISS, "user-1"), role: ROLE_ADMIN, state: MemberState::Active };
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![member],
    };
    server.store().create_space(tenant, ns).await.unwrap();

    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let bus = Late { bus: MemoryBus::new(), server: server.clone(), tenant, space, written: OnceLock::new() };
    let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(bus), clock.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
    let http = tokio::spawn(async move { axum::serve(listener, router(gw)).await });

    let exp = clock.now_ms() / 1000 + 3600;
    let claims = serde_json::json!({ "iss": ISS, "sub": "user-1", "aud": "teisync", "exp": exp, "iat": exp - 3600 });
    let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap();
    let a = Client::open(Config::new(schema).token(token), WsTransport::new(&url)).unwrap();
    a.start();
    tokio::time::timeout(Duration::from_secs(5), a.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    a.subscribe("tasks", &BTreeMap::new()).unwrap();
    let mut got = None;
    for _ in 0..150 {
        got = a.read(|s| s.get(space, "task", RecordId::new_v7(7)).map(|_| s.list(space, "task", false))).unwrap().ok();
        if got.as_ref().is_some_and(|rows| !rows.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rows = got.unwrap();
    assert_eq!(rows.len(), 1, "the write in between is there without another one after it");
    assert_eq!(rows[0].get("title"), Value::from("in between"));

    drop(a);
    http.abort();
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
