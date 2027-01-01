//! A window published between a subscription's read and its place on the bus still reaches the device.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::Duration;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, Value, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::{Bus, BusError, BusEvent, MemoryBus, Subscription, Topic};
use teisync_foundation::{Clock, CollectionId, FieldTag, RecordId, Seq, SystemClock, TenantId};
use teisync_gateway::{Gateway, router};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server, account_key};
use teisync_storage::{Member, MemberState, NewSpace, RecordKey, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
fields = { title = { tag = 1, type = "text" } }
[spaces.team]
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

/// The memory bus, with a window published again just before the first connection follows it. The publish is announced,
/// as the node that takes it does, to a topic nobody follows yet.
struct Late {
    bus: MemoryBus,
    server: Arc<Server<SqliteStore>>,
    tenant: TenantId,
    space: SpaceId,
    /// The window's key, and its new list.
    key: String,
    list: Vec<RecordKey>,
    published: AtomicU32,
}

impl Bus for Late {
    async fn publish(&self, ev: BusEvent) -> Result<(), BusError> {
        self.bus.publish(ev).await
    }

    async fn subscribe(&self, topic: &Topic) -> Result<Subscription, BusError> {
        if topic.bucket.as_ref().is_some_and(|b| b.contains("feed")) && self.published.fetch_add(1, Relaxed) == 0 {
            let version =
                self.server.publish_window(self.tenant, "feed", &self.key, self.space, &self.list).await.unwrap();
            self.bus.publish(BusEvent::poke(topic.clone(), Seq(version))).await?;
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
async fn a_window_published_before_it_is_followed_reaches_the_device() {
    published_before_it_is_followed(false).await;
}

/// The account's own window, whose first version is the version everyone's has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accounts_first_window_published_before_it_is_followed_reaches_the_device() {
    published_before_it_is_followed(true).await;
}

async fn published_before_it_is_followed(own: bool) {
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
    let recs = [RecordId::new_v7(7), RecordId::new_v7(8)];
    let create = |(rec, title): (RecordId, &str)| Op::Create {
        coll: CollectionId(1),
        rec,
        fields: vec![(FieldTag(1), Value::from(title))],
    };
    let ops = recs.into_iter().zip(["first", "second"]).map(create).collect();
    server.write_as_server(tenant, space, ops).await.unwrap();
    let list = recs.map(|rec| RecordKey { coll: CollectionId(1), rec }).to_vec();
    server.publish_window(tenant, "feed", "", space, &list[..1]).await.unwrap();
    let key = if own { account_key(account_id(tenant, ISS, "user-1")) } else { String::new() };
    let published = AtomicU32::new(0);
    let bus = Late { bus: MemoryBus::new(), server: server.clone(), tenant, space, key, list, published };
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
    let id = a.subscribe("feed", &BTreeMap::new()).unwrap();
    let mut listed = 0;
    for _ in 0..150 {
        listed = a.window(id).unwrap().map_or(0, |w| w.rows.len());
        if listed == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(listed, 2, "the list published in between is there without another one after it");

    drop(a);
    http.abort();
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
