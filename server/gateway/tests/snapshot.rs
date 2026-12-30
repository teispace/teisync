//! A device below a space's pruned log takes the bootstrap snapshot to its end, whatever is written meanwhile.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::{Client, Config, SpaceId, SyncStatus, WsTransport};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_foundation::{Clock, CollectionId, FieldTag, RecordId, SystemClock, TenantId};
use teisync_gateway::{Gateway, router};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";

fn token(sub: &str, exp_s: u64) -> String {
    let claims = serde_json::json!({ "iss": ISS, "sub": sub, "aud": "teisync", "exp": exp_s, "iat": exp_s - 3600 });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap()
}

struct Fixture {
    gw: Arc<Gateway<SqliteStore, TenantAuthenticator, MemoryBus>>,
    tenant: TenantId,
    space: SpaceId,
    schema: Arc<Schema>,
    url: String,
    token: String,
    path: PathBuf,
    http: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.http.abort();
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A server that sends snapshots 20 records a page.
async fn fixture() -> Fixture {
    let path = std::env::temp_dir().join(format!("teisync-gw-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let config = teisync_server_core::Config { pull_rows: 20, ..Default::default() };
    let server = Arc::new(Server::new(Arc::new(store), Some(schema.clone()), clock.clone()).with_config(config));
    let tenant = TenantId::new_random();
    let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
    let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
    let account = account_id(tenant, ISS, "rider-1");
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
    };
    server.store().create_space(tenant, ns).await.unwrap();
    let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/sync", far(listener.local_addr().unwrap()).await);
    let http = tokio::spawn({
        let gw = gw.clone();
        async move {
            let _ = axum::serve(listener, router(gw)).await;
        }
    });
    let token = token("rider-1", clock.now_ms() / 1000 + 3600);
    Fixture { gw, tenant, space, schema, url, token, path, http }
}

/// A network where everything takes 15 ms each way: the address that leads to `to`.
async fn far(to: std::net::SocketAddr) -> std::net::SocketAddr {
    async fn carry(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let read = async move {
            let mut buf = vec![0; 64 << 10];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let _ = tx.send((tokio::time::Instant::now() + Duration::from_millis(15), buf[..n].to_vec()));
            }
        };
        let write = async move {
            while let Some((at, bytes)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                if to.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(read, write);
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = tokio::net::TcpStream::connect(to).await.unwrap().into_split();
            tokio::spawn(carry(near_read, far_write));
            tokio::spawn(carry(far_read, near_write));
        }
    });
    addr
}

impl Fixture {
    /// Writes notes `ids` as the server, `each` to a change, and announces them.
    async fn write(&self, ids: std::ops::Range<u64>, each: usize) {
        let create = |n| Op::Create {
            coll: CollectionId(1),
            rec: RecordId::new_v7(n),
            fields: vec![(FieldTag(1), format!("note {n}").into())],
        };
        for ops in ids.map(create).collect::<Vec<_>>().chunks(each) {
            let pushed = self.gw.server.write_as_server(self.tenant, self.space, ops.to_vec()).await.unwrap();
            self.gw.publish(self.tenant, pushed).await;
        }
    }

    /// Drops the whole log: whoever isn't at its end takes the snapshot.
    async fn prune(&self) {
        let store = self.gw.server.store();
        let info = store.space(self.tenant, self.space).await.unwrap().unwrap();
        assert!(self.gw.server.compact(self.tenant, &info, SystemClock.now_ms() + 60_000, 100_000).await.unwrap() > 0);
        let head = store.space_head(self.tenant, self.space).await.unwrap();
        assert_eq!(head.floor, head.seq.next());
    }

    fn client(&self, path: &std::path::Path) -> Client {
        let config = Config::new(self.schema.clone()).token(self.token.clone()).path(path);
        Client::open(config, WsTransport::new(&self.url)).unwrap()
    }

    /// Waits until `c` has `want` notes.
    async fn has(&self, c: &Client, want: usize) {
        let mut had = 0;
        for _ in 0..500 {
            had = c.read(|s| s.list(self.space, "note", false)).unwrap().len();
            if had == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(had, want, "after 10 s");
    }
}

/// A new device, then one that comes back from behind the log's start: writes go on while each takes the snapshot, and
/// both have everything soon after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_ends_while_others_write() {
    let f = fixture().await;
    f.write(1..201, 100).await;
    f.prune().await;
    let dir = std::env::temp_dir().join(format!("teisync-snapshot-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("device.db");
    let mut notes = 200;
    for came_back in [false, true] {
        if came_back {
            f.write(5000..5100, 100).await;
            notes += 100;
            f.prune().await;
        }
        let c = f.client(&path);
        c.start();
        // A change every few ms until the snapshot is done: it names what was there when it began.
        let (then, start) = (notes, Instant::now());
        while c.read(|s| s.list(f.space, "note", false)).unwrap().len() < then {
            assert!(start.elapsed() < Duration::from_secs(10), "the snapshot doesn't end");
            let n = 10_000 + notes as u64;
            f.write(n..n + 1, 1).await;
            notes += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        f.has(&c, notes).await;
        assert_eq!(*c.status().borrow(), SyncStatus::Live);
        c.stop();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
