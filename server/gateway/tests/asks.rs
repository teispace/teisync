//! Every ask of a device for a stream or a window is answered in the end, or its connection closes, whatever happens
//! meanwhile: pages that can't be read, memory that runs out, logs pruned, spaces left and joined, asks let go of. Then,
//! with nothing else going on, two devices of an account are refused nothing. Random runs; `TEISYNC_ASK_SEEDS=from..to`
//! runs others.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use jsonwebtoken::{EncodingKey, Header, encode};
use teisync::SpaceId;
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{
    AccountId, Clock, CollectionId, DeviceId, ErrorKind, RecordId, Seq, SystemClock, TenantId, Value,
};
use teisync_gateway::{Gateway, router};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{Config, ROLE_ADMIN, ReadBy, Server, WINDOW_ROOM};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SpaceUpdate, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_wire::{ClientCodec, decode_frame, encode_frame};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[spaces.team]
sync = "rules"
[streams.all]
collection = "note"
"#;
const SECRET: &[u8] = b"a dev-only secret of at least thirty-two bytes";
const ISS: &str = "https://auth.test";
const NOTE: CollectionId = CollectionId(1);
const SPACES: usize = 3;
const IDS: u64 = 6;
const STEPS: u64 = 120;

/// Numbers that follow from a seed.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
}

/// The server, and what its storage can be made to do.
struct World {
    gw: Arc<Gateway<SqliteStore, TenantAuthenticator, MemoryBus>>,
    tenant: TenantId,
    account: AccountId,
    spaces: [SpaceId; SPACES],
    /// One that syncs in full: pulls are of this one.
    log: SpaceId,
    path: PathBuf,
    url: String,
    http: tokio::task::JoinHandle<()>,
    /// Held while the buckets can't be read, and by whatever writes.
    whole: Arc<tokio::sync::Mutex<()>>,
    next: Mutex<u64>,
}

impl World {
    /// One in which an account's reads hold `account_bytes` at most.
    async fn new(account_bytes: u64) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-asks-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let mut config = Config { pull_rows: 2, ..Config::default() };
        config.limits.reads.wait = Duration::from_millis(400);
        config.limits.reads.account_bytes = account_bytes;
        let server = Arc::new(Server::new(Arc::new(store), Some(schema), clock.clone()).with_config(config));
        let tenant = TenantId::new_random();
        let account = account_id(tenant, ISS, "user-1");
        let spaces = [1, 2, 3].map(SpaceId::new_v7);
        let log = SpaceId::new_v7(4);
        for id in spaces.into_iter().chain([log]) {
            let ns = NewSpace {
                account: None,
                capped: false,
                id,
                kind: if id == log { "notes" } else { "team" }.into(),
                mode: SpaceMode::Readable,
                parent: None,
                created_ms: 1,
                members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
            };
            server.store().create_space(tenant, ns).await.unwrap();
        }
        let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
        let auth =
            TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISS, vec!["teisync".into()], keys)]).unwrap();
        let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock));
        gw.publish_window(tenant, "feed", "", spaces[0], &[]).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/sync", listener.local_addr().unwrap());
        let app = router(gw.clone());
        let http = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let w = Self { gw, tenant, account, spaces, log, path, url, http, whole: Arc::default(), next: Mutex::new(1) };
        for n in 0..SPACES {
            w.write(n, 7, 0).await;
        }
        w
    }

    /// Adds `count` notes to a space, and tells the gateway `late` ms after; the last one's id.
    async fn write(&self, n: usize, count: u64, late: u64) -> RecordId {
        let ids = {
            let mut next = self.next.lock().unwrap();
            *next += count;
            *next - count..*next
        };
        let ids: Vec<RecordId> = ids.map(RecordId::new_v7).collect();
        let ops = ids.iter().map(|&rec| Op::Create { coll: NOTE, rec, fields: vec![] }).collect();
        let whole = self.whole.lock().await;
        let pushed = self.gw.server.write_as_server(self.tenant, self.spaces[n], ops).await.unwrap();
        drop(whole);
        // The buckets may not be readable by then.
        tokio::time::sleep(Duration::from_millis(late)).await;
        self.gw.publish(self.tenant, pushed).await;
        *ids.last().unwrap()
    }

    async fn prune(&self, n: usize, keep: u64) {
        let _whole = self.whole.lock().await;
        let store = self.gw.server.store();
        let head = store.space_head(self.tenant, self.spaces[n]).await.unwrap().seq;
        store.prune(self.tenant, self.spaces[n], Seq((head.0 + 1).saturating_sub(keep))).await.unwrap();
    }

    async fn member(&self, n: usize, state: MemberState) {
        let _whole = self.whole.lock().await;
        let members = vec![Member { account: self.account, role: ROLE_ADMIN, state }];
        let update = SpaceUpdate { members: members.clone(), ..SpaceUpdate::default() };
        self.gw.server.store().update_space(self.tenant, self.spaces[n], update).await.unwrap();
        self.gw.publish_members(self.tenant, self.spaces[n], &members).await;
    }

    /// Has another read of the account hold all of its memory for `ms`.
    fn take_memory(&self, ms: u64) -> tokio::task::JoinHandle<()> {
        let (reads, by) = (self.gw.server.reads().clone(), ReadBy::Account(self.tenant, self.account));
        tokio::spawn(async move {
            let _taken = reads.reserve(by, u64::MAX).await;
            tokio::time::sleep(Duration::from_millis(ms)).await;
        })
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.http.abort();
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Has the buckets of the database at `path` unreadable now and then, until dropped by its task.
async fn failures(path: impl AsRef<Path>, whole: Arc<tokio::sync::Mutex<()>>, seed: u64) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.busy_timeout(Duration::from_secs(10)).unwrap();
    let mut dice = Dice(seed ^ 0xfa11);
    loop {
        tokio::time::sleep(Duration::from_millis(dice.roll(400))).await;
        // Nothing is awaited between the two that the task could be stopped at.
        let _whole = whole.lock().await;
        conn.execute_batch("ALTER TABLE bucket_rows RENAME TO bucket_rows_away").unwrap();
        std::thread::sleep(Duration::from_millis(dice.roll(120)));
        conn.execute_batch("ALTER TABLE bucket_rows_away RENAME TO bucket_rows").unwrap();
    }
}

/// What the device heard.
#[derive(Default)]
struct Heard {
    /// The subscriptions asked for and not answered yet.
    asked: HashMap<u64, Instant>,
    /// The spaces each live stream reads.
    live: HashMap<u64, HashSet<SpaceId>>,
    rows: HashSet<(u64, RecordId)>,
    pongs: u64,
    /// The last refusal for want of memory.
    refused: Option<String>,
    closed: bool,
}

impl Heard {
    fn take(&mut self, m: Incoming) {
        match m {
            Incoming::StreamStatus { id, buckets, .. } => {
                self.asked.remove(&id);
                self.live.insert(id, buckets.iter().map(|(s, _)| *s).collect());
            }
            Incoming::StreamError { id, .. } => {
                self.asked.remove(&id);
                self.live.remove(&id);
            }
            Incoming::Window { id, .. } => {
                self.asked.remove(&id);
                // A status of the stream the id stood for before may have come after the ask.
                self.live.remove(&id);
            }
            Incoming::Rows { id, records, .. } => self.rows.extend(records.iter().map(|r| (id, r.id))),
            Incoming::Pong { .. } => self.pongs += 1,
            Incoming::Error { kind: ErrorKind::Quota, message, about, .. } => {
                self.refused = Some(format!("{message} ({about:?})"));
            }
            _ => {}
        }
    }
}

type Heards = Arc<Mutex<Heard>>;

fn heard(h: &Heards) -> MutexGuard<'_, Heard> {
    h.lock().unwrap()
}

/// Waits until `is` holds of what the device heard, or its connection closed; `false` after `within`.
async fn until(h: &Heards, within: u64, is: impl Fn(&Heard) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(within);
    loop {
        {
            let h = heard(h);
            if h.closed || is(&h) {
                return true;
            }
        }
        if Instant::now() > end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A connected device.
struct Device {
    tx: futures_util::stream::SplitSink<Socket, Message>,
    codec: Arc<Mutex<ClientCodec>>,
    h: Heards,
    pings: u64,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for Device {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Device {
    async fn new(w: &World) -> Self {
        let exp = SystemClock.now_ms() / 1000 + 3600;
        let claims =
            serde_json::json!({ "iss": ISS, "sub": "user-1", "aud": "teisync", "exp": exp, "iat": exp - 3600 });
        let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET).unwrap()).unwrap();
        let (ws, _) = tokio_tungstenite::connect_async(&w.url).await.unwrap();
        let (tx, mut rx) = ws.split();
        let codec = Arc::new(Mutex::new(ClientCodec::new(token, "test/1")));
        let h = Heards::default();
        let reader = tokio::spawn({
            let (h, codec) = (h.clone(), codec.clone());
            async move {
                while let Some(Ok(m)) = rx.next().await {
                    match m {
                        Message::Binary(b) => {
                            if let Some(m) = codec.lock().unwrap().decode(decode_frame(&b).unwrap()).unwrap() {
                                heard(&h).take(m);
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                heard(&h).closed = true;
            }
        });
        let mut d = Self { tx, codec, h, pings: 0, reader };
        let device = DeviceId::new_random();
        d.say(Outgoing::Hello { device, schema: 1, cursors: Vec::new(), account: None }).await;
        d
    }

    async fn say(&mut self, msg: Outgoing) {
        let frame = encode_frame(&self.codec.lock().unwrap().encode(msg).unwrap());
        // A closed connection is heard of by the reader.
        let _ = self.tx.send(Message::Binary(frame.into())).await;
    }

    async fn ask(&mut self, id: u64, stream: &str, params: BTreeMap<String, Value>) {
        {
            let mut h = heard(&self.h);
            h.asked.insert(id, Instant::now());
            h.live.remove(&id);
        }
        let (have, have_filter, positions) = (Vec::new(), Vec::new(), Vec::new());
        self.say(Outgoing::Subscribe { id, stream: stream.into(), params, have, have_filter, positions }).await;
    }

    /// Whether all it said so far is dealt with.
    async fn ping(&mut self) -> bool {
        self.say(Outgoing::Ping).await;
        self.pings += 1;
        let pings = self.pings;
        until(&self.h, 60, |h| h.pongs == pings).await
    }
}

/// Two devices of the account ask, let go and pull at random while all goes wrong that may.
async fn trouble(w: &World, devices: &mut [Device], dice: &mut Dice) -> Result<(), String> {
    let failing = tokio::spawn(failures(w.path.clone(), w.whole.clone(), dice.roll(u64::MAX)));
    let mut taking = Vec::new();
    for _ in 0..STEPS {
        tokio::time::sleep(Duration::from_millis(dice.roll(60))).await;
        let (id, n) = (1 + dice.roll(IDS), usize::try_from(dice.roll(3)).unwrap());
        let d = &mut devices[usize::try_from(dice.roll(2)).unwrap()];
        match dice.roll(18) {
            0..=3 if !heard(&d.h).asked.contains_key(&id) => {
                let of = |s: SpaceId| BTreeMap::from([("space".to_owned(), Value::from(s.to_string()))]);
                let (stream, params) = match dice.roll(8) {
                    0 | 1 => ("all", BTreeMap::new()),
                    2..=5 => ("all", of(w.spaces[n])),
                    6 => ("all", of(SpaceId::new_v7(99))),
                    _ => ("feed", BTreeMap::new()),
                };
                d.ask(id, stream, params).await;
            }
            4 => {
                d.say(Outgoing::Unsubscribe { id }).await;
                if !d.ping().await {
                    return Err("no answer to a ping".into());
                }
                let mut h = heard(&d.h);
                h.asked.remove(&id);
                h.live.remove(&id);
            }
            5..=8 => drop(w.write(n, 1 + dice.roll(5), dice.roll(60)).await),
            9 => w.prune(n, dice.roll(4)).await,
            10 | 11 => w.member(n, MemberState::Removed).await,
            12 | 13 => w.member(n, MemberState::Active).await,
            14 => taking.push(w.take_memory(dice.roll(2000))),
            15 | 16 => d.say(Outgoing::Pull { space: w.log, after: Seq::ZERO }).await,
            _ => drop(w.gw.publish_window(w.tenant, "feed", "", w.spaces[0], &[]).await),
        }
    }
    // A few more while pages still fail: what is left over from before must not be in their way.
    for id in IDS + 1..=IDS + 8 {
        for d in &mut *devices {
            d.ask(id, "all", BTreeMap::new()).await;
        }
        tokio::time::sleep(Duration::from_millis(dice.roll(60))).await;
    }
    for t in taking {
        t.await.unwrap();
    }
    let _whole = w.whole.lock().await;
    failing.abort();
    let _ = failing.await;
    Ok(())
}

/// One run; how many of its connections were open to the end, or what went wrong.
async fn run(seed: u64) -> Result<usize, String> {
    let w = World::new(if seed.is_multiple_of(2) { WINDOW_ROOM } else { 2 * WINDOW_ROOM }).await;
    let mut devices = [Device::new(&w).await, Device::new(&w).await];
    let mut dice = Dice(seed);
    trouble(&w, &mut devices, &mut dice).await?;

    // All is well again: what was asked is answered, and what is live hears of a write.
    for d in &devices {
        if !until(&d.h, 60, |h| h.asked.is_empty()).await {
            return Err(format!("no answer to {:?}", heard(&d.h).asked));
        }
    }
    for n in 0..SPACES {
        w.member(n, MemberState::Active).await;
    }
    for n in 0..SPACES {
        let rec = w.write(n, 1, 0).await;
        let told = |h: &Heard| h.live.iter().all(|(id, s)| !s.contains(&w.spaces[n]) || h.rows.contains(&(*id, rec)));
        for d in &devices {
            if !until(&d.h, 60, told).await {
                let h = heard(&d.h);
                let deaf: Vec<_> = h.live.keys().filter(|id| !h.rows.contains(&(**id, rec))).collect();
                return Err(format!("a write to space {n} never reached {deaf:?}"));
            }
        }
    }

    // With nobody else about there is memory for everything the two ask for at once, if they wait their turn.
    let mut open: Vec<_> = devices.iter_mut().filter(|d| !heard(&d.h).closed).collect();
    for d in &mut open {
        if !d.ping().await {
            return Err("no answer to a ping".into());
        }
        heard(&d.h).refused = None;
    }
    for round in 0..3 {
        for d in &mut open {
            for id in 1..=4 {
                d.ask(100 * (round + 1) + id, "feed", BTreeMap::new()).await;
            }
            d.say(Outgoing::Pull { space: w.log, after: Seq::ZERO }).await;
        }
        w.gw.publish_window(w.tenant, "feed", "", w.spaces[0], &[]).await.unwrap();
        w.write(usize::try_from(round).unwrap(), 1, 0).await;
        for d in &mut open {
            d.say(Outgoing::Pull { space: w.log, after: Seq::ZERO }).await;
        }
    }
    for d in &mut open {
        if !d.ping().await || !until(&d.h, 60, |h| h.asked.is_empty()).await {
            return Err(format!("no answer to {:?} in peace", heard(&d.h).asked));
        }
        let h = heard(&d.h);
        if h.closed || h.refused.is_some() {
            return Err(format!("refused in peace: {:?}, closed: {}", h.refused, h.closed));
        }
    }
    Ok(open.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_ask_is_answered_in_the_end() {
    let seeds = std::env::var("TEISYNC_ASK_SEEDS").ok().and_then(|s| {
        let (from, to) = s.split_once("..")?;
        Some(from.parse().ok()?..to.parse().ok()?)
    });
    let runs = futures_util::stream::iter(seeds.unwrap_or(0..24_u64))
        .map(|seed| tokio::spawn(async move { run(seed).await.map_err(|e| format!("seed {seed}: {e}")) }));
    let ends: Vec<_> = runs.buffer_unordered(24).collect().await;
    let wrong: Vec<_> = ends.iter().filter_map(|e| e.as_ref().unwrap().as_ref().err()).collect();
    assert!(wrong.is_empty(), "{} of {}: {wrong:#?}", wrong.len(), ends.len());
    let open: usize = ends.iter().filter_map(|e| e.as_ref().unwrap().as_ref().ok()).sum();
    assert!(open > ends.len(), "only {open} of {} connections stayed open", 2 * ends.len());
}
