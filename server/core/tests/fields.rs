//! Server-side field encryption (design §5.1, §7.7): nothing encrypted is stored in clear, everyone who may read gets
//! plain values, merging never opens one, and destroying a key reaches every copy, a restored backup included.
#![allow(clippy::unwrap_used, clippy::panic, clippy::many_single_char_names)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome, SnapshotPos};
use teisync_crypto::keys::Secret;
use teisync_fieldkeys::{CipherError, CipherFuture, FieldCipher, KeyDir, NewKey};
use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldKeyName, FieldTag, Hlc, RecordId,
    Seq, SpaceId, TenantId, Value,
};
use teisync_merge::{ChangeSet, MutationCall, Op, Record};
use teisync_schema::Schema;
use teisync_server_core::{
    Config, Events, FeedSpec, FieldKeys, Have, IntentMap, ROLE_ADMIN, Reader, RecordsQuery, Server, Session,
};
use teisync_storage::{FeedId, Member, MemberState, NewSpace, RecordKey, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.profile]
id = 1
subject = "person"
[collections.profile.fields]
person = { tag = 1, type = "uuid", merge = "immutable" }
nick = { tag = 2, type = "text", class = "c2" }
birth = { tag = 3, type = "text", class = "c3", server_encrypt = "subject_key" }
place = { tag = 4, type = "text", merge = "review", class = "c3", server_encrypt = "subject_key" }
note = { tag = 5, type = "text", server_encrypt = "space_key" }
[collections.task]
id = 2
fields = { title = { tag = 1, type = "text" } }
[streams.people]
collection = "profile"
by = { person = "param:person" }
"#;

const PROFILE: CollectionId = CollectionId(1);
const PERSON: FieldTag = FieldTag(1);
const NICK: FieldTag = FieldTag(2);
const BIRTH: FieldTag = FieldTag(3);
const PLACE: FieldTag = FieldTag(4);
const NOTE: FieldTag = FieldTag(5);

struct Wall(Arc<AtomicU64>);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A key directory that can be taken away.
#[derive(Debug)]
struct Service {
    keys: KeyDir,
    down: AtomicBool,
    calls: AtomicU64,
}

impl Service {
    fn check(&self) -> Result<(), CipherError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.down.load(Ordering::Relaxed) { Err(CipherError::Unavailable("down".into())) } else { Ok(()) }
    }
}

impl FieldCipher for Service {
    fn create<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, NewKey> {
        Box::pin(async move {
            self.check()?;
            self.keys.create(name).await
        })
    }
    fn open<'a>(&'a self, name: &'a FieldKeyName, wrapped: &'a [u8]) -> CipherFuture<'a, Secret> {
        Box::pin(async move {
            self.check()?;
            self.keys.open(name, wrapped).await
        })
    }
    fn destroy<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, ()> {
        Box::pin(async move {
            self.check()?;
            self.keys.destroy(name).await
        })
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct World {
    dir: Temp,
    service: Arc<Service>,
    server: Server<SqliteStore>,
    clock: Arc<AtomicU64>,
    tenant: TenantId,
    space: SpaceId,
    alice: AccountId,
}

async fn open(db: &Path, service: &Arc<Service>, clock: &Arc<AtomicU64>, config: Config) -> Server<SqliteStore> {
    let store = SqliteStore::open(db).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let keys = FieldKeys::new(service.clone(), Duration::from_secs(60));
    let server = Server::new(Arc::new(store), Some(schema), Arc::new(Wall(clock.clone())))
        .with_config(config)
        .with_field_keys(Arc::new(keys));
    server.check_field_keys().await.unwrap();
    server
}

impl World {
    async fn new() -> Self {
        Self::with(|s| s).await
    }

    async fn with(set: impl FnOnce(Server<SqliteStore>) -> Server<SqliteStore>) -> Self {
        let dir = Temp(std::env::temp_dir().join(format!("teisync-fields-{}", uuid::Uuid::new_v4())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let keys = KeyDir::open(dir.0.join("keys"), Secret::from_bytes([5; 32])).unwrap();
        let service = Arc::new(Service { keys, down: AtomicBool::new(false), calls: AtomicU64::new(0) });
        let clock = Arc::new(AtomicU64::new(1_765_000_000_000));
        let server = set(open(&dir.0.join("data.db"), &service, &clock, Config::default()).await);
        let (tenant, space, alice) = (TenantId::new_random(), SpaceId::new_v7(1), AccountId::new_random());
        let member = Member { account: alice, role: ROLE_ADMIN, state: MemberState::Active };
        let ns = NewSpace {
            id: space,
            kind: "home".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![member],
        };
        server.store().create_space(tenant, ns).await.unwrap();
        Self { dir, service, server, clock, tenant, space, alice }
    }

    async fn device(&self) -> Dev {
        let id = DeviceId::new_random();
        let hello = Outgoing::Hello { device: id, schema: 1, cursors: vec![] };
        let (session, _) = self.server.hello(self.tenant, self.alice, &hello).await.unwrap();
        Dev { id, seq: 0, session }
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    /// Pushes one change of `ops` and returns what became of it.
    async fn push(&self, dev: &mut Dev, ops: Vec<Op>) -> PushOutcome {
        self.push_at(dev, self.now(), None, ops).await.unwrap()
    }

    async fn push_at(
        &self,
        dev: &mut Dev,
        ms: u64,
        mutation: Option<MutationCall>,
        ops: Vec<Op>,
    ) -> Result<PushOutcome, ErrorKind> {
        let cs = ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: self.space,
            device_id: dev.id,
            device_seq: DeviceSeq(dev.seq + 1),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(ms, 0),
            schema: 1,
            mutation,
            ops,
        };
        let pushed =
            self.server.push(&dev.session, self.space, vec![Envelope::Plain(cs)]).await.map_err(|e| e.kind())?;
        dev.seq += 1;
        let Incoming::PushResult { mut results, .. } = pushed.reply else { panic!() };
        Ok(results.remove(0).1)
    }

    /// The log as a device pulls it.
    async fn log(&self, dev: &Dev) -> Vec<ChangeSet> {
        let out = self.server.pull(&dev.session, self.space, Seq::ZERO).await.unwrap();
        let Incoming::Changes { changes, .. } = &out[0] else { panic!("{out:?}") };
        changes
            .iter()
            .map(|(_, e)| match e {
                Envelope::Plain(cs) => cs.clone(),
                Envelope::Sealed(_) => panic!(),
            })
            .collect()
    }

    async fn read(&self, rec: RecordId) -> Record {
        read(&self.server, self.tenant, self.space, rec).await
    }

    /// Every byte the database holds on disk.
    fn database(&self) -> Vec<u8> {
        let file = |suffix: &str| std::fs::read(self.dir.0.join(format!("data.db{suffix}"))).unwrap_or_default();
        [file(""), file("-wal")].concat()
    }

    /// Copies the database, as a backup would.
    fn back_up(&self, name: &str) -> PathBuf {
        let to = self.dir.0.join(name);
        for suffix in ["", "-wal"] {
            let from = self.dir.0.join(format!("data.db{suffix}"));
            if from.exists() {
                std::fs::copy(from, format!("{}{suffix}", to.display())).unwrap();
            }
        }
        to
    }
}

async fn read(server: &Server<SqliteStore>, tenant: TenantId, space: SpaceId, rec: RecordId) -> Record {
    let query = RecordsQuery { collection: "profile", after: None, limit: 100, deleted: true };
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    page.records.into_iter().find(|r| r.record.id == rec).unwrap().record
}

struct Dev {
    id: DeviceId,
    seq: u64,
    session: Session,
}

fn create(rec: RecordId, fields: Vec<(FieldTag, Value)>) -> Op {
    Op::Create { coll: PROFILE, rec, fields }
}

fn set(rec: RecordId, tag: FieldTag, value: impl Into<Value>) -> Op {
    Op::Set { coll: PROFILE, rec, tag, value: value.into() }
}

fn person(rec: RecordId, who: [u8; 16], birth: &str) -> Op {
    create(rec, vec![(PERSON, Value::Uuid(who)), (NICK, "Sita".into()), (BIRTH, birth.into())])
}

#[track_caller]
fn refused(o: &PushOutcome, want: ErrorKind, why: &str) {
    let PushOutcome::Rejected { kind, message, retryable: false } = o else { panic!("{o:?}") };
    assert!(*kind == want && message.contains(why), "{o:?}");
}

fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_encrypted_is_stored_in_clear_and_every_reader_gets_it() {
    let events = Arc::new(Events::default());
    let w = World::with(|s| s.with_events(events.clone())).await;
    let feed = FeedSpec { kind: teisync_server_core::FeedKind::Pull, values: vec!["*".into()], ..FeedSpec::default() };
    w.server.store().feed_put(&FeedId("all".into()), &serde_json::to_string(&feed).unwrap(), 1).await.unwrap();
    assert_eq!(events.set_feeds(&w.server.store().feeds().await.unwrap()), vec![]);

    let mut dev = w.device().await;
    let (rec, who) = (RecordId::new_v7(1), [7; 16]);
    let call = MutationCall {
        name: "profile.create".into(),
        version: 2,
        args: Value::Map(BTreeMap::from([("birth".into(), "BIRTH-1990-04-01".into())])),
    };
    let ops =
        vec![person(rec, who, "BIRTH-1990-04-01"), set(rec, NOTE, "NOTE-allergic"), set(rec, PLACE, "PLACE-Pokhara")];
    let out = w.push_at(&mut dev, w.now(), Some(call), ops.clone()).await.unwrap();
    assert!(matches!(out, PushOutcome::Accepted(Seq(1))), "{out:?}");
    // The app's backend writes the same way.
    let other = RecordId::new_v7(2);
    let pushed =
        w.server.write_as_server(w.tenant, w.space, vec![person(other, [8; 16], "BIRTH-1961-12-31")]).await.unwrap();
    let Envelope::Plain(told) = &pushed.accepted[0].1 else { panic!() };
    assert_eq!(told.ops, vec![person(other, [8; 16], "BIRTH-1961-12-31")], "live connections get it in clear");

    let disk = w.database();
    assert!(holds(&disk, "Sita"), "a plain field is there to be found");
    for secret in ["BIRTH", "NOTE-", "PLACE"] {
        assert!(!holds(&disk, secret), "{secret} is in the database in clear");
    }

    let log = w.log(&dev).await;
    assert_eq!(log[0].ops, ops);
    let call = log[0].mutation.as_ref().unwrap();
    assert_eq!((call.name.as_str(), call.version, &call.args), ("profile.create", 2, &Value::Null));
    let got = w.read(rec).await;
    assert_eq!(got.get(BIRTH), Some("BIRTH-1990-04-01".into()));
    assert_eq!(got.get(NOTE), Some("NOTE-allergic".into()));
    let snap = w.server.pull_snapshot(&dev.session, w.space, Seq(2), SnapshotPos::START).await.unwrap();
    let Incoming::Snapshot { records, .. } = &snap[0] else { panic!("{snap:?}") };
    assert!(records.contains(&got));
    let params = BTreeMap::from([("person".to_owned(), Value::Uuid(who))]);
    let rows = w.server.subscribe_rules(&dev.session, 1, "people", &params, &[], None).await.unwrap().unwrap();
    let Incoming::Rows { records, .. } = &rows.msgs[0] else { panic!("{rows:?}") };
    assert_eq!(records, &vec![got.clone()]);

    // A window names a record by the fingerprint of what the device holds, not of what is stored.
    w.server.publish_window(w.tenant, "top", "", w.space, &[RecordKey { coll: PROFILE, rec }]).await.unwrap();
    let none = Have::default();
    let (window, listed) = w.server.subscribe(&dev.session, 1, "top", &BTreeMap::new(), &none).await.unwrap();
    let Incoming::Window { records, .. } = &window else { panic!() };
    assert_eq!(records, &vec![got.clone()]);
    let held = teisync_foundation::fingerprint(&postcard_bytes(&got));
    assert_eq!(listed, vec![held]);
    let (window, _) = w.server.subscribe(&dev.session, 1, "top", &BTreeMap::new(), &Have::exact([held])).await.unwrap();
    assert!(matches!(&window, Incoming::Window { records, .. } if records.is_empty()), "held already");
}

fn postcard_bytes(rec: &Record) -> Vec<u8> {
    postcard::to_allocvec(rec).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn merging_compares_stamps_and_never_opens_a_value() {
    let w = World::new().await;
    let (mut a, mut b) = (w.device().await, w.device().await);
    let rec = RecordId::new_v7(1);
    let now = w.now();
    w.push_at(&mut a, now, None, vec![person(rec, [7; 16], "first"), set(rec, PLACE, "here")]).await.unwrap();
    w.push_at(&mut a, now + 20, None, vec![set(rec, BIRTH, "newest")]).await.unwrap();
    let calls = w.service.calls.load(Ordering::Relaxed);
    // Late, and older: it loses, and a concurrent review value is kept beside the winner.
    w.push_at(&mut b, now + 10, None, vec![set(rec, BIRTH, "older"), set(rec, PLACE, "there")]).await.unwrap();
    assert_eq!(w.service.calls.load(Ordering::Relaxed), calls, "the node holds the key by now");
    let got = w.read(rec).await;
    assert_eq!(got.get(BIRTH), Some("newest".into()));
    let Some(teisync_merge::FieldState::Review { value, conflicts, .. }) = got.fields.get(&PLACE) else { panic!() };
    assert_eq!((value, conflicts.values().collect::<Vec<_>>()), (&"there".into(), vec![&Value::from("here")]));

    // The same record as a device merges it from the log, in clear.
    let mut merged = Record::new(PROFILE, rec);
    let schema = Schema::from_toml(SCHEMA).unwrap();
    for cs in w.log(&a).await {
        let coll = schema.by_id(PROFILE).unwrap();
        merged.apply_change(&cs, &|t| coll.merge_kind(t), coll.delete);
    }
    assert_eq!(merged, got);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shredded_subject_is_gone_everywhere_backups_included() {
    let w = World::new().await;
    let mut dev = w.device().await;
    let (sita, ram) = (RecordId::new_v7(1), RecordId::new_v7(2));
    w.push(&mut dev, vec![person(sita, [7; 16], "1990"), set(sita, NOTE, "kept"), set(sita, PLACE, "Pokhara")]).await;
    w.push(&mut dev, vec![person(ram, [8; 16], "1961")]).await;
    let backup = w.back_up("backup.db");

    w.server.shred_subject(w.tenant, [7; 16]).await.unwrap();
    w.server.shred_subject(w.tenant, [7; 16]).await.unwrap();
    let now = w.read(sita).await;
    assert_eq!((now.get(BIRTH), now.get(PLACE)), (Some(Value::Null), Some(Value::Null)));
    assert_eq!(now.get(NICK), Some("Sita".into()), "a field in clear stays: delete the record for that");
    assert_eq!(now.get(NOTE), Some("kept".into()), "another key");
    assert_eq!(w.read(ram).await.get(BIRTH), Some("1961".into()), "another person");
    let log = w.log(&dev).await;
    assert_eq!(
        log[0].ops[0],
        create(sita, vec![(PERSON, Value::Uuid([7; 16])), (NICK, "Sita".into()), (BIRTH, Value::Null)])
    );

    // New values for them are refused; the rest of the record, and clearing the field, go on.
    refused(&w.push(&mut dev, vec![set(sita, BIRTH, "1991")]).await, ErrorKind::NotFound, "destroyed");
    let again = RecordId::new_v7(3);
    refused(&w.push(&mut dev, vec![person(again, [7; 16], "1991")]).await, ErrorKind::NotFound, "destroyed");
    let fine = w.push(&mut dev, vec![set(sita, NICK, "S."), set(sita, BIRTH, Value::Null)]).await;
    assert!(matches!(fine, PushOutcome::Accepted(_)), "{fine:?}");

    // The database from before, restored: it says the key is in use, and the value is still in it.
    let restored = open(&backup, &w.service, &w.clock, Config::default()).await;
    let old = read(&restored, w.tenant, w.space, sita).await;
    assert_eq!((old.get(BIRTH), old.get(NOTE)), (Some(Value::Null), Some("kept".into())));
    assert_eq!(read(&restored, w.tenant, w.space, ram).await.get(BIRTH), Some("1961".into()));
    let write = restored.write_as_server(w.tenant, w.space, vec![set(sita, BIRTH, "1991")]).await;
    assert_eq!(write.unwrap_err().kind(), ErrorKind::NotFound);

    // The person comes back: a new key, and the old values stay gone.
    assert!(!w.server.renew_subject(w.tenant, [8; 16]).await.unwrap(), "not destroyed");
    assert!(w.server.renew_subject(w.tenant, [7; 16]).await.unwrap());
    let back = w.push(&mut dev, vec![person(again, [7; 16], "1992")]).await;
    assert!(matches!(back, PushOutcome::Accepted(_)), "{back:?}");
    assert_eq!(w.read(again).await.get(BIRTH), Some("1992".into()));
    assert_eq!(w.read(sita).await.get(PLACE), Some(Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subject_shredded_before_the_backup_knew_its_key_stays_shredded() {
    let w = World::new().await;
    let backup = w.back_up("backup.db");
    let mut dev = w.device().await;
    w.push(&mut dev, vec![person(RecordId::new_v7(1), [7; 16], "1990")]).await;
    w.server.shred_subject(w.tenant, [7; 16]).await.unwrap();
    // One never seen: whoever is erased first can't be written later either.
    w.server.shred_account(w.tenant, AccountId::from_bytes([9; 16])).await.unwrap();

    let restored = open(&backup, &w.service, &w.clock, Config::default()).await;
    for who in [[7; 16], [9; 16]] {
        let write = restored.write_as_server(w.tenant, w.space, vec![person(RecordId::new_v7(2), who, "1991")]).await;
        assert_eq!(write.unwrap_err().kind(), ErrorKind::NotFound);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_space_takes_its_key_and_a_new_one_gets_another() {
    let w = World::new().await;
    let mut dev = w.device().await;
    let rec = RecordId::new_v7(1);
    w.push(&mut dev, vec![person(rec, [7; 16], "1990"), set(rec, NOTE, "private")]).await;
    let backup = w.back_up("backup.db");
    let info = w.server.store().space(w.tenant, w.space).await.unwrap().unwrap();
    w.server.shred_space_key(w.tenant, &info).await.unwrap();
    w.server.store().space_delete(w.tenant, w.space, vec![]).await.unwrap();

    let restored = open(&backup, &w.service, &w.clock, Config::default()).await;
    let old = read(&restored, w.tenant, w.space, rec).await;
    assert_eq!((old.get(NOTE), old.get(BIRTH)), (Some(Value::Null), Some("1990".into())));

    // A personal space comes back under the same id.
    let member = Member { account: w.alice, role: ROLE_ADMIN, state: MemberState::Active };
    let ns = NewSpace {
        id: w.space,
        kind: "home".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 2,
        members: vec![member],
    };
    w.server.store().create_space(w.tenant, ns).await.unwrap();
    let mut dev = w.device().await;
    let out = w.push(&mut dev, vec![person(rec, [7; 16], "1990"), set(rec, NOTE, "again")]).await;
    assert!(matches!(out, PushOutcome::Accepted(_)), "{out:?}");
    assert_eq!(w.read(rec).await.get(NOTE), Some("again".into()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_stays_one_persons() {
    let w = World::new().await;
    let mut dev = w.device().await;
    let rec = RecordId::new_v7(1);
    let invalid = ErrorKind::Invalid;
    refused(&w.push(&mut dev, vec![set(rec, BIRTH, "1990")]).await, invalid, "needs the record's subject");
    refused(&w.push(&mut dev, vec![create(rec, vec![(PERSON, "nobody".into())])]).await, invalid, "must be an id");
    let two = vec![person(rec, [7; 16], "1990"), set(rec, PERSON, Value::Uuid([8; 16]))];
    refused(&w.push(&mut dev, two).await, invalid, "another subject");
    w.push(&mut dev, vec![person(rec, [7; 16], "1990")]).await;
    // An earlier stamp would win an immutable field.
    let early = w.push_at(&mut dev, w.now() - 5, None, vec![person(rec, [8; 16], "1961")]).await.unwrap();
    refused(&early, invalid, "another subject");
    refused(&w.push(&mut dev, vec![set(rec, PERSON, Value::Null)]).await, invalid, "must be an id");
    let same = w.push(&mut dev, vec![person(rec, [7; 16], "1991")]).await;
    assert!(matches!(same, PushOutcome::Accepted(_)), "{same:?}");
    // An op merging would skip, but the log would keep.
    let odd = Op::SetAdd { coll: PROFILE, rec, tag: BIRTH, elem: "ODD-VALUE".into() };
    refused(&w.push(&mut dev, vec![odd]).await, invalid, "doesn't fit");
    assert!(!holds(&w.database(), "ODD-VALUE"));
    // A value that looks like a sealed one is sealed like any other, and comes back as it was.
    let fake = Value::Bytes([b"tsf\x01\x02".as_slice(), &[7; 16], &[0, 0, 0, 1], &[9; 100]].concat());
    w.push(&mut dev, vec![set(rec, BIRTH, fake.clone())]).await;
    assert_eq!(w.log(&dev).await.last().unwrap().ops, vec![set(rec, BIRTH, fake)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_service_that_is_down_delays_writes_and_loses_nothing() {
    let w = World::new().await;
    let mut dev = w.device().await;
    let rec = RecordId::new_v7(1);
    w.push(&mut dev, vec![person(rec, [7; 16], "1990")]).await;
    w.service.down.store(true, Ordering::Relaxed);
    // A key this node holds works; one it would have to make doesn't, and the push can be sent again.
    assert!(matches!(w.push(&mut dev, vec![set(rec, BIRTH, "1991")]).await, PushOutcome::Accepted(_)));
    let new = || vec![person(RecordId::from_bytes([3; 16]), [8; 16], "1961")];
    assert_eq!(w.push_at(&mut dev, w.now(), None, new()).await, Err(ErrorKind::Retry));
    assert_eq!(w.server.shred_subject(w.tenant, [7; 16]).await.unwrap_err().kind(), ErrorKind::Retry);
    // The database is marked already: nothing reads or seals with the key while the shred is tried again.
    assert_eq!(w.read(rec).await.get(BIRTH), Some(Value::Null));
    w.service.down.store(false, Ordering::Relaxed);
    assert!(matches!(w.push(&mut dev, new()).await, PushOutcome::Accepted(_)));
    w.server.shred_subject(w.tenant, [7; 16]).await.unwrap();

    // Another node learns of a shred within the keys' age.
    let other = open(&w.dir.0.join("data.db"), &w.service, &w.clock, Config::default()).await;
    let ram = RecordId::from_bytes([3; 16]);
    assert_eq!(read(&other, w.tenant, w.space, ram).await.get(BIRTH), Some("1961".into()));
    w.server.shred_subject(w.tenant, [8; 16]).await.unwrap();
    w.clock.fetch_add(60_000, Ordering::Relaxed);
    assert_eq!(read(&other, w.tenant, w.space, ram).await.get(BIRTH), Some(Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handlers_ops_are_sealed_and_the_device_gets_them_in_clear() {
    let rec = RecordId::new_v7(1);
    let intents = IntentMap::new().on("profile.birth", 1, move |_, args| {
        Ok(vec![create(rec, vec![(PERSON, Value::Uuid([7; 16])), (BIRTH, args.clone())])])
    });
    let w = World::with(|s| s.with_intents(Arc::new(intents))).await;
    let mut dev = w.device().await;
    let call = MutationCall { name: "profile.birth".into(), version: 1, args: "HANDLER-1990".into() };
    // The device's own guess touches nothing encrypted.
    let guess = vec![Op::Create { coll: CollectionId(2), rec, fields: vec![(FieldTag(1), "x".into())] }];
    let out = w.push_at(&mut dev, w.now(), Some(call), guess).await.unwrap();
    let PushOutcome::Rewritten(_, ops) = out else { panic!("{out:?}") };
    assert_eq!(ops, vec![create(rec, vec![(PERSON, Value::Uuid([7; 16])), (BIRTH, "HANDLER-1990".into())])]);
    assert!(!holds(&w.database(), "HANDLER-1990"));
    let log = w.log(&dev).await;
    assert_eq!((&log[0].ops, &log[0].mutation.as_ref().unwrap().args), (&ops, &Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_keys_encrypted_fields_are_refused_and_the_wrong_keys_stop_the_start() {
    let w = World::new().await;
    let mut dev = w.device().await;
    let rec = RecordId::new_v7(1);
    w.push(&mut dev, vec![person(rec, [7; 16], "1990")]).await;

    let store = Arc::new(SqliteStore::open(w.dir.0.join("data.db")).await.unwrap());
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = || Server::new(store.clone(), Some(schema.clone()), Arc::new(Wall(w.clock.clone())));
    let bare = server();
    assert_eq!(bare.check_field_keys().await.unwrap_err().kind(), ErrorKind::Unsupported);
    let write = bare.write_as_server(w.tenant, w.space, vec![set(rec, BIRTH, "CLEAR-1991")]).await;
    assert_eq!(write.unwrap_err().kind(), ErrorKind::Unsupported);
    assert!(!holds(&w.database(), "CLEAR-1991"));

    let with = |dir: &str, master: u8| {
        let keys = KeyDir::open(w.dir.0.join(dir), Secret::from_bytes([master; 32])).unwrap();
        server().with_field_keys(Arc::new(FieldKeys::new(Arc::new(keys), Duration::from_secs(60))))
    };
    assert!(with("keys", 6).check_field_keys().await.is_err(), "another master key");
    assert!(with("empty", 5).check_field_keys().await.is_err(), "another directory");
    with("keys", 5).check_field_keys().await.unwrap();
}
