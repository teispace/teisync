//! What one push may write and read (design §8.4): a change of too many ops is refused before anything is read, a push
//! reads so many stored bytes of records and the changes past them come again, and what the store wouldn't take in one
//! commit costs only the change that is too much, never the rest of its push.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq, SpaceId,
    SystemClock, TenantId, Value,
};
use teisync_merge::{ChangeSet, MAX_CHANGE_OPS, MutationCall, Op};
use teisync_schema::Schema;
use teisync_server_core::{
    Config, CoreError, EventLimits, Events, FeedKind, FeedSpec, IntentMap, Pushed, ROLE_WRITER, Server, Session,
};
use teisync_storage::{
    BatchEntry, CommitBatch, FeedId, Member, MemberState, NewChange, NewSpace, RecordKey, RecordUpsert, SpaceLimits,
    SpaceMode, SpaceWrite, StoreError, SyncStore,
};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text" }, body = { tag = 2, type = "text" }, more = { tag = 3, type = "text" }, rest = { tag = 4, type = "text" }, last = { tag = 5, type = "text" } }
[collections.state]
id = 3
kind = "kv"
[collections.pin]
id = 2
fields = { note = { tag = 1, type = "ref<note>", strict = true } }
access = { update = [] }
"#;
const NOTE: CollectionId = CollectionId(1);
const PIN: CollectionId = CollectionId(2);
const TITLE: FieldTag = FieldTag(1);
/// A large note: nine of them fit the 8 MiB one push reads, and eighteen the 16 MiB of one commit.
const LARGE: usize = 900 << 10;

struct World {
    server: Arc<Server<SqliteStore>>,
    events: Arc<Events>,
    path: std::path::PathBuf,
    tenant: TenantId,
    space: SpaceId,
    accounts: Vec<AccountId>,
}

/// A device that pushes.
struct Device {
    session: Session,
    space: SpaceId,
    seq: u64,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn note(n: usize) -> RecordId {
    RecordId::from_bytes([n as u8 + 1; 16])
}

fn title(n: usize) -> Op {
    Op::Set { coll: NOTE, rec: note(n), tag: TITLE, value: "new".into() }
}

/// A pin on a note, a strict ref.
fn pin(n: usize) -> Op {
    let to = Value::Uuid(*note(n).as_bytes());
    Op::Create { coll: PIN, rec: RecordId::from_bytes([200 + n as u8; 16]), fields: vec![(FieldTag(1), to)] }
}

fn many(n: usize) -> Vec<Op> {
    (0..n).map(|_| title(0)).collect()
}

impl World {
    async fn new(config: Config) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-push-limits-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let intents = IntentMap::new().on("fill", 1, |_, args| {
            let Value::I64(n) = args else { panic!() };
            Ok(many(usize::try_from(*n).unwrap()))
        });
        // Key-value entries make no records: what the call writes is all in its change.
        let intents = intents.on("put", 1, |ctx, args| {
            let Value::I64(n) = args else { panic!() };
            let (key, value) = (ctx.change.as_bytes().to_vec(), Value::Bytes(vec![7; usize::try_from(*n).unwrap()]));
            Ok(vec![Op::KvPut { coll: CollectionId(3), key, value, expires_at: None }])
        });
        let events = Arc::new(Events::new(EventLimits::default()));
        let server = Server::new(Arc::new(store), Some(schema), Arc::new(SystemClock))
            .with_intents(Arc::new(intents))
            .with_events(events.clone())
            .with_config(config);
        let (tenant, space) = (TenantId::new_random(), SpaceId::new_v7(1));
        let accounts: Vec<AccountId> = (0..3).map(|_| AccountId::new_random()).collect();
        let member = |&account: &AccountId| Member { account, role: ROLE_WRITER, state: MemberState::Active };
        let ns = NewSpace {
            account: None,
            capped: false,
            id: space,
            kind: "notes".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: accounts.iter().map(member).collect(),
        };
        server.store().create_space(tenant, ns).await.unwrap();
        Self { server: Arc::new(server), events, path, tenant, space, accounts }
    }

    /// With `n` notes of about 900 KiB.
    async fn large(n: usize) -> Self {
        let w = Self::new(Config::default()).await;
        for i in 0..n {
            w.fill(i, FieldTag(2)).await;
        }
        w
    }

    /// Adds about 900 KiB to a note.
    async fn fill(&self, n: usize, tag: FieldTag) {
        let op = Op::Set { coll: NOTE, rec: note(n), tag, value: "x".repeat(LARGE).into() };
        self.server.write_as_server(self.tenant, self.space, vec![op]).await.unwrap();
    }

    /// Stores a note nothing can decode: a push that reads it fails.
    async fn unreadable(&self, n: usize, bytes: usize) {
        let device = DeviceId::new_random();
        let change = NewChange {
            change_id: ChangeId::new_random(),
            device_id: device,
            device_seq: DeviceSeq(1),
            hlc: Hlc::new(1, 0),
            body: vec![0],
            series: None,
            kv: None,
            months: Vec::new(),
        };
        let key = RecordKey { coll: NOTE, rec: note(n) };
        let batch = CommitBatch {
            entries: vec![BatchEntry::Accept(change)],
            records: vec![RecordUpsert { key, deleted: false, body: vec![0xff; bytes], redirect_to: None }],
            ..CommitBatch::default()
        };
        self.server.store().begin_write(self.tenant, self.space).await.unwrap().commit(batch).await.unwrap();
    }

    async fn device(&self, account: usize) -> Device {
        let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: vec![], account: None };
        let session = self.server.hello(self.tenant, self.accounts[account], &hello).await.unwrap().0;
        Device { session, space: self.space, seq: 0 }
    }

    async fn push(&self, d: &Device, changes: &[Envelope]) -> Vec<PushOutcome> {
        outcomes(&self.server.push(&d.session, self.space, changes.to_vec()).await.unwrap())
    }

    /// Pushes `changes`, and again what is to come again, as a device does. How many each push settled, and the
    /// answers.
    async fn sync(&self, d: &Device, changes: &[Envelope]) -> (Vec<usize>, Vec<PushOutcome>) {
        let (mut left, mut settled, mut answers) = (changes, Vec::new(), Vec::new());
        while !left.is_empty() {
            let out = self.push(d, left).await;
            let n = out.iter().take_while(|o| !later(o)).count();
            assert!(n > 0, "each push settles something: {out:?}");
            assert!(out[n..].iter().all(later), "a change that waits holds the ones after it: {out:?}");
            settled.push(n);
            answers.extend_from_slice(&out[..n]);
            left = &left[n..];
        }
        (settled, answers)
    }

    async fn titles(&self, notes: std::ops::Range<usize>) -> usize {
        let keys: Vec<RecordKey> = notes.map(|n| RecordKey { coll: NOTE, rec: note(n) }).collect();
        let mut titled = 0;
        for key in keys {
            let row = self.server.store().records(self.tenant, self.space, &[key]).await.unwrap().remove(0).unwrap();
            let rec: teisync_merge::Record = postcard::from_bytes(&row.body).unwrap();
            titled += usize::from(rec.get(TITLE) == Some("new".into()));
        }
        titled
    }

    fn close(self) {
        drop(self.server);
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Device {
    fn change(&mut self, ops: Vec<Op>) -> Envelope {
        self.call(ops, None)
    }

    fn call(&mut self, ops: Vec<Op>, mutation: Option<MutationCall>) -> Envelope {
        self.seq += 1;
        Envelope::Plain(ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: self.space,
            device_id: self.session.device,
            device_seq: DeviceSeq(self.seq),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(now_ms(), self.seq as u16),
            schema: 1,
            mutation,
            ops,
        })
    }
}

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

fn accepted(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Accepted(_))
}

fn later(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Rejected { kind: ErrorKind::Quota, retryable: true, .. })
}

fn too_large(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Rejected { kind: ErrorKind::TooLarge, retryable: false, .. })
}

/// Twenty edits of large notes in one push go in three: a push reads 8 MiB of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edits_of_many_large_records_go_a_few_at_a_time() {
    let w = World::large(20).await;
    let mut d = w.device(0).await;
    let edits: Vec<Envelope> = (0..20).map(|n| d.change(vec![title(n)])).collect();
    let (settled, answers) = w.sync(&d, &edits).await;
    assert!(answers.iter().all(accepted), "{answers:?}");
    assert_eq!(settled, [9, 9, 2]);
    assert_eq!(w.titles(0..20).await, 20);

    // Edits of the same few notes read them once.
    let again: Vec<Envelope> = (0..60).map(|n| d.change(vec![title(n % 6)])).collect();
    assert_eq!(w.sync(&d, &again).await.0, [60]);

    // The notes that strict refs point at aren't read, however many.
    let pins: Vec<Envelope> = (0..20).map(|n| d.change(vec![pin(n)])).collect();
    assert_eq!(w.sync(&d, &pins).await.0, [20]);
    w.close();
}

/// A change that needs more than one push reads goes alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_over_the_limit_goes_alone() {
    let w = World::large(14).await;
    let mut d = w.device(0).await;
    let changes = [
        d.change(vec![title(13)]),
        d.change((0..12).map(title).collect()),
        d.change(vec![title(0)]),
        d.change(vec![title(12)]),
    ];
    let (settled, answers) = w.sync(&d, &changes).await;
    assert!(answers.iter().all(accepted), "{answers:?}");
    assert_eq!(settled, [1, 1, 2]);
    assert_eq!(w.titles(0..14).await, 14);
    w.close();
}

/// What can't be committed is refused for good, by itself: the changes before and after it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_the_store_cant_take_costs_only_itself() {
    let w = World::large(20).await;
    let mut d = w.device(0).await;
    let changes = [
        d.change(vec![title(0)]),
        // 18 MiB of records in one commit.
        d.change((0..20).map(title).collect()),
        d.change(vec![title(1)]),
    ];
    let (_, answers) = w.sync(&d, &changes).await;
    assert!(accepted(&answers[0]) && too_large(&answers[1]) && accepted(&answers[2]), "{answers:?}");
    assert_eq!(w.titles(0..20).await, 2);
    // It stays refused.
    assert!(matches!(
        w.push(&d, &changes[1..2]).await[0],
        PushOutcome::Rejected { kind: ErrorKind::TooLarge, retryable: false, .. }
    ));

    // A record grown past the 4 MiB one may take.
    for tag in 3..=5 {
        w.fill(3, FieldTag(tag)).await;
    }
    let grow = Op::Set { coll: NOTE, rec: note(3), tag: TITLE, value: "x".repeat(LARGE).into() };
    let mut changes: Vec<Envelope> = (4..8).map(|n| d.change(vec![title(n)])).collect();
    changes.insert(2, d.change(vec![grow]));
    // In the order they were made.
    changes.sort_by_key(Envelope::device_seq);
    let (_, answers) = w.sync(&d, &changes).await;
    assert_eq!(answers.iter().filter(|o| accepted(o)).count(), 4, "{answers:?}");
    assert!(too_large(&answers[4]), "{answers:?}");
    assert_eq!(w.titles(4..8).await, 4);

    // The backend's write is told so.
    let ops = (0..20).map(title).collect();
    let refused = w.server.write_as_server(w.tenant, w.space, ops).await;
    assert!(matches!(refused, Err(CoreError::Store(StoreError::TooLarge(_)))), "{refused:?}");
    w.close();
}

/// A change whose records take more than 64 MiB stored is refused for good by their sizes, before one is read, and the
/// changes around it go. So is such a write of the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_to_too_many_stored_bytes_is_refused_unread() {
    let w = World::new(Config::default()).await;
    let mut d = w.device(0).await;
    // Eighteen notes of 3.5 MiB, and one that a push can't read: 66.8 MiB.
    for n in 1..19 {
        for tag in 2..=5 {
            w.fill(n, FieldTag(tag)).await;
        }
    }
    w.unreadable(0, 4 << 20).await;
    let changes = [
        d.change(vec![title(1)]),
        d.change((0..19).map(title).collect()),
        // More than a push takes: it doesn't go in the one that refused the change before it.
        d.change(vec![title(2), title(4), title(5)]),
        d.change(vec![title(3)]),
    ];
    let (settled, answers) = w.sync(&d, &changes).await;
    let why = "a change of records that take more than 67108864 bytes stored (write fewer records at a time)";
    assert!(
        matches!(&answers[1], PushOutcome::Rejected { kind: ErrorKind::TooLarge, message, retryable: false } if message == why),
        "{answers:?}"
    );
    assert!([0, 2, 3].iter().all(|n| accepted(&answers[*n])), "{answers:?}");
    assert_eq!((settled, w.titles(1..19).await), (vec![1, 1, 1, 1], 5));

    // A strict ref isn't a write, and a change that writes less is judged as before.
    let less = [d.change((0..19).map(pin).collect()), d.change((1..19).map(title).collect())];
    let (_, answers) = w.sync(&d, &less).await;
    assert!(accepted(&answers[0]), "{answers:?}");
    let PushOutcome::Rejected { message, .. } = &answers[1] else { panic!("{answers:?}") };
    assert_eq!(message, "the records written take more than 16777216 bytes in one commit");

    // Creating a record that is there is an update, which nobody may make of a pin, whatever the change before it.
    let create = |n: usize| Op::Create { coll: NOTE, rec: note(n), fields: vec![] };
    let creates = [d.change((0..19).map(create).collect()), d.change(vec![pin(3)]), d.change(vec![pin(30)])];
    let (_, answers) = w.sync(&d, &creates).await;
    assert!(too_large(&answers[0]), "{answers:?}");
    for (answer, want) in answers[1..].iter().zip([ErrorKind::Forbidden, ErrorKind::Invalid]) {
        assert!(matches!(answer, PushOutcome::Rejected { kind, retryable: false, .. } if *kind == want), "{answers:?}");
    }

    let refused = w.server.write_as_server(w.tenant, w.space, (0..19).map(title).collect()).await;
    assert!(matches!(&refused, Err(CoreError::Refused(ErrorKind::TooLarge, m)) if m == why), "{refused:?}");
    w.close();
}

/// A change of too many ops is refused for good before anything is read, and the ones around it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_too_many_ops_is_refused_unread() {
    let w = World::new(Config::default()).await;
    let mut d = w.device(0).await;
    w.unreadable(9, 100).await;
    let mut long = many(MAX_CHANGE_OPS);
    long.push(title(9));
    let changes = [d.change(many(MAX_CHANGE_OPS)), d.change(long.clone()), d.change(vec![title(1)])];
    let answers = w.push(&d, &changes).await;
    assert!(accepted(&answers[0]) && too_large(&answers[1]) && accepted(&answers[2]), "{answers:?}");
    let PushOutcome::Rejected { message, .. } = &answers[1] else { panic!() };
    assert_eq!(message, "a change of 10001 ops; the limit is 10000 (write fewer records at a time)");

    // So is a call whose handler writes too many, and a write of the backend.
    let fill = |n: usize| Some(MutationCall { name: "fill".into(), version: 1, args: Value::I64(n as i64) });
    let calls = [d.call(vec![], fill(MAX_CHANGE_OPS + 1)), d.call(vec![], fill(MAX_CHANGE_OPS))];
    let answers = w.push(&d, &calls).await;
    assert!(too_large(&answers[0]) && matches!(answers[1], PushOutcome::Rewritten(..)), "{:?}", answers[0]);
    let refused = w.server.write_as_server(w.tenant, w.space, long).await;
    assert!(matches!(refused, Err(CoreError::Refused(ErrorKind::TooLarge, _))), "{refused:?}");
    w.server.write_as_server(w.tenant, w.space, many(MAX_CHANGE_OPS)).await.unwrap();
    w.close();
}

/// The changes that wait are held back by the sizes of their records: none is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_that_wait_are_not_read() {
    let w = World::large(9).await;
    w.unreadable(9, LARGE).await;
    let mut d = w.device(0).await;
    let edits: Vec<Envelope> = (0..11).map(|n| d.change(vec![title(n % 10)])).collect();
    let answers = w.push(&d, &edits).await;
    assert!(answers[..9].iter().all(accepted) && answers[9..].iter().all(later), "{answers:?}");
    // The next push starts with it, and has to read it.
    assert!(matches!(w.server.push(&d.session, w.space, edits[9..].to_vec()).await, Err(CoreError::Corrupt(_))));
    w.close();
}

/// Calls whose handlers write more key-value bytes together than one commit takes go a part at a time, and so do
/// pushes of such calls that would share a commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_write_too_much_together_go_a_part_at_a_time() {
    let w = World::new(Config::default()).await;
    let put = || Some(MutationCall { name: "put".into(), version: 1, args: Value::I64(1000 << 10) });
    let rewritten = |o: &PushOutcome| matches!(o, PushOutcome::Rewritten(..));
    let mut d = w.device(0).await;
    let calls: Vec<Envelope> = (0..17).map(|_| d.call(vec![], put())).collect();
    let (settled, answers) = w.sync(&d, &calls).await;
    assert!(answers.iter().all(rewritten));
    assert_eq!(settled, [8, 9]);

    let mut tasks = Vec::new();
    let lock = w.server.store().begin_write(w.tenant, w.space).await.unwrap();
    for i in 0..3 {
        let mut d = w.device(i).await;
        let calls: Vec<Envelope> = (0..9).map(|_| d.call(vec![], put())).collect();
        let (server, space) = (w.server.clone(), w.space);
        tasks.push(tokio::spawn(async move { server.push(&d.session, space, calls).await.unwrap() }));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(lock);
    for t in tasks {
        let pushed = t.await.unwrap();
        assert!(outcomes(&pushed).iter().all(rewritten) && pushed.group == 1, "{}", pushed.group);
    }
    w.close();
}

/// A change refused as too much for the store took a place under the record limit: the changes refused for that
/// place are judged again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_that_rested_on_a_refused_change_are_judged_again() {
    let w = World::new(Config::default()).await;
    for tag in 2..=5 {
        w.fill(0, FieldTag(tag)).await;
    }
    let limits = SpaceLimits { records: [(PIN, 1)].into(), ..SpaceLimits::default() };
    w.server.store().set_space_limits(w.tenant, w.space, &limits).await.unwrap();
    let mut d = w.device(0).await;
    // The note grows past the 4 MiB one record takes.
    let grow = Op::Set { coll: NOTE, rec: note(0), tag: TITLE, value: "x".repeat(LARGE).into() };
    let pin = |n: usize| Op::Create { coll: PIN, rec: RecordId::from_bytes([200 + n as u8; 16]), fields: vec![] };
    let changes = [d.change(vec![grow, pin(0)]), d.change(vec![pin(1)]), d.change(vec![pin(2)])];
    let (settled, answers) = w.sync(&d, &changes).await;
    assert!(too_large(&answers[0]) && accepted(&answers[1]), "{answers:?}");
    assert!(
        matches!(answers[2], PushOutcome::Rejected { kind: ErrorKind::Quota, retryable: false, .. }),
        "{answers:?}"
    );
    assert_eq!(settled, [1, 2]);
    w.close();
}

/// Whether a strict ref's target lives is known without reading its body, also through a redirect to it. A row that
/// nothing created or gave a field is no record, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strict_ref_leaves_its_target_unread() {
    let w = World::new(Config::default()).await;
    let missing = |o: &PushOutcome| {
        matches!(o, PushOutcome::Rejected { kind: ErrorKind::Invalid, message, .. }
            if message.starts_with("missing_ref"))
    };
    let mut d = w.device(0).await;
    w.unreadable(1, LARGE).await;
    let row = |n: usize, op: fn(RecordId) -> Op| op(note(n));
    // Notes 2 and 3 redirect to it; 4, 5 and 6 are rows without a create or a field.
    let made = [
        row(2, |rec| Op::Create { coll: NOTE, rec, fields: vec![] }),
        row(2, |rec| Op::Redirect { coll: NOTE, rec, to: note(1) }),
        row(3, |rec| Op::Redirect { coll: NOTE, rec, to: note(1) }),
        row(4, |rec| Op::Restore { coll: NOTE, rec }),
        row(5, |rec| Op::Delete { coll: NOTE, rec }),
        row(6, |rec| Op::Redirect { coll: NOTE, rec, to: note(5) }),
        row(7, |rec| Op::Set { coll: NOTE, rec, tag: TITLE, value: "set".into() }),
    ];
    let made: Vec<Envelope> = made.into_iter().map(|op| d.change(vec![op])).collect();
    assert!(w.push(&d, &made).await.iter().all(accepted));
    let pins: Vec<Envelope> = (1..=8).map(|n| d.change(vec![pin(n)])).collect();
    let answers = w.push(&d, &pins).await;
    let ok: Vec<bool> = answers.iter().map(accepted).collect();
    assert_eq!(ok, [true, true, true, false, false, false, true, false], "{answers:?}");
    assert!(answers.iter().all(|o| accepted(o) || missing(o)), "{answers:?}");

    // A target the push writes too is read: a restore made before the delete doesn't bring the note back.
    w.fill(10, FieldTag(2)).await;
    w.server.write_as_server(w.tenant, w.space, vec![Op::Delete { coll: NOTE, rec: note(10) }]).await.unwrap();
    let mut restore = d.change(vec![Op::Restore { coll: NOTE, rec: note(10) }]);
    let Envelope::Plain(cs) = &mut restore else { panic!() };
    cs.hlc = Hlc::new(1, 0);
    let changes = [restore, d.change(vec![pin(10)])];
    let answers = w.push(&d, &changes).await;
    assert!(accepted(&answers[0]) && missing(&answers[1]), "{answers:?}");
    w.close();
}

/// Pushes that would share a commit but read too much together each go in their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pushes_too_large_together_go_one_by_one() {
    let w = World::large(18).await;
    let mut tasks = Vec::new();
    // While the space is locked, the first push waits for it and the others for the first.
    let lock = w.server.store().begin_write(w.tenant, w.space).await.unwrap();
    for i in 0..3 {
        let mut d = w.device(i).await;
        let changes: Vec<Envelope> = (0..6).map(|n| d.change(vec![title(i * 6 + n)])).collect();
        let (server, space) = (w.server.clone(), w.space);
        tasks.push(tokio::spawn(async move { server.push(&d.session, space, changes).await.unwrap() }));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(lock);
    for t in tasks {
        let pushed = t.await.unwrap();
        assert!(outcomes(&pushed).iter().all(accepted), "{:?}", outcomes(&pushed));
        assert_eq!(pushed.group, 1);
    }
    assert_eq!(w.titles(0..18).await, 18);
    w.close();
}

/// Events with values repeat a record's for each change to it: changes whose events are too much together go a part at
/// a time, and all of them go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_with_large_events_go_a_part_at_a_time() {
    let w = World::new(Config::default()).await;
    let body = Op::Set { coll: NOTE, rec: note(0), tag: FieldTag(2), value: "x".repeat(60 << 10).into() };
    w.server.write_as_server(w.tenant, w.space, vec![body]).await.unwrap();
    let feed = FeedId("all".into());
    let spec = FeedSpec { kind: FeedKind::Pull, values: vec!["*".into()], ..FeedSpec::default() };
    w.server.store().feed_put(&feed, &serde_json::to_string(&spec).unwrap(), 1).await.unwrap();
    w.events.set_feeds(&w.server.store().feeds().await.unwrap());

    let mut d = w.device(0).await;
    let edits: Vec<Envelope> = (0..400).map(|_| d.change(vec![title(0)])).collect();
    let (settled, answers) = w.sync(&d, &edits).await;
    assert!(answers.iter().all(accepted), "{answers:?}");
    assert_eq!(settled, [200, 200]);
    assert_eq!(w.server.store().outbox_stats().await.unwrap()[0].pending, 400);
    w.close();
}
