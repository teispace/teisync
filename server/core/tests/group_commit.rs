//! Group commit (design §4.5): pushes to one space that wait for its lock together share one commit. Every push is
//! answered as if it had committed alone, the log stays gap-free and in order, and one push's refusal never touches
//! another's changes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq, SpaceId,
    SystemClock, TenantId, Value,
};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_server_core::{Config, Pushed, ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
const POST: CollectionId = CollectionId(1);
const LIKERS: usize = 24;
const PUSHES: u64 = 8;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

fn like(space: SpaceId, device: DeviceId, seq: u64, post: RecordId) -> Envelope {
    Envelope::Plain(ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: DeviceSeq(seq),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(now_ms(), 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Add { coll: POST, rec: post, tag: FieldTag(2), delta: 1 }],
    })
}

struct Setup {
    server: Arc<Server<SqliteStore>>,
    tenant: TenantId,
    space: SpaceId,
    post: RecordId,
    likers: Vec<Session>,
    outsider: Session,
}

async fn setup(group_commit: bool) -> Setup {
    let path = std::env::temp_dir().join(format!("teisync-group-commit-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let config = Config { group_commit, ..Config::default() };
    let server = Arc::new(Server::new(Arc::new(store), Some(schema), Arc::new(SystemClock)).with_config(config));
    let tenant = TenantId::new_random();
    let accounts: Vec<AccountId> = (0..LIKERS).map(|_| AccountId::new_random()).collect();
    let space = SpaceId::new_v7(1);
    let members = accounts.iter().map(|&account| Member { account, role: ROLE_WRITER, state: MemberState::Active });
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "post".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: members.collect(),
    };
    server.store().create_space(tenant, ns).await.unwrap();
    let post = RecordId::new_v7(now_ms());
    let create = Op::Create { coll: POST, rec: post, fields: vec![(FieldTag(1), Value::from("a post"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    let mut likers = Vec::new();
    for &account in accounts.iter().chain([AccountId::new_random()].iter()) {
        let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 1, cursors: vec![], account: None };
        likers.push(server.hello(tenant, account, &hello).await.unwrap().0);
    }
    let outsider = likers.pop().unwrap();
    Setup { server, tenant, space, post, likers, outsider }
}

/// Every liker pushes `PUSHES` times at once with the others; each push holds one or two likes. The outsider, not a
/// member, pushes along with them.
async fn like_together(s: &Setup) -> Vec<(Vec<Envelope>, Pushed)> {
    let mut tasks = Vec::new();
    for (i, session) in s.likers.iter().chain([&s.outsider]).enumerate() {
        let (server, session, space, post) = (s.server.clone(), session.clone(), s.space, s.post);
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            let mut seq = 0;
            for p in 0..PUSHES {
                let n = 1 + (i as u64 + p) % 2;
                let changes: Vec<Envelope> = (0..n)
                    .map(|_| {
                        seq += 1;
                        like(space, session.device, seq, post)
                    })
                    .collect();
                let pushed = server.push(&session, space, changes.clone()).await.unwrap();
                out.push((changes, pushed));
            }
            out
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    all
}

async fn likes(s: &Setup) -> i64 {
    let query = RecordsQuery { collection: "post", after: None, limit: 10, deleted: false };
    let page = s.server.read_records(s.tenant, s.space, Reader::Backend, query).await.unwrap();
    page.json(s.server.schema().unwrap())["records"][0]["fields"]["likes"].as_i64().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn pushes_that_wait_together_commit_together() {
    let s = setup(true).await;
    let pushed = like_together(&s).await;

    let mut seqs = BTreeSet::new();
    let mut published = BTreeSet::new();
    let mut grouped = 0;
    for (changes, p) in &pushed {
        let out = outcomes(p);
        assert_eq!(out.len(), changes.len(), "every change is answered");
        let outsider = changes.iter().all(|e| e.device() == s.outsider.device);
        for o in out {
            match o {
                PushOutcome::Accepted(seq) if !outsider => assert!(seqs.insert(seq), "seq {seq:?} given twice"),
                PushOutcome::Rejected { kind: ErrorKind::Forbidden, retryable: false, .. } if outsider => {}
                o => panic!("unexpected {o:?} (outsider: {outsider})"),
            }
        }
        if p.group > 1 {
            grouped += 1;
        }
        // A commit is published once, its changes in seq order.
        let listed: Vec<Seq> = p.accepted.iter().map(|(seq, _)| *seq).collect();
        assert!(listed.windows(2).all(|w| w[0] < w[1]), "published in order: {listed:?}");
        for seq in listed {
            assert!(published.insert(seq), "seq {seq:?} published twice");
        }
    }
    assert!(grouped > 0, "concurrent pushes to one space shared a commit");
    assert_eq!(seqs, published, "every accepted change is published");
    let total: usize = pushed.iter().filter(|(c, _)| c[0].device() != s.outsider.device).map(|(c, _)| c.len()).sum();
    assert_eq!(seqs.len(), total);
    // The log has no gap: the post's create, then every like (refusals take no seq).
    let head = pushed.iter().map(|(_, p)| p.head).max().unwrap();
    assert_eq!(head.0, 1 + total as u64);
    assert_eq!(seqs.iter().map(|s| s.0).collect::<Vec<_>>(), (2..=head.0).collect::<Vec<_>>());
    assert_eq!(likes(&s).await, total as i64, "each like counted once");

    // A retry of a push gets its first answers again, and counts nothing twice.
    let (changes, first) = pushed.iter().find(|(c, _)| c[0].device() == s.likers[0].device).unwrap();
    let again = s.server.push(&s.likers[0], s.space, changes.clone()).await.unwrap();
    for (o, before) in outcomes(&again).into_iter().zip(outcomes(first)) {
        let (PushOutcome::Duplicate(seq), PushOutcome::Accepted(was)) = (o.clone(), before) else {
            panic!("a duplicate expected, got {o:?}")
        };
        assert_eq!(seq, was);
    }
    assert_eq!(likes(&s).await, total as i64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn without_group_commit_each_push_commits_alone() {
    let s = setup(false).await;
    let pushed = like_together(&s).await;
    assert!(pushed.iter().all(|(_, p)| p.group == 1));
    let total: usize = pushed.iter().filter(|(c, _)| c[0].device() != s.outsider.device).map(|(c, _)| c.len()).sum();
    assert_eq!(likes(&s).await, total as i64);
}
