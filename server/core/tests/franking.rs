//! Message franking on the server (design §7.6): the server tags a franked sealed change for the configured space
//! kinds with the pushing account, stores the tag with the change and serves it on every pull; stamps a device
//! sends are dropped, a slot that doesn't read is refused, and other kinds stay untagged.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use teisync_client::{Envelope, Incoming, MemoryKeyring, Outgoing, PushOutcome, seal};
use teisync_crypto::franking::{Franking, commitment, tag, verify_tag};
use teisync_crypto::keys::{AccountKeys, DeviceKeys, EpochKey};
use teisync_crypto::sealed::{SealInput, SealedChange};
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::ChangeSet;
use teisync_proto::{EXT_FRANKING, STAMP_FRANKING_TAG};
use teisync_schema::Schema;
use teisync_server_core::{Config, FrankingConfig, ROLE_ADMIN, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.message]
id = 1
[collections.message.fields]
body       = { tag = 1, type = "text" }
commitment = { tag = 2, type = "bytes", franking = true }
"#;
const SECRET: &[u8] = b"the operator's franking secret, 32+ bytes";

struct World {
    path: std::path::PathBuf,
    server: Server<SqliteStore>,
    schema: Arc<Schema>,
    tenant: TenantId,
    alice: AccountId,
    keys: Arc<DeviceKeys>,
    dev: Store,
    session: Session,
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
    async fn new() -> Self {
        let path = std::env::temp_dir().join(format!("teisync-franking-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let franking = FrankingConfig::new(SECRET.to_vec(), vec!["chat".into()]).unwrap();
        let config = Config { franking: Some(franking), ..Config::default() };
        let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)).with_config(config);
        let (tenant, alice) = (TenantId::new_random(), AccountId::new_random());
        let dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
        let keys = Arc::new(DeviceKeys::generate().unwrap());
        let cert = AccountKeys::generate().unwrap().certify(dev.device_id(), &keys.public(), 1);
        let cert = cert.to_bytes().unwrap();
        server.register_device(tenant, alice, Some(dev.device_id()), &cert).await.unwrap();
        let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
        let session = server.hello(tenant, alice, &hello).await.unwrap().0;
        Self { path, server, schema, tenant, alice, keys, dev, session }
    }

    async fn space(&self, kind: &str) -> SpaceId {
        let id = SpaceId::new_v7(teisync_foundation::Clock::now_ms(&SystemClock));
        let members = vec![Member { account: self.alice, role: ROLE_ADMIN, state: MemberState::Active }];
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: kind.into(),
            mode: SpaceMode::Private,
            parent: None,
            created_ms: 1,
            members,
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        id
    }

    fn ring(&self, space: SpaceId) -> MemoryKeyring {
        let ring = MemoryKeyring::new(Some(self.keys.clone()));
        ring.set_private(space);
        ring.add_epoch(EpochKey::generate(space, 1).unwrap());
        ring.add_device(space, self.dev.device_id(), self.keys.public().sign);
        ring
    }

    /// Writes a franked message on the device; returns its record, commitment and change set.
    fn message(&mut self, space: SpaceId, text: &str) -> (teisync_foundation::RecordId, [u8; 32], ChangeSet) {
        let c = commitment(&[7; 32], text.as_bytes());
        let fields = [("body", Value::from(text)), ("commitment", Value::Bytes(c.to_vec()))];
        let (rec, _) = self.dev.write(space, |w| w.create("message", fields)).unwrap();
        let cs = self.dev.pending(space, 10).unwrap().pop().unwrap();
        (rec, c, cs)
    }

    async fn push(&self, space: SpaceId, env: Envelope) -> (PushOutcome, Option<Envelope>) {
        let r = self.server.push(&self.session, space, vec![env]).await.unwrap();
        let Incoming::PushResult { results, .. } = r.reply else { panic!("a push result") };
        (results.into_iter().next().unwrap().1, r.accepted.into_iter().next().map(|(_, e)| e))
    }

    /// The space's log as a member pulls it.
    async fn pulled(&self, space: SpaceId) -> Vec<Envelope> {
        let out = self.server.pull(&self.session, space, Seq::ZERO).await.unwrap();
        out.into_iter()
            .flat_map(|i| match i {
                Incoming::Changes { changes, .. } => changes.into_iter().map(|(_, e)| e).collect(),
                _ => Vec::new(),
            })
            .collect()
    }
}

fn stamp(e: &Envelope) -> Option<Vec<u8>> {
    match e {
        Envelope::Sealed(s) => s.stamps.get(&STAMP_FRANKING_TAG).cloned(),
        Envelope::Plain(_) => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn franked_changes_are_tagged_stored_and_served() {
    let mut w = World::new().await;
    let chat = w.space("chat").await;
    let ring = w.ring(chat);
    let (rec, c, cs) = w.message(chat, "hello");
    let mut env = seal(cs, &ring, &w.schema).unwrap();
    // The device put the record and commitment in the header, and tries to stamp a tag of its own.
    let Envelope::Sealed(s) = &mut env else { panic!("sealed") };
    assert_eq!(s.header.ext.get(&EXT_FRANKING), Some(&Franking { record: rec, commitment: c }.to_bytes().to_vec()));
    s.stamps.insert(STAMP_FRANKING_TAG, vec![0xaa; 32]);

    let (outcome, accepted) = w.push(chat, env).await;
    assert!(matches!(outcome, PushOutcome::Accepted(_)), "{outcome:?}");
    let want = tag(SECRET, &c, chat, w.alice, rec);
    assert_eq!(stamp(&accepted.unwrap()), Some(want.to_vec()), "the server's tag replaces the device's");

    // Stored with the change and served on every pull, verifiable for the sender only.
    let log = w.pulled(chat).await;
    assert_eq!(log.len(), 1);
    let served = stamp(&log[0]).unwrap();
    assert_eq!(served, want.to_vec());
    assert!(verify_tag(SECRET, &c, chat, w.alice, rec, &served));
    assert!(!verify_tag(SECRET, &c, chat, AccountId::new_random(), rec, &served), "the wrong sender");
    // It also survives the wire, where the stamp travels beside the signed change.
    let wire = Envelope::from_bytes(&log[0].to_bytes().unwrap()).unwrap();
    assert_eq!(stamp(&wire), Some(want.to_vec()));
    assert!(matches!(&wire, Envelope::Sealed(s) if s.verify(&w.keys.public().sign).is_ok()), "still verifies");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_kinds_stay_untagged_and_bad_slots_are_refused() {
    let mut w = World::new().await;

    // A kind the server doesn't frank: no tag, and a device's own stamp is dropped.
    let notes = w.space("notes").await;
    let ring = w.ring(notes);
    let (_, _, cs) = w.message(notes, "untagged");
    let mut env = seal(cs, &ring, &w.schema).unwrap();
    if let Envelope::Sealed(s) = &mut env {
        s.stamps.insert(STAMP_FRANKING_TAG, vec![0xaa; 32]);
    }
    let (outcome, accepted) = w.push(notes, env).await;
    assert!(matches!(outcome, PushOutcome::Accepted(_)), "{outcome:?}");
    assert_eq!(stamp(&accepted.unwrap()), None);
    assert_eq!(stamp(&w.pulled(notes).await[0]), None);

    // A franking slot of the wrong length (signed by the device, so the server can't fix it): refused.
    let chat = w.space("chat").await;
    let key = EpochKey::generate(chat, 1).unwrap();
    let input = SealInput {
        change_id: teisync_foundation::ChangeId::new_random(),
        device: w.dev.device_id(),
        device_seq: 1,
        hlc: teisync_foundation::Hlc::new(teisync_foundation::Clock::now_ms(&SystemClock), 0),
        collection: "message",
        prev_hash: [0; 32],
        exposed: BTreeMap::new(),
        ext: BTreeMap::from([(EXT_FRANKING, vec![1; 47])]),
        body: b"opaque",
    };
    let env = Envelope::Sealed(SealedChange::seal(&key, &w.keys, &input).unwrap());
    let (outcome, accepted) = w.push(chat, env).await;
    assert!(accepted.is_none());
    match outcome {
        PushOutcome::Rejected { kind, retryable, .. } => assert_eq!((kind, retryable), (ErrorKind::Invalid, false)),
        o => panic!("refused, not {o:?}"),
    }
}
