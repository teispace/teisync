//! A private space's rules policy on the server (design §7.3, §14.1 Rules): only an admin's, never a lower number or
//! minimum; sealed changes answer to their epoch's policy by the collection their header names; a rotation by a
//! member who isn't an admin leaves the server on `write_roles` for the new epoch until an admin's device signs one;
//! a session on a schema older than the space's minimum has the space's changes wait.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Keyring, Outgoing, PushOutcome, StoreKeyring, seal};
use teisync_crypto::delivery::{AccountCard, KeyPayload};
use teisync_crypto::keys::{AccountKeys, DeviceKeys};
use teisync_crypto::policy::{Policy, PolicyTerms, PolicyWrite};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, Hlc, RecordId, Seq, SpaceGrant, SpaceId,
    SpaceMode, SpaceStatus, SystemClock, TenantId, Value,
};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_server_core::{Config, CoreError, Server};
use teisync_storage::SyncStore;
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

/// Mechanics append signed service entries; learners write notes.
const SCHEMA: &str = r#"
version = 2
[spaces.workshop]
write_roles = ["admin", "mechanic", "learner"]
roles = { mechanic = 4, learner = 5 }
[collections.service]
id = 1
access = { create = ["mechanic"], update = [], delete = [] }
[collections.service.fields]
work = { tag = 1, type = "text" }
[collections.note]
id = 2
[collections.note.fields]
title = { tag = 1, type = "text" }
"#;

struct Member {
    account: AccountId,
    ring: StoreKeyring,
    store: Store,
    seq: u64,
}

impl Member {
    /// A sealed change creating one record of `coll` (1 service, 2 note), sealed by this member's device.
    fn sealed(&mut self, space: SpaceId, colls: &[u32], schema: &Schema) -> Envelope {
        seal(self.change(space, colls), &self.ring, schema).unwrap()
    }

    fn change(&mut self, space: SpaceId, colls: &[u32]) -> ChangeSet {
        self.seq += 1;
        let ops = colls
            .iter()
            .map(|c| Op::Create {
                coll: CollectionId(*c),
                rec: RecordId::new_v7(self.seq),
                fields: vec![(teisync_foundation::FieldTag(1), Value::Text("x".into()))],
            })
            .collect();
        ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: space,
            device_id: self.store.device_id(),
            device_seq: DeviceSeq(self.seq),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(1_000 + self.seq, 0),
            schema: 1,
            mutation: None,
            ops,
        }
    }
}

struct World {
    server: Server<SqliteStore>,
    tenant: TenantId,
    path: std::path::PathBuf,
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
    async fn new(schema: &Schema) -> Self {
        let path = std::env::temp_dir().join(format!("teisync-policy-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        let server = Server::new(Arc::new(store), Some(Arc::new(schema.clone())), Arc::new(SystemClock))
            .with_config(Config { require_device_keys: false, ..Config::default() });
        Self { server, tenant: TenantId::new_random(), path }
    }

    async fn member(&self, schema: &Schema) -> Member {
        let keys = Arc::new(AccountKeys::generate().unwrap());
        let account = AccountId::new_random();
        let cert = keys.certify(DeviceId::new_random(), &DeviceKeys::generate().unwrap().public(), 1);
        self.server.register_device(self.tenant, account, None, &cert.to_bytes().unwrap()).await.unwrap();
        let card = AccountCard::new(&keys).unwrap().to_bytes().unwrap();
        self.server.register_card(self.tenant, account, &card).await.unwrap();
        let mut store = Store::open_in_memory(Arc::new(schema.clone()), Arc::new(SystemClock)).unwrap();
        let ring = StoreKeyring::open(&mut store, keys).unwrap();
        Member { account, ring, store, seq: 0 }
    }

    /// Posts `events` from `who` and feeds them to every member's keyring at the seqs they got.
    async fn post(
        &self,
        space: SpaceId,
        who: usize,
        events: Vec<Vec<u8>>,
        all: &mut [Member],
    ) -> Result<(), CoreError> {
        let posted = self.server.post_keys(self.tenant, all[who].account, space, events.clone()).await?;
        for m in all.iter_mut() {
            for (seq, e) in posted.seqs.iter().zip(&events) {
                m.ring.receive(&mut m.store, space, *seq, e).unwrap();
            }
        }
        Ok(())
    }

    /// Pushes one change from `m` on a session whose app has schema `schema`; the outcome.
    async fn push(&self, m: &Member, space: SpaceId, env: Envelope, schema: u32) -> Result<PushOutcome, CoreError> {
        let hello = Outgoing::Hello { device: m.store.device_id(), schema, cursors: vec![], account: None };
        let (session, _) = self.server.hello(self.tenant, m.account, &hello).await?;
        let pushed = self.server.push(&session, space, vec![env]).await?;
        let Incoming::PushResult { results, .. } = pushed.reply else { panic!("a push result") };
        Ok(results[0].1.clone())
    }
}

fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>) -> ErrorKind {
    match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refusal expected: {other:?}"),
    }
}

fn is_forbidden(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Rejected { kind: ErrorKind::Forbidden, retryable: false, .. })
}

const ALICE: usize = 0;
const BOB: usize = 1;
const CAROL: usize = 2;
const ERIN: usize = 3;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one story: no policy, a policy, forgeries and downgrades, a rotation, a minimum
async fn sealed_changes_answer_to_their_epochs_policy_and_it_never_goes_down() {
    let schema = Schema::from_toml(SCHEMA).unwrap();
    let w = World::new(&schema).await;
    let t = w.tenant;
    // Alice is the admin, Bob a mechanic, Carol and Erin learners.
    let mut all =
        vec![w.member(&schema).await, w.member(&schema).await, w.member(&schema).await, w.member(&schema).await];
    let space = SpaceId::new_v7(1);
    assert!(w.server.create_private_space(t, all[ALICE].account, space, "workshop").await.unwrap());
    let created = all[ALICE].ring.create_events(space, 1).unwrap();
    w.post(space, ALICE, created, &mut all).await.unwrap();
    for (who, role) in [(BOB, 4), (CAROL, 5), (ERIN, 5)] {
        let card = all[who].ring.card().unwrap();
        let add = all[ALICE].ring.add_events(space, &card, role).unwrap();
        w.post(space, ALICE, add, &mut all).await.unwrap();
    }
    for who in 0..all.len() {
        let cert = all[who].ring.device_event(2).unwrap();
        w.post(space, who, vec![cert], &mut all).await.unwrap();
    }
    let grant = SpaceGrant {
        space,
        kind: "workshop".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Active,
        role: 1,
        parent: None,
    };
    for m in &mut all {
        m.ring.granted(&mut m.store, std::slice::from_ref(&grant)).unwrap();
    }

    // Without a policy the server checks write_roles only: a learner's service entry goes through (members' devices
    // refuse it).
    let early = all[CAROL].sealed(space, &[1], &schema);
    assert!(matches!(w.push(&all[CAROL], space, early, 1).await.unwrap(), PushOutcome::Accepted(_)));

    // Alice's device signs epoch 0's policy. Bob's (not an admin) and lower numbers are refused.
    let policy = all[ALICE].ring.policy_events(space).unwrap().unwrap();
    let ek0 = all[ALICE].ring.epoch(space, 0).unwrap();
    let terms = |version, epoch, min_rules| PolicyTerms {
        space,
        version,
        epoch,
        rules: 2,
        min_rules,
        writes: vec![PolicyWrite { collection: ek0.blind("service"), roles: vec![1, 4, 5] }],
    };
    let signed = |who: usize, p: PolicyTerms, all: &[Member]| {
        vec![KeyPayload::Policy(Policy::new(all[who].ring.account(), p).unwrap()).to_bytes().unwrap()]
    };
    let by_bob = signed(BOB, terms(1, 0, 0), &all);
    assert_eq!(refused(w.post(space, BOB, by_bob, &mut all).await), ErrorKind::Forbidden);
    let as_alice = signed(ALICE, terms(1, 0, 0), &all);
    assert_eq!(refused(w.post(space, BOB, as_alice, &mut all).await), ErrorKind::Forbidden, "another's signature");
    let future = signed(ALICE, terms(1, 7, 0), &all);
    assert_eq!(refused(w.post(space, ALICE, future, &mut all).await), ErrorKind::Invalid, "an epoch not reached");
    w.post(space, ALICE, policy.clone(), &mut all).await.unwrap();
    assert_eq!(refused(w.post(space, ALICE, policy, &mut all).await), ErrorKind::Conflict, "the same number");
    let lower = signed(ALICE, terms(0, 0, 0), &all);
    assert_eq!(refused(w.post(space, ALICE, lower, &mut all).await), ErrorKind::Conflict, "a lower number: not stored");

    // Now a learner's service entry is refused up front; her note goes through, and so does Bob's entry.
    let entry = all[CAROL].sealed(space, &[1], &schema);
    assert!(is_forbidden(&w.push(&all[CAROL], space, entry, 1).await.unwrap()));
    let note = all[ERIN].sealed(space, &[2], &schema);
    assert!(matches!(w.push(&all[ERIN], space, note, 1).await.unwrap(), PushOutcome::Accepted(_)));
    let by_bob = all[BOB].sealed(space, &[1], &schema);
    assert!(matches!(w.push(&all[BOB], space, by_bob, 1).await.unwrap(), PushOutcome::Accepted(_)));
    // The server sees only the header's collection, the first op's: devices check the rest.
    let mixed = all[ERIN].sealed(space, &[2, 1], &schema);
    assert!(matches!(w.push(&all[ERIN], space, mixed, 1).await.unwrap(), PushOutcome::Accepted(_)));
    // (A header naming another collection than the first op's gets past the server; members refuse it:
    // `crates/client`.)

    // Carol leaves, and Bob, who isn't an admin, starts epoch 1: no policy for it yet, so the server falls back to
    // write_roles there; under epoch 0 the policy still holds.
    let leave = all[CAROL].ring.leave_events(space).unwrap();
    w.post(space, CAROL, leave, &mut all).await.unwrap();
    let rotate = all[BOB].ring.rotate_events(space).unwrap().unwrap();
    w.post(space, BOB, rotate, &mut all).await.unwrap();
    assert_eq!(all[ERIN].ring.current(space).unwrap().epoch, 1);
    let window = all[ERIN].sealed(space, &[1], &schema);
    assert!(matches!(w.push(&all[ERIN], space, window, 1).await.unwrap(), PushOutcome::Accepted(_)));
    // Alice's device signs epoch 1's on its next pass: then Erin's entry is refused there too.
    let resign = all[ALICE].ring.policy_events(space).unwrap().unwrap();
    assert_eq!(resign.len(), 1);
    w.post(space, ALICE, resign, &mut all).await.unwrap();
    let after = all[ERIN].sealed(space, &[1], &schema);
    assert!(is_forbidden(&w.push(&all[ERIN], space, after, 1).await.unwrap()));

    // An admin's own rotation brings its policy in the same batch: no window.
    let remove = all[ALICE].ring.remove_events(space, all[BOB].ring.account().identity_public()).unwrap();
    assert!(remove.iter().any(|e| matches!(KeyPayload::from_bytes(e), Ok(KeyPayload::Policy(p)) if p.epoch() == 2)));
    w.post(space, ALICE, remove, &mut all).await.unwrap();
    let at_once = all[ERIN].sealed(space, &[1], &schema);
    assert!(is_forbidden(&w.push(&all[ERIN], space, at_once, 1).await.unwrap()));

    // A minimum rules version: sessions on an older schema are refused before anything is judged, a newer one isn't.
    let (version, _) = all[ALICE].ring.rules_policy(space).unwrap();
    let ek2 = all[ALICE].ring.epoch(space, 2).unwrap();
    let raise = PolicyTerms {
        writes: vec![PolicyWrite { collection: ek2.blind("service"), roles: vec![1] }],
        ..terms(version + 1, 2, 2)
    };
    let raise = signed(ALICE, raise, &all);
    w.post(space, ALICE, raise, &mut all).await.unwrap();
    let note = all[ERIN].sealed(space, &[2], &schema);
    // The space's changes wait (retryable), not the device's whole connection.
    let waits = w.push(&all[ERIN], space, note.clone(), 1).await.unwrap();
    assert!(
        matches!(waits, PushOutcome::Rejected { kind: ErrorKind::UpgradeRequired, retryable: true, .. }),
        "{waits:?}"
    );
    assert!(matches!(w.push(&all[ERIN], space, note, 2).await.unwrap(), PushOutcome::Accepted(_)));
    // Never back down: a later number with a lower minimum is refused.
    let down = signed(ALICE, terms(version + 2, 2, 1), &all);
    assert_eq!(refused(w.post(space, ALICE, down, &mut all).await), ErrorKind::Conflict, "not stored");
    // Devices on schema 2 took it; one on an older schema would refuse to seal (checked in crates/client).
    assert_eq!(all[ERIN].ring.min_rules(space), 2);
    assert_eq!(all[ERIN].ring.rules_policy(space), Some((version + 1, 2)));
}
