//! The conformance suite every backend runs (feature `conformance`).
//!
//! Each check makes its own tenant and spaces with random ids, so the checks can share one database and run
//! again on a database that already holds data. Call [`run_all`] from a backend's tests, and
//! [`backend_epoch_is_stable`] with two stores opened on the same database.
//!
//! These are test functions: they panic on a failed check.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::many_single_char_names
)]

use std::sync::Arc;

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, Hlc, RecordId, Seq, SpaceId, TenantId,
};

use crate::{
    BatchEntry, CommitBatch, CommitOutcome, FeedId, KeyAppend, KeyBatch, KeyEventKind, KnownOutcome, Limit, Member,
    MemberState, NewChange, NewKeyEvent, NewOutboxEvent, NewSpace, OutboxPos, RecordKey, RecordUpsert, Rejection,
    SpaceMode, SpaceStatus, SpaceWrite, StoreError, SyncStore,
};

const NOW_MS: i64 = 1_765_000_000_000;

fn new_space(mode: SpaceMode, members: Vec<Member>) -> NewSpace {
    NewSpace {
        id: SpaceId::new_v7(NOW_MS as u64),
        kind: "test".into(),
        mode,
        parent: None,
        created_ms: NOW_MS,
        members,
    }
}

async fn fresh<S: SyncStore>(store: &S) -> (TenantId, SpaceId) {
    let t = TenantId::new_random();
    let s = new_space(SpaceMode::Readable, vec![]);
    let id = s.id;
    store.create_space(t, s).await.unwrap();
    (t, id)
}

fn change(device: DeviceId, n: u64, body: Vec<u8>) -> NewChange {
    NewChange {
        change_id: ChangeId::new_random(),
        device_id: device,
        device_seq: DeviceSeq(n),
        hlc: Hlc::new(NOW_MS as u64, n as u16),
        body,
    }
}

fn accepts(changes: &[NewChange]) -> CommitBatch {
    CommitBatch { entries: changes.iter().cloned().map(BatchEntry::Accept).collect(), ..CommitBatch::default() }
}

async fn commit<S: SyncStore>(
    store: &S,
    t: TenantId,
    s: SpaceId,
    batch: CommitBatch,
) -> Result<CommitOutcome, StoreError> {
    store.begin_write(t, s).await?.commit(batch).await
}

/// Appends `n` changes of `size` bytes from one new device and returns them.
async fn fill<S: SyncStore>(store: &S, t: TenantId, s: SpaceId, n: u64, size: usize) -> Vec<NewChange> {
    let d = DeviceId::new_random();
    let changes: Vec<_> = (1..=n).map(|i| change(d, i, vec![i as u8; size])).collect();
    commit(store, t, s, accepts(&changes)).await.unwrap();
    changes
}

/// Runs every check except [`backend_epoch_is_stable`].
pub async fn run_all<S: SyncStore>(store: Arc<S>) {
    spaces_are_created_once(&*store).await;
    commits_assign_gap_free_seqs(&*store).await;
    concurrent_writers_commit_in_order(store.clone()).await;
    dedupes_by_change_and_device_seq(&*store).await;
    dropped_and_failed_writes_roll_back(&*store).await;
    changes_after_pages(&*store).await;
    prune_raises_the_floor(&*store).await;
    membership(&*store).await;
    records_and_snapshot_pages(&*store).await;
    outbox_claim_and_ack(&*store).await;
    status_blocks_writes(&*store).await;
    tenants_are_isolated(&*store).await;
    blobs_attach_to_spaces(&*store).await;
    devices_register_and_revoke(&*store).await;
    windows_publish_and_read(&*store).await;
    account_cards(&*store).await;
    recovery_envelopes(&*store).await;
    key_events_append_and_deliver(&*store).await;
}

/// A space is created once, starts empty, and is invisible from other tenants.
pub async fn spaces_are_created_once<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let owner = Member { account: AccountId::new_random(), role: 1, state: MemberState::Active };
    let mut ns = new_space(SpaceMode::Private, vec![owner]);
    ns.parent = Some(SpaceId::new_v7(NOW_MS as u64));
    let id = ns.id;
    store.create_space(t, ns.clone()).await.unwrap();

    let info = store.space(t, id).await.unwrap().unwrap();
    assert_eq!(info.id, id);
    assert_eq!(info.kind, "test");
    assert_eq!(info.mode, SpaceMode::Private);
    assert_eq!(info.status, SpaceStatus::Active);
    assert_eq!(info.parent, ns.parent);
    assert_eq!(info.seq, Seq(0));
    assert_eq!(info.floor, Seq(1));
    assert_eq!(info.created_ms, NOW_MS);

    let again = store.create_space(t, ns).await.unwrap_err();
    assert!(matches!(again, StoreError::SpaceExists), "{again:?}");
    assert_eq!(again.kind(), ErrorKind::Conflict);

    let head = store.space_head(t, id).await.unwrap();
    assert_eq!((head.seq, head.floor), (Seq(0), Seq(1)));
    assert_eq!(head.backend_epoch, store.backend_epoch().await.unwrap());

    let other = TenantId::new_random();
    assert!(store.space(other, id).await.unwrap().is_none());
    assert!(matches!(store.space_head(other, id).await, Err(StoreError::SpaceNotFound)));
    assert!(matches!(store.begin_write(other, id).await, Err(StoreError::SpaceNotFound)));
    assert!(matches!(store.changes_after(other, id, Seq(0), Limit::rows(10)).await, Err(StoreError::SpaceNotFound)));
}

/// Accepted changes get `head+1..` in order, and their rows read back unchanged.
pub async fn commits_assign_gap_free_seqs<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let first: Vec<_> = (1..=3).map(|i| change(d, i, vec![i as u8; 10])).collect();
    let out = commit(store, t, s, accepts(&first)).await.unwrap();
    assert_eq!(out.seqs, vec![Some(Seq(1)), Some(Seq(2)), Some(Seq(3))]);
    assert_eq!(out.head, Seq(3));

    let w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.head(), Seq(3));
    assert_eq!(w.space().seq, Seq(3));
    let second: Vec<_> = (4..=5).map(|i| change(d, i, vec![])).collect();
    let out = w.commit(accepts(&second)).await.unwrap();
    assert_eq!(out.seqs, vec![Some(Seq(4)), Some(Seq(5))]);

    let empty = commit(store, t, s, CommitBatch::default()).await.unwrap();
    assert_eq!(empty, CommitOutcome { head: Seq(5), seqs: vec![] });

    let page = store.changes_after(t, s, Seq(0), Limit::rows(100)).await.unwrap();
    assert_eq!(page.head, Seq(5));
    assert!(!page.has_more);
    assert_eq!(page.changes.len(), 5);
    for (i, (got, sent)) in page.changes.iter().zip(first.iter().chain(&second)).enumerate() {
        assert_eq!(got.seq, Seq(i as u64 + 1));
        assert_eq!(got.change_id, sent.change_id);
        assert_eq!(got.device_id, sent.device_id);
        assert_eq!(got.device_seq, sent.device_seq);
        assert_eq!(got.hlc, sent.hlc);
        assert_eq!(got.body, sent.body);
        assert_eq!(got.size(), sent.body.len());
    }
}

/// Two writers committing to one space at once: seqs stay gap-free, each commit's seqs are contiguous, and the log
/// holds each writer's changes in its commit order.
pub async fn concurrent_writers_commit_in_order<S: SyncStore>(store: Arc<S>) {
    let (t, s) = fresh(&*store).await;
    let writer = |store: Arc<S>| async move {
        let d = DeviceId::new_random();
        let mut n = 0;
        let mut sent = Vec::new();
        for round in 0..15u64 {
            let changes: Vec<_> = (0..=round % 3)
                .map(|_| {
                    n += 1;
                    change(d, n, n.to_be_bytes().to_vec())
                })
                .collect();
            let out = commit(&*store, t, s, accepts(&changes)).await.unwrap();
            let seqs: Vec<u64> = out.seqs.iter().map(|q| q.unwrap().0).collect();
            assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "commit seqs not contiguous: {seqs:?}");
            assert_eq!(out.head.0, *seqs.last().unwrap());
            sent.extend(changes.into_iter().map(|c| c.change_id));
            tokio::task::yield_now().await;
        }
        sent
    };
    let a = tokio::spawn(writer(store.clone()));
    let b = tokio::spawn(writer(store.clone()));
    let (a, b) = (a.await.unwrap(), b.await.unwrap());

    let page = store.changes_after(t, s, Seq(0), Limit::rows(1000)).await.unwrap();
    let total = (a.len() + b.len()) as u64;
    assert_eq!(page.head, Seq(total));
    let seqs: Vec<u64> = page.changes.iter().map(|c| c.seq.0).collect();
    assert_eq!(seqs, (1..=total).collect::<Vec<_>>());
    for sent in [a, b] {
        let order: Vec<ChangeId> = page.changes.iter().map(|c| c.change_id).filter(|id| sent.contains(id)).collect();
        assert_eq!(order, sent);
    }
}

/// Dedupe by change id survives later writes; device sequences must go up by one, rejections included.
pub async fn dedupes_by_change_and_device_seq<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let c1 = change(d, 1, b"one".to_vec());
    commit(store, t, s, accepts(std::slice::from_ref(&c1))).await.unwrap();

    let mut w = store.begin_write(t, s).await.unwrap();
    let known = w.known_changes(&[c1.change_id, ChangeId::new_random()]).await.unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].change_id, c1.change_id);
    assert_eq!(known[0].device_id, d);
    assert_eq!(known[0].device_seq, DeviceSeq(1));
    assert_eq!(known[0].outcome, KnownOutcome::Accepted(Seq(1)));
    assert_eq!(w.device_seqs(&[d, DeviceId::new_random()]).await.unwrap(), vec![(d, DeviceSeq(1))]);
    drop(w);

    // The same change id again, even with the right device seq.
    let mut again = c1.clone();
    again.device_seq = DeviceSeq(2);
    let e = commit(store, t, s, accepts(&[again])).await.unwrap_err();
    assert!(matches!(e, StoreError::DuplicateChange(id) if id == c1.change_id), "{e:?}");
    // A gap, and a repeat of a used device seq.
    for n in [3, 1] {
        let e = commit(store, t, s, accepts(&[change(d, n, vec![])])).await.unwrap_err();
        assert!(
            matches!(e, StoreError::DeviceSeqGap { expected: DeviceSeq(2), got, .. } if got == DeviceSeq(n)),
            "{e:?}"
        );
        assert_eq!(e.kind(), ErrorKind::Invalid);
    }

    // A rejection uses up its device seq and is remembered; the next change gets the next seq.
    let rejected = Rejection {
        change_id: ChangeId::new_random(),
        device_id: d,
        device_seq: DeviceSeq(2),
        code: "forbidden".into(),
    };
    let c3 = change(d, 3, b"three".to_vec());
    let batch = CommitBatch {
        entries: vec![BatchEntry::Reject(rejected.clone()), BatchEntry::Accept(c3.clone())],
        ..CommitBatch::default()
    };
    let out = commit(store, t, s, batch).await.unwrap();
    assert_eq!(out.seqs, vec![None, Some(Seq(2))]);

    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.head(), Seq(2));
    let mut known = w.known_changes(&[rejected.change_id, c3.change_id]).await.unwrap();
    known.sort_by_key(|k| k.device_seq);
    assert_eq!(known[0].outcome, KnownOutcome::Rejected("forbidden".into()));
    assert_eq!(known[1].outcome, KnownOutcome::Accepted(Seq(2)));
    assert_eq!(w.device_seqs(&[d]).await.unwrap(), vec![(d, DeviceSeq(3))]);
}

/// A write dropped without commit, or a failed commit, leaves nothing behind and doesn't block the next writer.
pub async fn dropped_and_failed_writes_roll_back<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let mut w = store.begin_write(t, s).await.unwrap();
    w.known_changes(&[ChangeId::new_random()]).await.unwrap();
    drop(w);
    // A batch whose second entry has a gap: the first must not be written either.
    let bad = accepts(&[change(d, 1, vec![1]), change(d, 3, vec![3])]);
    assert!(commit(store, t, s, bad).await.is_err());
    let w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.head(), Seq(0));
    let out = w.commit(accepts(&[change(d, 1, vec![1])])).await.unwrap();
    assert_eq!(out.seqs, vec![Some(Seq(1))]);
    assert_eq!(store.changes_after(t, s, Seq(0), Limit::rows(10)).await.unwrap().changes.len(), 1);
}

/// Reading the log in pages by rows and by bytes.
pub async fn changes_after_pages<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    fill(store, t, s, 10, 100).await;
    let seqs = |p: &crate::ChangePage| p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>();

    let p = store.changes_after(t, s, Seq(0), Limit::rows(4)).await.unwrap();
    assert_eq!((seqs(&p), p.has_more, p.head), (vec![1, 2, 3, 4], true, Seq(10)));
    let p = store.changes_after(t, s, Seq(4), Limit::rows(4)).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![5, 6, 7, 8], true));
    let p = store.changes_after(t, s, Seq(8), Limit::rows(4)).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![9, 10], false));
    let p = store.changes_after(t, s, Seq(0), Limit { rows: 100, bytes: 250 }).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![1, 2], true));
    // One row always comes back, so a big change can't block delivery.
    let p = store.changes_after(t, s, Seq(2), Limit { rows: 100, bytes: 10 }).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![3], true));
    let p = store.changes_after(t, s, Seq(10), Limit::rows(4)).await.unwrap();
    assert!(p.changes.is_empty() && !p.has_more);
}

/// Pruning drops old changes, raises the floor, sends old cursors to bootstrap, and still refuses old retries.
pub async fn prune_raises_the_floor<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let changes = fill(store, t, s, 10, 8).await;
    assert_eq!(store.prune(t, s, Seq(6)).await.unwrap(), 5);
    assert_eq!(store.prune(t, s, Seq(6)).await.unwrap(), 0);
    assert_eq!(store.prune(t, s, Seq(3)).await.unwrap(), 0);
    let head = store.space_head(t, s).await.unwrap();
    assert_eq!((head.seq, head.floor), (Seq(10), Seq(6)));

    let p = store.changes_after(t, s, Seq(5), Limit::rows(100)).await.unwrap();
    assert_eq!(p.changes.first().map(|c| c.seq), Some(Seq(6)));
    let e = store.changes_after(t, s, Seq(3), Limit::rows(100)).await.unwrap_err();
    assert!(matches!(e, StoreError::Pruned { floor: Seq(6) }), "{e:?}");
    assert_eq!(e.kind(), ErrorKind::MustResync);

    let mut w = store.begin_write(t, s).await.unwrap();
    let known = w.known_changes(&[changes[0].change_id, changes[9].change_id]).await.unwrap();
    assert_eq!(known.len(), 1, "dedupe rows below the floor are pruned");
    drop(w);
    let mut old = changes[0].clone();
    old.change_id = ChangeId::new_random();
    let e = commit(store, t, s, accepts(&[old])).await.unwrap_err();
    assert!(matches!(e, StoreError::DeviceSeqGap { .. }), "{e:?}");

    // Pruning past the head clamps to head + 1.
    assert_eq!(store.prune(t, s, Seq(100)).await.unwrap(), 5);
    assert_eq!(store.space_head(t, s).await.unwrap().floor, Seq(11));
    let p = store.changes_after(t, s, Seq(10), Limit::rows(10)).await.unwrap();
    assert_eq!(p.changes, vec![]);
}

/// Members from creation and from commits.
pub async fn membership<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let owner = Member { account: AccountId::new_random(), role: 1, state: MemberState::Active };
    let ns = new_space(SpaceMode::Private, vec![owner]);
    let s = ns.id;
    store.create_space(t, ns).await.unwrap();
    assert_eq!(store.membership(t, s, owner.account).await.unwrap(), Some(owner));
    let guest = AccountId::new_random();
    assert_eq!(store.membership(t, s, guest).await.unwrap(), None);

    let invited = Member { account: guest, role: 40_000, state: MemberState::Invited };
    let promoted = Member { role: 2, ..owner };
    let batch = CommitBatch { members: vec![invited, promoted], ..CommitBatch::default() };
    commit(store, t, s, batch).await.unwrap();
    assert_eq!(store.membership(t, s, guest).await.unwrap(), Some(invited));
    let mut want = vec![invited, promoted];
    want.sort_by_key(|m| m.account);
    assert_eq!(store.members(t, s).await.unwrap(), want);

    let removed = Member { state: MemberState::Removed, ..invited };
    commit(store, t, s, CommitBatch { members: vec![removed], ..CommitBatch::default() }).await.unwrap();
    assert_eq!(store.membership(t, s, guest).await.unwrap(), Some(removed));
    assert!(store.membership(TenantId::new_random(), s, guest).await.unwrap().is_none());

    // The owner's active spaces list this one; the removed guest's don't.
    let other = new_space(SpaceMode::Readable, vec![promoted]);
    let o = other.id;
    store.create_space(t, other).await.unwrap();
    let mut want = vec![(s, promoted), (o, promoted)];
    want.sort_by_key(|(id, _)| *id);
    assert_eq!(store.account_spaces(t, owner.account).await.unwrap(), want);
    assert_eq!(store.account_spaces(t, guest).await.unwrap(), vec![]);
    assert_eq!(store.account_spaces(TenantId::new_random(), owner.account).await.unwrap(), vec![]);
}

/// Files are attached to spaces, idempotently, per tenant.
pub async fn blobs_attach_to_spaces<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Readable, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let blob = [7u8; 16];
    assert_eq!(store.blob_spaces(t, blob).await.unwrap(), vec![]);
    store.blob_attach(t, s, blob, 100, NOW_MS).await.unwrap();
    store.blob_attach(t, s, blob, 100, NOW_MS).await.unwrap();
    store.blob_attach(t, s2, blob, 100, NOW_MS).await.unwrap();
    store.blob_attach(t, s, [8u8; 16], 5, NOW_MS).await.unwrap();
    let mut want = vec![s, s2];
    want.sort_unstable();
    assert_eq!(store.blob_spaces(t, blob).await.unwrap(), want);
    assert_eq!(store.space_blob_bytes(t, s).await.unwrap(), 105);
    assert_eq!(store.blob_spaces(TenantId::new_random(), blob).await.unwrap(), vec![]);
}

/// Device keys: the identity is pinned at the first device, keys don't change, revoked devices stay out.
pub async fn devices_register_and_revoke<S: SyncStore>(store: &S) {
    use crate::DeviceRegistration as R;
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let (d1, d2) = (DeviceId::new_random(), DeviceId::new_random());
    let (id, other_id) = ([1u8; 32], [2u8; 32]);
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), None);
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS).await.unwrap(), R::Registered);
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS).await.unwrap(), R::Registered);
    assert_eq!(store.device_register(t, a, id, d1, [12; 32], vec![1], NOW_MS).await.unwrap(), R::KeyChanged);
    assert_eq!(store.device_register(t, a, other_id, d2, [21; 32], vec![2], NOW_MS).await.unwrap(), R::OtherIdentity);
    assert_eq!(store.device_register(t, a, id, d2, [21; 32], vec![2], NOW_MS).await.unwrap(), R::Registered);
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), Some([11; 32]));
    assert_eq!(store.device_key(t, AccountId::new_random(), d1).await.unwrap(), None, "per account");
    assert_eq!(store.device_key(TenantId::new_random(), a, d1).await.unwrap(), None, "per tenant");

    assert!(store.device_revoke(t, a, d1, NOW_MS).await.unwrap());
    assert!(!store.device_revoke(t, a, d1, NOW_MS).await.unwrap());
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), None);
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS).await.unwrap(), R::Revoked);
    assert_eq!(store.device_key(t, a, d2).await.unwrap(), Some([21; 32]));
}

/// Windows: published per stream and key, versioned, and their records readable without the write lock.
pub async fn windows_publish_and_read<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(3);
    let recs: Vec<RecordKey> = (0..3).map(|i| RecordKey { coll, rec: RecordId::new_v7(NOW_MS as u64 + i) }).collect();
    assert_eq!(store.window_get(t, "feed", "").await.unwrap(), None);
    assert_eq!(store.window_put(t, "feed", "", s, &recs, NOW_MS).await.unwrap(), 1);
    let reversed: Vec<_> = recs.iter().rev().copied().collect();
    assert_eq!(store.window_put(t, "feed", "", s, &reversed, NOW_MS).await.unwrap(), 2);
    assert_eq!(store.window_put(t, "feed", "account:x", s, &recs[..1], NOW_MS).await.unwrap(), 1);
    let w = store.window_get(t, "feed", "").await.unwrap().unwrap();
    assert_eq!((w.space, w.version, w.ids), (s, 2, reversed));
    assert_eq!(store.window_get(t, "feed", "account:x").await.unwrap().unwrap().ids, recs[..1].to_vec());
    assert_eq!(store.window_get(TenantId::new_random(), "feed", "").await.unwrap(), None);

    let w = store.begin_write(t, s).await.unwrap();
    let batch = CommitBatch {
        records: vec![RecordUpsert { key: recs[1], deleted: false, body: vec![7] }],
        ..CommitBatch::default()
    };
    w.commit(batch).await.unwrap();
    let got = store.records(t, s, &recs).await.unwrap();
    assert_eq!(
        got.iter().map(|r| r.as_ref().map(|r| r.body.clone())).collect::<Vec<_>>(),
        vec![None, Some(vec![7]), None]
    );
}

/// Recovery envelopes need the account's pinned identity, are kept per method, and replace older ones.
pub async fn recovery_envelopes<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let id = [5u8; 32];
    assert!(!store.recovery_set(t, a, id, "code", vec![1]).await.unwrap(), "no pinned identity yet");
    store.device_register(t, a, id, DeviceId::new_random(), [6; 32], vec![1], NOW_MS).await.unwrap();
    assert!(!store.recovery_set(t, a, [9; 32], "code", vec![1]).await.unwrap(), "another identity");
    assert!(store.recovery_set(t, a, id, "code", vec![1]).await.unwrap());
    assert!(store.recovery_set(t, a, id, "code", vec![2]).await.unwrap(), "replaced");
    assert!(store.recovery_set(t, a, id, "passkey", vec![3]).await.unwrap());
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), Some(vec![2]));
    assert_eq!(store.recovery(t, a, "passkey").await.unwrap(), Some(vec![3]));
    assert_eq!(store.recovery(t, a, "other").await.unwrap(), None);
    assert_eq!(store.recovery(TenantId::new_random(), a, "code").await.unwrap(), None, "per tenant");
}

/// Account cards sit next to the pinned identity and find their account by identity.
pub async fn account_cards<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let id = [3u8; 32];
    assert!(!store.account_card_set(t, a, id, vec![1]).await.unwrap(), "no pinned identity yet");
    assert_eq!(store.account_by_identity(t, id).await.unwrap(), None);
    store.device_register(t, a, id, DeviceId::new_random(), [4; 32], vec![1], NOW_MS).await.unwrap();
    assert!(!store.account_card_set(t, a, [9; 32], vec![1]).await.unwrap(), "another identity");
    assert!(store.account_card_set(t, a, id, vec![1]).await.unwrap());
    assert!(store.account_card_set(t, a, id, vec![2]).await.unwrap(), "replaced");
    assert_eq!(store.account_card(t, a).await.unwrap(), Some(vec![2]));
    assert_eq!(store.account_card(TenantId::new_random(), a).await.unwrap(), None, "per tenant");
    assert_eq!(store.account_by_identity(t, id).await.unwrap(), Some(a));
    assert_eq!(store.account_by_identity(TenantId::new_random(), id).await.unwrap(), None);
}

fn key_event(kind: KeyEventKind, index: Option<u64>, to: Option<AccountId>, from: AccountId, b: u8) -> NewKeyEvent {
    NewKeyEvent {
        kind,
        member_index: index,
        recipient: to,
        sender: from,
        epoch: u32::from(b),
        payload: vec![b; 3],
        created_ms: NOW_MS,
    }
}

/// Key events: their own gap-free seq per space, membership indexes taken once, members applied with them,
/// wrapped keys only for their account, pages that say how far they read.
pub async fn key_events_append_and_deliver<S: SyncStore>(store: &S) {
    use KeyEventKind::{Device, Epoch, Member as M};
    let t = TenantId::new_random();
    let (alice, bob, carol) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let ns = new_space(SpaceMode::Private, vec![Member { account: alice, role: 1, state: MemberState::Active }]);
    let s = ns.id;
    store.create_space(t, ns).await.unwrap();
    assert_eq!(store.key_head(t, s).await.unwrap(), Seq::ZERO);
    let missing = store.key_append(t, SpaceId::new_v7(1), KeyBatch::default()).await;
    assert!(matches!(missing, Err(StoreError::SpaceNotFound)));

    let batch = KeyBatch {
        events: vec![
            key_event(M, Some(0), None, alice, 1),
            key_event(M, Some(1), None, alice, 2),
            key_event(Epoch, None, Some(alice), alice, 3),
            key_event(Epoch, None, Some(bob), alice, 4),
        ],
        members: vec![Member { account: bob, role: 2, state: MemberState::Active }],
    };
    assert_eq!(store.key_append(t, s, batch).await.unwrap(), KeyAppend::Appended(vec![Seq(1), Seq(2), Seq(3), Seq(4)]));
    assert_eq!(store.membership(t, s, bob).await.unwrap().map(|m| m.role), Some(2));

    // Index 1 is taken: nothing of the batch is stored, members included.
    let clash = KeyBatch {
        events: vec![key_event(Device, None, None, bob, 5), key_event(M, Some(1), None, alice, 6)],
        members: vec![Member { account: carol, role: 2, state: MemberState::Active }],
    };
    assert_eq!(store.key_append(t, s, clash).await.unwrap(), KeyAppend::IndexTaken);
    assert_eq!(store.membership(t, s, carol).await.unwrap(), None);
    assert_eq!(store.key_head(t, s).await.unwrap(), Seq(4));

    let more = KeyBatch { events: vec![key_event(Device, None, None, bob, 7)], members: vec![] };
    assert_eq!(store.key_append(t, s, more).await.unwrap(), KeyAppend::Appended(vec![Seq(5)]));
    assert_eq!(store.membership_log(t, s).await.unwrap(), vec![vec![1; 3], vec![2; 3]]);

    let seqs = |p: &crate::KeyPage| p.events.iter().map(|e| e.seq.0).collect::<Vec<_>>();
    let all = store.key_events_after(t, s, alice, Seq::ZERO, 100).await.unwrap();
    assert_eq!((seqs(&all), all.upto, all.has_more), (vec![1, 2, 3, 5], Seq(5), false), "not bob's key");
    assert_eq!((all.events[2].kind, all.events[2].epoch, &all.events[2].payload), (Epoch, 3, &vec![3; 3]));
    let b = store.key_events_after(t, s, bob, Seq(2), 100).await.unwrap();
    assert_eq!((seqs(&b), b.upto), (vec![4, 5], Seq(5)));
    let first = store.key_events_after(t, s, carol, Seq::ZERO, 1).await.unwrap();
    assert_eq!((seqs(&first), first.upto, first.has_more), (vec![1], Seq(1), true));
    let rest = store.key_events_after(t, s, carol, first.upto, 1).await.unwrap();
    assert_eq!((seqs(&rest), rest.upto, rest.has_more), (vec![2], Seq(2), true));
    let tail = store.key_events_after(t, s, carol, Seq(2), 1).await.unwrap();
    assert_eq!((seqs(&tail), tail.upto, tail.has_more), (vec![5], Seq(5), false), "skips others' keys");
    let none = store.key_events_after(t, s, carol, Seq(9), 10).await.unwrap();
    assert_eq!((none.events.len(), none.upto), (0, Seq(9)));
    let other = store.key_events_after(TenantId::new_random(), s, alice, Seq::ZERO, 10).await.unwrap();
    assert!(other.events.is_empty(), "per tenant");
}

/// Materialised records: read under the write lock and paged for bootstrap.
pub async fn records_and_snapshot_pages<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(7);
    let mut recs: Vec<RecordId> = (0..5).map(|i| RecordId::new_v7(NOW_MS as u64 + i)).collect();
    recs.sort_unstable();
    let upserts = recs
        .iter()
        .map(|r| RecordUpsert { key: RecordKey { coll, rec: *r }, deleted: false, body: r.as_bytes().to_vec() })
        .collect();
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 1, vec![]))],
        records: upserts,
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();

    let gone = RecordUpsert { key: RecordKey { coll, rec: recs[1] }, deleted: true, body: vec![9] };
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 2, vec![]))],
        records: vec![gone],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();

    let mut w = store.begin_write(t, s).await.unwrap();
    let missing = RecordKey { coll, rec: RecordId::new_v7(1) };
    let rows =
        w.read_records(&[RecordKey { coll, rec: recs[0] }, missing, RecordKey { coll, rec: recs[1] }]).await.unwrap();
    assert_eq!(rows.len(), 3);
    let first = rows[0].as_ref().unwrap();
    assert_eq!((first.seq, first.deleted, first.body.as_slice()), (Seq(1), false, recs[0].as_bytes().as_slice()));
    assert!(rows[1].is_none());
    let tomb = rows[2].as_ref().unwrap();
    assert_eq!((tomb.seq, tomb.deleted, tomb.body.as_slice()), (Seq(2), true, [9u8].as_slice()));
    drop(w);

    let p1 = store.snapshot_page(t, s, coll, None, 2).await.unwrap();
    assert_eq!(p1.as_of, Seq(2));
    assert_eq!(p1.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[..2]);
    let p2 = store.snapshot_page(t, s, coll, p1.next, 2).await.unwrap();
    assert_eq!(p2.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[2..4]);
    let p3 = store.snapshot_page(t, s, coll, p2.next, 2).await.unwrap();
    assert_eq!(p3.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[4..]);
    assert_eq!(p3.next, None);
    assert_eq!(store.snapshot_page(t, s, CollectionId(8), None, 10).await.unwrap().records, vec![]);
}

/// Outbox events are written with the commit, claimed per feed in order, and removed when acknowledged.
pub async fn outbox_claim_and_ack<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let f = FeedId(format!("test-{}", ChangeId::new_random()));
    let g = FeedId(format!("test-{}", ChangeId::new_random()));
    let ev = |feed: &FeedId, p: u8| NewOutboxEvent { feed: feed.clone(), payload: vec![p] };
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(DeviceId::new_random(), 1, vec![]))],
        outbox: vec![ev(&f, 1), ev(&g, 9), ev(&f, 2), ev(&f, 3)],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();

    let all = store.outbox_claim(&f, OutboxPos::ZERO, 10).await.unwrap();
    assert_eq!(all.iter().map(|e| e.payload[0]).collect::<Vec<_>>(), vec![1, 2, 3]);
    assert!(all.windows(2).all(|w| w[0].pos < w[1].pos));
    assert!(all.iter().all(|e| e.feed == f && e.tenant == t && e.space == s && e.seq == Seq(1)));
    let after = store.outbox_claim(&f, all[0].pos, 1).await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].payload, vec![2]);

    assert_eq!(store.outbox_ack(&f, &[all[0].pos, all[1].pos]).await.unwrap(), 2);
    assert_eq!(store.outbox_ack(&f, &[all[0].pos]).await.unwrap(), 0);
    let rest = store.outbox_claim(&f, OutboxPos::ZERO, 10).await.unwrap();
    assert_eq!(rest.iter().map(|e| e.payload[0]).collect::<Vec<_>>(), vec![3]);
    // Another feed's positions can't be acknowledged through this one.
    let other = store.outbox_claim(&g, OutboxPos::ZERO, 10).await.unwrap();
    assert_eq!(store.outbox_ack(&f, &[other[0].pos]).await.unwrap(), 0);
    assert_eq!(store.outbox_claim(&g, OutboxPos::ZERO, 10).await.unwrap().len(), 1);
}

/// Only active spaces accept writes.
pub async fn status_blocks_writes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    for status in [SpaceStatus::ReadOnly, SpaceStatus::Frozen, SpaceStatus::Archived] {
        store.set_space_status(t, s, status).await.unwrap();
        assert_eq!(store.space(t, s).await.unwrap().unwrap().status, status);
        let e = store.begin_write(t, s).await.err().unwrap();
        assert!(matches!(e, StoreError::NotWritable(st) if st == status), "{e:?}");
        assert_eq!(e.kind(), ErrorKind::Forbidden);
    }
    store.set_space_status(t, s, SpaceStatus::Active).await.unwrap();
    assert!(store.begin_write(t, s).await.is_ok());
    let e = store.set_space_status(TenantId::new_random(), s, SpaceStatus::Frozen).await.unwrap_err();
    assert!(matches!(e, StoreError::SpaceNotFound), "{e:?}");
}

/// The same space id in two tenants is two spaces.
pub async fn tenants_are_isolated<S: SyncStore>(store: &S) {
    let ns = new_space(SpaceMode::Server, vec![]);
    let s = ns.id;
    let (a, b) = (TenantId::new_random(), TenantId::new_random());
    store.create_space(a, ns.clone()).await.unwrap();
    store.create_space(b, ns).await.unwrap();
    let d = DeviceId::new_random();
    let c = change(d, 1, b"a".to_vec());
    commit(store, a, s, accepts(std::slice::from_ref(&c))).await.unwrap();
    commit(store, a, s, accepts(&[change(d, 2, vec![])])).await.unwrap();
    // Same change id and device in the other tenant: not a duplicate there.
    let out = commit(store, b, s, accepts(&[c])).await.unwrap();
    assert_eq!(out.seqs, vec![Some(Seq(1))]);
    assert_eq!(store.space_head(a, s).await.unwrap().seq, Seq(2));
    assert_eq!(store.space_head(b, s).await.unwrap().seq, Seq(1));
}

/// Two stores opened on the same database (or one reopened) report the same, non-zero epoch.
pub async fn backend_epoch_is_stable<S: SyncStore>(first: &S, reopened: &S) {
    let e = first.backend_epoch().await.unwrap();
    assert_ne!(e.0, [0; 16]);
    assert_eq!(reopened.backend_epoch().await.unwrap(), e);
    reopened.migrate().await.unwrap();
    assert_eq!(reopened.backend_epoch().await.unwrap(), e);
}
