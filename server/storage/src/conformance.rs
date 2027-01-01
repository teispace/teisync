//! The conformance suite every backend runs (feature `conformance`).
//!
//! Each check makes its own tenant and spaces with random ids, so the checks can share one database and run
//! again on a database that already holds data. Call [`run_all`] from a backend's tests,
//! [`backend_epoch_is_stable`] with two stores opened on the same database, then [`restore_marks_device_seqs`] in
//! the same test (it changes the database's epoch, so nothing else may read it meanwhile), and, on a backend whose
//! transactions
//! can deadlock, [`deadlock_loser_runs_again`] with a [`LockHolder`] on its own connection.
//!
//! These are test functions: they panic on a failed check.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::many_single_char_names
)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq,
    SpaceId, Stamp, TenantId,
};

use crate::{
    AccountLimits, AccountUsage, ApiKeyRow, AuditEntry, BatchEntry, BucketId, BucketPage, BucketPos, BucketRead,
    BucketUpsert, ChangePage, CommitBatch, CommitOutcome, DeviceLink, Expect, FeedId, FeedStep, KeyAppend, KeyBatch,
    KeyEventKind, KnownOutcome, KvKey, KvLatest, KvLatestRow, KvPage, Limit, LinkStep, MAX_REFUSAL_MESSAGE, Member,
    MemberState, MonthsBehind, MutationSwitch, NewChange, NewKeyEvent, NewOutboxEvent, NewSession, NewSpace,
    OutboxEvent, OutboxPick, OutboxPos, OutboxState, PAGE_BYTES, ParentUpdate, RecordHead, RecordKey, RecordRow,
    RecordSlot, RecordUpsert, RecoveryPut, Rejection, ScheduledNotify, SearchTerm, SearchUpsert, SeriesKey,
    SessionRotation, ShareLink, ShareLive, ShareOpen, SpaceAuthor, SpaceInfo, SpaceInvite, SpaceLimits, SpaceMode,
    SpaceStatus, SpaceUpdate, SpaceWrite, StoreError, StoredChange, StoredFieldKey, SupportChange, SupportRequest,
    SupportState, SyncStore,
};

const NOW_MS: i64 = 1_765_000_000_000;

fn new_space(mode: SpaceMode, members: Vec<Member>) -> NewSpace {
    NewSpace {
        account: None,
        capped: false,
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
        series: None,
        kv: None,
        months: Vec::new(),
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
    store.ping().await.unwrap();
    spaces_are_created_once(&*store).await;
    commits_assign_gap_free_seqs(&*store).await;
    concurrent_writers_commit_in_order(store.clone()).await;
    dedupes_by_change_and_device_seq(&*store).await;
    refusals_keep_their_message(&*store).await;
    dropped_and_failed_writes_roll_back(&*store).await;
    changes_after_pages(&*store).await;
    space_authors_bind_once(&*store).await;
    series_index_and_delete(&*store).await;
    month_changes_by_month(&*store).await;
    pages_of_large_rows(&*store, None).await;
    months_mark_moves_once(&*store).await;
    kv_latest_keeps_the_newest_change(&*store).await;
    prune_keeps_the_latest_kv_changes(&*store).await;
    kv_reindex_indexes_older_changes(&*store).await;
    prune_raises_the_floor(&*store).await;
    membership(&*store).await;
    account_feed_lists_what_changed(&*store).await;
    records_and_snapshot_pages(&*store).await;
    record_redirects_round_trip(&*store).await;
    buckets_page_index_and_prune(&*store).await;
    search_rows_match_and_follow_writes(&*store).await;
    outbox_events_commit_with_writes(&*store).await;
    outbox_device_events(&*store).await;
    outbox_lease_ack_and_fail(&*store).await;
    outbox_redo_and_discard(&*store).await;
    outbox_leases_are_exclusive(store.clone()).await;
    status_blocks_writes(&*store).await;
    updates_a_space_in_one_step(&*store).await;
    children_inherit_their_parents_members(&*store).await;
    members_expire_ask_and_are_banned(&*store).await;
    tenants_are_isolated(&*store).await;
    blobs_attach_to_spaces(&*store).await;
    blob_lifecycle(&*store).await;
    blob_retention(&*store).await;
    blob_uploads_bind_to_their_first_uploader(&*store).await;
    devices_register_and_revoke(&*store).await;
    push_targets_per_device(&*store).await;
    notify_jobs_lease_once(store.clone()).await;
    notify_events_commit_with_the_job(&*store).await;
    scheduled_notify_fires_once(&*store).await;
    scheduled_notify_hears_its_channel(&*store).await;
    scheduled_notify_cap_holds_under_races(store.clone()).await;
    leases_keep_to_their_limit(&*store).await;
    lock_conflicts_are_run_again(store.clone()).await;
    notify_stats_count_the_backlog(&*store).await;
    windows_publish_and_read(&*store).await;
    window_versions_order_a_readers_windows(&*store).await;
    account_cards(&*store).await;
    recovery_envelopes(&*store).await;
    recovery_capped_family(&*store).await;
    recovery_capped_races(store.clone()).await;
    identity_repin_moves_the_account(&*store).await;
    identity_repin_races(store.clone()).await;
    device_links_step_once_and_lapse(&*store).await;
    contact_asks_step_once_and_lapse(&*store).await;
    space_invites_claim_once_and_lapse(&*store).await;
    share_links_open_count_and_lapse(&*store).await;
    share_links_open_once_under_races(store.clone()).await;
    sessions_rotate_and_end(&*store).await;
    sessions_grace_and_devices(&*store).await;
    sessions_end_account(&*store).await;
    api_keys_store_list_and_end(&*store).await;
    mutation_switches_put_list_and_delete(&*store).await;
    support_requests_decide_issue_and_end(&*store).await;
    key_events_append_and_deliver(&*store).await;
    mls_key_events_store_and_deliver(&*store).await;
    mls_trees_keep_the_newest(&*store).await;
    spaces_and_members_page(&*store).await;
    space_delete_removes_everything(&*store).await;
    account_erase_removes_the_account(&*store).await;
    purge_trash_empties_old_tombstones(&*store).await;
    trash_expiry_drops_tombstones_still_unchanged(&*store).await;
    space_limits_and_live_records(&*store).await;
    account_limits_and_totals_follow_spaces(&*store).await;
    account_totals_hold_under_concurrent_writers(store.clone()).await;
    audit_log_appends_and_pages(&*store).await;
    storage_size_names_every_sized_table(&*store).await;
    field_keys_are_made_once_and_stay_destroyed(&*store).await;
    field_keys_race_to_one_outcome(store.clone()).await;
}

/// A device's account in a space is bound by the first commit that names it and kept after (design §14.1, G1);
/// the binding reads under the lock and outside it, pages by device, names no account once its account is erased
/// (and stays taken), and goes with its space.
pub async fn space_authors_bind_once<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let mut devices: Vec<DeviceId> = (0..3).map(|_| DeviceId::new_random()).collect();
    devices.sort();
    let (d1, d2, d3) = (devices[0], devices[1], devices[2]);
    assert_eq!(store.space_authors(t, s, None, 10).await.unwrap(), Vec::<SpaceAuthor>::new());

    let bind = |device, account| SpaceAuthor { device, account };
    let batch = CommitBatch { authors: vec![bind(d1, alice), bind(d3, bob)], ..accepts(&[change(d1, 1, vec![1])]) };
    commit(store, t, s, batch).await.unwrap();
    // A second binding of d1 (to bob) changes nothing; d2 is new.
    let batch = CommitBatch { authors: vec![bind(d1, bob), bind(d2, alice)], ..accepts(&[change(d1, 2, vec![2])]) };
    commit(store, t, s, batch).await.unwrap();

    let all = store.space_authors(t, s, None, 10).await.unwrap();
    assert_eq!(all, vec![bind(d1, alice), bind(d2, alice), bind(d3, bob)]);
    assert_eq!(store.space_authors(t, s, None, 2).await.unwrap(), all[..2]);
    assert_eq!(store.space_authors(t, s, Some(d2), 10).await.unwrap(), all[2..]);
    let mut some = store.space_authors_of(t, s, &[d3, DeviceId::new_random(), d1]).await.unwrap();
    some.sort_by_key(|a| a.device);
    assert_eq!(some, vec![bind(d1, alice), bind(d3, bob)]);
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.authors(&[d2]).await.unwrap(), vec![bind(d2, alice)]);
    // A device writes for one account in every space of the tenant.
    assert_eq!(w.device_account(d3).await.unwrap(), Some(bob));
    assert_eq!(w.device_account(DeviceId::new_random()).await.unwrap(), None);
    drop(w);
    // Another space and another tenant don't see them.
    let (t2, s2) = fresh(store).await;
    assert_eq!(store.space_authors(t2, s2, None, 10).await.unwrap(), Vec::<SpaceAuthor>::new());
    assert_eq!(store.space_authors_of(t2, s, &[d1]).await.unwrap(), Vec::<SpaceAuthor>::new());

    // Erasing bob leaves his device bound to no account: lists leave it out, and nobody else can take it.
    store.account_erase(t, bob, format!("authors-{bob}"), true, vec![]).await.unwrap();
    assert_eq!(store.space_authors(t, s, None, 10).await.unwrap(), all[..2]);
    assert_eq!(store.space_authors_of(t, s, &[d3]).await.unwrap(), Vec::<SpaceAuthor>::new());
    let batch = CommitBatch { authors: vec![bind(d3, alice)], ..accepts(&[change(d1, 3, vec![3])]) };
    commit(store, t, s, batch).await.unwrap();
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.authors(&[d3]).await.unwrap(), vec![bind(d3, AccountId::nil())]);
    assert_eq!(w.device_account(d3).await.unwrap(), Some(AccountId::nil()));
    drop(w);
    // Deleting the space forgets them all.
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(store.space_authors(t, s, None, 10).await.unwrap(), Vec::<SpaceAuthor>::new());
}

/// The account feed lists the spaces that moved for an account since a time in the database's clock: commits,
/// status and parent changes, key appends and membership changes (its own, in any state, or a parent's), and children
/// that moved under a parent it belongs to; never untouched spaces or another account's.
pub async fn account_feed_lists_what_changed<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let a = AccountId::new_random();
    let active = Member { account: a, role: 1, state: MemberState::Active };
    let make = async |members: Vec<Member>, parent: Option<SpaceId>| {
        let ns = NewSpace { parent, ..new_space(SpaceMode::Readable, members) };
        let id = ns.id;
        store.create_space(t, ns).await.unwrap();
        id
    };
    let written = make(vec![active], None).await;
    let archived = make(vec![active], None).await;
    let left = make(vec![active], None).await;
    let keyed = make(vec![active], None).await;
    let untouched = make(vec![active], None).await;
    let attached = make(vec![active], None).await;
    let parent = make(vec![active], None).await;
    let quiet_child = make(vec![], Some(parent)).await;
    let busy_child = make(vec![], Some(parent)).await;
    let detached = make(vec![], Some(parent)).await;
    let deleted = make(vec![active], None).await;
    let deleted_child = make(vec![], Some(deleted)).await;
    let regroled = make(vec![active], None).await;
    let regroled_child = make(vec![], Some(regroled)).await;
    let someone_else = make(vec![Member { account: AccountId::new_random(), ..active }], None).await;

    let clock = store.account_spaces_since(t, a, None).await.unwrap();
    assert_eq!(clock.changed, vec![], "no time, no list");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let cursor = store.account_spaces_since(t, a, None).await.unwrap().now_ms.unwrap();
    assert!(cursor > clock.now_ms.unwrap());
    assert_eq!(store.account_spaces_since(t, a, Some(cursor)).await.unwrap().changed, vec![]);

    fill(store, t, written, 1, 8).await;
    store.set_space_status(t, archived, SpaceStatus::Archived).await.unwrap();
    let gone = Member { state: MemberState::Left, ..active };
    commit(store, t, left, CommitBatch { members: vec![gone], ..CommitBatch::default() }).await.unwrap();
    store.key_append(t, keyed, KeyBatch::default()).await.unwrap();
    let attach = SpaceUpdate { parent: ParentUpdate::Attach(parent), ..SpaceUpdate::default() };
    store.update_space(t, attached, attach).await.unwrap();
    fill(store, t, busy_child, 1, 8).await;
    let promoted = SpaceUpdate { members: vec![Member { role: 2, ..active }], ..SpaceUpdate::default() };
    store.update_space(t, regroled, promoted).await.unwrap();
    fill(store, t, someone_else, 1, 8).await;
    let invited = make(vec![Member { state: MemberState::Invited, ..active }], None).await;
    // Spaces it can't reach any more leave no row behind but a departure: a child that left its parent, a space
    // deleted (and the child it had, detached from it).
    let detach = SpaceUpdate { parent: ParentUpdate::Detach, ..SpaceUpdate::default() };
    store.update_space(t, detached, detach).await.unwrap();
    store.space_delete(t, deleted, vec![]).await.unwrap();

    let feed = store.account_spaces_since(t, a, Some(cursor)).await.unwrap();
    let mut want = vec![
        written,
        archived,
        left,
        keyed,
        attached,
        busy_child,
        regroled,
        regroled_child,
        invited,
        detached,
        deleted,
        deleted_child,
    ];
    want.sort();
    assert_eq!(feed.changed, want, "{untouched}, {quiet_child} and {someone_else} stay out");
    assert!(feed.now_ms.unwrap() >= cursor);
    assert_eq!(store.account_spaces_since(TenantId::new_random(), a, Some(cursor)).await.unwrap().changed, vec![]);
    let later = feed.now_ms.unwrap() + 60_000;
    assert_eq!(store.account_spaces_since(t, a, Some(later)).await.unwrap().changed, vec![]);
}

/// A space is created once, starts empty, and is invisible from other tenants.
pub async fn spaces_are_created_once<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let owner = Member { account: AccountId::new_random(), role: 1, state: MemberState::Active };
    let mut ns = new_space(SpaceMode::Private, vec![owner]);
    let parent = new_space(SpaceMode::Private, vec![]);
    store.create_space(t, parent.clone()).await.unwrap();
    ns.parent = Some(parent.id);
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
    assert_eq!(info.bytes, 0);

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
        message: Some("this role can't write here".into()),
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
    let message = rejected.message.clone();
    assert_eq!(known[0].outcome, KnownOutcome::Rejected { code: "forbidden".into(), message });
    assert_eq!(known[1].outcome, KnownOutcome::Accepted(Seq(2)));
    assert_eq!(w.device_seqs(&[d]).await.unwrap(), vec![(d, DeviceSeq(3))]);
}

/// A refusal keeps its message whole (up to the most a store takes, in any script), read under the space's lock and
/// outside it; one without a message says so, and an accepted change beside it has none.
pub async fn refusals_keep_their_message<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let longest = |c: &str| c.repeat(MAX_REFUSAL_MESSAGE / c.len());
    let messages = [
        Some("missing_ref: rsvp.event points at nothing, no live record of `event`".to_owned()),
        None,
        Some(String::new()),
        Some(longest("x")),
        Some(longest("क")),
        Some(longest("🙂")),
        Some("'quoted' \\ and\nbroken\t%_".to_owned()),
    ];
    let mut entries = Vec::new();
    let mut want = Vec::new();
    for (n, message) in (1..).zip(messages) {
        let code = "invalid".to_owned();
        let r = Rejection {
            change_id: ChangeId::new_random(),
            device_id: d,
            device_seq: DeviceSeq(n),
            code: code.clone(),
            message: message.clone(),
        };
        want.push((r.change_id, KnownOutcome::Rejected { code, message }));
        entries.push(BatchEntry::Reject(r));
    }
    let taken = change(d, entries.len() as u64 + 1, b"taken".to_vec());
    want.push((taken.change_id, KnownOutcome::Accepted(Seq(1))));
    entries.push(BatchEntry::Accept(taken));
    commit(store, t, s, CommitBatch { entries, ..CommitBatch::default() }).await.unwrap();

    let ids: Vec<ChangeId> = want.iter().map(|w| w.0).collect();
    let outside = store.known_changes(t, s, &ids).await.unwrap();
    let locked = store.begin_write(t, s).await.unwrap().known_changes(&ids).await.unwrap();
    for mut known in [outside, locked] {
        known.sort_by_key(|k| k.device_seq);
        assert_eq!(known.into_iter().map(|k| (k.change_id, k.outcome)).collect::<Vec<_>>(), want);
    }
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

/// `size` bytes that don't compress, different for each `n`.
fn noise(n: u64, size: usize) -> Vec<u8> {
    let mut x = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let words = std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()
    });
    words.flatten().take(size).collect()
}

/// A TCP relay to a database that counts the bytes the database sends, for [`pages_of_large_rows`]. It runs until the
/// process ends.
#[derive(Debug)]
pub struct Relay {
    /// Where to connect instead, as `host:port`.
    pub addr: String,
    sent: Arc<AtomicU64>,
}

impl Relay {
    /// Relays connections to `upstream` (`host:port`).
    pub fn to(upstream: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (sent, upstream) = (Arc::new(AtomicU64::new(0)), upstream.to_owned());
        let count = sent.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (client, server) = (client.unwrap(), TcpStream::connect(&upstream).unwrap());
                for s in [&client, &server] {
                    s.set_nodelay(true).unwrap();
                }
                let (up, down) = (server.try_clone().unwrap(), client.try_clone().unwrap());
                std::thread::spawn(move || relay(client, up, None));
                let count = count.clone();
                std::thread::spawn(move || relay(server, down, Some(&count)));
            }
        });
        Self { addr, sent }
    }

    /// The bytes the database sent so far.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::SeqCst)
    }
}

fn relay(mut from: TcpStream, mut to: TcpStream, count: Option<&AtomicU64>) {
    let mut buf = vec![0; 64 << 10];
    while let Ok(n @ 1..) = from.read(&mut buf) {
        if let Some(c) = count {
            c.fetch_add(n as u64, Ordering::SeqCst);
        }
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// What a read answers, having checked that the database sent little more than `bodies` bytes for it.
async fn reads<T>(
    relay: Option<&Relay>,
    read: impl Future<Output = Result<T, StoreError>>,
    bodies: impl Fn(&T) -> usize,
) -> T {
    let before = relay.map_or(0, Relay::sent);
    let got = read.await.unwrap();
    if let Some(relay) = relay {
        let (sent, bodies) = (relay.sent() - before, bodies(&got) as u64);
        assert!((bodies..bodies + (64 << 10)).contains(&sent), "sent {sent} bytes for {bodies} of bodies");
    }
    got
}

/// Pages of large rows (512 KiB each) end where the byte limit does: the same rows, order and `more` as ever, always
/// the first row, and nothing of the rows left out is read from the database. `relay`: the one `store` reads through.
#[allow(clippy::too_many_lines)] // one data set, every read of it
pub async fn pages_of_large_rows<S: SyncStore>(store: &S, relay: Option<&Relay>) {
    const ROW: usize = 512 << 10;
    const ROWS: u64 = 24;
    let (t, s) = fresh(store).await;
    let (d, coll) = (DeviceId::new_random(), CollectionId(5));
    let changes: Vec<NewChange> = (1..=ROWS)
        .map(|n| NewChange {
            // The newest key first, so key order isn't log order.
            kv: Some(KvLatest { key: KvKey { coll, key: [(ROWS - n) as u8; 16] }, lapses_ms: None }),
            months: vec![[(n % 2) as u8; 16]],
            ..change(d, n, noise(n, ROW))
        })
        .collect();
    commit(store, t, s, accepts(&changes)).await.unwrap();
    // Two rows fill a page exactly; a byte less leaves one; and the first comes whatever the limit.
    let limits = [(2 * ROW, 2u64), (2 * ROW - 1, 1), (2 * ROW + 1, 2), (1, 1), (0, 1)];
    let bodies = |c: &[StoredChange]| c.iter().map(|c| c.body.len()).sum::<usize>();
    let same = |got: &[StoredChange], want: Vec<u64>| {
        assert_eq!(got.iter().map(|c| c.seq.0).collect::<Vec<_>>(), want);
        for c in got {
            let of = &changes[c.seq.0 as usize - 1];
            assert_eq!((c.change_id, c.device_id, c.device_seq, c.hlc), (of.change_id, d, of.device_seq, of.hlc));
            assert!(c.body == of.body, "the body of {:?}", c.seq);
        }
    };
    for (bytes, n) in limits {
        let limit = Limit { rows: 500, bytes: bytes as u32 };
        let p = reads(relay, store.changes_after(t, s, Seq(3), limit), |p| bodies(&p.changes)).await;
        same(&p.changes, (4..4 + n).collect());
        assert_eq!((p.head, p.has_more), (Seq(ROWS), true));
        let p = reads(relay, store.month_changes(t, s, &[[1; 16]], Seq(1), limit), |p| bodies(&p.changes)).await;
        same(&p.changes, (0..n).map(|i| 3 + 2 * i).collect());
        assert_eq!((p.head, p.has_more), (Seq(ROWS), true));
        let p = reads(relay, store.kv_page(t, s, coll, Some([1; 16]), limit), |p| bodies(&p.changes)).await;
        same(&p.changes, (0..n).map(|i| ROWS - 2 - i).collect());
        assert_eq!((p.as_of, p.next), (Seq(ROWS), Some([1 + n as u8; 16])));
        // The last rows, over the limit or not, leave nothing after them.
        let (last, more) = (Seq(ROWS - n), false);
        let p = store.changes_after(t, s, last, limit).await.unwrap();
        assert_eq!((p.changes.len() as u64, p.has_more), (n, more));
        let p = store.month_changes(t, s, &[[0; 16], [1; 16]], last, limit).await.unwrap();
        assert_eq!((p.changes.len() as u64, p.has_more), (n, more));
        let p = store.kv_page(t, s, coll, Some([(ROWS - 1 - n) as u8; 16]), limit).await.unwrap();
        assert_eq!((p.changes.len() as u64, p.next), (n, None));
    }
    // Rows and bytes that run out together.
    let limit = Limit { rows: 2, bytes: 2 * ROW as u32 };
    let p = reads(relay, store.month_changes(t, s, &[[1; 16]], Seq(0), limit), |p| bodies(&p.changes)).await;
    assert_eq!((p.changes.len(), p.has_more), (2, true));

    let recs: Vec<RecordId> = (0..ROWS).map(|n| RecordId::from_bytes([n as u8 + 1; 16])).collect();
    let (rule, bucket) = (*ChangeId::new_random().as_bytes(), BucketId(*ChangeId::new_random().as_bytes()));
    let key = |n: usize| RecordKey { coll, rec: recs[n] };
    // Two of another collection live, the second a duplicate of the first.
    let live = |n: usize| RecordKey { coll: CollectionId(7), rec: recs[n] };
    let lives = [(0, None), (1, Some(recs[0]))].map(|(n, redirect_to)| RecordUpsert {
        key: live(n),
        deleted: false,
        body: vec![7; 10 + n],
        redirect_to,
    });
    let batch = CommitBatch {
        records: (0..recs.len())
            .map(|n| RecordUpsert { key: key(n), deleted: true, body: noise(n as u64, ROW), redirect_to: None })
            .chain(lives)
            .collect(),
        // The third record is out of the bucket: its body isn't read, and doesn't count.
        buckets: (0..recs.len())
            .map(|n| BucketUpsert { bucket, rule, key: key(n), present: n != 2, sort: None })
            .collect(),
        ..accepts(&[change(d, ROWS + 1, vec![0])])
    };
    commit(store, t, s, batch).await.unwrap();
    for (bytes, n) in limits {
        let limit = Limit { rows: 500, bytes: bytes as u32 };
        let after = BucketPos::inside(Seq(ROWS + 1), coll, recs[0]);
        let read = BucketRead { after, present_only: false, min_sort: None, limit };
        let size = |p: &BucketPage| p.rows.iter().filter_map(|r| r.body.as_ref()).map(Vec::len).sum();
        let p = reads(relay, store.bucket_page(t, s, bucket, read), size).await;
        // Record 1; if it fits, the third too (no body), and record 3 when two bodies fit.
        let last = if bytes < ROW { 1 } else { 1 + n as usize };
        let want: Vec<RecordKey> = (1..=last).map(key).collect();
        assert_eq!((p.rows.iter().map(|r| r.key).collect::<Vec<_>>(), p.more), (want, true));
        assert!(
            p.rows[0].body.as_deref() == Some(&noise(1, ROW)[..]) && p.rows.get(1).is_none_or(|r| r.body.is_none())
        );
    }

    // Reads without a byte limit of their own hold [`PAGE_BYTES`]: here, 16 rows of the 24.
    let full = PAGE_BYTES as usize / ROW;
    let sizes = |r: &[RecordRow]| r.iter().map(|r| r.body.len()).sum::<usize>();
    let named = |r: &[RecordRow]| r.iter().map(|r| r.key.rec).collect::<Vec<_>>();
    let p = reads(relay, store.snapshot_page(t, s, coll, None, Limit::page(500)), |p| sizes(&p.records)).await;
    assert_eq!((named(&p.records), p.as_of, p.next), (recs[..full].to_vec(), Seq(ROWS + 1), Some(recs[full - 1])));
    assert!(p.records.iter().enumerate().all(|(n, r)| r.body == noise(n as u64, ROW)));
    let p = reads(relay, store.snapshot_page(t, s, coll, p.next, Limit::page(500)), |p| sizes(&p.records)).await;
    assert_eq!((named(&p.records), p.next), (recs[full..].to_vec(), None));
    // And no more than asked for, where a byte limit is.
    for (bytes, n) in limits {
        let (limit, n) = (Limit { rows: 500, bytes: bytes as u32 }, n as usize);
        let p = reads(relay, store.snapshot_page(t, s, coll, Some(recs[0]), limit), |p| sizes(&p.records)).await;
        assert_eq!((named(&p.records), p.next), (recs[1..=n].to_vec(), Some(recs[n])));
        let p = store.snapshot_page(t, s, coll, Some(recs[ROWS as usize - 1 - n]), limit).await.unwrap();
        assert_eq!((p.records.len(), p.next), (n, None));
    }
    let p = reads(relay, store.trash_page(t, s, coll, None, 500), |p| sizes(p)).await;
    assert_eq!(named(&p), recs[..full]);
    assert_eq!(named(&store.trash_page(t, s, coll, Some(recs[full - 1]), 500).await.unwrap()), recs[full..]);
    let scan = store.records_scan(coll, Some((t, s, RecordId::nil())), 500);
    let p = reads(relay, scan, |p| p.iter().map(|r| r.row.body.len()).sum()).await;
    assert_eq!(p.iter().map(|r| (r.tenant, r.space, r.row.key.rec)).collect::<Vec<_>>(), {
        recs[..full].iter().map(|r| (t, s, *r)).collect::<Vec<_>>()
    });

    // By id: a slot per key in the keys' order, until every one is read or known to be missing.
    let read = |slots: &Vec<RecordSlot>| {
        slots.iter().map(|s| if let RecordSlot::Read(r) = s { r.body.len() } else { 0 }).sum::<usize>()
    };
    let none = RecordKey { coll, rec: RecordId::from_bytes([200; 16]) };
    let keys = [key(4), none, key(0), key(9), key(2)];
    for (bytes, n) in limits {
        let (mut left, mut rounds) = (keys.to_vec(), 0);
        while !left.is_empty() {
            let asked = std::mem::take(&mut left);
            let slots = reads(relay, store.records_within(t, s, &asked, bytes as u32), read).await;
            assert_eq!(slots.len(), asked.len());
            assert!(read(&slots) <= n as usize * ROW, "no more than fits");
            for (k, slot) in asked.iter().zip(slots) {
                match slot {
                    RecordSlot::Read(r) => {
                        let at = recs.iter().position(|rec| *rec == k.rec).unwrap();
                        assert!(r.key == *k && r.deleted && r.body == noise(at as u64, ROW));
                    }
                    RecordSlot::Missing => assert_eq!(*k, none),
                    RecordSlot::Left => left.push(*k),
                }
            }
            assert!(left.len() < asked.len(), "each round reads something");
            rounds += 1;
        }
        assert!(rounds >= 4 / n, "{rounds} rounds of {n}");
    }
    assert_eq!(store.records_within(t, s, &[none], 0).await.unwrap(), [RecordSlot::Missing]);
    assert_eq!(store.records_within(t, s, &[], 0).await.unwrap(), []);

    // What they are without a body, in the keys' order: also for more keys than one statement names.
    let mut w = store.begin_write(t, s).await.unwrap();
    let head = |bytes: usize, deleted, redirect_to| Some(RecordHead { bytes: bytes as u64, deleted, redirect_to });
    let whole = head(ROW, true, None);
    let heads = reads(relay, w.record_heads(&keys, u64::MAX), |_| 0).await;
    assert_eq!(heads, [whole, None, whole, whole, whole]);
    let heads = w.record_heads(&[live(1), key(1), live(0)], u64::MAX).await.unwrap();
    assert_eq!(heads, [head(11, false, Some(recs[0])), whole, head(10, false, None)]);
    let absent = (0..5000_u64).map(|n| RecordKey { coll, rec: RecordId::new_v7(n) });
    let many: Vec<RecordKey> = absent.chain([key(1)]).collect();
    let heads = w.record_heads(&many, 0).await.unwrap();
    assert!(heads.len() == 5001 && heads[..5000].iter().all(Option::is_none) && heads[5000] == whole);
    assert_eq!(w.record_heads(&[], 0).await.unwrap(), []);
    // Another collection's record under the same id is another record.
    let other = RecordKey { coll: CollectionId(6), rec: recs[0] };
    assert_eq!(w.record_heads(&[other], u64::MAX).await.unwrap(), [None]);
    // The list may end once the records take more than asked for, and not before.
    for (most, n) in [(0, 1), (ROW as u64, 3), (2 * ROW as u64, 4), (4 * ROW as u64, 5)] {
        let heads = w.record_heads(&keys, most).await.unwrap();
        assert!(
            heads.len() >= n && heads[..] == [whole, None, whole, whole, whole][..heads.len()],
            "{most}: {heads:?}"
        );
    }
    drop(w);

    // Key events and outbox events.
    let alice = AccountId::new_random();
    let payload = |n: usize| noise(n as u64, ROW);
    let event = |n: usize| NewKeyEvent { payload: payload(n), ..key_event(KeyEventKind::Device, None, None, alice, 1) };
    let half = |from: usize| KeyBatch { events: (from..from + 10).map(event).collect(), ..KeyBatch::default() };
    store.key_append(t, s, half(0)).await.unwrap();
    store.key_append(t, s, half(10)).await.unwrap();
    let size = |p: &crate::KeyPage| p.events.iter().map(|e| e.payload.len()).sum();
    let p = reads(relay, store.key_events_after(t, s, alice, Seq::ZERO, Limit::page(500)), size).await;
    assert_eq!((p.events.len(), p.upto, p.has_more), (full, Seq(full as u64), true));
    assert!(p.events.iter().enumerate().all(|(n, e)| e.seq == Seq(n as u64 + 1) && e.payload == payload(n)));
    let p = reads(relay, store.key_events_after(t, s, alice, p.upto, Limit::page(500)), size).await;
    assert_eq!((p.events.len(), p.upto, p.has_more), (20 - full, Seq(20), false));

    for (bytes, n) in limits {
        let limit = Limit { rows: 500, bytes: bytes as u32 };
        let p = reads(relay, store.key_events_after(t, s, alice, Seq(3), limit), size).await;
        assert_eq!((p.events.len() as u64, p.upto, p.has_more), (n, Seq(3 + n), true));
        let p = store.key_events_after(t, s, alice, Seq(20 - n), limit).await.unwrap();
        assert_eq!((p.events.len() as u64, p.upto, p.has_more), (n, Seq(20), false));
    }

    let feed = FeedId(format!("large-{}", ChangeId::new_random()));
    store.feed_put(&feed, "{}", NOW_MS).await.unwrap();
    let outbox =
        (0..20).map(|n| NewOutboxEvent { feed: feed.clone(), at_ms: NOW_MS, entry: None, payload: payload(n) });
    let batch = CommitBatch { outbox: outbox.collect(), ..accepts(&[change(d, ROWS + 2, vec![0])]) };
    commit(store, t, s, batch).await.unwrap();
    let size = |p: &Vec<OutboxEvent>| p.iter().map(|e| e.payload.len()).sum();
    let pending = |after| store.outbox_read(&feed, OutboxState::Pending, after, 500);
    let p = reads(relay, pending(OutboxPos::ZERO), size).await;
    assert_eq!(p.len(), full);
    assert!(p.iter().enumerate().all(|(n, e)| e.payload == payload(n)));
    assert_eq!(pending(p[full - 1].pos).await.unwrap().len(), 20 - full);
    let leased = reads(relay, store.outbox_lease(&feed, NOW_MS, 1000, 500), size).await;
    assert_eq!(leased.iter().map(|e| (e.pos, e.attempts)).collect::<Vec<_>>(), {
        p.iter().map(|e| (e.pos, 1)).collect::<Vec<_>>()
    });
    // The rest of the space's events wait for these.
    store.outbox_ack(&feed, &leased.iter().map(|e| e.pos).collect::<Vec<_>>(), NOW_MS).await.unwrap();
    assert_eq!(store.outbox_lease(&feed, NOW_MS, 1000, 500).await.unwrap().len(), 20 - full);
    assert!(store.feed_delete(&feed).await.unwrap());
}

/// Series (design §9b): chunk changes are indexed by series; deleting a series drops its changes from the log and
/// the byte count, leaves its other changes and other series alone, and is remembered so later chunks are refused.
pub async fn series_index_and_delete<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let ride = |b: u8| SeriesKey { coll: CollectionId(2), parent: RecordId::from_bytes([b; 16]) };
    let (track, other, log) =
        (ride(1), ride(2), SeriesKey { coll: CollectionId(3), parent: RecordId::from_bytes([1; 16]) });
    let chunk =
        |n: u64, key: SeriesKey, seq: u64| NewChange { series: Some((key, seq)), ..change(d, n, vec![n as u8; 10]) };
    // seq 1: a plain change; 2–4: the track; 5: another ride's; 6: another collection under the same parent.
    let first = vec![change(d, 1, vec![0; 7]), chunk(2, track, 1), chunk(3, track, 2), chunk(4, track, 3)];
    commit(store, t, s, accepts(&first)).await.unwrap();
    commit(store, t, s, accepts(&[chunk(5, other, 1), chunk(6, log, 1)])).await.unwrap();
    let bytes = |info: Option<SpaceInfo>| info.unwrap().bytes;
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 57);

    let rows = store.series_chunks(t, s, track, None, 10).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| (r.seq, r.change.0, r.bytes)).collect::<Vec<_>>(),
        vec![(1, 2, 10), (2, 3, 10), (3, 4, 10)]
    );
    let page = store.series_chunks(t, s, track, Some((1, Seq(2))), 1).await.unwrap();
    assert_eq!(page.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![2]);
    assert_eq!(store.series_chunks(t, s, ride(9), None, 10).await.unwrap(), []);
    assert_eq!(store.series_chunks(TenantId::new_random(), s, track, None, 10).await.unwrap(), []);

    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.series_deleted(&[track, other]).await.unwrap(), []);
    drop(w);

    // seq 7 deletes the track (and a series that never had chunks).
    let batch = CommitBatch { series_deleted: vec![track, ride(8)], ..accepts(&[change(d, 7, vec![0; 5])]) };
    let out = commit(store, t, s, batch).await.unwrap();
    assert_eq!(out.head, Seq(7));
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 57 - 30 + 5, "the track's bytes leave the count");
    let p = store.changes_after(t, s, Seq::ZERO, Limit::rows(100)).await.unwrap();
    assert_eq!(p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>(), vec![1, 5, 6, 7]);
    assert!(!p.has_more);
    // Paging past the holes still reaches the head.
    let p = store.changes_after(t, s, Seq(1), Limit::rows(1)).await.unwrap();
    assert_eq!((p.changes[0].seq, p.has_more), (Seq(5), true));
    assert_eq!(store.series_chunks(t, s, track, None, 10).await.unwrap(), []);
    assert_eq!(store.series_chunks(t, s, other, None, 10).await.unwrap().len(), 1);
    assert_eq!(store.series_chunks(t, s, log, None, 10).await.unwrap().len(), 1);

    let mut w = store.begin_write(t, s).await.unwrap();
    let mut gone = w.series_deleted(&[track, other, ride(8), log]).await.unwrap();
    gone.sort();
    assert_eq!(gone, vec![track, ride(8)]);
    // A retry of a dropped chunk still gets its answer from the dedupe record.
    let known = w.known_changes(&[first[1].change_id]).await.unwrap();
    assert_eq!(known.len(), 1);
    drop(w);
    // Deleting again is harmless.
    commit(store, t, s, CommitBatch { series_deleted: vec![track], ..accepts(&[change(d, 8, vec![1])]) })
        .await
        .unwrap();
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 33);

    // Pruning drops index rows below the floor; deleting the space drops everything.
    store.prune(t, s, Seq(6)).await.unwrap();
    assert_eq!(store.series_chunks(t, s, other, None, 10).await.unwrap(), []);
    assert_eq!(store.series_chunks(t, s, log, None, 10).await.unwrap().len(), 1);
    store.space_delete(t, s, vec![]).await.unwrap();
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Readable, vec![]) })
        .await
        .unwrap();
    assert_eq!(store.series_chunks(t, s, log, None, 10).await.unwrap(), []);
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.series_deleted(&[track]).await.unwrap(), []);
}

/// Load by recency in private spaces (design §6.3, §7.2): sealed changes are indexed under each blinded month of
/// their months index (16 bytes); a read by buckets pages in seq order, names a change once, and skips one that left
/// the log.
pub async fn month_changes_by_month<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let at = |n: u64, months: &[u8]| NewChange {
        months: months.iter().map(|m| [*m; 16]).collect(),
        ..change(d, n, vec![n as u8; 4])
    };
    let ride = SeriesKey { coll: CollectionId(2), parent: RecordId::from_bytes([1; 16]) };
    // seq 1: March; 2: March and May; 3: none; 4: May; 5: a ride's chunk, of July.
    let first =
        [at(1, &[3]), at(2, &[3, 5]), at(3, &[]), at(4, &[5]), NewChange { series: Some((ride, 1)), ..at(5, &[7]) }];
    commit(store, t, s, accepts(&first)).await.unwrap();
    let seqs = |p: &ChangePage| p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>();
    let read = |months: &'static [[u8; 16]], after: u64, rows: u32| {
        store.month_changes(t, s, months, Seq(after), Limit::rows(rows))
    };
    let p = read(&[[3; 16]], 0, 10).await.unwrap();
    assert_eq!((seqs(&p), p.has_more, p.head), (vec![1, 2], false, Seq(5)));
    assert_eq!(p.changes[1].body, vec![2; 4]);
    assert_eq!(
        seqs(&read(&[[3; 16], [5; 16]], 0, 10).await.unwrap()),
        vec![1, 2, 4],
        "a change under two months comes once"
    );
    let p = read(&[[3; 16], [5; 16]], 0, 1).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![1], true));
    let p = read(&[[3; 16], [5; 16]], 1, 1).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![2], true));
    let p = read(&[[3; 16], [5; 16]], 2, 1).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![4], false));
    assert_eq!(seqs(&read(&[[1; 16], [9; 16]], 0, 10).await.unwrap()), Vec::<u64>::new());
    assert_eq!(seqs(&read(&[], 0, 10).await.unwrap()), Vec::<u64>::new());
    // By bytes: at least one change, and no more once past the limit.
    let p = store.month_changes(t, s, &[[3; 16], [5; 16]], Seq::ZERO, Limit { rows: 10, bytes: 5 }).await.unwrap();
    assert_eq!((seqs(&p), p.has_more), (vec![1], true));
    assert!(matches!(
        store.month_changes(TenantId::new_random(), s, &[[3; 16]], Seq::ZERO, Limit::rows(10)).await,
        Err(StoreError::SpaceNotFound)
    ));
    // A change a node took without indexing it is indexed later (the back-fill); rows already there stay once.
    let space = store.space(t, s).await.unwrap().unwrap();
    let behind = MonthsBehind { space, indexed: Seq::ZERO };
    let rows = [(Seq(3), [9; 16]), (Seq(1), [3; 16])];
    assert_eq!(store.index_months(t, &behind, Seq(3), &rows).await.unwrap(), Some(1));
    assert_eq!(seqs(&read(&[[9; 16]], 0, 10).await.unwrap()), vec![3]);
    assert_eq!(seqs(&read(&[[3; 16]], 0, 10).await.unwrap()), vec![1, 2], "seq 1 is under March once");
    // Pruning drops what it prunes from the index too (a read past the floor finds nothing of it).
    store.prune(t, s, Seq(2)).await.unwrap();
    assert_eq!(seqs(&read(&[[3; 16]], 0, 10).await.unwrap()), vec![2]);
    // A deleted series' chunk leaves the log, and its month with it.
    assert_eq!(seqs(&read(&[[7; 16]], 0, 10).await.unwrap()), vec![5]);
    commit(store, t, s, CommitBatch { series_deleted: vec![ride], ..accepts(&[at(6, &[])]) }).await.unwrap();
    assert_eq!(seqs(&read(&[[7; 16]], 0, 10).await.unwrap()), Vec::<u64>::new());
    // Deleting the space drops its index.
    store.space_delete(t, s, vec![]).await.unwrap();
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Private, vec![]) })
        .await
        .unwrap();
    assert_eq!(seqs(&read(&[[3; 16], [5; 16]], 0, 10).await.unwrap()), Vec::<u64>::new());
}

/// The months back-fill's mark (design §6.3): private spaces whose head is past it are listed, it moves only from where
/// it was read and only on the space that was read, with its rows or not at all, and it goes with the space.
pub async fn months_mark_moves_once<S: SyncStore>(store: &S) {
    let (t, readable) = fresh(store).await;
    let made = |id: SpaceId, created_ms: i64| NewSpace { id, created_ms, ..new_space(SpaceMode::Private, vec![]) };
    let mut ids = [SpaceId::new_v7(NOW_MS as u64), SpaceId::new_v7(NOW_MS as u64)];
    ids.sort();
    let [a, z] = ids;
    for id in ids {
        store.create_space(t, made(id, NOW_MS)).await.unwrap();
    }
    let d = DeviceId::new_random();
    let commit_n = async |s: SpaceId, from: u64, n: u64| {
        let changes: Vec<NewChange> = (from..from + n).map(|i| change(d, i, vec![1])).collect();
        commit(store, t, s, accepts(&changes)).await.unwrap();
    };
    commit_n(readable, 1, 1).await;
    assert_eq!(store.months_behind(t, None, 10).await.unwrap(), [], "a private space without changes isn't behind");
    commit_n(a, 1, 4).await;
    commit_n(z, 1, 1).await;
    let behind = store.months_behind(t, None, 10).await.unwrap();
    let marks = |b: &[MonthsBehind]| b.iter().map(|b| (b.space.id, b.space.seq, b.indexed)).collect::<Vec<_>>();
    assert_eq!(marks(&behind), [(a, Seq(4), Seq(0)), (z, Seq(1), Seq(0))], "private spaces only");
    assert_eq!(Some(&behind[0].space), store.space(t, a).await.unwrap().as_ref());
    assert_eq!(marks(&store.months_behind(t, None, 1).await.unwrap()), [(a, Seq(4), Seq(0))]);
    assert_eq!(marks(&store.months_behind(t, Some(a), 10).await.unwrap()), [(z, Seq(1), Seq(0))]);
    assert_eq!(store.months_behind(TenantId::new_random(), None, 10).await.unwrap(), []);

    let found = async |month: u8| {
        let p = store.month_changes(t, a, &[[month; 16]], Seq::ZERO, Limit::rows(10)).await.unwrap();
        p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>()
    };
    let first = &behind[0];
    assert_eq!(store.index_months(t, first, Seq(5), &[(Seq(1), [8; 16])]).await.unwrap(), None, "past the head");
    assert_eq!(store.index_months(t, first, Seq(2), &[(Seq(1), [3; 16])]).await.unwrap(), Some(1));
    let second = store.months_behind(t, None, 1).await.unwrap().remove(0);
    assert_eq!(second.indexed, Seq(2));
    // Another node still at the first mark writes neither its rows nor its mark.
    assert_eq!(store.index_months(t, first, Seq(4), &[(Seq(3), [8; 16])]).await.unwrap(), None);
    assert_eq!((found(3).await, found(8).await), (vec![1], vec![]));
    // Changes without a months index move the mark alone, and a space at its head isn't listed.
    assert_eq!(store.index_months(t, &second, Seq(4), &[]).await.unwrap(), Some(0));
    assert_eq!(marks(&store.months_behind(t, None, 10).await.unwrap()), [(z, Seq(1), Seq(0))]);
    // A later change, whichever node took it, lists it again from the mark.
    commit_n(a, 5, 1).await;
    assert_eq!(marks(&store.months_behind(t, None, 1).await.unwrap()), [(a, Seq(5), Seq(4))]);

    // A space made anew under its id has no mark, and what was read of the old one doesn't move it.
    store.space_delete(t, a, vec![]).await.unwrap();
    assert_eq!(store.index_months(t, first, Seq(2), &[(Seq(1), [8; 16])]).await.unwrap(), None, "deleted");
    store.create_space(t, made(a, NOW_MS + 1)).await.unwrap();
    commit_n(a, 1, 4).await;
    assert_eq!(marks(&store.months_behind(t, None, 1).await.unwrap()), [(a, Seq(4), Seq(0))]);
    assert_eq!(store.index_months(t, first, Seq(4), &[(Seq(1), [8; 16])]).await.unwrap(), None, "made anew");
    assert_eq!(marks(&store.months_behind(t, None, 1).await.unwrap()), [(a, Seq(4), Seq(0))]);
    assert_eq!(found(8).await, Vec::<u64>::new());
}

/// The seqs of the changes `s` keeps, from its floor.
async fn log_seqs<S: SyncStore>(store: &S, t: TenantId, s: SpaceId) -> Vec<u64> {
    let after = Seq(store.space_head(t, s).await.unwrap().floor.0.saturating_sub(1));
    let p = store.changes_after(t, s, after, Limit::rows(100)).await.unwrap();
    p.changes.iter().map(|c| c.seq.0).collect()
}

/// kv collections that keep only their latest entries (design §5): a key keeps the change with the highest stamp and
/// the others leave the log and the byte count, whatever order they arrive in; a lapsed key's change goes at expiry;
/// the change at the head always stays, so a device behind always finds the head in the log, and a late one kept
/// there goes once a change follows; other keys, collections and spaces are left alone.
pub async fn kv_latest_keeps_the_newest_change<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (a, b) = (DeviceId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]));
    let key = |coll: u32, k: u8| KvKey { coll: CollectionId(coll), key: [k; 16] };
    // A put of `k` stamped at `ms`, lapsing a second later, `size` bytes.
    let put = |d: DeviceId, n: u64, ms: u64, k: KvKey, size: usize| NewChange {
        hlc: Hlc::new(ms, 0),
        kv: Some(KvLatest { key: k, lapses_ms: Some(ms + 1_000) }),
        ..change(d, n, vec![n as u8; size])
    };
    let bytes = |info: Option<SpaceInfo>| info.unwrap().bytes;

    // 1: k1; 2: a plain change; 3: k2; 4: k1 again, newer: 1 goes.
    let first = put(a, 1, 100, key(5, 1), 10);
    commit(store, t, s, accepts(&[first.clone(), change(a, 2, vec![0; 7]), put(a, 3, 100, key(5, 2), 10)]))
        .await
        .unwrap();
    commit(store, t, s, accepts(&[put(a, 4, 200, key(5, 1), 11)])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![2, 3, 4]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 7 + 10 + 11);
    // 5: k1 from a device that was offline, stamped before 4: it loses at once. 6: a plain change.
    commit(store, t, s, accepts(&[put(b, 1, 150, key(5, 1), 12), change(b, 2, vec![0; 1])])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![2, 3, 4, 6]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 7 + 10 + 11 + 1);
    // 7: another late one, at the head: it stays (devices merge it away) until a later change follows.
    commit(store, t, s, accepts(&[put(b, 3, 160, key(5, 1), 13)])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![2, 3, 4, 6, 7]);
    // 8 and 9 in one commit write k2: 9 (same time, a device that sorts higher) wins, and 3 and 8 go, and 7 with
    // them. 10: the same key digest in another collection stays.
    let batch = accepts(&[put(a, 5, 300, key(5, 2), 3), put(b, 4, 300, key(5, 2), 4), put(a, 6, 50, key(6, 2), 5)]);
    let out = commit(store, t, s, batch).await.unwrap();
    assert_eq!(out.head, Seq(10));
    assert_eq!(log_seqs(store, t, s).await, vec![2, 4, 6, 9, 10]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 7 + 11 + 1 + 4 + 5);
    // A retry of a dropped change still gets its answer from the dedupe record.
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.known_changes(&[first.change_id]).await.unwrap().len(), 1);
    drop(w);

    // Expiry: 10 lapsed at 1 050, 4 at 1 200, 9 at 1 300. 10 is the head and stays until a change follows it.
    assert_eq!(store.kv_expire(t, s, 1_000, 10).await.unwrap(), 0);
    assert_eq!(store.kv_expire(t, s, 1_100, 10).await.unwrap(), 0);
    commit(store, t, s, accepts(&[change(a, 7, vec![0; 2])])).await.unwrap();
    // The limit holds, the soonest first.
    assert_eq!(store.kv_expire(t, s, 1_250, 1).await.unwrap(), 1);
    assert_eq!(log_seqs(store, t, s).await, vec![2, 4, 6, 9, 11]);
    assert_eq!(store.kv_expire(t, s, 1_250, 10).await.unwrap(), 1);
    assert_eq!(log_seqs(store, t, s).await, vec![2, 6, 9, 11]);
    // 12: k3, lapsing at 1 400, at the head: 9 goes, 12 stays.
    commit(store, t, s, accepts(&[put(a, 8, 400, key(5, 3), 2)])).await.unwrap();
    assert_eq!(store.kv_expire(t, s, 1_500, 10).await.unwrap(), 1);
    assert_eq!(log_seqs(store, t, s).await, vec![2, 6, 11, 12]);
    // 13: a late k3 at the head stays; 14, a plain change, leaves it; expiry drops it now that it isn't the head.
    commit(store, t, s, accepts(&[put(b, 5, 390, key(5, 3), 3)])).await.unwrap();
    commit(store, t, s, accepts(&[change(b, 6, vec![0; 1])])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![2, 6, 11, 12, 13, 14]);
    assert_eq!(store.kv_expire(t, s, 1_300, 10).await.unwrap(), 1);
    assert_eq!(log_seqs(store, t, s).await, vec![2, 6, 11, 12, 14]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 7 + 1 + 2 + 2 + 1);
    assert!(matches!(store.kv_expire(TenantId::new_random(), s, 1_500, 10).await, Err(StoreError::SpaceNotFound)));
    // 15: k1 again, after its change lapsed, with no TTL: it never lapses, and 12 goes.
    let never = NewChange { kv: Some(KvLatest { key: key(5, 1), lapses_ms: None }), ..put(a, 9, 120, key(5, 1), 6) };
    commit(store, t, s, accepts(&[never])).await.unwrap();
    assert_eq!(store.kv_expire(t, s, u64::MAX >> 2, 10).await.unwrap(), 1);
    assert_eq!(log_seqs(store, t, s).await, vec![2, 6, 11, 14, 15]);

    // Pruning keeps the index and the kept change (below the floor): an older write of the key loses to it, and
    // stays only as the head. Deleting the space forgets the index: a later write of the key is kept as new.
    store.prune(t, s, Seq(16)).await.unwrap();
    commit(store, t, s, accepts(&[put(a, 10, 10, key(5, 1), 2)])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![16]);
    let kept = store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap();
    assert_eq!(kept.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>(), vec![15]);
    store.space_delete(t, s, vec![]).await.unwrap();
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Readable, vec![]) })
        .await
        .unwrap();
    commit(store, t, s, accepts(&[put(a, 1, 10, key(5, 1), 2)])).await.unwrap();
    assert_eq!(log_seqs(store, t, s).await, vec![1]);
}

/// A prune leaves the change each key of a latest kv collection keeps, below the floor too, with its bytes;
/// `kv_page` reads them by key digest, a collection at a time, in pages (rows and bytes); a newer write or a lapse still drops them.
pub async fn prune_keeps_the_latest_kv_changes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let a = DeviceId::from_bytes([1; 16]);
    let key = |coll: u32, k: u8| KvKey { coll: CollectionId(coll), key: [k; 16] };
    let put = |n: u64, ms: u64, k: KvKey, lapses_ms: Option<u64>, size: usize| NewChange {
        hlc: Hlc::new(ms, 0),
        kv: Some(KvLatest { key: k, lapses_ms }),
        ..change(a, n, vec![n as u8; size])
    };
    let bytes = |info: Option<SpaceInfo>| info.unwrap().bytes;
    let seqs = |p: &KvPage| p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>();

    // 1: k2 of collection 5, lapsing; 2: plain; 3: k1 of 5, for good; 4: k1 of 6; 5: plain.
    let first = put(1, 100, key(5, 2), Some(1_100), 10);
    let batch = [
        first.clone(),
        change(a, 2, vec![0; 7]),
        put(3, 100, key(5, 1), None, 10),
        put(4, 100, key(6, 1), None, 5),
        change(a, 5, vec![0; 3]),
    ];
    commit(store, t, s, accepts(&batch)).await.unwrap();
    assert_eq!(store.prune(t, s, Seq(6)).await.unwrap(), 2, "only the plain changes go");
    let head = store.space_head(t, s).await.unwrap();
    assert_eq!((head.seq, head.floor), (Seq(5), Seq(6)));
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 10 + 10 + 5, "kept changes keep their bytes");
    assert!(matches!(store.changes_after(t, s, Seq(0), Limit::rows(10)).await, Err(StoreError::Pruned { .. })));
    assert_eq!(log_seqs(store, t, s).await, Vec::<u64>::new(), "the log from the floor doesn't show them");

    // By key digest, whatever the seq; pages resume after the last key.
    let page = store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap();
    assert_eq!((seqs(&page), page.next, page.as_of), (vec![3, 1], None, Seq(5)));
    let c = page.changes.iter().find(|c| c.seq == Seq(1)).unwrap();
    assert_eq!((c.change_id, c.device_id, c.hlc, &c.body), (first.change_id, a, first.hlc, &first.body));
    let one = store.kv_page(t, s, CollectionId(5), None, Limit::rows(1)).await.unwrap();
    assert_eq!((seqs(&one), one.next), (vec![3], Some([1; 16])));
    let two = store.kv_page(t, s, CollectionId(5), one.next, Limit::rows(1)).await.unwrap();
    assert_eq!((seqs(&two), two.next), (vec![1], None));
    // The byte budget ends a page too, past its first change.
    let budget = |bytes| Limit { rows: 10, bytes };
    let small = store.kv_page(t, s, CollectionId(5), None, budget(15)).await.unwrap();
    assert_eq!((seqs(&small), small.next), (vec![3], Some([1; 16])));
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, budget(1)).await.unwrap()), vec![3]);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, budget(20)).await.unwrap()), vec![3, 1]);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(6), None, Limit::rows(10)).await.unwrap()), vec![4]);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(7), None, Limit::rows(10)).await.unwrap()), Vec::<u64>::new());

    // 6: a newer k1 of 5: the kept one below the floor goes, bytes too.
    commit(store, t, s, accepts(&[put(6, 200, key(5, 1), None, 4)])).await.unwrap();
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![6, 1]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 10 + 5 + 4);
    // k2's change lapses below the floor and goes.
    assert_eq!(store.kv_expire(t, s, 1_100, 10).await.unwrap(), 1);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![6]);
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 5 + 4);
    // A prune past the head keeps them all.
    assert_eq!(store.prune(t, s, Seq(100)).await.unwrap(), 0);
    assert_eq!(store.space_head(t, s).await.unwrap().floor, Seq(7));
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![6]);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(6), None, Limit::rows(10)).await.unwrap()), vec![4]);

    let other = store.kv_page(TenantId::new_random(), s, CollectionId(5), None, Limit::rows(10)).await;
    assert!(matches!(other, Err(StoreError::SpaceNotFound)), "{other:?}");
    store.space_delete(t, s, vec![]).await.unwrap();
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Readable, vec![]) })
        .await
        .unwrap();
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), Vec::<u64>::new());
}

/// A kv collection that became `log = "latest"` (#309): changes written before carry no index, and `kv_reindex`
/// gives each key the newest of them unless the indexed change is newer; a prune then keeps them. Changes no longer
/// in the log, and losing heads, aren't indexed.
pub async fn kv_reindex_indexes_older_changes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (a, b) = (DeviceId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]));
    let key = |k: u8| KvKey { coll: CollectionId(5), key: [k; 16] };
    let at = |d: DeviceId, n: u64, ms: u64, size: usize| NewChange {
        hlc: Hlc::new(ms, 0),
        ..change(d, n, vec![n as u8; size])
    };
    let row = |seq: u64, d: DeviceId, ms: u64, bytes: u64| KvLatestRow {
        change: Seq(seq),
        stamp: Stamp::new(Hlc::new(ms, 0), d),
        bytes,
        lapses_ms: None,
    };
    let seqs = |p: &KvPage| p.changes.iter().map(|c| c.seq.0).collect::<Vec<_>>();
    // Before the switch: 1 and 2 write k1 (2 newer), 3 writes k2. After it: 4 writes k2 with an older stamp,
    // indexed by its commit; 5 is plain.
    let before = [at(a, 1, 100, 10), at(a, 2, 200, 11), at(a, 3, 100, 12)];
    commit(store, t, s, accepts(&before)).await.unwrap();
    let late = NewChange { kv: Some(KvLatest { key: key(2), lapses_ms: None }), ..at(b, 1, 50, 13) };
    commit(store, t, s, accepts(&[late, at(b, 2, 300, 1)])).await.unwrap();
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![4]);

    let found = [
        (key(1), row(1, a, 100, 10)),
        (key(1), row(2, a, 200, 11)),
        (key(2), row(3, a, 100, 12)),
        (key(3), row(99, a, 500, 1)),
    ];
    assert_eq!(store.kv_reindex(t, s, &found).await.unwrap(), 2, "k1 and k2; 99 isn't in the log");
    assert_eq!(store.kv_reindex(t, s, &found).await.unwrap(), 0, "done once");
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![2, 3]);
    // The prune keeps the indexed ones and drops the rest, 4 (which lost k2) included.
    assert_eq!(store.prune(t, s, Seq(6)).await.unwrap(), 3);
    assert_eq!(store.space(t, s).await.unwrap().unwrap().bytes, 11 + 12);
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![2, 3]);
    // A newer write of k1 replaces the reindexed change as usual.
    let newer = NewChange { kv: Some(KvLatest { key: key(1), lapses_ms: None }), ..at(b, 3, 400, 2) };
    commit(store, t, s, accepts(&[newer])).await.unwrap();
    assert_eq!(seqs(&store.kv_page(t, s, CollectionId(5), None, Limit::rows(10)).await.unwrap()), vec![6, 3]);

    let other = store.kv_reindex(TenantId::new_random(), s, &found).await;
    assert!(matches!(other, Err(StoreError::SpaceNotFound)), "{other:?}");
}

/// Pruning drops old changes, raises the floor, sends old cursors to bootstrap, and still refuses old retries.
pub async fn prune_raises_the_floor<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let changes = fill(store, t, s, 10, 8).await;
    let bytes = |info: Option<SpaceInfo>| info.unwrap().bytes;
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 80, "a commit counts its change bodies");
    // Change i is stamped (NOW_MS, i): the first stamped at or after (NOW_MS, 4) is seq 4.
    let since = |c: u16| store.first_seq_since(t, s, Hlc::new(NOW_MS as u64, c));
    assert_eq!(since(4).await.unwrap(), Seq(4));
    assert_eq!(since(0).await.unwrap(), Seq(1));
    assert_eq!(since(11).await.unwrap(), Seq(11), "nothing that new: the head's next");
    assert_eq!(store.prune(t, s, Seq(6)).await.unwrap(), 5);
    assert_eq!(since(4).await.unwrap(), Seq(6), "only kept changes count");
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 40, "a prune takes them off");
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
    assert_eq!(bytes(store.space(t, s).await.unwrap()), 0);
    assert_eq!(store.spaces_page(t, None, 10).await.unwrap()[0].bytes, 0);
}

/// A recovery contact's ask: capped per owner, listed for the owner and the contact, each step once and in order,
/// gone once it lapses or is deleted.
pub async fn contact_asks_step_once_and_lapse<S: SyncStore>(store: &S) {
    use crate::ContactAsk;
    let (t, owner, contact, other) =
        (TenantId::new_random(), AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let now = NOW_MS;
    let ask = |n: u8, to: AccountId, expires_ms: i64| ContactAsk {
        owner,
        contact: to,
        link: DeviceLink {
            id: [n; 16],
            public: [n; 32],
            pq: (n == 1).then(|| vec![n; 1184]),
            commitment: [n.wrapping_add(1); 32],
            created_ms: now + i64::from(n),
            expires_ms,
            challenge: None,
            reveal: None,
            answer: None,
        },
    };
    assert!(store.ask_create(t, ask(1, contact, now + 1000), 2, now).await.unwrap());
    assert!(store.ask_create(t, ask(2, other, now + 10), 2, now).await.unwrap());
    assert!(!store.ask_create(t, ask(3, contact, now + 1000), 2, now).await.unwrap(), "two open at most");
    assert!(!store.ask_create(t, ask(1, other, now + 1000), 5, now).await.unwrap(), "an id is used once");
    let ids = |v: Vec<ContactAsk>| v.into_iter().map(|a| a.link.id[0]).collect::<Vec<_>>();
    assert_eq!(ids(store.asks(t, owner, now).await.unwrap()), vec![1, 2], "the owner sees its asks");
    assert_eq!(ids(store.asks(t, contact, now).await.unwrap()), vec![1], "a contact sees the ones to it");
    assert_eq!(ids(store.asks(TenantId::new_random(), owner, now).await.unwrap()), Vec::<u8>::new());
    let got = store.ask(t, [1; 16], now).await.unwrap().unwrap();
    assert_eq!((got.owner, got.contact), (owner, contact));
    assert_eq!(got.link.pq, Some(vec![1; 1184]), "the new device's ML-KEM key");
    assert_eq!(store.asks(t, other, now).await.unwrap()[0].link.pq, None, "none from an older device");

    // Steps: once each, in order.
    assert!(!store.ask_step(t, [1; 16], LinkStep::Reveal, vec![5; 32], now).await.unwrap(), "not before the challenge");
    assert!(store.ask_step(t, [1; 16], LinkStep::Challenge, vec![4; 32], now).await.unwrap());
    assert!(!store.ask_step(t, [1; 16], LinkStep::Challenge, vec![6; 32], now).await.unwrap(), "once");
    assert!(store.ask_step(t, [1; 16], LinkStep::Reveal, vec![5; 32], now).await.unwrap());
    assert!(store.ask_step(t, [1; 16], LinkStep::Answer, vec![7, 7], now).await.unwrap());
    let got = store.ask(t, [1; 16], now).await.unwrap().unwrap();
    assert_eq!(
        (got.link.challenge, got.link.reveal, got.link.answer),
        (Some([4; 32]), Some([5; 32]), Some(vec![7, 7]))
    );

    // A lapsed ask is neither listed nor stepped, and makes room for a new one.
    assert_eq!(store.ask(t, [2; 16], now + 10).await.unwrap(), None);
    assert!(!store.ask_step(t, [2; 16], LinkStep::Challenge, vec![1; 32], now + 10).await.unwrap());
    assert!(store.ask_create(t, ask(3, contact, now + 1000), 2, now + 10).await.unwrap());
    assert!(store.ask_delete(t, [3; 16]).await.unwrap());
    assert!(!store.ask_delete(t, [3; 16]).await.unwrap());
}

/// Device links: at most `max_open` per account, each step written once and in order, gone once lapsed.
pub async fn device_links_step_once_and_lapse<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let now = NOW_MS;
    let link = |n: u8, expires_ms: i64| DeviceLink {
        id: [n; 16],
        public: [n; 32],
        pq: (n == 1).then(|| vec![n; 1184]),
        commitment: [n.wrapping_add(1); 32],
        created_ms: now + i64::from(n),
        expires_ms,
        challenge: None,
        reveal: None,
        answer: None,
    };
    assert!(store.link_create(t, a, link(1, now + 1000), 2, now).await.unwrap());
    assert!(store.link_create(t, a, link(2, now + 10), 2, now).await.unwrap());
    assert!(!store.link_create(t, a, link(3, now + 1000), 2, now).await.unwrap(), "two open at most");
    let e = store.link_create(t, a, link(1, now + 1000), 5, now).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "an id is used once");
    // Another account, or another tenant, has its own.
    assert!(store.link_create(t, AccountId::new_random(), link(3, now + 1000), 2, now).await.unwrap());
    assert_eq!(store.links(TenantId::new_random(), a, now).await.unwrap(), vec![]);

    let ids = |v: Vec<DeviceLink>| v.iter().map(|l| l.id[0]).collect::<Vec<_>>();
    assert_eq!(ids(store.links(t, a, now).await.unwrap()), vec![1, 2]);
    assert_eq!(ids(store.links(t, a, now + 20).await.unwrap()), vec![1], "a lapsed link is gone");
    assert!(store.link(t, a, [2; 16], now + 20).await.unwrap().is_none());
    // Creating clears lapsed links first, which makes room.
    assert!(store.link_create(t, a, link(3, now + 1000), 2, now + 20).await.unwrap());

    let id = [1; 16];
    let step = |s, v: &[u8]| store.link_step(t, a, id, s, v.to_vec(), now);
    assert!(!step(LinkStep::Reveal, &[7; 32]).await.unwrap(), "no reveal before the challenge");
    assert!(step(LinkStep::Challenge, &[5; 32]).await.unwrap());
    assert!(!step(LinkStep::Challenge, &[6; 32]).await.unwrap(), "written once");
    assert!(!step(LinkStep::Answer, b"answer").await.unwrap(), "no answer before the reveal");
    assert!(step(LinkStep::Reveal, &[7; 32]).await.unwrap());
    assert!(step(LinkStep::Answer, b"answer").await.unwrap());
    assert!(!step(LinkStep::Answer, b"another").await.unwrap());
    let got = store.link(t, a, id, now).await.unwrap().unwrap();
    assert_eq!((got.public, got.commitment, got.created_ms), ([1; 32], [2; 32], now + 1));
    assert_eq!(got.pq, Some(vec![1; 1184]), "the new device's ML-KEM key");
    assert_eq!(store.links(t, a, now).await.unwrap()[1].pq, None, "none from an older device");
    assert_eq!((got.challenge, got.reveal, got.answer), (Some([5; 32]), Some([7; 32]), Some(b"answer".to_vec())));
    assert!(!store.link_step(t, a, [3; 16], LinkStep::Challenge, vec![1; 32], now + 2000).await.unwrap(), "lapsed");

    assert!(store.link_delete(t, a, id).await.unwrap());
    assert!(!store.link_delete(t, a, id).await.unwrap());
    assert!(store.link(t, a, id, now).await.unwrap().is_none());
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

    // Counted by mode and role, active memberships only.
    let count = |a, mode, role| store.account_space_count(t, a, mode, role);
    assert_eq!(count(owner.account, SpaceMode::Private, 2).await.unwrap(), 1);
    assert_eq!(count(owner.account, SpaceMode::Readable, 2).await.unwrap(), 1);
    assert_eq!(count(owner.account, SpaceMode::Private, 1).await.unwrap(), 0);
    assert_eq!(count(guest, SpaceMode::Private, 40_000).await.unwrap(), 0, "a removed member isn't counted");
    let held = new_space(SpaceMode::Private, vec![promoted]);
    store.create_space(t, held).await.unwrap();
    assert_eq!(count(owner.account, SpaceMode::Private, 2).await.unwrap(), 2);
    assert_eq!(
        store.account_space_count(TenantId::new_random(), owner.account, SpaceMode::Private, 2).await.unwrap(),
        0
    );
}

/// Files are attached to spaces, idempotently, per tenant.
pub async fn blobs_attach_to_spaces<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Readable, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let blob = [7u8; 16];
    assert_eq!(store.blob_spaces(t, blob).await.unwrap(), vec![]);
    let a = AccountId::new_random();
    assert!(store.blob_attach(t, s, blob, 100, a, NOW_MS, None, vec![]).await.unwrap());
    assert!(!store.blob_attach(t, s, blob, 100, a, NOW_MS, None, vec![]).await.unwrap(), "already held");
    assert!(store.blob_attach(t, s2, blob, 100, a, NOW_MS, None, vec![]).await.unwrap());
    assert!(store.blob_attach(t, s, [8u8; 16], 5, a, NOW_MS, None, vec![]).await.unwrap());
    let mut want = vec![s, s2];
    want.sort_unstable();
    assert_eq!(store.blob_spaces(t, blob).await.unwrap(), want);
    assert_eq!(store.space_blob_bytes(t, s).await.unwrap(), 105);
    assert_eq!(store.space_blob_bytes(t, s2).await.unwrap(), 100);
    // A file in two spaces counts once for the tenant.
    assert_eq!(store.tenant_blob_bytes(t).await.unwrap(), 105);
    assert_eq!(store.tenant_blob_bytes(TenantId::new_random()).await.unwrap(), 0);
    assert_eq!(store.blob_spaces(TenantId::new_random(), blob).await.unwrap(), vec![]);
    assert_eq!(store.account_blob_bytes(t, a).await.unwrap(), 105);
}

/// A file no space holds is bound to the first account that asks to upload it (#188): only that account attaches it
/// then, another is refused in the attach's own transaction with nothing written. The binding goes once a space holds
/// the file (who may add it is the gateway's read check from then), and when garbage collection is done with it
/// unless a new upload moved its schedule; an erased account's bindings name the nil account until then. Tenants
/// don't share bindings, and a file with none attaches as before.
pub async fn blob_uploads_bind_to_their_first_uploader<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Private, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let f = feed("uploads");
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let (blob, unbound, gone, moved) = ([0x41u8; 16], [0x42u8; 16], [0x43u8; 16], [0x44u8; 16]);
    let due = NOW_MS + 86_400_000;

    // The first uploader wins; asking again keeps it.
    assert_eq!(store.blob_claim(t, blob, a, due).await.unwrap(), Some(a));
    assert_eq!(store.blob_claim(t, blob, b, due).await.unwrap(), Some(a), "the first uploader wins");
    assert_eq!(store.blob_claim(t, blob, a, due).await.unwrap(), Some(a));
    let t2 = TenantId::new_random();
    assert_eq!(store.blob_claim(t2, blob, b, due).await.unwrap(), Some(b), "another tenant's file of the same id");

    // Another account doesn't attach it, and nothing is written; the uploader does.
    let e = store.blob_attach(t, s2, blob, 10, b, NOW_MS, None, vec![ev(&f, None, 1)]).await.unwrap_err();
    assert!(matches!(e, StoreError::BlobTaken), "{e:?}");
    assert_eq!(e.kind(), ErrorKind::Forbidden);
    assert_eq!(store.blob_holders(t, blob).await.unwrap(), vec![]);
    assert_eq!(payloads(&pending(store, &f).await), Vec::<u8>::new());
    assert!(store.blob_attach(t, s, blob, 10, a, NOW_MS, None, vec![ev(&f, None, 2)]).await.unwrap());
    // Held now: the binding is gone, a claim names no account, and another account attaches it (the gateway checks
    // that it reads the file first).
    assert_eq!(store.blob_claim(t, blob, b, due).await.unwrap(), None);
    assert!(store.blob_attach(t, s2, blob, 10, b, NOW_MS, None, vec![ev(&f, None, 3)]).await.unwrap());
    assert_eq!(payloads(&pending(store, &f).await), vec![2, 3]);
    // In the other tenant the binding stands.
    assert_eq!(store.blob_claim(t2, blob, a, due).await.unwrap(), Some(b));

    // A file never bound (uploaded before bindings) attaches as before, for whoever commits it.
    assert!(store.blob_attach(t, s2, unbound, 5, b, NOW_MS, None, vec![]).await.unwrap());
    assert_eq!(store.blob_claim(t, unbound, a, due).await.unwrap(), None);

    // Garbage collection done with a file forgets its binding, unless a new upload moved the schedule past the lease.
    assert_eq!(store.blob_claim(t, gone, a, due).await.unwrap(), Some(a));
    assert_eq!(store.blob_claim(t, moved, a, due).await.unwrap(), Some(a));
    assert_eq!(store.blob_claim(t, moved, a, due + 1_000).await.unwrap(), Some(a));
    store.blob_gc_done(t, gone, due).await.unwrap();
    store.blob_gc_done(t, moved, due).await.unwrap();
    assert_eq!(store.blob_claim(t, gone, b, due).await.unwrap(), Some(b), "collected: the next upload binds it");
    assert_eq!(store.blob_claim(t, moved, b, due).await.unwrap(), Some(a), "still uploading: the binding stays");

    // Erasing an account leaves its uploads bound to no account: nobody takes their bytes before collection.
    store.account_erase(t, a, format!("uploads-{a}"), true, vec![]).await.unwrap();
    assert_eq!(store.blob_claim(t, moved, b, due).await.unwrap(), Some(AccountId::nil()));
    let e = store.blob_attach(t, s2, moved, 10, b, NOW_MS, None, vec![]).await.unwrap_err();
    assert!(matches!(e, StoreError::BlobTaken), "{e:?}");
    store.blob_gc_done(t, moved, due + 1_000).await.unwrap();
    assert_eq!(store.blob_claim(t, moved, b, due).await.unwrap(), Some(b), "collected: the next upload binds it");
}

/// Files are released, collected after their grace period, counted per account, and report events only when
/// something changed.
pub async fn blob_lifecycle<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Private, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let f = feed("files");
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let (blob, solo) = ([0x31u8; 16], [0x32u8; 16]);
    assert!(store.blob_attach(t, s, blob, 100, a, NOW_MS, None, vec![ev(&f, None, 1)]).await.unwrap());
    assert!(!store.blob_attach(t, s, blob, 100, b, NOW_MS, None, vec![ev(&f, None, 2)]).await.unwrap());
    assert!(store.blob_attach(t, s2, blob, 100, b, NOW_MS, None, vec![ev(&f, None, 3)]).await.unwrap());
    assert!(store.blob_attach(t, s, solo, 7, a, NOW_MS, None, vec![]).await.unwrap());
    assert_eq!(payloads(&pending(store, &f).await), vec![1, 3], "only attaches that added a hold report");
    let holders = store.blob_holders(t, blob).await.unwrap();
    assert_eq!(holders.len(), 2);
    assert!(holders.iter().all(|h| h.size == 100 && h.released_ms.is_none()));
    assert_eq!(holders.iter().find(|h| h.space == s).unwrap().account, Some(a), "the first commit pays");
    assert_eq!(store.account_blob_bytes(t, a).await.unwrap(), 107);
    assert_eq!(store.account_blob_bytes(t, b).await.unwrap(), 100);

    // Releasing stops the counting at once; the file stays readable; a second release does nothing.
    let due = NOW_MS + 1_000;
    assert!(store.blob_release(t, s, blob, NOW_MS, due, vec![ev(&f, None, 4)]).await.unwrap());
    assert!(!store.blob_release(t, s, blob, NOW_MS, due, vec![ev(&f, None, 5)]).await.unwrap());
    assert!(!store.blob_release(t, s, [0x33; 16], NOW_MS, due, vec![ev(&f, None, 6)]).await.unwrap());
    assert_eq!(payloads(&pending(store, &f).await), vec![1, 3, 4]);
    assert_eq!(store.space_blob_bytes(t, s).await.unwrap(), 7);
    assert_eq!(store.tenant_blob_bytes(t).await.unwrap(), 107, "still held by the other space");
    assert_eq!(store.account_blob_bytes(t, a).await.unwrap(), 7);
    assert_eq!(store.blob_spaces(t, blob).await.unwrap().len(), 2, "readable until purged");

    // Taking it back counts it again, for the new committer.
    assert!(store.blob_attach(t, s, blob, 100, b, NOW_MS, None, vec![]).await.unwrap());
    assert_eq!(store.account_blob_bytes(t, b).await.unwrap(), 100, "one file, counted once");
    assert!(store.blob_release(t, s, blob, NOW_MS + 10, due, vec![]).await.unwrap());
    assert!(store.blob_release(t, s2, blob, NOW_MS + 20, due, vec![]).await.unwrap());
    assert_eq!(store.tenant_blob_bytes(t).await.unwrap(), 7);

    // Purging respects the cutoff.
    assert!(!store.blob_purge(t, s, blob, NOW_MS + 5, vec![ev(&f, None, 7)]).await.unwrap(), "too recent");
    assert!(!store.blob_purge(t, s, solo, NOW_MS + 50, vec![]).await.unwrap(), "held, never purged");
    assert!(store.blob_purge(t, s, blob, NOW_MS + 15, vec![ev(&f, None, 8)]).await.unwrap());
    assert_eq!(store.blob_spaces(t, blob).await.unwrap(), vec![s2]);
    assert!(store.blob_purge(t, s2, blob, NOW_MS + 20, vec![]).await.unwrap());
    assert_eq!(store.blob_holders(t, blob).await.unwrap(), vec![]);
    assert_eq!(payloads(&pending(store, &f).await), vec![1, 3, 4, 8]);

    // The schedule: a later time wins, leases are taken once, and done keeps a schedule moved meanwhile.
    let none: Vec<[u8; 16]> = Vec::new();
    let mine = |due: &[crate::BlobGcDue]| due.iter().filter(|d| d.tenant == t).map(|d| d.blob).collect::<Vec<_>>();
    store.blob_gc_schedule(t, solo, due - 500).await.unwrap();
    assert_eq!(mine(&store.blob_gc_lease(due - 1, 60_000, 1000).await.unwrap()), vec![solo], "due before blob");
    let leased = store.blob_gc_lease(due, 60_000, 1000).await.unwrap();
    assert_eq!(mine(&leased), vec![blob], "solo is leased until later");
    assert!(leased.iter().all(|d| d.leased_until_ms == due + 60_000));
    assert_eq!(mine(&store.blob_gc_lease(due, 60_000, 1000).await.unwrap()), none);
    store.blob_gc_done(t, blob, due + 60_000).await.unwrap();
    store.blob_gc_schedule(t, solo, due + 500_000).await.unwrap();
    store.blob_gc_done(t, solo, due - 1 + 60_000).await.unwrap();
    assert_eq!(mine(&store.blob_gc_lease(due + 400_000, 1, 1000).await.unwrap()), none, "blob done, solo moved");
    assert_eq!(mine(&store.blob_gc_lease(due + 500_000, 1, 1000).await.unwrap()), vec![solo]);
    store.blob_gc_done(t, solo, due + 500_001).await.unwrap();
    assert_eq!(mine(&store.blob_gc_lease(i64::MAX - 1, 1, 1000).await.unwrap()), none);

    // Per-account quotas are set and cleared.
    assert_eq!(store.account_file_quota(t, a).await.unwrap(), None);
    store.set_account_file_quota(t, a, Some(5 << 30)).await.unwrap();
    store.set_account_file_quota(t, a, Some(200 << 30)).await.unwrap();
    assert_eq!(store.account_file_quota(t, a).await.unwrap(), Some(200 << 30));
    assert_eq!(store.account_file_quota(TenantId::new_random(), a).await.unwrap(), None);
    store.set_account_file_quota(t, a, None).await.unwrap();
    assert_eq!(store.account_file_quota(t, a).await.unwrap(), None);
}

/// Holds with a retention (design §9): the expiry is kept, schedules the file's collection at the earliest time,
/// and ends the hold once passed; a hold taken again gets the new one, a hold already held keeps its own.
pub async fn blob_retention<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Readable, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let f = feed("retention");
    let a = AccountId::new_random();
    let (brief, kept) = ([0x41u8; 16], [0x42u8; 16]);
    let day = 86_400_000;
    let mine = |due: &[crate::BlobGcDue]| due.iter().filter(|d| d.tenant == t).map(|d| d.blob).collect::<Vec<_>>();
    // An upload request scheduled the file for its upload expiry, earlier than the retention: the later wins.
    assert!(store.blob_attach(t, s, brief, 10, a, NOW_MS, Some(NOW_MS + day), vec![ev(&f, None, 1)]).await.unwrap());
    assert!(store.blob_attach(t, s2, brief, 10, a, NOW_MS, None, vec![]).await.unwrap());
    assert!(store.blob_attach(t, s, kept, 5, a, NOW_MS, None, vec![]).await.unwrap());
    let holders = store.blob_holders(t, brief).await.unwrap();
    assert_eq!(holders.iter().find(|h| h.space == s).unwrap().expires_ms, Some(NOW_MS + day));
    assert_eq!(holders.iter().find(|h| h.space == s2).unwrap().expires_ms, None);
    assert_eq!(store.blob_holders(t, kept).await.unwrap()[0].expires_ms, None);
    // Committing again doesn't move it.
    assert!(!store.blob_attach(t, s, brief, 10, a, NOW_MS + 5, Some(NOW_MS + 3 * day), vec![]).await.unwrap());
    let held = store.blob_holders(t, brief).await.unwrap();
    assert_eq!(held.iter().find(|h| h.space == s).unwrap().expires_ms, Some(NOW_MS + day));
    store.blob_gc_schedule(t, brief, NOW_MS + 1_000).await.unwrap();
    assert_eq!(mine(&store.blob_gc_lease(NOW_MS + day - 1, 1, 1000).await.unwrap()), Vec::<[u8; 16]>::new());
    let leased = store.blob_gc_lease(NOW_MS + day, 60_000, 1000).await.unwrap();
    assert_eq!(mine(&leased), vec![brief], "due at the retention, not the earlier upload expiry");

    // Expiring respects the time and the hold: too early, a hold without retention, then the one that ended.
    assert!(!store.blob_expire(t, s, brief, NOW_MS + day - 1, vec![ev(&f, None, 2)]).await.unwrap());
    assert!(!store.blob_expire(t, s2, brief, NOW_MS + 10 * day, vec![]).await.unwrap(), "kept until released");
    assert!(!store.blob_expire(t, s, kept, NOW_MS + 10 * day, vec![]).await.unwrap());
    assert!(store.blob_expire(t, s, brief, NOW_MS + day, vec![ev(&f, None, 3)]).await.unwrap());
    assert!(!store.blob_expire(t, s, brief, NOW_MS + day, vec![ev(&f, None, 4)]).await.unwrap(), "once");
    assert_eq!(payloads(&pending(store, &f).await), vec![1, 3]);
    assert_eq!(store.blob_spaces(t, brief).await.unwrap(), vec![s2]);
    store.blob_gc_done(t, brief, NOW_MS + day + 60_000).await.unwrap();

    // A hold whose retention ended, not yet collected, is taken back by a new commit with the new retention.
    assert!(store.blob_attach(t, s2, kept, 5, a, NOW_MS, Some(NOW_MS + day), vec![]).await.unwrap());
    let back = store.blob_attach(t, s2, kept, 5, a, NOW_MS + day, Some(NOW_MS + 3 * day), vec![ev(&f, None, 5)]);
    assert!(back.await.unwrap(), "expired: held again");
    let h = store.blob_holders(t, kept).await.unwrap();
    assert_eq!(h.iter().find(|h| h.space == s2).unwrap().expires_ms, Some(NOW_MS + 3 * day));
    assert_eq!(payloads(&pending(store, &f).await), vec![1, 3, 5]);

    // Released, then committed again: the new retention.
    assert!(store.blob_release(t, s, kept, NOW_MS, NOW_MS + 30 * day, vec![]).await.unwrap());
    assert!(store.blob_attach(t, s, kept, 5, a, NOW_MS + 1, Some(NOW_MS + 7 * day), vec![]).await.unwrap());
    let h = store.blob_holders(t, kept).await.unwrap();
    let h = h.iter().find(|h| h.space == s).unwrap();
    assert_eq!((h.released_ms, h.expires_ms), (None, Some(NOW_MS + 7 * day)));
    // The release's later collection time stands: the hold's expiry is looked at then.
    assert_eq!(mine(&store.blob_gc_lease(NOW_MS + 7 * day, 1, 1000).await.unwrap()), Vec::<[u8; 16]>::new());
    assert_eq!(mine(&store.blob_gc_lease(NOW_MS + 30 * day, 1, 1000).await.unwrap()), vec![kept]);
}

/// Device keys: the identity is pinned at the first device, keys don't change, revoked devices stay out.
pub async fn devices_register_and_revoke<S: SyncStore>(store: &S) {
    use crate::DeviceRegistration as R;
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let (d1, d2) = (DeviceId::new_random(), DeviceId::new_random());
    let (id, other_id) = ([1u8; 32], [2u8; 32]);
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), None);
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS, vec![]).await.unwrap(), R::Registered);
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS, vec![]).await.unwrap(), R::Registered);
    assert_eq!(store.device_register(t, a, id, d1, [12; 32], vec![1], NOW_MS, vec![]).await.unwrap(), R::KeyChanged);
    assert_eq!(
        store.device_register(t, a, other_id, d2, [21; 32], vec![2], NOW_MS, vec![]).await.unwrap(),
        R::OtherIdentity
    );
    assert_eq!(store.device_register(t, a, id, d2, [21; 32], vec![2], NOW_MS, vec![]).await.unwrap(), R::Registered);
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), Some([11; 32]));
    assert_eq!(store.device_key(t, AccountId::new_random(), d1).await.unwrap(), None, "per account");
    assert_eq!(store.device_key(TenantId::new_random(), a, d1).await.unwrap(), None, "per tenant");

    let active = crate::StoredDevice { sign_key: [11; 32], revoked_ms: None };
    assert_eq!(store.device(t, a, d1).await.unwrap(), Some(active));
    assert_eq!(store.device(t, a, DeviceId::new_random()).await.unwrap(), None, "never registered");
    assert_eq!(store.device(TenantId::new_random(), a, d1).await.unwrap(), None, "per tenant");

    assert!(store.device_revoke(t, a, d1, NOW_MS, vec![]).await.unwrap());
    assert!(!store.device_revoke(t, a, d1, NOW_MS + 5, vec![]).await.unwrap());
    assert_eq!(store.device_key(t, a, d1).await.unwrap(), None);
    let revoked = crate::StoredDevice { revoked_ms: Some(NOW_MS), ..active };
    assert_eq!(store.device(t, a, d1).await.unwrap(), Some(revoked), "the first revocation's time stays");
    assert_eq!(store.device_register(t, a, id, d1, [11; 32], vec![1], NOW_MS, vec![]).await.unwrap(), R::Revoked);
    assert_eq!(store.device_key(t, a, d2).await.unwrap(), Some([21; 32]));

    let mut listed = store.account_devices(t, a).await.unwrap();
    listed.sort_by_key(|d| d.device);
    let mut want = vec![
        crate::AccountDevice { device: d1, cert: vec![1], created_ms: NOW_MS, revoked_ms: Some(NOW_MS) },
        crate::AccountDevice { device: d2, cert: vec![2], created_ms: NOW_MS, revoked_ms: None },
    ];
    want.sort_by_key(|d| d.device);
    assert_eq!(listed, want, "every device, the revoked one marked");
    assert_eq!(store.account_devices(t, AccountId::new_random()).await.unwrap(), vec![], "per account");
    assert_eq!(store.account_devices(TenantId::new_random(), a).await.unwrap(), vec![], "per tenant");

    // Accounts with a pinned identity, a page at a time in id order.
    let mut others: Vec<AccountId> = (0..2).map(|_| AccountId::new_random()).collect();
    for (i, o) in others.iter().enumerate() {
        let r =
            store.device_register(t, *o, [30 + i as u8; 32], DeviceId::new_random(), [40; 32], vec![], NOW_MS, vec![]);
        assert_eq!(r.await.unwrap(), R::Registered);
    }
    others.push(a);
    others.sort_unstable();
    let first = store.identities_page(t, None, 2).await.unwrap();
    assert_eq!(first, others[..2]);
    assert_eq!(store.identities_page(t, Some(first[1]), 2).await.unwrap(), others[2..]);
    assert_eq!(store.identities_page(t, Some(others[2]), 2).await.unwrap(), vec![]);
    assert_eq!(store.identities_page(TenantId::new_random(), None, 10).await.unwrap(), vec![], "per tenant");
}

/// Push targets: kept per device and id, replaced in place, capped per device, and gone with the device or account.
pub async fn push_targets_per_device<S: SyncStore>(store: &S) {
    use crate::PushTarget;
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let (d1, d2) = (DeviceId::new_random(), DeviceId::new_random());
    for d in [d1, d2] {
        let r = store.device_register(t, a, [1; 32], d, [d.as_bytes()[0]; 32], vec![], NOW_MS, vec![]).await.unwrap();
        assert_eq!(r, crate::DeviceRegistration::Registered);
    }
    let target = |device, id: &str, token: &str| PushTarget {
        device,
        id: id.into(),
        platform: "apns".into(),
        token: token.into(),
        topic: Some("app.example".into()),
        kind: "device".into(),
        updated_ms: NOW_MS,
    };
    assert_eq!(store.push_targets(t, a).await.unwrap(), vec![]);
    assert!(store.push_target_put(t, a, &target(d1, "app", "tok-1"), 2).await.unwrap());
    assert!(store.push_target_put(t, a, &target(d1, "live", "tok-2"), 2).await.unwrap());
    assert!(!store.push_target_put(t, a, &target(d1, "third", "tok-3"), 2).await.unwrap(), "capped per device");
    let replaced =
        PushTarget { platform: "fcm".into(), topic: None, updated_ms: NOW_MS + 1, ..target(d1, "app", "tok-9") };
    assert!(store.push_target_put(t, a, &replaced, 2).await.unwrap(), "an existing id is replaced, even when full");
    let webpush =
        PushTarget { platform: "webpush".into(), token: "{\"endpoint\":\"x\"}".repeat(100), ..target(d2, "app", "") };
    assert!(store.push_target_put(t, a, &webpush, 2).await.unwrap(), "the cap is per device; long tokens fit");

    let mut listed = store.push_targets(t, a).await.unwrap();
    listed.sort_by(|x, y| (x.device, &x.id).cmp(&(y.device, &y.id)));
    let mut want = vec![replaced.clone(), target(d1, "live", "tok-2"), webpush.clone()];
    want.sort_by(|x, y| (x.device, &x.id).cmp(&(y.device, &y.id)));
    assert_eq!(listed, want);
    assert_eq!(store.push_targets(TenantId::new_random(), a).await.unwrap(), vec![], "per tenant");
    assert_eq!(store.push_targets(t, AccountId::new_random()).await.unwrap(), vec![], "per account");
    assert!(!format!("{replaced:?}").contains("tok-9"), "Debug leaves the token out");

    assert!(store.push_target_delete(t, a, d1, "live").await.unwrap());
    assert!(!store.push_target_delete(t, a, d1, "live").await.unwrap());
    assert!(!store.push_target_delete(t, a, d2, "app-other").await.unwrap());
    // Revoking a device drops its targets; erasing the account drops the rest.
    assert!(store.device_revoke(t, a, d1, NOW_MS, vec![]).await.unwrap());
    let left: Vec<DeviceId> = store.push_targets(t, a).await.unwrap().iter().map(|p| p.device).collect();
    assert_eq!(left, vec![d2]);
    assert!(store.account_erase(t, a, String::new(), false, vec![]).await.unwrap());
    assert_eq!(store.push_targets(t, a).await.unwrap(), vec![]);
}

/// Notifications: queued, leased by one worker at a time, due again after their lease, retried with what is left,
/// and finished.
pub async fn notify_jobs_lease_once<S: SyncStore>(store: Arc<S>) {
    let t = TenantId::new_random();
    let mine =
        |jobs: Vec<crate::NotifyJob>| -> Vec<crate::NotifyJob> { jobs.into_iter().filter(|j| j.tenant == t).collect() };
    // Far in the future, so jobs other cases left behind are long due and leased first; take them out of the way.
    let now = NOW_MS + 10_000_000;
    while !store.notify_lease(now, 1, 1000).await.unwrap().is_empty() {}
    let mut ids = Vec::new();
    for i in 0..12u8 {
        ids.push(store.notify_enqueue(t, vec![i], now).await.unwrap());
    }
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "ids are unique");

    // Concurrent leases never hand out one job twice; together they take all twelve.
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.notify_lease(now, 60_000, 3).await.unwrap() })
        })
        .collect();
    let mut leased = Vec::new();
    for task in tasks {
        leased.extend(mine(task.await.unwrap()));
    }
    let mut got: Vec<u64> = leased.iter().map(|j| j.id).collect();
    got.sort_unstable();
    got.dedup();
    assert_eq!(got.len(), leased.len(), "no job twice");
    let rest = mine(store.notify_lease(now, 60_000, 100).await.unwrap());
    assert_eq!(leased.len() + rest.len(), 12, "every job, once");
    assert!(leased.iter().chain(&rest).all(|j| j.attempts == 1 && j.created_ms == now && j.payload.len() == 1));
    assert_eq!(mine(store.notify_lease(now + 59_999, 60_000, 100).await.unwrap()), vec![], "held for the lease");

    // Finished jobs go; a retried one comes back when due, with its new payload and attempts counted.
    let (first, second) = (ids[0], ids[1]);
    for &id in &ids[2..] {
        assert!(store.notify_finish(id, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());
    }
    assert!(!store.notify_finish(ids[2], TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap(), "already gone");
    assert!(store.notify_finish(second, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());
    assert!(store.notify_retry(first, now + 5_000, vec![9, 9], TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());
    assert!(
        !store.notify_retry(second, now, vec![], TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap(),
        "gone jobs aren't retried"
    );
    assert_eq!(mine(store.notify_lease(now + 4_999, 60_000, 100).await.unwrap()), vec![]);
    let again = mine(store.notify_lease(now + 5_000, 60_000, 100).await.unwrap());
    assert_eq!(again.len(), 1);
    assert_eq!((again[0].id, again[0].attempts, again[0].payload.clone()), (first, 2, vec![9, 9]));
    assert!(store.notify_finish(first, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());
}

/// A notification's events (what became of it) are written with its finish or retry, carrying its space's head,
/// and only when the job was there: a second finish, or a retry of a finished job, writes none.
pub async fn notify_events_commit_with_the_job<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let f = feed("notify");
    let head = store.space(t, s).await.unwrap().unwrap().seq;
    let job = store.notify_enqueue(t, vec![1], NOW_MS).await.unwrap();
    assert!(store.notify_retry(job, NOW_MS + 5_000, vec![2], t, s, vec![ev(&f, None, 1)]).await.unwrap());
    assert!(store.notify_finish(job, t, s, vec![ev(&f, None, 2)]).await.unwrap());
    assert!(!store.notify_finish(job, t, s, vec![ev(&f, None, 3)]).await.unwrap(), "already finished");
    assert!(!store.notify_retry(job, NOW_MS, vec![], t, s, vec![ev(&f, None, 4)]).await.unwrap(), "gone");
    let all = pending(store, &f).await;
    assert_eq!(payloads(&all), vec![1, 2]);
    assert!(all.iter().all(|e| (e.tenant, e.space, e.seq) == (t, s, head)));
}

/// The notify backlog counts queued notifications and armed timers across tenants, with the oldest queued and the
/// earliest due; finished and cancelled ones leave it. Other cases leave rows behind, so this one counts from what
/// was there and stamps its own rows earlier than any other case does.
pub async fn notify_stats_count_the_backlog<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let space = new_space(SpaceMode::Readable, vec![]);
    let s = space.id;
    store.create_space(t, space).await.unwrap();
    let before = store.notify_stats().await.unwrap();
    let job = store.notify_enqueue(t, vec![1], 7).await.unwrap();
    let timer = ScheduledNotify {
        tenant: t,
        account: a,
        name: "stats".into(),
        space: s,
        due_ms: 9,
        silence_ms: 0,
        generation: 0,
        created_ms: 5,
        payload: vec![2],
        channel: None,
        heard_ms: 0,
    };
    assert!(store.scheduled_put(&timer, 16).await.unwrap());
    let during = store.notify_stats().await.unwrap();
    assert_eq!(
        (during.jobs, during.oldest_job_ms, during.next_job_ms),
        (before.jobs + 1, Some(7), Some(7)),
        "{during:?}"
    );
    assert_eq!((during.timers, during.next_timer_ms), (before.timers + 1, Some(9)), "{during:?}");
    assert!(store.notify_finish(job, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());
    assert!(store.scheduled_cancel(t, a, "stats").await.unwrap());
    assert_eq!(store.notify_stats().await.unwrap(), before);
}

/// A lease with a limit takes no more than it, whatever plan the database picks: files to delete, notifications and
/// scheduled notifications.
pub async fn leases_keep_to_their_limit<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let space = new_space(SpaceMode::Readable, vec![]);
    let s = space.id;
    store.create_space(t, space).await.unwrap();
    let now = NOW_MS + 30_000_000;
    let mut jobs = Vec::new();
    for i in 0..4u8 {
        store.blob_gc_schedule(t, *AccountId::new_random().as_bytes(), now).await.unwrap();
        jobs.push(store.notify_enqueue(t, vec![i], now).await.unwrap());
        let timer = ScheduledNotify {
            tenant: t,
            account: a,
            name: format!("limit {i}"),
            space: s,
            due_ms: now,
            silence_ms: 0,
            generation: 0,
            created_ms: now,
            payload: vec![i],
            channel: None,
            heard_ms: 0,
        };
        assert!(store.scheduled_put(&timer, 10).await.unwrap());
    }
    let files = store.blob_gc_lease(now, 60_000, 1).await.unwrap().len();
    let notifications = store.notify_lease(now, 60_000, 1).await.unwrap().len();
    let timers = store.scheduled_lease(now, 60_000, 1).await.unwrap().len();
    assert_eq!((files, notifications, timers), (1, 1, 1), "files, notifications, timers");
    for id in jobs {
        store.notify_finish(id, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap();
    }
}

/// Scheduled notifications: armed per account under a cap, re-armed and extended with a new generation, leased
/// once when due, fired at most once and never past an extend that raced the lease (firing queues the
/// notification in the same transaction), cancelled, and removed with their space or their account.
pub async fn scheduled_notify_fires_once<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let (doomed, kept) = (new_space(SpaceMode::Readable, vec![]), new_space(SpaceMode::Readable, vec![]));
    let (s, k) = (doomed.id, kept.id);
    store.create_space(t, doomed).await.unwrap();
    store.create_space(t, kept).await.unwrap();
    let now = NOW_MS + 20_000_000;
    // Timers other cases (or runs) left behind are long due: lease them past everything below.
    while !store.scheduled_lease(now + 1_000_000, 1, 1000).await.unwrap().is_empty() {}
    let mine = |v: Vec<ScheduledNotify>| -> Vec<ScheduledNotify> { v.into_iter().filter(|x| x.tenant == t).collect() };
    let timer = |account: AccountId, name: &str, space: SpaceId, due_ms: i64| ScheduledNotify {
        tenant: t,
        account,
        name: name.into(),
        space,
        due_ms,
        silence_ms: 0,
        generation: 0,
        created_ms: now,
        payload: vec![1, 2],
        channel: None,
        heard_ms: 0,
    };

    // At most three per account; re-arming one isn't one more.
    for name in ["a", "b", "c"] {
        assert!(store.scheduled_put(&timer(a, name, s, now + 1_000), 3).await.unwrap());
    }
    assert!(!store.scheduled_put(&timer(a, "d", s, now + 1_000), 3).await.unwrap(), "past the cap");
    assert_eq!(store.scheduled_get(t, a, "d").await.unwrap(), None);
    assert!(store.scheduled_put(&timer(b, "a", k, now + 1_000), 3).await.unwrap(), "the cap is per account");
    let rearmed = ScheduledNotify {
        space: k,
        silence_ms: 30_000,
        created_ms: now + 1,
        payload: vec![3],
        ..timer(a, "a", k, now + 100_000)
    };
    assert!(store.scheduled_put(&rearmed, 3).await.unwrap(), "re-arming replaces");
    let got = store.scheduled_get(t, a, "a").await.unwrap().unwrap();
    assert_eq!(
        (got.space, got.due_ms, got.silence_ms, got.generation, got.created_ms, got.payload),
        (k, now + 100_000, 30_000, 2, now, vec![3]),
        "the first arming's time stays; the generation goes up"
    );
    let names = |v: Vec<ScheduledNotify>| v.into_iter().map(|x| x.name).collect::<Vec<_>>();
    assert_eq!(names(store.scheduled_list(t, a).await.unwrap()), ["a", "b", "c"]);
    assert_eq!(names(store.scheduled_list(t, b).await.unwrap()), ["a"]);
    assert_eq!(store.scheduled_get(t, b, "b").await.unwrap(), None, "names are per account");

    // Leased once when due, and held for the lease.
    assert_eq!(mine(store.scheduled_lease(now + 999, 60_000, 100).await.unwrap()), vec![], "not due yet");
    let leased = mine(store.scheduled_lease(now + 1_000, 60_000, 100).await.unwrap());
    let mut got: Vec<_> = leased.iter().map(|x| (x.account == a, x.name.as_str(), x.due_ms, x.generation)).collect();
    got.sort_unstable();
    assert_eq!(got, [(false, "a", now + 61_000, 1), (true, "b", now + 61_000, 1), (true, "c", now + 61_000, 1)]);
    assert_eq!(mine(store.scheduled_lease(now + 60_999, 60_000, 100).await.unwrap()), vec![], "held for the lease");

    // An extend after the lease wins over the firing it raced.
    assert!(!store.scheduled_extend(t, a, "b", 2, now + 90_000).await.unwrap(), "not the generation read");
    assert!(store.scheduled_extend(t, a, "b", 1, now + 90_000).await.unwrap());
    assert!(!store.scheduled_fire(t, a, "b", 1, Some(vec![7]), now + 1_000).await.unwrap(), "extended since");
    let b_timer = store.scheduled_get(t, a, "b").await.unwrap().unwrap();
    assert_eq!((b_timer.due_ms, b_timer.generation), (now + 90_000, 2));
    // Firing removes it and queues its notification together, once; a fired one can't be extended.
    assert!(store.scheduled_fire(t, a, "c", 1, Some(vec![8, 8]), now + 1_000).await.unwrap());
    assert!(!store.scheduled_fire(t, a, "c", 1, Some(vec![8, 8]), now + 1_000).await.unwrap(), "only once");
    assert_eq!(store.scheduled_get(t, a, "c").await.unwrap(), None);
    assert!(!store.scheduled_extend(t, a, "c", 1, now + 2_000).await.unwrap(), "already fired");
    // Dropped without a notification.
    assert!(store.scheduled_fire(t, b, "a", 1, None, now + 1_000).await.unwrap());
    let jobs: Vec<_> =
        store.notify_lease(now + 1_000, 60_000, 1000).await.unwrap().into_iter().filter(|j| j.tenant == t).collect();
    assert_eq!(jobs.iter().map(|j| (j.payload.clone(), j.created_ms)).collect::<Vec<_>>(), [(vec![8, 8], now + 1_000)]);
    assert!(store.notify_finish(jobs[0].id, TenantId::nil(), SpaceId::nil(), vec![]).await.unwrap());

    // Cancelled once.
    assert!(store.scheduled_put(&timer(a, "c", k, now + 1_000), 3).await.unwrap());
    assert!(store.scheduled_cancel(t, a, "c").await.unwrap());
    assert!(!store.scheduled_cancel(t, a, "c").await.unwrap(), "already cancelled");
    assert!(!store.scheduled_extend(t, a, "c", 1, now).await.unwrap());

    // Deleting a space takes its timers; erasing an account takes the rest of its own.
    assert!(store.scheduled_put(&timer(b, "kept", k, now + 1_000), 3).await.unwrap());
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(names(store.scheduled_list(t, a).await.unwrap()), ["a"], "b was in the deleted space");
    store.account_erase(t, a, "scheduled".into(), true, vec![]).await.unwrap();
    assert_eq!(store.scheduled_list(t, a).await.unwrap(), vec![]);
    assert_eq!(names(store.scheduled_list(t, b).await.unwrap()), ["kept"]);
}

/// Silence timers that name a channel: a message heard there raises the heard time of the account's timers on
/// that space and channel (never lowers it, never touches the due time or the generation) and answers with the
/// shortest silence among them; other accounts, channels and spaces, and timers without a channel, are left alone.
/// A timer heard within its silence of now doesn't fire; re-arming sets the channel and heard time anew.
pub async fn scheduled_notify_hears_its_channel<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let (one, two) = (new_space(SpaceMode::Readable, vec![]), new_space(SpaceMode::Private, vec![]));
    let (s, k) = (one.id, two.id);
    store.create_space(t, one).await.unwrap();
    store.create_space(t, two).await.unwrap();
    // Far ahead of the other cases' times, so no lease of theirs takes these.
    let now = NOW_MS + 90_000_000_000;
    let timer = |name: &str, space: SpaceId, silence_ms: i64, channel: Option<&str>| ScheduledNotify {
        tenant: t,
        account: a,
        name: name.into(),
        space,
        due_ms: now + silence_ms.max(1),
        silence_ms,
        generation: 0,
        created_ms: now,
        payload: vec![1],
        channel: channel.map(str::to_owned),
        heard_ms: 0,
    };
    for x in [
        timer("ride", s, 60_000, Some("location")),
        timer("short", s, 30_000, Some("location")),
        timer("elsewhere", k, 90_000, Some("location")),
        timer("plain", s, 60_000, None),
        timer("at", s, 0, None),
    ] {
        assert!(store.scheduled_put(&x, 16).await.unwrap());
    }
    let ride = store.scheduled_get(t, a, "ride").await.unwrap().unwrap();
    assert_eq!((ride.channel.as_deref(), ride.heard_ms), (Some("location"), 0));

    assert_eq!(store.scheduled_heard(t, a, s, "location", now + 5).await.unwrap(), Some(30_000), "the shortest");
    let heard = |name: &'static str| async move {
        let x = store.scheduled_get(t, a, name).await.unwrap().unwrap();
        (x.heard_ms, x.due_ms, x.generation)
    };
    assert_eq!(heard("ride").await, (now + 5, now + 60_000, ride.generation), "due and generation stay");
    assert_eq!(heard("short").await.0, now + 5);
    assert_eq!(store.scheduled_heard(t, a, s, "location", now + 1).await.unwrap(), Some(30_000), "late, still there");
    assert_eq!(heard("ride").await.0, now + 5, "never lowered");
    assert_eq!(store.scheduled_heard(t, a, s, "typing", now + 9).await.unwrap(), None, "another channel");
    assert_eq!(store.scheduled_heard(t, b, s, "location", now + 9).await.unwrap(), None, "another account");
    assert_eq!(store.scheduled_heard(t, a, k, "location", now + 7).await.unwrap(), Some(90_000));
    assert_eq!((heard("ride").await.0, heard("elsewhere").await.0, heard("plain").await.0), (now + 5, now + 7, 0));

    // Due, but heard within its silence: it doesn't fire; once the silence has passed since, it does.
    assert!(!store.scheduled_fire(t, a, "ride", ride.generation, None, now + 60_004).await.unwrap(), "heard since");
    assert!(store.scheduled_get(t, a, "ride").await.unwrap().is_some());
    assert!(store.scheduled_fire(t, a, "ride", ride.generation, None, now + 60_005).await.unwrap());
    let plain = store.scheduled_get(t, a, "plain").await.unwrap().unwrap();
    assert!(store.scheduled_fire(t, a, "plain", plain.generation, None, now + 60_000).await.unwrap(), "no channel");

    // Re-arming sets the channel and heard time it is given.
    assert!(store.scheduled_put(&timer("short", s, 30_000, None), 16).await.unwrap());
    let short = store.scheduled_get(t, a, "short").await.unwrap().unwrap();
    assert_eq!((short.channel, short.heard_ms), (None, 0));
    assert_eq!(store.scheduled_heard(t, a, s, "location", now + 20).await.unwrap(), None, "none left there");
    for name in ["short", "elsewhere", "at"] {
        assert!(store.scheduled_cancel(t, a, name).await.unwrap());
    }
}

/// Racing arms of an account that has no timers yet never pass its cap (a backend may refuse some as a retry).
pub async fn scheduled_notify_cap_holds_under_races<S: SyncStore>(store: Arc<S>) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let space = new_space(SpaceMode::Readable, vec![]);
    let s = space.id;
    store.create_space(t, space).await.unwrap();
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                let timer = ScheduledNotify {
                    tenant: t,
                    account: a,
                    name: format!("race-{i}"),
                    space: s,
                    due_ms: NOW_MS + 3_600_000,
                    silence_ms: 0,
                    generation: 0,
                    created_ms: NOW_MS,
                    payload: vec![i],
                    channel: None,
                    heard_ms: 0,
                };
                store.scheduled_put(&timer, 3).await
            })
        })
        .collect();
    let mut stored = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(true) => stored += 1,
            Ok(false) => {}
            Err(e) => assert_eq!(e.kind(), ErrorKind::Retry, "{e}"),
        }
    }
    let armed = store.scheduled_list(t, a).await.unwrap().len();
    assert_eq!(armed, stored);
    assert!(armed <= 3, "{armed} armed past a cap of 3");
}

/// Two writes racing for the same rows both commit: a backend runs the one that lost a deadlock again, instead of
/// refusing it as a retry.
///
/// On MySQL, two timers put at once for an account with none yet lock the same gap and its insert position in
/// opposite orders and deadlock, and two sign-ins in one tenant at once (each sweeping expired sessions, then
/// adding its own) can too. Postgres serialises the first with a lock, and SQLite has one writer, so there they
/// never conflict; the check still holds. [`deadlock_loser_runs_again`] provokes a deadlock for certain.
pub async fn lock_conflicts_are_run_again<S: SyncStore>(store: Arc<S>) {
    for round in 0..16u8 {
        let (t, a) = (TenantId::new_random(), AccountId::new_random());
        let space = new_space(SpaceMode::Readable, vec![]);
        let s = space.id;
        store.create_space(t, space).await.unwrap();
        let put = |name: &str| {
            let store = store.clone();
            let timer = ScheduledNotify {
                tenant: t,
                account: a,
                name: name.into(),
                space: s,
                due_ms: NOW_MS + 3_600_000,
                silence_ms: 0,
                generation: 0,
                created_ms: NOW_MS,
                payload: vec![round],
                channel: None,
                heard_ms: 0,
            };
            tokio::spawn(async move { store.scheduled_put(&timer, 10).await })
        };
        let (one, two) = (put("one"), put("two"));
        assert!(one.await.unwrap().unwrap(), "round {round}");
        assert!(two.await.unwrap().unwrap(), "round {round}");
        assert_eq!(store.scheduled_list(t, a).await.unwrap().len(), 2, "round {round}");

        let sign_in = |h: u8| {
            let store = store.clone();
            let session = NewSession {
                hash: [h; 32],
                family: [h; 16],
                account: a,
                device: None,
                expires_at_ms: NOW_MS as u64 + 60_000,
            };
            tokio::spawn(async move { store.session_create(t, session, NOW_MS as u64).await })
        };
        let (one, two) = (sign_in(1), sign_in(2));
        one.await.unwrap().unwrap();
        two.await.unwrap().unwrap();
    }
}

/// The other side of [`deadlock_loser_runs_again`]: one transaction on the backend's own connection, outside the
/// store, that takes the locks a store write takes in the opposite order.
pub trait LockHolder: Send {
    /// Opens a transaction and takes the lock on account `a`'s totals that every write to them takes, then writes
    /// enough else in it (rows of other accounts of `t`) that a backend choosing which side of a deadlock to roll
    /// back by the work done picks the store's.
    fn lock_account(&mut self, t: TenantId, a: AccountId) -> impl Future<Output = ()> + Send;

    /// Whether another transaction waits for a lock this one holds.
    fn blocks_another(&mut self) -> impl Future<Output = bool> + Send;

    /// Locks space `s`'s row, waiting until the transaction holding it ends, then commits. An error if this
    /// transaction was the one rolled back.
    fn lock_space_and_commit(&mut self, t: TenantId, s: SpaceId) -> impl Future<Output = Result<(), String>> + Send;
}

/// The store's re-runs, by operation, as [`deadlock_loser_runs_again`] sees them.
struct Reruns(std::sync::Mutex<Vec<&'static str>>);

impl crate::RetryObserver for Reruns {
    fn retried(&self, op: &'static str) {
        self.0.lock().unwrap().push(op);
    }

    fn exhausted(&self, _: &'static str) {}
}

impl Reruns {
    fn of(&self, op: &str) -> usize {
        self.0.lock().unwrap().iter().filter(|o| **o == op).count()
    }
}

static RERUNS: Reruns = Reruns(std::sync::Mutex::new(Vec::new()));
static WATCH: std::sync::Once = std::sync::Once::new();

/// A real deadlock between a store write and another transaction on the same rows: the store's write, rolled back,
/// runs again and commits, and so does the other.
///
/// Moving a space to an account locks the space's row, then the account's totals. `holder` locks the totals first;
/// once the move waits for them, `holder` asks for the space's row, closing the circle. MySQL rolls back the side
/// that did less work, Postgres the side that waited first (when its `deadlock_timeout` runs out): the store's
/// either way. The test process must not install another [`RetryObserver`](crate::RetryObserver).
///
/// SQLite runs one write at a time, so its transactions never deadlock; it doesn't run this check.
pub async fn deadlock_loser_runs_again<S: SyncStore + 'static, H: LockHolder>(store: Arc<S>, mut holder: H) {
    WATCH.call_once(|| assert!(crate::set_retry_observer(&RERUNS), "the test process has another retry observer"));
    let (t, s) = fresh(&*store).await;
    let a = AccountId::new_random();
    let before = RERUNS.of("set_space_account");
    holder.lock_account(t, a).await;
    let mover = {
        let store = store.clone();
        tokio::spawn(async move { store.set_space_account(t, s, Some(a)).await })
    };
    let mut polls = 0;
    while !holder.blocks_another().await {
        polls += 1;
        assert!(polls < 1_000, "the move never waited for the account's totals");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    holder.lock_space_and_commit(t, s).await.expect("the store's write is the one rolled back");
    assert_eq!(mover.await.unwrap().unwrap(), None, "the move commits after running again");
    assert_eq!(store.space(t, s).await.unwrap().unwrap().account, Some(a));
    assert!(RERUNS.of("set_space_account") > before, "the move lost the deadlock and ran again");
}

/// Windows: published per stream and key, versioned, and their records readable without the write lock.
pub async fn windows_publish_and_read<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(3);
    let recs: Vec<RecordKey> = (0..3).map(|i| RecordKey { coll, rec: RecordId::new_v7(NOW_MS as u64 + i) }).collect();
    assert_eq!(store.window_get(t, "feed", "").await.unwrap(), None);
    let first = NOW_MS as u64;
    assert_eq!(store.window_put(t, "feed", "", s, &recs, NOW_MS).await.unwrap(), first, "the time");
    let reversed: Vec<_> = recs.iter().rev().copied().collect();
    assert_eq!(store.window_put(t, "feed", "", s, &reversed, NOW_MS).await.unwrap(), first + 1, "one more");
    let later = store.window_put(t, "feed", "account:x", s, &recs[..1], NOW_MS + 60).await.unwrap();
    assert_eq!(later, first + 60, "the time, after everyone's");
    let w = store.window_get(t, "feed", "").await.unwrap().unwrap();
    assert_eq!((w.space, w.version, w.ids), (s, first + 1, reversed));
    assert_eq!(store.window_get(t, "feed", "account:x").await.unwrap().unwrap().ids, recs[..1].to_vec());
    assert_eq!(store.window_get(TenantId::new_random(), "feed", "").await.unwrap(), None);

    let w = store.begin_write(t, s).await.unwrap();
    let batch = CommitBatch {
        records: vec![RecordUpsert { key: recs[1], deleted: false, body: vec![7], redirect_to: None }],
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
    store.device_register(t, a, id, DeviceId::new_random(), [6; 32], vec![1], NOW_MS, vec![]).await.unwrap();
    assert!(!store.recovery_set(t, a, [9; 32], "code", vec![1]).await.unwrap(), "another identity");
    assert!(store.recovery_set(t, a, id, "code", vec![1]).await.unwrap());
    assert!(store.recovery_set(t, a, id, "code", vec![2]).await.unwrap(), "replaced");
    assert!(store.recovery_set(t, a, id, "passkey", vec![3]).await.unwrap());
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), Some(vec![2]));
    assert_eq!(store.recovery(t, a, "passkey").await.unwrap(), Some(vec![3]));
    assert_eq!(store.recovery(t, a, "other").await.unwrap(), None);
    assert_eq!(store.recovery(TenantId::new_random(), a, "code").await.unwrap(), None, "per tenant");
}

/// A capped family of methods (passkey wraps): the cap counts only the prefix, a replacement never counts, the
/// list is the family by method, and a delete frees a place.
pub async fn recovery_capped_family<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let id = [5u8; 32];
    let put = |m: &'static str, v: u8| store.recovery_put_capped(t, a, id, m, vec![v], "pk-", 2);
    assert_eq!(put("pk-a", 1).await.unwrap(), RecoveryPut::NotPinned, "no pinned identity yet");
    store.device_register(t, a, id, DeviceId::new_random(), [6; 32], vec![1], NOW_MS, vec![]).await.unwrap();
    assert_eq!(
        store.recovery_put_capped(t, a, [9; 32], "pk-a", vec![1], "pk-", 2).await.unwrap(),
        RecoveryPut::NotPinned,
        "another identity"
    );
    assert!(store.recovery_set(t, a, id, "code", vec![9]).await.unwrap(), "outside the family");
    assert_eq!(put("pk-a", 1).await.unwrap(), RecoveryPut::Stored);
    assert_eq!(put("pk-b", 2).await.unwrap(), RecoveryPut::Stored);
    assert_eq!(put("pk-c", 3).await.unwrap(), RecoveryPut::Full, "the cap");
    assert_eq!(put("pk-a", 4).await.unwrap(), RecoveryPut::Stored, "a replacement doesn't count");
    let list = store.recovery_list(t, a, "pk-").await.unwrap();
    assert_eq!(list, vec![("pk-a".to_owned(), vec![4]), ("pk-b".to_owned(), vec![2])]);
    assert!(store.recovery_list(TenantId::new_random(), a, "pk-").await.unwrap().is_empty(), "per tenant");
    assert!(store.recovery_delete(t, a, "pk-b").await.unwrap());
    assert!(!store.recovery_delete(t, a, "pk-b").await.unwrap(), "gone");
    assert_eq!(put("pk-c", 5).await.unwrap(), RecoveryPut::Stored, "a delete frees a place");
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), Some(vec![9]), "other methods untouched");
    // Erasing the account takes the family with it.
    store.account_erase(t, a, "pk".into(), true, vec![]).await.unwrap();
    assert_eq!(store.recovery_list(t, a, "pk-").await.unwrap(), vec![], "erased");
}

/// Racing capped writes never pass the cap, and a write racing a delete of the same method leaves one or none.
pub async fn recovery_capped_races<S: SyncStore>(store: Arc<S>) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let id = [5u8; 32];
    store.device_register(t, a, id, DeviceId::new_random(), [6; 32], vec![1], NOW_MS, vec![]).await.unwrap();
    let tasks: Vec<_> = (0..12u8)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store.recovery_put_capped(t, a, id, &format!("pk-{i}"), vec![i], "pk-", 4).await.unwrap()
            })
        })
        .collect();
    let mut stored = 0;
    for task in tasks {
        if task.await.unwrap() == RecoveryPut::Stored {
            stored += 1;
        }
    }
    assert_eq!(stored, 4, "exactly the cap, whatever the order");
    assert_eq!(store.recovery_list(t, a, "pk-").await.unwrap().len(), 4);

    let first = store.recovery_list(t, a, "pk-").await.unwrap()[0].0.clone();
    let (s1, s2, m1, m2) = (store.clone(), store.clone(), first.clone(), first.clone());
    let put = tokio::spawn(async move { s1.recovery_put_capped(t, a, id, &m1, vec![99], "pk-", 4).await.unwrap() });
    let del = tokio::spawn(async move { s2.recovery_delete(t, a, &m2).await.unwrap() });
    let (put, _) = (put.await.unwrap(), del.await.unwrap());
    assert_eq!(put, RecoveryPut::Stored, "a replacement or the freed place");
    let left = store.recovery_list(t, a, "pk-").await.unwrap();
    assert!(left.len() <= 4 && left.iter().filter(|(m, _)| *m == first).count() <= 1);
}

/// A re-pin moves the account to its new identity only from the pinned one: the card is replaced, every recovery
/// envelope goes, devices it doesn't keep are revoked (their sessions end, their events written), and the change is
/// recorded in order.
pub async fn identity_repin_moves_the_account<S: SyncStore>(store: &S) {
    use crate::{IdentityRepin, NewIdentity, StoredIdentityChange};
    let f = feed("repin");
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let (kept, lost, me) = (DeviceId::new_random(), DeviceId::new_random(), DeviceId::new_random());
    let (old, new, newer) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let repin = |from: [u8; 32], to: [u8; 32], keep: Vec<DeviceId>, at: i64| NewIdentity {
        old: from,
        new: to,
        card: vec![to[0]],
        statement: vec![9, to[0]],
        signed: true,
        keep,
        now_ms: at,
        events: vec![(lost, vec![ev(&f, None, 1)]), (kept, vec![ev(&f, None, 2)])],
    };
    assert_eq!(
        store.identity_repin(t, a, repin(old, new, vec![me], NOW_MS)).await.unwrap(),
        IdentityRepin::NotPinned,
        "no pinned identity yet"
    );
    for (d, k) in [(me, 1u8), (kept, 2), (lost, 3)] {
        store.device_register(t, a, old, d, [k; 32], vec![k], NOW_MS, vec![]).await.unwrap();
    }
    assert!(store.account_card_set(t, a, old, vec![1]).await.unwrap());
    assert!(store.recovery_set(t, a, old, "code", vec![1]).await.unwrap());
    assert!(store.recovery_set(t, a, old, "account-box", vec![2]).await.unwrap());
    let now = NOW_MS.unsigned_abs();
    for (h, d) in [(1u8, lost), (2, kept)] {
        let session =
            NewSession { hash: [h; 32], family: [h; 16], account: a, device: Some(d), expires_at_ms: now + 60_000 };
        store.session_create(t, session, now).await.unwrap();
    }
    assert_eq!(
        store.identity_repin(t, a, repin(newer, new, vec![me], NOW_MS)).await.unwrap(),
        IdentityRepin::NotPinned,
        "from another identity than the pinned one"
    );
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), Some(vec![1]), "nothing changed");

    let done = store.identity_repin(t, a, repin(old, new, vec![me, kept], NOW_MS + 1)).await.unwrap();
    assert_eq!(done, IdentityRepin::Repinned { revoked: vec![lost] });
    assert_eq!(store.account_by_identity(t, new).await.unwrap(), Some(a));
    assert_eq!(store.account_by_identity(t, old).await.unwrap(), Some(a), "an earlier identity still names it");
    assert_eq!(store.account_by_identity(t, newer).await.unwrap(), None);
    assert_eq!(store.account_identity(t, a).await.unwrap(), Some(new));
    assert_eq!(store.account_card(t, a).await.unwrap(), Some(vec![2]));
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), None, "it sealed the old root key");
    assert_eq!(store.recovery(t, a, "account-box").await.unwrap(), None);
    assert_eq!(store.device_key(t, a, lost).await.unwrap(), None, "revoked");
    assert_eq!(store.device_key(t, a, kept).await.unwrap(), Some([2; 32]), "kept");
    assert_eq!(
        store.session_rotate(t, [1; 32], [7; 32], now + 60_000, now, 0).await.unwrap(),
        SessionRotation::Unknown
    );
    assert!(matches!(
        store.session_rotate(t, [2; 32], [8; 32], now + 60_000, now, 0).await.unwrap(),
        SessionRotation::Rotated { .. }
    ));
    assert_eq!(payloads(&pending(store, &f).await), vec![1], "only the revoked device's events");
    // Devices register under the new identity only.
    assert_eq!(
        store.device_register(t, a, old, DeviceId::new_random(), [5; 32], vec![5], NOW_MS, vec![]).await.unwrap(),
        crate::DeviceRegistration::OtherIdentity
    );
    assert_eq!(
        store.device_register(t, a, new, kept, [2; 32], vec![22], NOW_MS, vec![]).await.unwrap(),
        crate::DeviceRegistration::Registered,
        "a kept device re-certifies itself"
    );
    assert!(!store.recovery_set(t, a, old, "code", vec![3]).await.unwrap());
    assert!(store.recovery_set(t, a, new, "code", vec![3]).await.unwrap());

    store.identity_repin(t, a, repin(new, newer, vec![me], NOW_MS + 2)).await.unwrap();
    let change = |o: [u8; 32], n: [u8; 32], at: i64| StoredIdentityChange {
        old: o,
        new: n,
        statement: vec![9, n[0]],
        signed: true,
        created_ms: at,
    };
    assert_eq!(
        store.identity_changes(t, a).await.unwrap(),
        vec![change(old, new, NOW_MS + 1), change(new, newer, NOW_MS + 2)],
        "oldest first"
    );
    assert_eq!(store.identity_changes(TenantId::new_random(), a).await.unwrap(), vec![], "per tenant");
    assert_eq!(store.identity_changes(t, AccountId::new_random()).await.unwrap(), vec![], "per account");
    store.account_erase(t, a, "repin".into(), true, vec![]).await.unwrap();
    assert_eq!(store.identity_changes(t, a).await.unwrap(), vec![], "erased with the account");
}

/// Of two re-pins racing from the same identity, exactly one wins.
pub async fn identity_repin_races<S: SyncStore>(store: Arc<S>) {
    use crate::{IdentityRepin, NewIdentity};
    let (t, a, d) = (TenantId::new_random(), AccountId::new_random(), DeviceId::new_random());
    store.device_register(t, a, [1; 32], d, [1; 32], vec![1], NOW_MS, vec![]).await.unwrap();
    let tasks: Vec<_> = (2..8u8)
        .map(|i| {
            let store = store.clone();
            let repin = NewIdentity {
                old: [1; 32],
                new: [i; 32],
                card: vec![i],
                statement: vec![i],
                signed: true,
                keep: vec![d],
                now_ms: NOW_MS,
                events: vec![],
            };
            tokio::spawn(async move { store.identity_repin(t, a, repin).await.unwrap() })
        })
        .collect();
    let mut won = 0;
    for task in tasks {
        if matches!(task.await.unwrap(), IdentityRepin::Repinned { .. }) {
            won += 1;
        }
    }
    assert_eq!(won, 1);
    assert_eq!(store.identity_changes(t, a).await.unwrap().len(), 1);
}

/// Refresh tokens rotate once; a reused one ends its family; sign-out ends it too; expired ones are unknown.
pub async fn sessions_rotate_and_end<S: SyncStore>(store: &S) {
    let (t, a, d) = (TenantId::new_random(), AccountId::new_random(), DeviceId::new_random());
    let now = NOW_MS.unsigned_abs();
    let later = now + 60_000;
    let s = |hash: u8, family: u8, device: Option<DeviceId>| NewSession {
        hash: [hash; 32],
        family: [family; 16],
        account: a,
        device,
        expires_at_ms: later,
    };
    store.session_create(t, s(1, 1, Some(d)), now).await.unwrap();
    let rotated = SessionRotation::Rotated { account: a, device: Some(d), family: [1; 16] };
    assert_eq!(store.session_rotate(t, [1; 32], [2; 32], later, now, 0).await.unwrap(), rotated);
    assert_eq!(store.session_rotate(t, [2; 32], [3; 32], later, now, 0).await.unwrap(), rotated, "the new one works");
    assert_eq!(
        store.session_rotate(TenantId::new_random(), [3; 32], [9; 32], later, now, 0).await.unwrap(),
        SessionRotation::Unknown,
        "per tenant"
    );
    // [1] was rotated already: someone has a copy, so the family ends, [3] included.
    assert_eq!(store.session_rotate(t, [1; 32], [4; 32], later, now, 0).await.unwrap(), SessionRotation::Reused);
    assert_eq!(store.session_rotate(t, [3; 32], [5; 32], later, now, 0).await.unwrap(), SessionRotation::Unknown);
    assert_eq!(store.session_rotate(t, [4; 32], [6; 32], later, now, 0).await.unwrap(), SessionRotation::Unknown);

    // Sign-out ends a family; another family of the same account lives on.
    store.session_create(t, s(10, 2, None), now).await.unwrap();
    store.session_create(t, s(20, 3, None), now).await.unwrap();
    assert!(store.session_revoke(t, [10; 32]).await.unwrap());
    assert!(!store.session_revoke(t, [10; 32]).await.unwrap());
    assert_eq!(store.session_rotate(t, [10; 32], [11; 32], later, now, 0).await.unwrap(), SessionRotation::Unknown);
    let plain = SessionRotation::Rotated { account: a, device: None, family: [3; 16] };
    assert_eq!(store.session_rotate(t, [20; 32], [21; 32], later, now, 0).await.unwrap(), plain);

    // Expired: unknown, and gone after the next sign-in sweeps them.
    assert_eq!(store.session_rotate(t, [21; 32], [22; 32], later, later, 0).await.unwrap(), SessionRotation::Unknown);
    store.session_create(t, s(30, 4, None), later + 1).await.unwrap();
    assert!(!store.session_revoke(t, [21; 32]).await.unwrap(), "swept");
}

/// A device that lost the answer to a refresh may send the old token again within the grace window and gets the
/// same successor; later, or once the successor was used, reuse ends the family. Removing a device ends its sessions.
pub async fn sessions_grace_and_devices<S: SyncStore>(store: &S) {
    let (t, a, d) = (TenantId::new_random(), AccountId::new_random(), DeviceId::new_random());
    let now = NOW_MS.unsigned_abs();
    let (ttl, grace) = (3_600_000, 30_000);
    let s = |hash: u8, family: u8, device: Option<DeviceId>| NewSession {
        hash: [hash; 32],
        family: [family; 16],
        account: a,
        device,
        expires_at_ms: now + ttl,
    };
    let rotate = |old: u8, next: u8, at: u64| store.session_rotate(t, [old; 32], [next; 32], at + ttl, at, grace);
    let rotated = |family: u8| SessionRotation::Rotated { account: a, device: Some(d), family: [family; 16] };
    let repeated = SessionRotation::Repeated { account: a, device: Some(d), family: [1; 16], expires_at_ms: now + ttl };

    store.session_create(t, s(1, 1, Some(d)), now).await.unwrap();
    assert_eq!(rotate(1, 2, now).await.unwrap(), rotated(1));
    assert_eq!(rotate(1, 2, now + 10_000).await.unwrap(), repeated, "a retry gets the same successor");
    assert_eq!(rotate(1, 2, now + 20_000).await.unwrap(), repeated, "and again");
    assert_eq!(rotate(2, 3, now + 25_000).await.unwrap(), rotated(1), "the successor still works");
    assert_eq!(rotate(1, 2, now + 26_000).await.unwrap(), SessionRotation::Reused, "its successor was used");
    assert_eq!(rotate(3, 4, now + 27_000).await.unwrap(), SessionRotation::Unknown, "the family ended");

    // Past the grace window, reuse ends the family.
    store.session_create(t, s(10, 2, Some(d)), now).await.unwrap();
    assert_eq!(rotate(10, 11, now).await.unwrap(), rotated(2));
    assert_eq!(rotate(10, 11, now + grace + 1).await.unwrap(), SessionRotation::Reused);
    assert_eq!(rotate(11, 12, now + grace + 2).await.unwrap(), SessionRotation::Unknown);

    // Another successor than the one stored is no retry.
    store.session_create(t, s(20, 3, None), now).await.unwrap();
    assert_eq!(
        rotate(20, 21, now).await.unwrap(),
        SessionRotation::Rotated { account: a, device: None, family: [3; 16] }
    );
    assert_eq!(rotate(20, 22, now + 1).await.unwrap(), SessionRotation::Reused);
    assert_eq!(rotate(21, 23, now + 2).await.unwrap(), SessionRotation::Unknown);

    // Removing a device ends its sessions, used and live, and no one else's.
    let other = DeviceId::new_random();
    for (hash, family, device) in [(30, 4, Some(d)), (31, 5, Some(d)), (40, 6, Some(other)), (50, 7, None)] {
        store.session_create(t, s(hash, family, device), now).await.unwrap();
    }
    assert_eq!(rotate(30, 32, now).await.unwrap(), rotated(4));
    assert_eq!(store.session_end_device(TenantId::new_random(), a, d).await.unwrap(), 0, "per tenant");
    assert_eq!(store.session_end_device(t, AccountId::new_random(), d).await.unwrap(), 0, "per account");
    assert_eq!(store.session_end_device(t, a, d).await.unwrap(), 3);
    assert_eq!(store.session_end_device(t, a, d).await.unwrap(), 0);
    assert_eq!(rotate(32, 33, now + 1).await.unwrap(), SessionRotation::Unknown);
    assert_eq!(rotate(31, 34, now + 1).await.unwrap(), SessionRotation::Unknown);
    assert!(matches!(rotate(40, 41, now + 1).await.unwrap(), SessionRotation::Rotated { .. }));
    assert!(matches!(rotate(50, 51, now + 1).await.unwrap(), SessionRotation::Rotated { .. }));
}

/// Ending an account's sessions (#188): all of them (sign out everywhere), or only those issued to no device (one of
/// its devices was removed); never another account's or tenant's.
pub async fn sessions_end_account<S: SyncStore>(store: &S) {
    let (t, a, b, d) =
        (TenantId::new_random(), AccountId::new_random(), AccountId::new_random(), DeviceId::new_random());
    let now = NOW_MS.unsigned_abs();
    let later = now + 3_600_000;
    let s = |hash: u8, account: AccountId, device: Option<DeviceId>| NewSession {
        hash: [hash; 32],
        family: [hash; 16],
        account,
        device,
        expires_at_ms: later,
    };
    for (hash, account, device) in [(1, a, Some(d)), (2, a, None), (3, a, None), (4, b, None)] {
        store.session_create(t, s(hash, account, device), now).await.unwrap();
    }
    let rotate = |old: u8| store.session_rotate(t, [old; 32], [old + 100; 32], later, now, 0);
    assert!(matches!(rotate(2).await.unwrap(), SessionRotation::Rotated { .. }), "a used token goes too");
    assert_eq!(store.session_end_account(TenantId::new_random(), a, false).await.unwrap(), 0, "per tenant");
    assert_eq!(store.session_end_account(t, a, true).await.unwrap(), 3, "the two unbound families: 2, 102 and 3");
    assert_eq!(rotate(102).await.unwrap(), SessionRotation::Unknown);
    assert_eq!(rotate(3).await.unwrap(), SessionRotation::Unknown);
    assert!(matches!(rotate(1).await.unwrap(), SessionRotation::Rotated { .. }), "the bound one stays");
    assert!(matches!(rotate(4).await.unwrap(), SessionRotation::Rotated { .. }), "another account's stays");
    assert_eq!(store.session_end_account(t, a, false).await.unwrap(), 2, "everything: 1 and its successor 101");
    assert_eq!(rotate(101).await.unwrap(), SessionRotation::Unknown);
    assert_eq!(store.session_end_account(t, a, false).await.unwrap(), 0);
    assert!(matches!(rotate(104).await.unwrap(), SessionRotation::Rotated { .. }), "b signs in still");
}

/// Account cards sit next to the pinned identity and find their account by identity.
pub async fn account_cards<S: SyncStore>(store: &S) {
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let id = [3u8; 32];
    assert!(!store.account_card_set(t, a, id, vec![1]).await.unwrap(), "no pinned identity yet");
    assert_eq!(store.account_by_identity(t, id).await.unwrap(), None);
    assert_eq!(store.account_identity(t, a).await.unwrap(), None);
    store.device_register(t, a, id, DeviceId::new_random(), [4; 32], vec![1], NOW_MS, vec![]).await.unwrap();
    assert_eq!(store.account_identity(t, a).await.unwrap(), Some(id));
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
    use KeyEventKind::{Device, Epoch, Member as M, Policy};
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
        outbox: vec![],
        ..KeyBatch::default()
    };
    assert_eq!(store.key_append(t, s, batch).await.unwrap(), KeyAppend::Appended(vec![Seq(1), Seq(2), Seq(3), Seq(4)]));
    assert_eq!(store.membership(t, s, bob).await.unwrap().map(|m| m.role), Some(2));

    // Index 1 is taken: nothing of the batch is stored, members included.
    let clash = KeyBatch {
        events: vec![key_event(Device, None, None, bob, 5), key_event(M, Some(1), None, alice, 6)],
        members: vec![Member { account: carol, role: 2, state: MemberState::Active }],
        outbox: vec![],
        ..KeyBatch::default()
    };
    assert_eq!(store.key_append(t, s, clash).await.unwrap(), KeyAppend::IndexTaken);
    assert_eq!(store.membership(t, s, carol).await.unwrap(), None);
    assert_eq!(store.key_head(t, s).await.unwrap(), Seq(4));

    let more = KeyBatch { events: vec![key_event(Device, None, None, bob, 7)], ..KeyBatch::default() };
    assert_eq!(store.key_append(t, s, more).await.unwrap(), KeyAppend::Appended(vec![Seq(5)]));
    assert_eq!(store.membership_log(t, s).await.unwrap(), vec![vec![1; 3], vec![2; 3]]);

    let seqs = |p: &crate::KeyPage| p.events.iter().map(|e| e.seq.0).collect::<Vec<_>>();
    let all = store.key_events_after(t, s, alice, Seq::ZERO, Limit::page(100)).await.unwrap();
    assert_eq!((seqs(&all), all.upto, all.has_more), (vec![1, 2, 3, 5], Seq(5), false), "not bob's key");
    assert_eq!((all.events[2].kind, all.events[2].epoch, &all.events[2].payload), (Epoch, 3, &vec![3; 3]));
    let b = store.key_events_after(t, s, bob, Seq(2), Limit::page(100)).await.unwrap();
    assert_eq!((seqs(&b), b.upto), (vec![4, 5], Seq(5)));
    let first = store.key_events_after(t, s, carol, Seq::ZERO, Limit::page(1)).await.unwrap();
    assert_eq!((seqs(&first), first.upto, first.has_more), (vec![1], Seq(1), true));
    let rest = store.key_events_after(t, s, carol, first.upto, Limit::page(1)).await.unwrap();
    assert_eq!((seqs(&rest), rest.upto, rest.has_more), (vec![2], Seq(2), true));
    let tail = store.key_events_after(t, s, carol, Seq(2), Limit::page(1)).await.unwrap();
    assert_eq!((seqs(&tail), tail.upto, tail.has_more), (vec![5], Seq(5), false), "skips others' keys");
    let none = store.key_events_after(t, s, carol, Seq(9), Limit::page(10)).await.unwrap();
    assert_eq!((none.events.len(), none.upto), (0, Seq(9)));
    let other = store.key_events_after(TenantId::new_random(), s, alice, Seq::ZERO, Limit::page(10)).await.unwrap();
    assert!(other.events.is_empty(), "per tenant");

    // Rules policies (design §7.3): the last one of the space, and the last one of an epoch.
    assert_eq!(store.key_event_last(t, s, Policy, None).await.unwrap(), None);
    let policies = KeyBatch {
        events: vec![
            key_event(Policy, None, None, alice, 8),
            key_event(Policy, None, None, alice, 9),
            key_event(Policy, None, None, alice, 8),
            key_event(Device, None, None, alice, 9),
        ],
        ..KeyBatch::default()
    };
    store.key_append(t, s, policies).await.unwrap();
    let last = |e: Option<crate::StoredKeyEvent>| e.map(|e| (e.seq.0, e.kind, e.epoch, e.payload));
    assert_eq!(last(store.key_event_last(t, s, Policy, None).await.unwrap()), Some((8, Policy, 8, vec![8; 3])));
    assert_eq!(last(store.key_event_last(t, s, Policy, Some(9)).await.unwrap()), Some((7, Policy, 9, vec![9; 3])));
    assert_eq!(store.key_event_last(t, s, Policy, Some(3)).await.unwrap(), None, "no policy of that epoch");
    assert_eq!(last(store.key_event_last(t, s, Device, None).await.unwrap()).map(|l| l.0), Some(9));
    assert_eq!(store.key_event_last(TenantId::new_random(), s, Policy, None).await.unwrap(), None, "per tenant");

    // A policy checked against the newest stored one goes in only while that is still the newest: two admins racing
    // with the same number get one in.
    let racing = |after| KeyBatch {
        events: vec![key_event(Policy, None, None, alice, 9)],
        policy_after: Some(after),
        ..KeyBatch::default()
    };
    assert_eq!(store.key_append(t, s, racing(Seq::ZERO)).await.unwrap(), KeyAppend::IndexTaken, "one is stored");
    assert_eq!(store.key_append(t, s, racing(Seq(7))).await.unwrap(), KeyAppend::IndexTaken, "not the newest");
    assert_eq!(store.key_append(t, s, racing(Seq(8))).await.unwrap(), KeyAppend::Appended(vec![Seq(10)]));
    assert_eq!(store.key_append(t, s, racing(Seq(8))).await.unwrap(), KeyAppend::IndexTaken, "the other lost");
    assert_eq!(store.key_head(t, s).await.unwrap(), Seq(10));
    let fresh = new_space(SpaceMode::Private, vec![Member { account: alice, role: 1, state: MemberState::Active }]);
    let s2 = fresh.id;
    store.create_space(t, fresh).await.unwrap();
    assert_eq!(store.key_append(t, s2, racing(Seq::ZERO)).await.unwrap(), KeyAppend::Appended(vec![Seq(1)]));
}

/// A materialised record's redirect target (design §4.3) is stored with it and read back by every read of records,
/// and a later upsert replaces it.
pub async fn record_redirects_round_trip<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(7);
    let (winner, loser) = (RecordId::from_bytes([1; 16]), RecordId::from_bytes([2; 16]));
    let up =
        |rec, deleted, redirect_to| RecordUpsert { key: RecordKey { coll, rec }, deleted, body: vec![3], redirect_to };
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 1, vec![]))],
        records: vec![up(winner, false, None), up(loser, false, Some(winner))],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let keys = [RecordKey { coll, rec: winner }, RecordKey { coll, rec: loser }];
    let targets = |rows: &[Option<RecordRow>]| rows.iter().map(|r| r.as_ref().unwrap().redirect_to).collect::<Vec<_>>();
    assert_eq!(targets(&store.records(t, s, &keys).await.unwrap()), vec![None, Some(winner)]);
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(targets(&w.read_records(&keys).await.unwrap()), vec![None, Some(winner)]);
    drop(w);
    let page = store.snapshot_page(t, s, coll, None, Limit::page(10)).await.unwrap();
    assert_eq!(page.records.iter().map(|r| r.redirect_to).collect::<Vec<_>>(), vec![None, Some(winner)]);
    let scan = store.records_scan(coll, Some((t, s, RecordId::nil())), 10).await.unwrap();
    let scanned: Vec<_> = scan.iter().filter(|r| (r.tenant, r.space) == (t, s)).map(|r| r.row.redirect_to).collect();
    assert_eq!(scanned, vec![None, Some(winner)]);

    // Deleted, the loser keeps its target; a later upsert without one clears it.
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 2, vec![]))],
        records: vec![up(loser, true, Some(winner))],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let trash = store.trash_page(t, s, coll, None, 10).await.unwrap();
    assert_eq!(trash.iter().map(|r| (r.key.rec, r.redirect_to)).collect::<Vec<_>>(), vec![(loser, Some(winner))]);
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 3, vec![]))],
        records: vec![up(loser, false, None)],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    assert_eq!(targets(&store.records(t, s, &keys).await.unwrap()), vec![None, None]);
}

/// MLS key events (#186): their kinds read back, a welcome reaches only its account, the newest group info is
/// what a joiner reads, and a key package reaches everyone.
pub async fn mls_key_events_store_and_deliver<S: SyncStore>(store: &S) {
    use KeyEventKind::{Member as M, MlsCommit, MlsGroupInfo, MlsKeyPackage, MlsWelcome};
    let t = TenantId::new_random();
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let ns = new_space(
        SpaceMode::Private,
        vec![
            Member { account: alice, role: 1, state: MemberState::Active },
            Member { account: bob, role: 2, state: MemberState::Active },
        ],
    );
    let s = ns.id;
    store.create_space(t, ns).await.unwrap();
    assert_eq!(store.key_event_last(t, s, MlsGroupInfo, None).await.unwrap(), None);
    let batch = KeyBatch {
        events: vec![
            key_event(M, Some(0), None, alice, 1),
            key_event(MlsCommit, None, None, alice, 2),
            key_event(MlsWelcome, None, Some(bob), alice, 2),
            key_event(MlsGroupInfo, None, None, alice, 2),
            key_event(MlsCommit, None, None, alice, 3),
            key_event(MlsGroupInfo, None, None, alice, 3),
        ],
        ..KeyBatch::default()
    };
    assert_eq!(store.key_append(t, s, batch).await.unwrap(), KeyAppend::Appended((1..=6).map(Seq).collect()));
    let kinds = |p: &crate::KeyPage| p.events.iter().map(|e| (e.seq.0, e.kind)).collect::<Vec<_>>();
    let a = store.key_events_after(t, s, alice, Seq::ZERO, Limit::page(100)).await.unwrap();
    assert_eq!(kinds(&a), [(1, M), (2, MlsCommit), (4, MlsGroupInfo), (5, MlsCommit), (6, MlsGroupInfo)]);
    let b = store.key_events_after(t, s, bob, Seq(1), Limit::page(100)).await.unwrap();
    assert_eq!(kinds(&b)[..2], [(2, MlsCommit), (3, MlsWelcome)], "the welcome to bob reaches him");
    let info = store.key_event_last(t, s, MlsGroupInfo, None).await.unwrap().unwrap();
    assert_eq!((info.seq, info.kind, info.epoch, info.payload), (Seq(6), MlsGroupInfo, 3, vec![3; 3]));
    let batch = KeyBatch { events: vec![key_event(MlsKeyPackage, None, None, bob, 3)], ..KeyBatch::default() };
    assert_eq!(store.key_append(t, s, batch).await.unwrap(), KeyAppend::Appended(vec![Seq(7)]));
    for who in [alice, bob] {
        let page = store.key_events_after(t, s, who, Seq(6), Limit::page(100)).await.unwrap();
        assert_eq!(kinds(&page)[..1], [(7, MlsKeyPackage)], "a key package reaches every member");
    }
    let package = store.key_event_last(t, s, MlsKeyPackage, None).await.unwrap().unwrap();
    assert_eq!((package.kind, package.epoch), (MlsKeyPackage, 3));
    // Counted per sender and kind, from a time on (the server caps key packages per account in a window with it).
    assert_eq!(store.key_event_count(t, s, MlsKeyPackage, bob, NOW_MS).await.unwrap(), 1);
    assert_eq!(store.key_event_count(t, s, MlsKeyPackage, bob, NOW_MS + 1).await.unwrap(), 0, "older ones aren't");
    assert_eq!(store.key_event_count(t, s, MlsKeyPackage, alice, 0).await.unwrap(), 0);
    assert_eq!(store.key_event_count(t, s, MlsCommit, alice, 0).await.unwrap(), 2);
}

/// MLS ratchet trees (#186): stored per space epoch, replaced, the newest `MLS_TREES_KEPT` epochs kept, other spaces
/// untouched, and gone with their space.
pub async fn mls_trees_keep_the_newest<S: SyncStore>(store: &S) {
    let keep = crate::MLS_TREES_KEPT;
    let t = TenantId::new_random();
    let alice = AccountId::new_random();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let ns = new_space(SpaceMode::Private, vec![Member { account: alice, role: 1, state: MemberState::Active }]);
        spaces.push(ns.id);
        store.create_space(t, ns).await.unwrap();
    }
    let (s, other) = (spaces[0], spaces[1]);
    assert_eq!(store.mls_tree(t, s, 1).await.unwrap(), None);
    store.put_mls_tree(t, s, 1, &[1; 10]).await.unwrap();
    store.put_mls_tree(t, other, 1, &[9; 4]).await.unwrap();
    assert_eq!(store.mls_tree(t, s, 1).await.unwrap(), Some(vec![1; 10]));
    store.put_mls_tree(t, s, 1, &[2; 3]).await.unwrap();
    assert_eq!(store.mls_tree(t, s, 1).await.unwrap(), Some(vec![2; 3]), "replaced");
    // A tree of a few MB, as at thousands of leaves.
    let big: Vec<u8> = (0..3 << 20).map(|i: u32| (i % 251) as u8).collect();
    store.put_mls_tree(t, s, 2, &big).await.unwrap();
    assert_eq!(store.mls_tree(t, s, 2).await.unwrap().as_deref(), Some(big.as_slice()));
    for epoch in 3..=keep {
        store.put_mls_tree(t, s, epoch, &[u8::try_from(epoch).unwrap()]).await.unwrap();
    }
    assert!(store.mls_tree(t, s, 1).await.unwrap().is_some(), "epochs 1 to {keep}: all kept");
    store.put_mls_tree(t, s, keep + 1, &[0]).await.unwrap();
    assert_eq!(store.mls_tree(t, s, 1).await.unwrap(), None, "the oldest went");
    assert!(store.mls_tree(t, s, 2).await.unwrap().is_some());
    // An epoch put long after: every tree from before its newest `keep` epochs goes.
    store.put_mls_tree(t, s, keep + 10, &[5]).await.unwrap();
    for epoch in 1..=keep + 10 {
        let kept = store.mls_tree(t, s, epoch).await.unwrap().is_some();
        assert_eq!(kept, epoch > 10 && epoch <= keep + 1 || epoch == keep + 10, "epoch {epoch}");
    }
    assert_eq!(store.mls_tree(t, other, 1).await.unwrap(), Some(vec![9; 4]), "another space's trees stay");
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(store.mls_tree(t, s, keep + 10).await.unwrap(), None, "gone with the space");
    assert_eq!(store.mls_tree(t, other, 1).await.unwrap(), Some(vec![9; 4]));
}

/// Materialised records: read under the write lock and paged for bootstrap.
pub async fn records_and_snapshot_pages<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(7);
    let mut recs: Vec<RecordId> = (0..5).map(|i| RecordId::new_v7(NOW_MS as u64 + i)).collect();
    recs.sort_unstable();
    let upserts = recs
        .iter()
        .map(|r| RecordUpsert {
            key: RecordKey { coll, rec: *r },
            deleted: false,
            body: r.as_bytes().to_vec(),
            redirect_to: None,
        })
        .collect();
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 1, vec![]))],
        records: upserts,
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();

    let gone = RecordUpsert { key: RecordKey { coll, rec: recs[1] }, deleted: true, body: vec![9], redirect_to: None };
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

    let p1 = store.snapshot_page(t, s, coll, None, Limit::page(2)).await.unwrap();
    assert_eq!(p1.as_of, Seq(2));
    assert_eq!(p1.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[..2]);
    let p2 = store.snapshot_page(t, s, coll, p1.next, Limit::page(2)).await.unwrap();
    assert_eq!(p2.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[2..4]);
    let p3 = store.snapshot_page(t, s, coll, p2.next, Limit::page(2)).await.unwrap();
    assert_eq!(p3.records.iter().map(|r| r.key.rec).collect::<Vec<_>>(), recs[4..]);
    assert_eq!(p3.next, None);
    assert_eq!(store.snapshot_page(t, s, CollectionId(8), None, Limit::page(10)).await.unwrap().records, vec![]);
}

/// Search rows (design §14.2 B6): written with a commit and taken out by one, matched when every word has any of
/// its terms (as prefixes when it says so), in record id order, limited, kept apart by tenant, space and collection; a build
/// writes only over rows no later than its own; marks per collection; forgetting a collection drops its rows; and a
/// deleted space takes its rows with it.
pub async fn search_rows_match_and_follow_writes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    // Marks and forgetting are per collection across tenants: one of its own.
    let coll = CollectionId(u32::from_le_bytes(t.as_bytes()[..4].try_into().unwrap()) | 1);
    let mut recs: Vec<RecordId> = (0..5).map(|i| RecordId::new_v7(NOW_MS as u64 + i)).collect();
    recs.sort_unstable();
    let key = |i: usize| RecordKey { coll, rec: recs[i] };
    let row = |i: usize, terms: Option<&str>| SearchUpsert { key: key(i), terms: terms.map(str::to_owned) };
    let word = |any: &[&str], prefix: bool| SearchTerm { any: any.iter().map(|a| (*a).to_owned()).collect(), prefix };
    let found = |ids: Vec<RecordId>| {
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "in record id order: {ids:?}");
        ids
    };
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        search: vec![
            row(0, Some("wrtrip klktrip wrkathmandu klktmdu")),
            row(1, Some("wru0915u093e kdktmdu wrvalley")),
            row(2, Some("wrpokhara klpukr")),
            row(3, Some("wrkathmandu wrkathmandu wrkathmandu klktmdu")),
        ],
        ..accepts(&[change(d, 1, vec![1])])
    };
    commit(store, t, s, batch).await.unwrap();

    let kathmandu = [word(&["wrkathmandu", "kdktmdu"], false)];
    assert_eq!(found(store.search(t, s, coll, &kathmandu, 10).await.unwrap()), [recs[0], recs[1], recs[3]]);
    assert_eq!(found(store.search(t, s, coll, &[word(&["wrkath"], true)], 10).await.unwrap()), [recs[0], recs[3]]);
    assert_eq!(found(store.search(t, s, coll, &[word(&["wrkath"], false)], 10).await.unwrap()), []);
    let both = [word(&["wrkathmandu"], false), word(&["wrtr", "kdtr"], true)];
    assert_eq!(found(store.search(t, s, coll, &both, 10).await.unwrap()), [recs[0]], "every word");
    assert_eq!(store.search(t, s, coll, &kathmandu, 1).await.unwrap(), [recs[0]], "the limit, the first by id");
    // Nothing for no word, or a term that isn't ASCII letters and digits (never put in a query).
    assert_eq!(store.search(t, s, coll, &[], 10).await.unwrap(), Vec::<RecordId>::new());
    for bad in ["wr kathmandu", "wr\"", "wrkath*", "wrकाठ", ""] {
        assert_eq!(store.search(t, s, coll, &[word(&[bad], false)], 10).await.unwrap(), [], "{bad:?}");
    }
    // Apart by collection, space and tenant.
    assert_eq!(store.search(t, s, CollectionId(coll.0 ^ 2), &kathmandu, 10).await.unwrap(), []);
    let (t2, s2) = fresh(store).await;
    assert_eq!(store.search(t, s2, coll, &kathmandu, 10).await.unwrap(), []);
    assert_eq!(store.search(t2, s, coll, &kathmandu, 10).await.unwrap(), []);

    // Commit 2 (head 2): record 0 is deleted, record 1 written over.
    let batch =
        CommitBatch { search: vec![row(0, None), row(1, Some("wrother"))], ..accepts(&[change(d, 2, vec![2])]) };
    commit(store, t, s, batch).await.unwrap();
    assert_eq!(found(store.search(t, s, coll, &kathmandu, 10).await.unwrap()), [recs[3]]);
    assert_eq!(found(store.search(t, s, coll, &[word(&["wrother"], false)], 10).await.unwrap()), [recs[1]]);

    // A build writes at the record's seq: over rows no later (3 at seq 1, a new 4), never over a later one (1).
    let rows =
        [(row(1, Some("wrkathmandu")), Seq(1)), (row(3, None), Seq(1)), (row(4, Some("wrkathmandu klktmdu")), Seq(2))];
    store.search_index(t, s, &rows).await.unwrap();
    assert_eq!(found(store.search(t, s, coll, &kathmandu, 10).await.unwrap()), [recs[4]]);
    assert_eq!(found(store.search(t, s, coll, &[word(&["wrother"], false)], 10).await.unwrap()), [recs[1]]);
    // A space that is gone takes no rows.
    store.search_index(t2, s, &[(row(2, Some("wrghost")), Seq(1))]).await.unwrap();
    assert_eq!(store.search(t2, s, coll, &[word(&["wrghost"], false)], 10).await.unwrap(), []);

    // Marks per collection; forgetting one drops its rows and its mark.
    let (spec, newer) = (*ChangeId::new_random().as_bytes(), *ChangeId::new_random().as_bytes());
    store.search_mark(coll, spec, NOW_MS).await.unwrap();
    assert!(store.search_built().await.unwrap().contains(&(coll, spec)));
    store.search_mark(coll, newer, NOW_MS).await.unwrap();
    let built = store.search_built().await.unwrap();
    assert!(built.contains(&(coll, newer)) && !built.contains(&(coll, spec)));
    let other = CollectionId(coll.0 ^ 2);
    let batch = CommitBatch {
        search: vec![SearchUpsert { key: RecordKey { coll: other, rec: recs[0] }, terms: Some("wrkathmandu".into()) }],
        ..accepts(&[change(d, 3, vec![3])])
    };
    commit(store, t, s, batch).await.unwrap();
    assert_eq!(store.search_forget(coll).await.unwrap(), 3, "rows 1, 2 and 4");
    assert_eq!(store.search(t, s, coll, &kathmandu, 10).await.unwrap(), []);
    assert!(!store.search_built().await.unwrap().iter().any(|(c, _)| *c == coll));
    assert_eq!(store.search(t, s, other, &kathmandu, 10).await.unwrap().len(), 1, "other collections stay");

    // A deleted space takes its rows.
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(store.search(t, s, other, &kathmandu, 10).await.unwrap(), []);
    store.search_forget(other).await.unwrap();
}

/// Bucket rows are written with a commit, read in `(seq, record)` order from any position, filtered to what's in,
/// indexed only over older rows, and their removals pruned with the log.
pub async fn buckets_page_index_and_prune<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(u32::from_le_bytes(t.as_bytes()[..4].try_into().unwrap()) | 1);
    let (rule, other_rule) = (*ChangeId::new_random().as_bytes(), *ChangeId::new_random().as_bytes());
    let (b, c) = (BucketId(*ChangeId::new_random().as_bytes()), BucketId(*ChangeId::new_random().as_bytes()));
    let mut recs: Vec<RecordId> = (0..5).map(|i| RecordId::new_v7(NOW_MS as u64 + i)).collect();
    recs.sort_unstable();
    let key = |i: usize| RecordKey { coll, rec: recs[i] };
    let row = |bucket: BucketId, i: usize, present: bool| BucketUpsert {
        bucket,
        rule,
        key: key(i),
        present,
        sort: Some(i as i64),
    };
    let rec = |i: usize, body: u8| RecordUpsert { key: key(i), deleted: false, body: vec![body; 3], redirect_to: None };
    let d = DeviceId::new_random();
    let mut buckets: Vec<BucketUpsert> = (0..5).map(|i| row(b, i, true)).collect();
    buckets.push(BucketUpsert { rule: other_rule, ..row(c, 0, true) });
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 1, vec![]))],
        records: (0..5).map(|i| rec(i, i as u8)).collect(),
        buckets,
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let read = |after: BucketPos, rows: u32| BucketRead {
        after,
        present_only: false,
        min_sort: None,
        limit: Limit { rows, bytes: 1 << 20 },
    };

    // Paged from the start: two rows a page, resuming inside commit 1.
    let p1 = store.bucket_page(t, s, b, read(BucketPos::START, 2)).await.unwrap();
    assert_eq!((p1.head, p1.more), (Seq(1), true));
    assert_eq!(p1.rows.iter().map(|r| r.key).collect::<Vec<_>>(), [key(0), key(1)]);
    assert_eq!((p1.rows[0].seq, p1.rows[0].present, p1.rows[0].sort), (Seq(1), true, Some(0)));
    assert_eq!(p1.rows[1].body.as_deref(), Some([1u8; 3].as_slice()));
    let at = |r: &crate::BucketRow| BucketPos::inside(r.seq, r.key.coll, r.key.rec);
    let p2 = store.bucket_page(t, s, b, read(at(&p1.rows[1]), 2)).await.unwrap();
    assert_eq!(p2.rows.iter().map(|r| r.key).collect::<Vec<_>>(), [key(2), key(3)]);
    let p3 = store.bucket_page(t, s, b, read(at(&p2.rows[1]), 2)).await.unwrap();
    assert_eq!((p3.rows.iter().map(|r| r.key).collect::<Vec<_>>(), p3.more), (vec![key(4)], false));
    assert_eq!(store.bucket_page(t, s, b, read(BucketPos::at(Seq(1)), 9)).await.unwrap().rows.len(), 0);
    // A byte limit stops a page early, but never before its first row.
    let small = BucketRead { limit: Limit { rows: 9, bytes: 4 }, ..read(BucketPos::START, 9) };
    let p = store.bucket_page(t, s, b, small).await.unwrap();
    assert_eq!((p.rows.len(), p.more), (1, true));
    // Another bucket and another tenant see nothing of this one.
    assert_eq!(store.bucket_page(t, s, c, read(BucketPos::START, 9)).await.unwrap().rows.len(), 1);
    let (u, _) = fresh(store).await;
    assert!(store.bucket_page(u, s, b, read(BucketPos::START, 9)).await.is_err());

    // Commit 2: record 1 leaves, record 0 changes.
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 2, vec![]))],
        records: vec![rec(0, 7), rec(1, 8)],
        buckets: vec![row(b, 0, true), row(b, 1, false)],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let p = store.bucket_page(t, s, b, read(BucketPos::at(Seq(1)), 9)).await.unwrap();
    assert_eq!(p.head, Seq(2));
    assert_eq!(
        p.rows.iter().map(|r| (r.key, r.seq, r.present)).collect::<Vec<_>>(),
        [(key(0), Seq(2), true), (key(1), Seq(2), false)]
    );
    assert_eq!((p.rows[0].body.as_deref(), p.rows[1].body.as_deref()), (Some([7u8; 3].as_slice()), None));
    // From nothing, only what's in, in commit order; and only what's in from a time.
    let only = BucketRead { present_only: true, ..read(BucketPos::START, 9) };
    let p = store.bucket_page(t, s, b, only).await.unwrap();
    assert_eq!(p.rows.iter().map(|r| r.key).collect::<Vec<_>>(), [key(2), key(3), key(4), key(0)]);
    let recent = BucketRead { min_sort: Some(3), ..only };
    let p = store.bucket_page(t, s, b, recent).await.unwrap();
    assert_eq!(p.rows.iter().map(|r| r.key).collect::<Vec<_>>(), [key(3), key(4)]);

    // Indexing (a rule built later) never overwrites a newer row.
    store.bucket_index(t, s, &[(row(b, 1, true), Seq(1)), (row(c, 3, true), Seq(1))]).await.unwrap();
    let p = store.bucket_page(t, s, b, read(BucketPos::at(Seq(1)), 9)).await.unwrap();
    assert!(p.rows.iter().any(|r| r.key == key(1) && !r.present));
    let p = store.bucket_page(t, s, c, read(BucketPos::START, 9)).await.unwrap();
    assert_eq!(p.rows.iter().map(|r| r.key).collect::<Vec<_>>(), [key(0), key(3)]);

    // A scan of the collection from this space's start finds its records in id order.
    let scan = store.records_scan(coll, Some((t, s, RecordId::from_bytes([0; 16]))), 5).await.unwrap();
    assert_eq!(
        scan.iter().map(|r| (r.tenant, r.space, r.row.key)).collect::<Vec<_>>(),
        (0..5).map(|i| (t, s, key(i))).collect::<Vec<_>>()
    );

    // Pruning drops removals below the floor; rows that are in stay.
    store.prune(t, s, Seq(3)).await.unwrap();
    let p = store.bucket_page(t, s, b, read(BucketPos::START, 9)).await.unwrap();
    assert_eq!((p.floor, p.rows.len()), (Seq(3), 4));
    assert!(p.rows.iter().all(|r| r.present));

    // Rules: built marks, and retiring a rule drops its rows.
    store.rule_built(rule, NOW_MS).await.unwrap();
    store.rule_built(other_rule, NOW_MS).await.unwrap();
    let built = store.rules_built().await.unwrap();
    assert!(built.contains(&rule) && built.contains(&other_rule));
    let mut keep: Vec<[u8; 16]> = built.into_iter().filter(|r| *r != other_rule).collect();
    keep.push(rule);
    assert!(store.rules_retire(&keep).await.unwrap() >= 1);
    assert!(!store.rules_built().await.unwrap().contains(&other_rule));
    assert!(store.bucket_page(t, s, c, read(BucketPos::START, 9)).await.unwrap().rows.iter().all(|r| r.key == key(3)));
    assert_eq!(store.bucket_page(t, s, b, read(BucketPos::START, 9)).await.unwrap().rows.len(), 4);
}

fn feed(name: &str) -> FeedId {
    FeedId(format!("{name}-{}", ChangeId::new_random()))
}

fn ev(feed: &FeedId, entry: Option<u32>, p: u8) -> NewOutboxEvent {
    NewOutboxEvent { feed: feed.clone(), entry, at_ms: NOW_MS, payload: vec![p] }
}

async fn pending<S: SyncStore>(store: &S, f: &FeedId) -> Vec<crate::OutboxEvent> {
    store.outbox_read(f, OutboxState::Pending, OutboxPos::ZERO, 100).await.unwrap()
}

fn payloads(events: &[crate::OutboxEvent]) -> Vec<u8> {
    events.iter().map(|e| e.payload[0]).collect()
}

/// Outbox events are written in the same transaction as the write they report, with the seq they name, and never
/// for a write that rolled back or did nothing.
pub async fn outbox_events_commit_with_writes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (f, g) = (feed("commit"), feed("commit"));
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        entries: vec![
            BatchEntry::Accept(change(d, 1, vec![])),
            BatchEntry::Reject(Rejection {
                change_id: ChangeId::new_random(),
                device_id: d,
                device_seq: DeviceSeq(2),
                code: "forbidden".into(),
                message: None,
            }),
            BatchEntry::Accept(change(d, 3, vec![])),
        ],
        outbox: vec![ev(&f, Some(0), 1), ev(&g, Some(2), 9), ev(&f, Some(2), 2), ev(&f, None, 3)],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let all = pending(store, &f).await;
    assert_eq!(payloads(&all), vec![1, 2, 3]);
    assert!(all.windows(2).all(|w| w[0].pos < w[1].pos));
    assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![Seq(1), Seq(2), Seq(2)], "entry seqs, then head");
    let first = &all[0];
    assert_eq!((first.feed.clone(), first.tenant, first.space, first.created_ms), (f.clone(), t, s, NOW_MS));
    assert_eq!((first.state, first.attempts, first.last_error.as_deref()), (OutboxState::Pending, 0, None));
    assert_eq!(payloads(&pending(store, &g).await), vec![9]);
    let after = store.outbox_read(&f, OutboxState::Pending, all[0].pos, 1).await.unwrap();
    assert_eq!(payloads(&after), vec![2]);

    // A write that rolls back writes no event: dropped, refused (a device sequence gap), or naming a refusal.
    let w = store.begin_write(t, s).await.unwrap();
    drop(w);
    let gap = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 9, vec![]))],
        outbox: vec![ev(&f, Some(0), 4)],
        ..CommitBatch::default()
    };
    assert!(commit(store, t, s, gap).await.is_err());
    let stray = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 4, vec![]))],
        outbox: vec![ev(&f, Some(5), 4)],
        ..CommitBatch::default()
    };
    assert!(matches!(commit(store, t, s, stray).await, Err(StoreError::Invalid(_))));
    assert_eq!(pending(store, &f).await.len(), 3);
    assert_eq!(store.space_head(t, s).await.unwrap().seq, Seq(2));

    // Creating a space: with the space; not when the id is taken.
    let ns = new_space(SpaceMode::Readable, vec![]);
    let id = ns.id;
    store.create_space_with(t, ns.clone(), vec![ev(&f, None, 5)]).await.unwrap();
    assert!(matches!(store.create_space_with(t, ns, vec![ev(&f, None, 6)]).await, Err(StoreError::SpaceExists)));
    let created = pending(store, &f).await;
    assert_eq!(payloads(&created), vec![1, 2, 3, 5]);
    assert_eq!((created[3].space, created[3].seq), (id, Seq::ZERO));

    // Key events: with the append, carrying the head; not when an index is taken.
    let alice = AccountId::new_random();
    let batch = KeyBatch {
        events: vec![key_event(KeyEventKind::Member, Some(0), None, alice, 1)],
        members: vec![Member { account: alice, role: 1, state: MemberState::Active }],
        outbox: vec![ev(&f, None, 7)],
        ..KeyBatch::default()
    };
    store.key_append(t, s, batch).await.unwrap();
    let clash = KeyBatch {
        events: vec![key_event(KeyEventKind::Member, Some(0), None, alice, 2)],
        members: vec![],
        outbox: vec![ev(&f, None, 8)],
        ..KeyBatch::default()
    };
    assert_eq!(store.key_append(t, s, clash).await.unwrap(), KeyAppend::IndexTaken);
    let keyed = pending(store, &f).await;
    assert_eq!(payloads(&keyed), vec![1, 2, 3, 5, 7]);
    assert_eq!((keyed[4].space, keyed[4].seq), (s, Seq(2)));
}

/// Device events are written only when a device is new or an active one is removed; they are about no space.
pub async fn outbox_device_events<S: SyncStore>(store: &S) {
    let f = feed("devices");
    let (t, a, d) = (TenantId::new_random(), AccountId::new_random(), DeviceId::new_random());
    let reg = |p| store.device_register(t, a, [1; 32], d, [11; 32], vec![1], NOW_MS, vec![ev(&f, None, p)]);
    assert_eq!(reg(1).await.unwrap(), crate::DeviceRegistration::Registered);
    assert_eq!(reg(2).await.unwrap(), crate::DeviceRegistration::Registered, "again: not new");
    let changed = store.device_register(t, a, [1; 32], d, [12; 32], vec![1], NOW_MS, vec![ev(&f, None, 3)]);
    assert_eq!(changed.await.unwrap(), crate::DeviceRegistration::KeyChanged);
    let other =
        store.device_register(t, a, [2; 32], DeviceId::new_random(), [13; 32], vec![1], NOW_MS, vec![ev(&f, None, 4)]);
    assert_eq!(other.await.unwrap(), crate::DeviceRegistration::OtherIdentity);
    assert!(store.device_revoke(t, a, d, NOW_MS, vec![ev(&f, None, 5)]).await.unwrap());
    assert!(!store.device_revoke(t, a, d, NOW_MS, vec![ev(&f, None, 6)]).await.unwrap());
    let events = pending(store, &f).await;
    assert_eq!(payloads(&events), vec![1, 5]);
    assert!(events.iter().all(|e| e.tenant == t && e.space == SpaceId::nil() && e.seq == Seq::ZERO));
}

/// Finished events queue again by pick: dead letters (all, or listed ones), a replay of delivered ones after a
/// position, up to one, from a time, a page at a time, never another feed's; a replayed event goes before the later
/// pending ones of its space. Dead letters are discarded, listed or all.
pub async fn outbox_redo_and_discard<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Readable, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let (f, g) = (feed("redo"), feed("redo-other"));
    store.feed_put(&f, "{}", NOW_MS).await.unwrap();
    store.feed_put(&g, "{}", NOW_MS).await.unwrap();
    let d = DeviceId::new_random();
    let at = |p: u8, ms: i64| NewOutboxEvent { at_ms: ms, ..ev(&f, Some(0), p) };
    for (space, n, e) in [
        (s, 1, vec![at(1, NOW_MS), ev(&g, Some(0), 9)]),
        (s2, 1, vec![at(2, NOW_MS)]),
        (s, 2, vec![at(3, NOW_MS + 100)]),
        (s2, 2, vec![at(4, NOW_MS + 100)]),
    ] {
        let b = CommitBatch {
            entries: vec![BatchEntry::Accept(change(d, n, vec![]))],
            outbox: e,
            ..CommitBatch::default()
        };
        commit(store, t, space, b).await.unwrap();
    }
    let all = pending(store, &f).await;
    let pos: Vec<OutboxPos> = all.iter().map(|e| e.pos).collect();
    let theirs = pending(store, &g).await[0].pos;
    // Deliver everything, then 4 goes dead.
    let fr = &f;
    let deliver = |n: usize| async move {
        let leased = store.outbox_lease(fr, NOW_MS + 2000, 1000, 100).await.unwrap();
        assert_eq!(leased.len(), n, "{leased:?}");
        let p: Vec<OutboxPos> = leased.iter().map(|e| e.pos).collect();
        store.outbox_ack(fr, &p, NOW_MS + 2000).await.unwrap();
        payloads(&leased)
    };
    let leased = store.outbox_lease(&f, NOW_MS + 1000, 1000, 100).await.unwrap();
    store.outbox_ack(&f, &pos[..3], NOW_MS + 1000).await.unwrap();
    assert_eq!(store.outbox_fail(&f, &[leased[3].pos], None, "gone", NOW_MS + 1000).await.unwrap(), 1);
    let redo = |p: OutboxPick| async move { store.outbox_redo(fr, &p, NOW_MS + 2000).await.unwrap() };

    // Listed dead letters only: 1 is delivered, not dead; nothing listed, nothing queued.
    let listed = OutboxPick { events: Some(vec![pos[3], pos[0]]), limit: 10, ..OutboxPick::default() };
    assert_eq!(redo(listed).await, vec![pos[3]]);
    assert_eq!(redo(OutboxPick { events: Some(vec![]), limit: 10, ..OutboxPick::default() }).await, vec![]);
    let again = pending(store, &f).await;
    assert_eq!((payloads(&again), again[0].attempts), (vec![4], 0));
    assert_eq!(deliver(1).await, vec![4]);

    // A replay up to a position, and from a time.
    let replay = |after: OutboxPos, until, since_ms, limit| OutboxPick {
        delivered: true,
        after,
        until,
        since_ms,
        limit,
        ..OutboxPick::default()
    };
    assert_eq!(redo(replay(OutboxPos::ZERO, Some(pos[1]), None, 10)).await, vec![pos[0], pos[1]]);
    assert_eq!(deliver(2).await, vec![1, 2]);
    assert_eq!(redo(replay(OutboxPos::ZERO, None, Some(NOW_MS + 100), 10)).await, vec![pos[2], pos[3]]);
    assert_eq!(deliver(2).await, vec![3, 4]);
    // A page at a time, after a position; pending events aren't touched.
    assert_eq!(redo(replay(pos[0], None, None, 1)).await, vec![pos[1]]);
    assert_eq!(redo(replay(pos[0], None, None, 1)).await, vec![pos[2]]);
    assert_eq!(redo(replay(pos[2], None, None, 0)).await, vec![]);
    assert_eq!(deliver(2).await, vec![2, 3]);
    // Another feed's events can't be queued through this one.
    let mut cross = replay(OutboxPos::ZERO, None, None, 10);
    cross.events = Some(vec![theirs]);
    assert_eq!(redo(cross).await, vec![]);

    // A replayed event waits while a later event of its space is out (never two of one space at once), then goes
    // first.
    let b = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 3, vec![]))],
        outbox: vec![ev(&f, Some(0), 5)],
        ..CommitBatch::default()
    };
    commit(store, t, s, b).await.unwrap();
    assert_eq!(payloads(&store.outbox_lease(&f, NOW_MS + 2000, 1000, 100).await.unwrap()), vec![5]);
    assert_eq!(redo(replay(OutboxPos::ZERO, Some(pos[0]), None, 10)).await, vec![pos[0]]);
    assert_eq!(store.outbox_lease(&f, NOW_MS + 2999, 1000, 100).await.unwrap(), vec![], "5 is still out");
    let both = store.outbox_lease(&f, NOW_MS + 3000, 1000, 100).await.unwrap();
    assert_eq!(payloads(&both), vec![1, 5]);
    let p: Vec<OutboxPos> = both.iter().map(|e| e.pos).collect();
    assert_eq!(store.outbox_ack(&f, &p, NOW_MS + 3000).await.unwrap(), 2);

    // Dead letters are discarded, listed or all; delivered ones and other feeds' are left alone.
    let leased = {
        redo(replay(OutboxPos::ZERO, Some(pos[1]), None, 10)).await;
        store.outbox_lease(&f, NOW_MS + 3000, 1000, 100).await.unwrap()
    };
    let p: Vec<OutboxPos> = leased.iter().map(|e| e.pos).collect();
    assert_eq!(store.outbox_fail(&f, &p, None, "gone", NOW_MS + 3000).await.unwrap(), 2);
    store
        .outbox_fail(&g, &[store.outbox_lease(&g, NOW_MS, 1000, 1).await.unwrap()[0].pos], None, "x", NOW_MS)
        .await
        .unwrap();
    assert_eq!(store.outbox_discard(&f, Some(&[pos[0], pos[2], theirs])).await.unwrap(), 1);
    assert_eq!(store.outbox_discard(&f, Some(&[])).await.unwrap(), 0);
    assert_eq!(store.outbox_discard(&f, None).await.unwrap(), 1);
    let st = store.outbox_stats().await.unwrap();
    let mine = st.iter().find(|x| x.feed == f).unwrap();
    assert_eq!((mine.pending, mine.delivered, mine.dead), (0, 3, 0));
    assert_eq!(st.iter().find(|x| x.feed == g).unwrap().dead, 1, "another feed's dead letter stays");
    assert!(store.feed_delete(&f).await.unwrap() && store.feed_delete(&g).await.unwrap());
}

/// Feeds register, list and go; leases hand out due events in order, one space's events to one holder at a time;
/// failures back off or go dead; dead events queue again; retention purges; stats count.
pub async fn outbox_lease_ack_and_fail<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let other = new_space(SpaceMode::Readable, vec![]);
    let s2 = other.id;
    store.create_space(t, other).await.unwrap();
    let f = feed("lease");
    assert_eq!(store.outbox_lease(&f, NOW_MS, 1000, 10).await.unwrap(), vec![], "unregistered");
    store.feed_put(&f, "{\"a\":1}", NOW_MS).await.unwrap();
    store.feed_put(&f, "{\"a\":2}", NOW_MS + 1).await.unwrap();
    let listed = store.feeds().await.unwrap();
    let mine = listed.iter().find(|x| x.feed == f).unwrap();
    assert_eq!((mine.spec.as_str(), mine.updated_ms), ("{\"a\":2}", NOW_MS + 1));

    let d = DeviceId::new_random();
    for (space, n, p) in [(s, 1, 1), (s2, 1, 2), (s, 2, 3), (s2, 2, 4)] {
        let b = CommitBatch {
            entries: vec![BatchEntry::Accept(change(d, n, vec![]))],
            outbox: vec![ev(&f, Some(0), p)],
            ..CommitBatch::default()
        };
        commit(store, t, space, b).await.unwrap();
    }
    // Not due before its time.
    assert_eq!(store.outbox_lease(&f, NOW_MS - 1, 1000, 10).await.unwrap(), vec![]);
    let first = store.outbox_lease(&f, NOW_MS, 1000, 1).await.unwrap();
    assert_eq!((payloads(&first), first[0].attempts), (vec![1], 1));
    // s is held by the lease: only s2's events are due (one lease may take several of a space, in order).
    let second = store.outbox_lease(&f, NOW_MS, 1000, 10).await.unwrap();
    assert_eq!(payloads(&second), vec![2, 4]);
    assert_eq!(store.outbox_lease(&f, NOW_MS + 999, 1000, 10).await.unwrap(), vec![]);

    assert_eq!(store.outbox_ack(&f, &[second[0].pos, second[1].pos], NOW_MS + 10).await.unwrap(), 2);
    assert_eq!(store.outbox_ack(&f, &[second[0].pos], NOW_MS + 10).await.unwrap(), 0, "already delivered");
    // The first lease runs out: it is due again.
    let again = store.outbox_lease(&f, NOW_MS + 1000, 1000, 1).await.unwrap();
    assert_eq!((payloads(&again), again[0].attempts), (vec![1], 2));

    // A failure: due again later, with the error; the space stays blocked until then.
    assert_eq!(
        store.outbox_fail(&f, &[again[0].pos], Some(NOW_MS + 5000), "HTTP 500", NOW_MS + 1001).await.unwrap(),
        1
    );
    assert_eq!(store.outbox_lease(&f, NOW_MS + 4999, 1000, 10).await.unwrap(), vec![]);
    let retried = store.outbox_lease(&f, NOW_MS + 5000, 1000, 10).await.unwrap();
    assert_eq!(payloads(&retried), vec![1, 3]);
    assert_eq!((retried[0].attempts, retried[1].attempts), (3, 1));
    assert_eq!(retried[0].last_error.as_deref(), Some("HTTP 500"));
    // Given up: dead; the next event of the space is delivered.
    let long = "é".repeat(3000);
    assert_eq!(store.outbox_fail(&f, &[retried[0].pos], None, &long, NOW_MS + 5001).await.unwrap(), 1);
    assert_eq!(store.outbox_ack(&f, &[retried[1].pos], NOW_MS + 5002).await.unwrap(), 1);
    let dead = store.outbox_read(&f, OutboxState::Dead, OutboxPos::ZERO, 10).await.unwrap();
    assert_eq!(payloads(&dead), vec![1]);
    assert!(dead[0].last_error.as_ref().is_some_and(|e| e.len() == 1000 && e.starts_with('é')), "cut on a character");
    assert_eq!(store.outbox_ack(&f, &[dead[0].pos], NOW_MS).await.unwrap(), 0, "dead isn't pending");
    let delivered = store.outbox_read(&f, OutboxState::Delivered, OutboxPos::ZERO, 10).await.unwrap();
    assert_eq!(payloads(&delivered), vec![2, 3, 4]);
    assert_eq!(pending(store, &f).await, vec![]);

    let stats = store.outbox_stats().await.unwrap();
    let st = stats.iter().find(|x| x.feed == f).unwrap();
    assert_eq!((st.pending, st.delivered, st.dead, st.oldest_pending_ms), (0, 3, 1, None));

    // Dead events queue again, fresh.
    assert_eq!(store.outbox_requeue(&f, NOW_MS + 6000).await.unwrap(), 1);
    let requeued = store.outbox_lease(&f, NOW_MS + 6000, 1000, 10).await.unwrap();
    assert_eq!((payloads(&requeued), requeued[0].attempts, requeued[0].state), (vec![1], 1, OutboxState::Pending));
    let st = store.outbox_stats().await.unwrap().into_iter().find(|x| x.feed == f).unwrap();
    assert_eq!((st.pending, st.dead, st.oldest_pending_ms), (1, 0, Some(NOW_MS)));
    store.outbox_fail(&f, &[requeued[0].pos], None, "gone", NOW_MS + 7000).await.unwrap();

    // Retention: delivered ones before the cutoff, dead ones before theirs, a page at a time.
    assert_eq!(store.outbox_purge(&f, NOW_MS + 5002, NOW_MS + 7000, 10).await.unwrap(), 2, "the first deliveries");
    assert_eq!(store.outbox_purge(&f, NOW_MS + 5003, NOW_MS + 7001, 1).await.unwrap(), 1);
    assert_eq!(store.outbox_purge(&f, NOW_MS + 5003, NOW_MS + 7001, 10).await.unwrap(), 1);
    assert_eq!(store.outbox_purge(&f, NOW_MS + 5003, NOW_MS + 7001, 10).await.unwrap(), 0);
    assert!(store.outbox_stats().await.unwrap().iter().all(|x| x.feed != f));

    // Removing a feed removes its events; another feed's positions can't be touched through it.
    let g = feed("other");
    store.feed_put(&g, "{}", NOW_MS).await.unwrap();
    let b = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 3, vec![]))],
        outbox: vec![ev(&f, None, 1), ev(&g, None, 2)],
        ..CommitBatch::default()
    };
    commit(store, t, s, b).await.unwrap();
    let theirs = pending(store, &g).await;
    assert_eq!(store.outbox_ack(&f, &[theirs[0].pos], NOW_MS).await.unwrap(), 0);
    assert_eq!(store.outbox_fail(&f, &[theirs[0].pos], None, "no", NOW_MS).await.unwrap(), 0);
    assert!(store.feed_delete(&f).await.unwrap());
    assert!(!store.feed_delete(&f).await.unwrap());
    assert!(store.feeds().await.unwrap().iter().all(|x| x.feed != f));
    assert_eq!(pending(store, &f).await, vec![]);
    assert_eq!(pending(store, &g).await.len(), 1);
    assert!(store.feed_delete(&g).await.unwrap());
}

/// Concurrent leases of one feed never hand out two events of one space, nor one event twice.
pub async fn outbox_leases_are_exclusive<S: SyncStore>(store: Arc<S>) {
    let t = TenantId::new_random();
    let f = feed("exclusive");
    store.feed_put(&f, "{}", NOW_MS).await.unwrap();
    let d = DeviceId::new_random();
    let mut spaces = Vec::new();
    for _ in 0..4 {
        let ns = new_space(SpaceMode::Readable, vec![]);
        spaces.push(ns.id);
        store.create_space(t, ns).await.unwrap();
    }
    for &s in &spaces {
        for n in 1..=5u64 {
            let b = CommitBatch {
                entries: vec![BatchEntry::Accept(change(d, n, vec![]))],
                outbox: vec![ev(&f, Some(0), n as u8)],
                ..CommitBatch::default()
            };
            commit(&*store, t, s, b).await.unwrap();
        }
    }
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (store, f) = (store.clone(), f.clone());
            tokio::spawn(async move { store.outbox_lease(&f, NOW_MS, 60_000, 3).await.unwrap() })
        })
        .collect();
    let mut leased = Vec::new();
    for task in tasks {
        leased.extend(task.await.unwrap());
    }
    let mut spaces_held: Vec<_> = leased.iter().map(|e| e.space).collect();
    let mut positions: Vec<_> = leased.iter().map(|e| e.pos).collect();
    positions.sort_unstable();
    positions.dedup();
    assert_eq!(positions.len(), leased.len(), "no event twice");
    // Each space's leased events are its first ones, in order, all held by one lease.
    spaces_held.sort_unstable();
    spaces_held.dedup();
    for s in spaces_held {
        let mine: Vec<_> = leased.iter().filter(|e| e.space == s).map(|e| e.payload[0]).collect();
        assert_eq!(mine, (1..=mine.len() as u8).collect::<Vec<_>>(), "a space's first events, in order");
    }
    assert!(store.feed_delete(&f).await.unwrap());
}

/// Only active spaces accept writes.
pub async fn status_blocks_writes<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    for status in [SpaceStatus::ReadOnly, SpaceStatus::Frozen, SpaceStatus::Archived, SpaceStatus::Deleting] {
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

/// A space's status and members change together with their events, whatever the status; a missing space changes
/// nothing.
pub async fn updates_a_space_in_one_step<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let d = DeviceId::new_random();
    let first = change(d, 1, vec![]);
    commit(store, t, s, accepts(std::slice::from_ref(&first))).await.unwrap();
    let feed = FeedId(format!("update-{s}"));
    store.feed_put(&feed, "{}", NOW_MS).await.unwrap();
    let event = |n: u8| NewOutboxEvent { feed: feed.clone(), entry: None, at_ms: NOW_MS, payload: vec![n] };
    let member = Member { account: AccountId::new_random(), role: 2, state: MemberState::Active };
    store
        .update_space(
            t,
            s,
            SpaceUpdate {
                status: Some(SpaceStatus::Archived),
                members: vec![member],
                events: vec![event(1)],
                ..SpaceUpdate::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(store.space(t, s).await.unwrap().unwrap().status, SpaceStatus::Archived);
    assert_eq!(store.membership(t, s, member.account).await.unwrap(), Some(member));
    let listed = store.account_space_infos(t, member.account).await.unwrap();
    assert_eq!(listed, [(store.space(t, s).await.unwrap().unwrap(), member)]);
    // What it stored before is still answered.
    let known = store.known_changes(t, s, &[ChangeId::new_random(), first.change_id]).await.unwrap();
    assert_eq!(
        known.iter().map(|k| (k.change_id, &k.outcome)).collect::<Vec<_>>(),
        [(first.change_id, &KnownOutcome::Accepted(Seq(1)))]
    );
    // An archived space's members still change, and nothing else does.
    let gone = Member { state: MemberState::Removed, ..member };
    let update = SpaceUpdate { members: vec![gone], events: vec![event(2)], ..SpaceUpdate::default() };
    store.update_space(t, s, update.clone()).await.unwrap();
    assert_eq!(store.membership(t, s, member.account).await.unwrap(), Some(gone));
    assert_eq!(store.account_space_infos(t, member.account).await.unwrap(), []);
    assert_eq!(store.space(t, s).await.unwrap().unwrap().status, SpaceStatus::Archived);
    let read = store.outbox_lease(&feed, NOW_MS, 1_000, 10).await.unwrap();
    assert_eq!(read.iter().map(|e| (e.payload[0], e.seq)).collect::<Vec<_>>(), [(1, Seq(1)), (2, Seq(1))]);

    let e = store.update_space(t, SpaceId::new_v7(NOW_MS as u64), update).await.unwrap_err();
    assert!(matches!(e, StoreError::SpaceNotFound), "{e:?}");
    assert!(store.feed_delete(&feed).await.unwrap());
}

/// A parent's active members are members of its children, with their role there; a child's own active row wins.
pub async fn children_inherit_their_parents_members<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let [ana, ben, cy, dee] = [(); 4].map(|()| AccountId::new_random());
    let m = |account, role, state| Member { account, role, state };
    let active = MemberState::Active;
    let make = |parent: Option<SpaceId>, members: Vec<Member>| NewSpace {
        account: None,
        capped: false,
        parent,
        ..new_space(SpaceMode::Readable, members)
    };
    let family = make(None, vec![m(ana, 1, active), m(ben, 2, active), m(cy, 3, MemberState::Invited)]);
    store.create_space(t, family.clone()).await.unwrap();
    let (family, other) = (family.id, make(None, vec![m(cy, 2, active)]));
    store.create_space(t, other.clone()).await.unwrap();
    // Ben has his own role in the bike; Ana once left it, and is back through the family.
    let bike = make(Some(family), vec![m(ben, 1, active), m(ana, 2, MemberState::Left), m(dee, 2, active)]);
    store.create_space(t, bike.clone()).await.unwrap();
    let bike = bike.id;

    assert_eq!(store.space(t, bike).await.unwrap().unwrap().parent, Some(family));
    assert_eq!(store.space_children(t, family).await.unwrap(), [bike]);
    assert_eq!(store.space_children(t, bike).await.unwrap(), []);
    assert_eq!(store.membership(t, bike, ana).await.unwrap(), Some(m(ana, 1, active)));
    assert_eq!(store.membership(t, bike, ben).await.unwrap(), Some(m(ben, 1, active)));
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), None, "an invitation isn't inherited");
    assert_eq!(store.membership(t, family, dee).await.unwrap(), None, "a child's members aren't the parent's");
    let mut all = vec![m(ana, 1, active), m(ben, 1, active), m(dee, 2, active)];
    all.sort_by_key(|m| m.account);
    assert_eq!(store.members(t, bike).await.unwrap(), all);
    assert_eq!(store.own_membership(t, bike, ana).await.unwrap(), Some(m(ana, 2, MemberState::Left)));
    let own = store.members_page(t, bike, None, 10).await.unwrap();
    assert!(own.contains(&m(ana, 2, MemberState::Left)), "a page lists the space's own rows");

    let mut spaces = vec![(family, m(ana, 1, active)), (bike, m(ana, 1, active))];
    spaces.sort_by_key(|(s, _)| *s);
    assert_eq!(store.account_spaces(t, ana).await.unwrap(), spaces);
    let infos = store.account_space_infos(t, ana).await.unwrap();
    assert_eq!(infos.iter().map(|(i, m)| (i.id, *m)).collect::<Vec<_>>(), spaces);
    let parents: Vec<_> = infos.iter().filter(|(i, _)| i.id == bike).map(|(i, _)| i.parent).collect();
    assert_eq!(parents, [Some(family)]);
    let own = store.account_spaces_in(t, ana, active).await.unwrap();
    assert_eq!(own.iter().map(|(s, _)| *s).collect::<Vec<_>>(), [family], "not the ones she inherits");
    let bens = store.account_spaces(t, ben).await.unwrap();
    assert_eq!(bens.len(), 2, "each space once: {bens:?}");
    assert!(bens.contains(&(bike, m(ben, 1, active))), "his own role wins");

    // Joining and leaving the parent is one row.
    let join = |state| SpaceUpdate { members: vec![m(cy, 2, state)], ..SpaceUpdate::default() };
    store.update_space(t, family, join(active)).await.unwrap();
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), Some(m(cy, 2, active)));
    store.update_space(t, family, join(MemberState::Removed)).await.unwrap();
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), None);

    // One level only, an existing parent, and not itself.
    let attach = |p| SpaceUpdate { parent: ParentUpdate::Attach(p), ..SpaceUpdate::default() };
    let nowhere = SpaceId::new_v7(NOW_MS as u64);
    for (child, parent) in [(other.id, bike), (family, other.id), (bike, bike), (bike, nowhere)] {
        let e = store.update_space(t, child, attach(parent)).await.unwrap_err();
        assert!(matches!(e, StoreError::Invalid(_)), "{e:?}");
    }
    let e = store.create_space(t, make(Some(bike), vec![])).await.unwrap_err();
    assert!(matches!(e, StoreError::Invalid(_)), "{e:?}");

    // To another parent, out of it, and back.
    assert_eq!(store.update_space(t, bike, attach(other.id)).await.unwrap().parent, Some(family), "as it was before");
    assert_eq!(store.membership(t, bike, ana).await.unwrap(), Some(m(ana, 2, MemberState::Left)));
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), Some(m(cy, 2, active)));
    let detach = SpaceUpdate { parent: ParentUpdate::Detach, ..SpaceUpdate::default() };
    store.update_space(t, bike, detach).await.unwrap();
    assert_eq!(store.space(t, bike).await.unwrap().unwrap().parent, None);
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), None);
    store.update_space(t, bike, attach(other.id)).await.unwrap();

    // A key log's entry moves the space in the transaction that stores it, under the same rules.
    let event = |i| key_event(KeyEventKind::Member, Some(i), None, dee, 0);
    let moved = |i, parent| KeyBatch { events: vec![event(i)], parent, ..KeyBatch::default() };
    store.key_append(t, bike, moved(0, ParentUpdate::Attach(family))).await.unwrap();
    assert_eq!(store.membership(t, bike, ana).await.unwrap(), Some(m(ana, 1, active)));
    let e = store.key_append(t, bike, moved(1, ParentUpdate::Attach(nowhere))).await.unwrap_err();
    assert!(matches!(e, StoreError::Invalid(_)), "{e:?}");
    assert_eq!(store.key_head(t, bike).await.unwrap(), Seq(1), "and nothing is stored when it can't");
    store.key_append(t, bike, moved(1, ParentUpdate::Detach)).await.unwrap();
    assert_eq!(store.space(t, bike).await.unwrap().unwrap().parent, None);
    store.update_space(t, bike, attach(other.id)).await.unwrap();

    // A deleted parent leaves its children, with their own members only.
    store.space_delete(t, other.id, vec![]).await.unwrap();
    assert_eq!(store.space(t, bike).await.unwrap().unwrap().parent, None);
    assert_eq!(store.membership(t, bike, cy).await.unwrap(), None);
    assert_eq!(store.membership(t, bike, dee).await.unwrap(), Some(m(dee, 2, active)));
}

/// Memberships end when their expiry passes (the server removes them); a change of state takes the expiry off; a
/// ban keeps a member of the parent out.
pub async fn members_expire_ask_and_are_banned<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let [ana, ben, cy] = [(); 3].map(|()| AccountId::new_random());
    let m = |account, state| Member { account, role: 2, state };
    let family = new_space(SpaceMode::Readable, vec![m(ana, MemberState::Active), m(ben, MemberState::Active)]);
    store.create_space(t, family.clone()).await.unwrap();
    let bike =
        NewSpace { account: None, capped: false, parent: Some(family.id), ..new_space(SpaceMode::Readable, vec![]) };
    store.create_space(t, bike.clone()).await.unwrap();
    let (family, bike) = (family.id, bike.id);
    for state in [MemberState::Requested, MemberState::Banned] {
        assert_eq!(MemberState::from_code(state.code()), Some(state));
    }

    // A support grant for Cy, and one for Ana that ends later.
    let at = NOW_MS + 1_000_000_000;
    let grant = |who, until| SpaceUpdate {
        members: vec![m(who, MemberState::Active)],
        expiries: vec![(who, Some(until))],
        ..SpaceUpdate::default()
    };
    store.update_space(t, family, grant(cy, at)).await.unwrap();
    store.update_space(t, family, grant(ana, at + 10)).await.unwrap();
    let mut both = vec![(ana, at + 10), (cy, at)];
    both.sort_by_key(|(a, _)| *a);
    assert_eq!(store.member_expiries(t, family).await.unwrap(), both);
    let mine = |v: Vec<(TenantId, SpaceId, Member)>| v.into_iter().filter(|(x, _, _)| *x == t).collect::<Vec<_>>();
    assert_eq!(mine(store.expired_members(at - 1, 10).await.unwrap()), []);
    assert_eq!(mine(store.expired_members(at, 10).await.unwrap()), [(t, family, m(cy, MemberState::Active))]);
    let due = mine(store.expired_members(at + 10, 1000).await.unwrap());
    assert_eq!(due.iter().map(|(_, _, m)| m.account).collect::<Vec<_>>(), [cy, ana], "soonest first");
    // An update that expects the row as it was writes nothing once it changed.
    let expect = |member, expired_by| Expect { account: cy, member, expired_by };
    let stale = SpaceUpdate {
        members: vec![m(cy, MemberState::Removed)],
        expect: vec![expect(Some(m(cy, MemberState::Active)), Some(at - 1))],
        ..SpaceUpdate::default()
    };
    let e = store.update_space(t, family, stale).await.unwrap_err();
    assert!(matches!(e, StoreError::MemberChanged), "{e:?}");
    let absent = SpaceUpdate { expect: vec![expect(None, None)], ..SpaceUpdate::default() };
    assert!(matches!(store.update_space(t, family, absent).await, Err(StoreError::MemberChanged)));
    assert_eq!(store.membership(t, family, cy).await.unwrap(), Some(m(cy, MemberState::Active)));
    let due =
        SpaceUpdate { expect: vec![expect(Some(m(cy, MemberState::Active)), Some(at))], ..SpaceUpdate::default() };
    store.update_space(t, family, due).await.unwrap();
    // A feed's events apply once, in order, per source.
    let step = |source: &str, seq| SpaceUpdate {
        feed: Some(FeedStep { source: source.into(), seq }),
        members: vec![m(cy, MemberState::Active)],
        ..SpaceUpdate::default()
    };
    store.update_space(t, family, step("idp", 1)).await.unwrap();
    for (seq, expected) in [(1, 2), (3, 2)] {
        let e = store.update_space(t, family, step("idp", seq)).await.unwrap_err();
        assert!(matches!(e, StoreError::FeedOrder { expected: x } if x == expected), "{e:?}");
    }
    store.update_space(t, family, step("idp", 2)).await.unwrap();
    store.update_space(t, family, step("other", 1)).await.unwrap();
    // A role change keeps it, a new state ends it, and `None` takes it off.
    let keep =
        SpaceUpdate { members: vec![Member { role: 3, ..m(cy, MemberState::Active) }], ..SpaceUpdate::default() };
    store.update_space(t, family, keep).await.unwrap();
    assert_eq!(mine(store.expired_members(at, 10).await.unwrap()).len(), 1);
    let gone = SpaceUpdate { members: vec![m(cy, MemberState::Removed)], ..SpaceUpdate::default() };
    store.update_space(t, family, gone).await.unwrap();
    let back = SpaceUpdate { members: vec![m(cy, MemberState::Active)], ..SpaceUpdate::default() };
    store.update_space(t, family, back).await.unwrap();
    let off = SpaceUpdate { expiries: vec![(ana, None)], ..SpaceUpdate::default() };
    store.update_space(t, family, off).await.unwrap();
    assert_eq!(store.member_expiries(t, family).await.unwrap(), []);
    assert_eq!(mine(store.expired_members(at + 10, 10).await.unwrap()), []);

    // Asking to join gives nothing; a ban in the bike keeps Ben out of it, though he is in the family.
    let ask = SpaceUpdate { members: vec![m(ben, MemberState::Requested)], ..SpaceUpdate::default() };
    store.update_space(t, bike, ask).await.unwrap();
    assert_eq!(store.membership(t, bike, ben).await.unwrap(), Some(m(ben, MemberState::Active)), "the family's");
    let ban = SpaceUpdate { members: vec![m(ben, MemberState::Banned)], ..SpaceUpdate::default() };
    store.update_space(t, bike, ban).await.unwrap();
    assert_eq!(store.membership(t, bike, ben).await.unwrap(), Some(m(ben, MemberState::Banned)));
    assert!(store.members(t, bike).await.unwrap().contains(&m(ben, MemberState::Banned)));
    let bens: Vec<SpaceId> = store.account_spaces(t, ben).await.unwrap().into_iter().map(|(s, _)| s).collect();
    assert_eq!(bens, [family]);
    assert!(store.account_space_infos(t, ben).await.unwrap().iter().all(|(i, _)| i.id == family));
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

/// A restore (design §6.5): [`SyncStore::new_epoch`] gives the database a new epoch and marks every stored device
/// sequence; a marked device's first entry skips ahead of the gap when the batch names it (never back, and never
/// without it), and its commit clears the mark. A device with no sequence in a restored database may skip too.
/// Changes the epoch of the whole database: run it where nothing else reads the epoch meanwhile.
pub async fn restore_marks_device_seqs<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (a, b, kept) = (DeviceId::new_random(), DeviceId::new_random(), DeviceId::new_random());
    let before: Vec<_> = [change(a, 1, vec![1]), change(a, 2, vec![2]), change(kept, 1, vec![3])].into();
    commit(store, t, s, accepts(&before)).await.unwrap();
    let mut w = store.begin_write(t, s).await.unwrap();
    assert!(!w.restored(a, NOW_MS).await.unwrap(), "no restore since its last commit");
    drop(w);

    // Two windows, one published before the restore's time and one with a version already past it (design §6.4).
    let rec = [RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(NOW_MS as u64) }];
    store.window_put(t, "feed", "", s, &rec, NOW_MS - 60_000).await.unwrap();
    store.window_put(t, "feed", "account:x", s, &rec, NOW_MS + 60_000).await.unwrap();

    let old = store.backend_epoch().await.unwrap();
    let epoch = store.new_epoch(NOW_MS).await.unwrap();
    let now = NOW_MS as u64;
    assert_eq!(window_version(store, t, "feed", "").await, Some(now), "raised to the restore's time");
    assert_eq!(window_version(store, t, "feed", "account:x").await, Some(now + 60_000), "never down");
    // A node whose clock is at zero counts from one, and the window moves up once the clock is right. Here, as a restore
    // raises such a window too.
    for (at, version) in [(0, 1), (0, 2), (NOW_MS, now), (NOW_MS, now + 1), (NOW_MS + 5, now + 5)] {
        assert_eq!(store.window_put(t, "clock", "", s, &rec, at).await.unwrap(), version);
    }
    assert_ne!(epoch, old);
    assert_ne!(epoch.0, [0; 16]);
    // The restore is noted, with the epoch it replaced, and so is the deletion ledger's replay for it.
    let state = store.restore_state().await.unwrap();
    assert_eq!((state.restored_ms, state.restored_from), (Some(NOW_MS), Some(old.0)));
    store.set_ledger_replayed(NOW_MS).await.unwrap();
    store.set_ledger_replayed(NOW_MS).await.unwrap();
    let state = store.restore_state().await.unwrap();
    assert_eq!((state.restored_ms, state.replayed_ms), (Some(NOW_MS), Some(NOW_MS)));
    let mut w = store.begin_write(t, s).await.unwrap();
    assert!(w.restored(a, NOW_MS).await.unwrap());
    assert!(w.restored(b, NOW_MS).await.unwrap(), "no sequence in a database restored since");
    assert!(!w.restored(b, NOW_MS + 1).await.unwrap(), "not after its grace");
    assert_eq!(w.device_seqs(&[a]).await.unwrap(), vec![(a, DeviceSeq(2))], "the sequence itself stays");
    drop(w);

    // Not named: a gap is refused as ever. A seq at or below the stored one never goes, named or not.
    let gap = change(a, 6, vec![6]);
    let e = commit(store, t, s, accepts(std::slice::from_ref(&gap))).await.unwrap_err();
    assert!(matches!(e, StoreError::DeviceSeqGap { expected: DeviceSeq(3), .. }), "{e:?}");
    let back = CommitBatch { restored: vec![a], ..accepts(&[change(a, 2, vec![])]) };
    assert!(matches!(commit(store, t, s, back).await.unwrap_err(), StoreError::DeviceSeqGap { .. }));
    // Named: the first entry skips ahead, the next follows on, and the mark is gone.
    let next = change(a, 7, vec![7]);
    let out = commit(store, t, s, CommitBatch { restored: vec![a], ..accepts(&[gap, next]) }).await.unwrap();
    assert_eq!(out.seqs, vec![Some(Seq(4)), Some(Seq(5))]);
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.device_seqs(&[a]).await.unwrap(), vec![(a, DeviceSeq(7))]);
    assert!(!w.restored(a, NOW_MS).await.unwrap(), "its commit cleared the mark");
    assert!(w.restored(kept, NOW_MS).await.unwrap(), "the others keep theirs");
    drop(w);
    let e = commit(store, t, s, accepts(&[change(a, 9, vec![])])).await.unwrap_err();
    assert!(matches!(e, StoreError::DeviceSeqGap { expected: DeviceSeq(8), .. }), "{e:?}");
    // A device the restore found nothing of starts where it goes on.
    let out = commit(store, t, s, CommitBatch { restored: vec![b], ..accepts(&[change(b, 4, vec![])]) }).await;
    assert_eq!(out.unwrap().seqs, vec![Some(Seq(6))]);

    // `migrate` on a database whose epoch row was deleted after a restore marks it too; here it finds the epoch
    // and changes nothing.
    store.migrate().await.unwrap();
    let mut w = store.begin_write(t, s).await.unwrap();
    assert!(!w.restored(a, NOW_MS).await.unwrap());
}

/// Spaces and members list in id order, a page at a time, per tenant.
pub async fn spaces_and_members_page<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let mut members: Vec<Member> =
        (0..5).map(|_| Member { account: AccountId::new_random(), role: 2, state: MemberState::Active }).collect();
    members.sort_by_key(|m| m.account);
    let mut ids = Vec::new();
    for _ in 0..5 {
        let ns = new_space(SpaceMode::Readable, members.clone());
        ids.push(ns.id);
        store.create_space(t, ns).await.unwrap();
    }
    ids.sort_unstable();
    let p1 = store.spaces_page(t, None, 2).await.unwrap();
    assert_eq!(p1.iter().map(|s| s.id).collect::<Vec<_>>(), ids[..2]);
    assert_eq!((p1[0].kind.as_str(), p1[0].mode, p1[0].created_ms), ("test", SpaceMode::Readable, NOW_MS));
    let p2 = store.spaces_page(t, Some(p1[1].id), 10).await.unwrap();
    assert_eq!(p2.iter().map(|s| s.id).collect::<Vec<_>>(), ids[2..]);
    assert_eq!(store.spaces_page(TenantId::new_random(), None, 10).await.unwrap(), vec![]);

    let m1 = store.members_page(t, ids[0], None, 3).await.unwrap();
    assert_eq!(m1, members[..3]);
    let m2 = store.members_page(t, ids[0], Some(m1[2].account), 3).await.unwrap();
    assert_eq!(m2, members[3..]);
    assert_eq!(store.members_page(t, SpaceId::new_v7(1), None, 3).await.unwrap(), vec![]);
}

async fn window_version<S: SyncStore>(store: &S, t: TenantId, stream: &str, key: &str) -> Option<u64> {
    store.window_get(t, stream, key).await.unwrap().map(|w| w.version)
}

/// Window versions are ordered across the windows a reader is sent one after the other (design §6.4, #469): a publish
/// is above everyone's window whatever the node's clock says, and the windows readers fall back to go above a deleted
/// one. No version goes down, windows no reader falls back to keep theirs, and one that is behind another is ahead with
/// its first publish after that one's time.
pub async fn window_versions_order_a_readers_windows<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let owner = Member { account: AccountId::new_random(), role: 1, state: MemberState::Active };
    let (kept, own, page) = (
        new_space(SpaceMode::Server, vec![owner]),
        new_space(SpaceMode::Server, vec![owner]),
        new_space(SpaceMode::Server, vec![owner]),
    );
    let (k, o, p) = (kept.id, own.id, page.id);
    for space in [kept, own, page] {
        store.create_space(t, space).await.unwrap();
    }
    let rec = [RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(NOW_MS as u64) }];
    // A day after the restore of `restore_marks_device_seqs`, which raises every window of the database meanwhile.
    let at = NOW_MS + 86_400_000;
    let now = at as u64;
    let put = async |stream: &str, key: &str, s: SpaceId, ms: i64| {
        store.window_put(t, stream, key, s, &rec, ms).await.unwrap()
    };

    // The publishing node's clock is a minute behind the one that published everyone's window.
    assert_eq!(put("feed", "", k, at).await, now);
    assert_eq!(put("feed", "account:x", o, at - 60_000).await, now + 1);
    assert_eq!(put("feed", "post-1", p, at - 60_000).await, now + 1);
    assert_eq!(put("feed", "account:x", o, at - 50_000).await, now + 2, "never down");
    // Another stream's or tenant's window doesn't count.
    assert_eq!(put("other", "account:x", k, at - 60_000).await, now - 60_000);
    let elsewhere = store.window_put(TenantId::new_random(), "feed", "account:x", k, &rec, at - 9).await.unwrap();
    assert_eq!(elsewhere, now - 9);

    // An account's window goes with its space: its readers are sent everyone's next.
    assert_eq!(put("feed", "account:y", k, at - 60_000).await, now + 1);
    store.space_delete(t, o, vec![]).await.unwrap();
    assert_eq!(window_version(store, t, "feed", "account:x").await, None);
    assert_eq!(window_version(store, t, "feed", "").await, Some(now + 3), "above the deleted one");
    assert_eq!(window_version(store, t, "feed", "account:y").await, Some(now + 1), "no reader of x sees y's");
    assert_eq!(window_version(store, t, "other", "account:x").await, Some(now - 60_000));

    // One with a key of the app's: its readers are sent their account's, else everyone's.
    for _ in 0..5 {
        put("feed", "post-1", p, at).await;
    }
    assert_eq!(window_version(store, t, "feed", "post-1").await, Some(now + 8), "above everyone's, then one more each");
    assert_eq!(put("feed", "post-2", k, at).await, now + 4);
    assert_eq!(put("feed", "account:z", k, at + 60_000).await, now + 60_000);
    store.space_delete(t, p, vec![]).await.unwrap();
    assert_eq!(window_version(store, t, "feed", "").await, Some(now + 9));
    assert_eq!(window_version(store, t, "feed", "account:y").await, Some(now + 9));
    assert_eq!(window_version(store, t, "feed", "account:z").await, Some(now + 60_000), "already above: never down");
    assert_eq!(window_version(store, t, "feed", "post-2").await, Some(now + 4), "no reader falls back to it");

    // An erased account's window, for a device that signs in again.
    store.account_erase(t, AccountId::new_random(), "account:z".into(), true, vec![]).await.unwrap();
    assert_eq!(window_version(store, t, "feed", "account:z").await, None);
    assert_eq!(window_version(store, t, "feed", "").await, Some(now + 60_001));
    assert_eq!(window_version(store, t, "feed", "account:y").await, Some(now + 9));

    // The account's window by a node whose clock is five minutes ahead, then one with a key of the app's: that isn't
    // compared with the accounts' (there may be many), so it starts below. Its next publish past that time is above.
    let ahead = put("late", "account:y", k, at + 300_000).await;
    assert_eq!(put("late", "post-1", k, at).await, now);
    assert!(put("late", "post-1", k, at + 300_001).await > ahead);
    // Everyone's window behind the account's, published on: above that too, so readers of either take it.
    assert_eq!(put("late", "", k, at).await, now);
    assert_eq!(put("late", "", k, at + 300_002).await, now + 300_002);
    // An account's window behind everyone's: above with its next publish, whatever the clock.
    assert_eq!(put("late", "account:w", k, at).await, now + 300_003);
    assert_eq!(put("late", "", k, at + 600_000).await, now + 600_000);
    assert_eq!(put("late", "account:w", k, at).await, now + 600_001);
}

/// Deleting a space removes all of it, and names the files no other space holds.
pub async fn space_delete_removes_everything<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let owner = Member { account: AccountId::new_random(), role: 1, state: MemberState::Active };
    let (doomed, kept) = (new_space(SpaceMode::Readable, vec![owner]), new_space(SpaceMode::Readable, vec![owner]));
    let (s, k) = (doomed.id, kept.id);
    store.create_space(t, doomed).await.unwrap();
    store.create_space(t, kept).await.unwrap();
    let feed = FeedId(format!("delete-{}", SpaceId::new_v7(1)));
    let rec = RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(NOW_MS as u64) };
    for space in [s, k] {
        let batch = CommitBatch {
            entries: vec![BatchEntry::Accept(change(DeviceId::new_random(), 1, vec![1]))],
            records: vec![RecordUpsert { key: rec, deleted: false, body: vec![2], redirect_to: None }],
            outbox: vec![ev(&feed, Some(0), 3)],
            ..CommitBatch::default()
        };
        commit(store, t, space, batch).await.unwrap();
    }
    let (shared, own) = ([1u8; 16], [2u8; 16]);
    for (space, blob, size) in [(s, shared, 10), (k, shared, 10), (s, own, 20)] {
        store.blob_attach(t, space, blob, size, owner.account, NOW_MS, None, vec![]).await.unwrap();
    }
    store.window_put(t, "feed", "", s, &[rec], NOW_MS).await.unwrap();
    let batch =
        KeyBatch { events: vec![key_event(KeyEventKind::Device, None, None, owner.account, 1)], ..KeyBatch::default() };
    store.key_append(t, s, batch).await.unwrap();

    let gone = ev(&feed, None, 4);
    assert_eq!(store.space_delete(t, s, vec![gone]).await.unwrap(), vec![own], "only the file no other space holds");
    assert_eq!(store.space(t, s).await.unwrap(), None);
    assert_eq!(store.members(t, s).await.unwrap(), vec![]);
    assert_eq!(store.account_spaces(t, owner.account).await.unwrap(), vec![(k, owner)]);
    // Backends differ on a missing space here (SQLite: empty, Postgres: not found); neither has records.
    assert!(store.snapshot_page(t, s, rec.coll, None, Limit::page(10)).await.map_or(true, |p| p.records.is_empty()));
    assert_eq!(store.key_head(t, s).await.unwrap(), Seq::ZERO);
    assert_eq!(store.blob_spaces(t, shared).await.unwrap(), vec![k]);
    assert_eq!(store.blob_spaces(t, own).await.unwrap(), vec![]);
    assert_eq!(store.window_get(t, "feed", "").await.unwrap(), None);
    // The space's events went with it; the deletion's own event stays, with the space's last head.
    let left = pending(store, &feed).await;
    assert_eq!(
        left.iter().map(|e| (e.space, e.seq, e.payload[0])).collect::<Vec<_>>(),
        vec![(k, Seq(1), 3), (s, Seq(1), 4)]
    );
    assert!(
        store
            .changes_after(t, s, Seq::ZERO, Limit { rows: 10, bytes: 1 << 20 })
            .await
            .map_or(true, |p| p.changes.is_empty())
    );
    assert!(matches!(store.begin_write(t, s).await, Err(StoreError::SpaceNotFound)));
    assert!(matches!(store.space_delete(t, s, vec![ev(&feed, None, 5)]).await, Err(StoreError::SpaceNotFound)));
    assert_eq!(pending(store, &feed).await.len(), 2, "nothing written for a missing space");
    // The other space is whole, and the id can be used again.
    assert_eq!(
        store.changes_after(t, k, Seq::ZERO, Limit { rows: 10, bytes: 1 << 20 }).await.unwrap().changes.len(),
        1
    );
    assert_eq!(store.snapshot_page(t, k, rec.coll, None, Limit::page(10)).await.unwrap().records.len(), 1);
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Readable, vec![]) })
        .await
        .unwrap();
    assert_eq!(store.space(t, s).await.unwrap().unwrap().seq, Seq::ZERO);
}

/// Invitations to a space: a few open at a time, an id used once, claimed by one account only, gone when they
/// lapse, are revoked, the space is deleted or the account that made or claimed one is erased.
pub async fn space_invites_claim_once_and_lapse<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (admin, bob, carol) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let now = NOW_MS;
    let invite = |n: u8, space: SpaceId, expires_ms: i64| SpaceInvite {
        id: [n; 16],
        space,
        created_by: admin,
        created_ms: now + i64::from(n),
        expires_ms,
        epoch: u32::from(n),
        offer: vec![n; 40],
        escrow: vec![n; 30],
        claimed_by: None,
    };
    assert!(store.invite_create(t, invite(1, s, now + 1000), 2, now).await.unwrap());
    assert!(store.invite_create(t, invite(2, s, now + 10), 2, now).await.unwrap());
    assert!(!store.invite_create(t, invite(3, s, now + 1000), 2, now).await.unwrap(), "two open at most");
    assert!(!store.invite_create(t, invite(1, s, now + 1000), 5, now).await.unwrap(), "an id is used once");
    assert_eq!(store.invites(TenantId::new_random(), s, now).await.unwrap(), vec![]);
    assert_eq!(store.invite(TenantId::new_random(), [1; 16], now).await.unwrap(), None);

    let ids = |v: Vec<SpaceInvite>| v.iter().map(|i| i.id[0]).collect::<Vec<_>>();
    assert_eq!(ids(store.invites(t, s, now).await.unwrap()), vec![1, 2]);
    assert_eq!(store.invite(t, [1; 16], now).await.unwrap(), Some(invite(1, s, now + 1000)));
    assert_eq!(ids(store.invites(t, s, now + 20).await.unwrap()), vec![1], "a lapsed invitation is gone");
    assert_eq!(store.invite(t, [2; 16], now + 20).await.unwrap(), None);
    assert!(!store.invite_claim(t, [2; 16], bob, now + 20).await.unwrap(), "a lapsed one can't be claimed");
    // A lapsed one makes room for a new one.
    assert!(store.invite_create(t, invite(3, s, now + 1000), 2, now + 20).await.unwrap());
    assert_eq!(ids(store.invites(t, s, now + 20).await.unwrap()), vec![1, 3]);

    assert!(store.invite_claim(t, [1; 16], bob, now).await.unwrap());
    assert!(store.invite_claim(t, [1; 16], bob, now).await.unwrap(), "the same account again");
    assert!(!store.invite_claim(t, [1; 16], carol, now).await.unwrap(), "claimed once");
    assert!(!store.invite_claim(t, [9; 16], carol, now).await.unwrap(), "no such invitation");
    assert_eq!(store.invite(t, [1; 16], now).await.unwrap().unwrap().claimed_by, Some(bob));
    assert!(!store.invite_claim(t, [3; 16], carol, now + 1000).await.unwrap(), "lapsed at its expiry");

    assert!(store.invite_delete(t, s, [3; 16]).await.unwrap());
    assert!(!store.invite_delete(t, s, [3; 16]).await.unwrap());
    assert!(!store.invite_delete(t, SpaceId::new_v7(1), [1; 16]).await.unwrap(), "only through its space");
    assert_eq!(ids(store.invites(t, s, now).await.unwrap()), vec![1]);

    // Erasing the claimant, or the admin who made one, takes their invitations; deleting the space takes the rest.
    assert!(store.account_erase(t, bob, "bob".into(), false, vec![]).await.unwrap());
    assert_eq!(store.invite(t, [1; 16], now).await.unwrap(), None);
    assert!(store.invite_create(t, invite(4, s, now + 1000), 2, now).await.unwrap());
    store.account_erase(t, admin, "admin".into(), false, vec![]).await.unwrap();
    assert_eq!(store.invites(t, s, now).await.unwrap(), vec![]);
    assert!(store.invite_create(t, invite(5, s, now + 1000), 2, now).await.unwrap());
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(store.invite(t, [5; 16], now).await.unwrap(), None);
}

/// Share links: capped per space, opened while live and with opens left (each open counted once, the last one
/// dropping the body), locked by wrong PINs, revoked through their space, purged once lapsed, and gone with the
/// space or the account that made them.
pub async fn share_links_open_count_and_lapse<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (admin, other) = (AccountId::new_random(), AccountId::new_random());
    let now = NOW_MS;
    let link = |n: u8, by: AccountId, expires_ms: i64, max_opens: Option<u32>| ShareLink {
        id: [n; 16],
        space: s,
        created_by: by,
        created_ms: now + i64::from(n),
        expires_ms,
        max_opens,
        opens: 0,
        pin_check: n.is_multiple_of(2).then_some([n; 32]),
        pin_failures: 0,
        live: (n == 3).then(|| ShareLive { channel: "location".into(), proof: [n; 32] }),
    };
    let body = |n: u8| vec![n; 100 + usize::from(n)];
    let opened = |n: u8| ShareOpen::Opened(body(n));
    assert!(store.share_create(t, link(1, admin, now + 1000, Some(2)), body(1), 2, now).await.unwrap());
    assert!(store.share_create(t, link(2, admin, now + 10, None), body(2), 2, now).await.unwrap());
    assert!(!store.share_create(t, link(3, admin, now + 1000, None), body(3), 2, now).await.unwrap(), "two live");
    assert!(!store.share_create(t, link(1, admin, now + 1000, None), body(1), 5, now).await.unwrap(), "id taken");
    assert_eq!(store.share(TenantId::new_random(), [1; 16], now).await.unwrap(), None, "per tenant");
    assert_eq!(store.share_open(TenantId::new_random(), [1; 16], None, 5, now).await.unwrap(), ShareOpen::Gone);
    assert_eq!(store.share(t, [1; 16], now).await.unwrap(), Some(link(1, admin, now + 1000, Some(2))));
    assert_eq!(store.share(t, [2; 16], now).await.unwrap().unwrap().pin_check, Some([2; 32]));

    let ids = |v: Vec<ShareLink>| v.iter().map(|l| l.id[0]).collect::<Vec<_>>();
    assert_eq!(ids(store.shares(t, s, now).await.unwrap()), vec![1, 2]);
    assert_eq!(ids(store.shares(t, s, now + 20).await.unwrap()), vec![1], "a lapsed link is gone");
    assert_eq!(store.share(t, [2; 16], now + 10).await.unwrap(), None, "lapsed at its expiry");
    assert_eq!(store.share_open(t, [2; 16], Some([2; 32]), 5, now + 10).await.unwrap(), ShareOpen::Gone);
    // A lapsed one makes room for a new one. A live part is kept as given.
    assert!(store.share_create(t, link(3, other, now + 1000, None), body(3), 2, now + 20).await.unwrap());
    assert_eq!(store.share(t, [3; 16], now).await.unwrap(), Some(link(3, other, now + 1000, None)));
    assert_eq!(store.shares(t, s, now + 20).await.unwrap()[1].live, link(3, other, now, None).live);
    assert_eq!(store.share(t, [1; 16], now).await.unwrap().unwrap().live, None);

    // Opens count, and the last one takes the body with it.
    assert_eq!(store.share_open(t, [1; 16], None, 5, now).await.unwrap(), opened(1));
    assert_eq!(store.share(t, [1; 16], now).await.unwrap().unwrap().opens, 1);
    assert_eq!(store.share_open(t, [1; 16], Some([9; 32]), 5, now).await.unwrap(), opened(1), "no PIN to check");
    assert_eq!(store.share_open(t, [1; 16], None, 5, now).await.unwrap(), ShareOpen::Gone, "no opens left");
    let spent = store.share(t, [1; 16], now).await.unwrap().unwrap();
    assert_eq!((spent.opens, spent.max_opens), (2, Some(2)), "a spent link is still listed until it lapses");
    for _ in 0..3 {
        assert_eq!(store.share_open(t, [3; 16], None, 5, now).await.unwrap(), opened(3), "no cap");
    }

    // A PIN: none asked for, wrong ones counted until the link locks; a right one counts an open.
    assert!(store.share_create(t, link(4, other, now + 1000, None), body(4), 5, now).await.unwrap());
    assert_eq!(store.share_open(t, [4; 16], None, 3, now).await.unwrap(), ShareOpen::NeedsPin);
    assert_eq!(store.share_open(t, [4; 16], Some([1; 32]), 3, now).await.unwrap(), ShareOpen::WrongPin { left: 2 });
    assert_eq!(store.share_open(t, [4; 16], Some([4; 32]), 3, now).await.unwrap(), opened(4));
    assert_eq!(store.share_open(t, [4; 16], Some([1; 32]), 3, now).await.unwrap(), ShareOpen::WrongPin { left: 1 });
    assert_eq!(store.share_open(t, [4; 16], Some([1; 32]), 3, now).await.unwrap(), ShareOpen::WrongPin { left: 0 });
    let locked = store.share(t, [4; 16], now).await.unwrap().unwrap();
    assert_eq!((locked.opens, locked.pin_failures), (1, 3));
    assert_eq!(store.share_open(t, [4; 16], Some([4; 32]), 3, now).await.unwrap(), ShareOpen::Gone, "locked");

    // Revoked only through its space.
    assert!(!store.share_delete(t, SpaceId::new_v7(1), [3; 16]).await.unwrap());
    assert!(store.share_delete(t, s, [3; 16]).await.unwrap());
    assert!(!store.share_delete(t, s, [3; 16]).await.unwrap());
    assert_eq!(store.share_open(t, [3; 16], None, 5, now).await.unwrap(), ShareOpen::Gone, "revoked at once");

    // Lapsed links are purged with their bodies, a bounded number at a time, and only the tenant's own.
    let (t2, s2) = fresh(store).await;
    let elsewhere = ShareLink { space: s2, ..link(5, admin, now + 10, None) };
    assert!(store.share_create(t2, elsewhere, body(5), 5, now).await.unwrap());
    assert!(store.share_create(t, link(6, admin, now + 10, None), body(6), 5, now).await.unwrap());
    assert!(store.share_create(t, link(7, admin, now + 10, None), body(7), 5, now).await.unwrap());
    assert_eq!(store.share_purge(t, now + 5, 10).await.unwrap(), 0, "nothing lapsed yet");
    assert_eq!(store.share_purge(t, now + 20, 1).await.unwrap(), 1);
    assert_eq!(store.share_purge(t, now + 20, 10).await.unwrap(), 1);
    assert_eq!(store.share(t, [6; 16], i64::MIN).await.unwrap(), None);
    assert_eq!(store.share(t, [7; 16], i64::MIN).await.unwrap(), None);
    assert!(store.share(t2, [5; 16], i64::MIN).await.unwrap().is_some(), "another tenant's stay");
    assert!(store.share(t, [4; 16], i64::MIN).await.unwrap().is_some(), "live ones stay");

    // Erasing the account that made one takes it; deleting the space takes the rest.
    store.account_erase(t, other, "other".into(), false, vec![]).await.unwrap();
    assert_eq!(store.share(t, [4; 16], now).await.unwrap(), None);
    assert_eq!(ids(store.shares(t, s, now).await.unwrap()), vec![1]);
    store.space_delete(t, s, vec![]).await.unwrap();
    assert_eq!(store.share(t, [1; 16], now).await.unwrap(), None);
}

/// Concurrent opens: of a link with one open left, exactly one gets the body; of a link with a PIN, wrong checks
/// sent at once are counted one by one, so no more than the allowed tries get through.
pub async fn share_links_open_once_under_races<S: SyncStore>(store: Arc<S>) {
    let (t, s) = fresh(&*store).await;
    let link = |n: u8, max_opens: Option<u32>, pin_check: Option<[u8; 32]>| ShareLink {
        id: [n; 16],
        space: s,
        created_by: AccountId::new_random(),
        created_ms: NOW_MS,
        expires_ms: NOW_MS + 1000,
        max_opens,
        opens: 0,
        pin_check,
        pin_failures: 0,
        live: None,
    };
    assert!(store.share_create(t, link(7, Some(1), None), vec![7; 64], 5, NOW_MS).await.unwrap());
    assert!(store.share_create(t, link(8, None, Some([8; 32])), vec![8; 64], 5, NOW_MS).await.unwrap());
    let race = |id: u8, pin: Option<[u8; 32]>| {
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move {
                    loop {
                        match store.share_open(t, [id; 16], pin, 3, NOW_MS).await {
                            Err(e) if e.kind() == ErrorKind::Retry => {}
                            other => break other.unwrap(),
                        }
                    }
                })
            })
            .collect();
        async move {
            let mut out = Vec::new();
            for task in tasks {
                out.push(task.await.unwrap());
            }
            out
        }
    };
    let opens = race(7, None).await;
    assert_eq!(opens.iter().filter(|o| **o == ShareOpen::Opened(vec![7; 64])).count(), 1, "{opens:?}");
    let guesses = race(8, Some([1; 32])).await;
    assert_eq!(guesses.iter().filter(|o| matches!(o, ShareOpen::WrongPin { .. })).count(), 3, "{guesses:?}");
    assert_eq!(store.share(t, [8; 16], NOW_MS).await.unwrap().unwrap().pin_failures, 3);
    assert_eq!(store.share_open(t, [8; 16], Some([8; 32]), 3, NOW_MS).await.unwrap(), ShareOpen::Gone);
}

fn api_key(t: TenantId, a: AccountId, created_ms: i64) -> ApiKeyRow {
    ApiKeyRow {
        id: *DeviceId::new_random().as_bytes(),
        tenant: t,
        account: a,
        device: DeviceId::new_random(),
        name: format!("key {created_ms}"),
        hash: [9; 32],
        read_only: false,
        created_ms,
        expires_ms: None,
        ended_ms: None,
    }
}

/// Mutation switches (design §6.4, the kill switch): one per tenant (or every tenant), name and version (or every
/// version), replaced when put again, listed in order, removed exactly.
pub async fn mutation_switches_put_list_and_delete<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    // The suites share a database, so names are this run's own and only they are looked at.
    let name = format!("order-{}.place", TenantId::new_random());
    let switch = |tenant, version, retryable| MutationSwitch {
        tenant,
        name: name.clone(),
        version,
        retryable,
        message: "Ordering is paused".into(),
        updated_ms: NOW_MS,
    };
    let mine = || async {
        let all = store.switches().await.unwrap();
        all.into_iter().filter(|s| s.name == name).collect::<Vec<_>>()
    };
    let (every, v2, v1_here) =
        (switch(None, None, true), switch(None, Some(2), false), switch(Some(t), Some(1), false));
    for s in [&v1_here, &v2, &every] {
        store.switch_put(s.clone()).await.unwrap();
    }
    assert_eq!(mine().await, vec![every.clone(), v2.clone(), v1_here.clone()], "every tenant's first, then by version");
    let changed =
        MutationSwitch { retryable: false, message: "Ordering is off".into(), updated_ms: NOW_MS + 1, ..every };
    store.switch_put(changed.clone()).await.unwrap();
    assert_eq!(mine().await, vec![changed.clone(), v2.clone(), v1_here.clone()], "put again replaces");
    assert!(!store.switch_delete(Some(t), &name, None).await.unwrap(), "only the exact key");
    assert!(!store.switch_delete(Some(TenantId::new_random()), &name, Some(1)).await.unwrap());
    assert!(store.switch_delete(Some(t), &name, Some(1)).await.unwrap());
    assert!(!store.switch_delete(Some(t), &name, Some(1)).await.unwrap(), "once");
    assert!(store.switch_delete(None, &name, None).await.unwrap());
    assert_eq!(mine().await, vec![v2.clone()]);
    assert!(store.switch_delete(None, &name, Some(2)).await.unwrap());
    assert_eq!(mine().await, vec![]);
}

/// API keys (#191): stored whole and found by id from any tenant; listed per tenant or account, newest first;
/// ended at most once (a later end never extends an earlier one), only in their own tenant; erased with the account.
pub async fn api_keys_store_list_and_end<S: SyncStore>(store: &S) {
    let (t, other_t) = (TenantId::new_random(), TenantId::new_random());
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let k1 = api_key(t, a, NOW_MS);
    let k2 = ApiKeyRow { read_only: true, expires_ms: Some(NOW_MS + 1000), ..api_key(t, a, NOW_MS + 1) };
    let k3 = api_key(t, b, NOW_MS + 2);
    for k in [&k1, &k2, &k3] {
        store.api_key_create(k.clone()).await.unwrap();
    }
    assert!(store.api_key_create(k1.clone()).await.is_err(), "ids are unique");
    assert_eq!(store.api_key(k2.id).await.unwrap(), Some(k2.clone()));
    assert_eq!(store.api_key([0; 16]).await.unwrap(), None);
    assert_eq!(store.api_keys(t, Some(a), 10).await.unwrap(), vec![k2.clone(), k1.clone()]);
    assert_eq!(store.api_keys(t, None, 10).await.unwrap(), vec![k3.clone(), k2.clone(), k1.clone()]);
    assert_eq!(store.api_keys(t, None, 1).await.unwrap(), vec![k3.clone()]);
    assert_eq!(store.api_keys(other_t, None, 10).await.unwrap(), vec![]);
    assert!(k2.live_at(NOW_MS + 999) && !k2.live_at(NOW_MS + 1000));

    // Ending: only in its tenant; a later end keeps the earlier one.
    assert_eq!(store.api_key_end(other_t, k1.id, NOW_MS).await.unwrap(), None);
    assert_eq!(store.api_key(k1.id).await.unwrap().unwrap().ended_ms, None);
    let ended = store.api_key_end(t, k1.id, NOW_MS + 500).await.unwrap().unwrap();
    assert_eq!((ended.ended_ms, ended.ends_ms()), (Some(NOW_MS + 500), Some(NOW_MS + 500)));
    assert!(ended.live_at(NOW_MS + 499) && !ended.live_at(NOW_MS + 500));
    let again = store.api_key_end(t, k1.id, NOW_MS + 9000).await.unwrap().unwrap();
    assert_eq!(again.ended_ms, Some(NOW_MS + 500));
    let sooner = store.api_key_end(t, k1.id, NOW_MS + 100).await.unwrap().unwrap();
    assert_eq!(sooner.ended_ms, Some(NOW_MS + 100));
    assert_eq!(store.api_key_end(t, [0; 16], NOW_MS).await.unwrap(), None);
    assert_eq!(store.api_key_end(t, k2.id, NOW_MS + 5000).await.unwrap().unwrap().ends_ms(), Some(NOW_MS + 1000));

    // Rotating: the successor is stored and the old key ends, at once; only a key that works now, in its tenant.
    let k4 = api_key(t, b, NOW_MS + 3);
    let next = ApiKeyRow { created_ms: NOW_MS + 4, ..api_key(t, b, NOW_MS + 4) };
    assert_eq!(store.api_key_rotate(other_t, k4.id, next.clone(), NOW_MS + 60, NOW_MS).await.unwrap(), None);
    store.api_key_create(k4.clone()).await.unwrap();
    assert_eq!(store.api_key_rotate(other_t, k4.id, next.clone(), NOW_MS + 60, NOW_MS).await.unwrap(), None);
    let old = store.api_key_rotate(t, k4.id, next.clone(), NOW_MS + 60, NOW_MS).await.unwrap().unwrap();
    assert_eq!(old.ended_ms, Some(NOW_MS + 60));
    assert_eq!(store.api_key(next.id).await.unwrap(), Some(next.clone()));
    let late = api_key(t, b, NOW_MS + 5);
    assert_eq!(store.api_key_rotate(t, k4.id, late.clone(), NOW_MS + 90, NOW_MS + 60).await.unwrap(), None);
    assert_eq!(store.api_key(late.id).await.unwrap(), None, "nothing stored for a key that has ended");
    assert_eq!(store.api_key(k4.id).await.unwrap().unwrap().ended_ms, Some(NOW_MS + 60));

    // Erasing the account erases its keys, and only its.
    store.account_erase(t, a, format!("keys-{a}"), false, vec![]).await.unwrap();
    assert_eq!(store.api_key(k1.id).await.unwrap(), None);
    assert_eq!(store.api_keys(t, None, 10).await.unwrap().len(), 3, "b's three keys stay");
    assert!(store.api_keys(t, Some(b), 10).await.unwrap().contains(&k3));
}

fn support_request(t: TenantId, a: AccountId, created_ms: i64) -> SupportRequest {
    SupportRequest {
        id: *DeviceId::new_random().as_bytes(),
        tenant: t,
        account: a,
        device: DeviceId::new_random(),
        operator: "ops@example.com".into(),
        reason: "ticket 42".into(),
        read_only: true,
        ttl_ms: 3_600_000,
        created_ms,
        expires_ms: created_ms + 86_400_000,
        state: SupportState::Pending,
        decided_ms: None,
        ends_ms: None,
        request_hash: [5; 32],
        token_hash: None,
        used_ms: None,
    }
}

/// Support requests (#191): stored whole, found by id, listed per tenant or account newest first; decided once,
/// only by their account and while pending; tokens issued and uses kept only while active; revoked by the account or
/// the backend; erased with the account.
pub async fn support_requests_decide_issue_and_end<S: SyncStore>(store: &S) {
    let (t, other_t) = (TenantId::new_random(), TenantId::new_random());
    let (a, b) = (AccountId::new_random(), AccountId::new_random());
    let r1 = support_request(t, a, NOW_MS);
    let r2 = support_request(t, a, NOW_MS + 1);
    let r3 = SupportRequest { read_only: false, ..support_request(t, b, NOW_MS + 2) };
    for r in [&r1, &r2, &r3] {
        store.support_create(r.clone()).await.unwrap();
    }
    assert!(store.support_create(r1.clone()).await.is_err(), "ids are unique");
    assert_eq!(store.support_request(r3.id).await.unwrap(), Some(r3.clone()));
    assert_eq!(store.support_requests(t, Some(a), 10).await.unwrap(), vec![r2.clone(), r1.clone()]);
    assert_eq!(store.support_requests(t, None, 2).await.unwrap(), vec![r3.clone(), r2.clone()]);
    assert_eq!(store.support_requests(other_t, None, 10).await.unwrap(), vec![]);

    let at = NOW_MS + 10;
    let up = |id, change, now| store.support_update(t, id, change, now);
    // Only its account decides, once, while pending; never through another tenant.
    assert_eq!(store.support_update(other_t, r1.id, SupportChange::Approve(a), at).await.unwrap(), None);
    assert_eq!(up(r1.id, SupportChange::Approve(b), at).await.unwrap(), None);
    assert_eq!(up(r1.id, SupportChange::Issue([6; 32]), at).await.unwrap(), None, "not approved yet");
    let approved = up(r1.id, SupportChange::Approve(a), at).await.unwrap().unwrap();
    assert_eq!(
        (approved.state, approved.decided_ms, approved.ends_ms),
        (SupportState::Approved, Some(at), Some(at + 3_600_000))
    );
    assert_eq!(up(r1.id, SupportChange::Deny(a), at + 1).await.unwrap(), None, "decided already");
    assert_eq!(store.support_request(r1.id).await.unwrap(), Some(approved.clone()));
    // Tokens and uses while active; a use is kept at most once a minute.
    let issued = up(r1.id, SupportChange::Issue([6; 32]), at + 2).await.unwrap().unwrap();
    assert_eq!(issued.token_hash, Some([6; 32]));
    assert_eq!(up(r1.id, SupportChange::Used, at + 3).await.unwrap().unwrap().used_ms, Some(at + 3));
    assert_eq!(up(r1.id, SupportChange::Used, at + 4).await.unwrap(), None);
    assert_eq!(up(r1.id, SupportChange::Used, at + 3 + 60_000).await.unwrap().unwrap().used_ms, Some(at + 3 + 60_000));
    assert_eq!(up(r1.id, SupportChange::Used, at + 3_600_000).await.unwrap(), None, "ended");
    // Denied; lapsed requests can't be approved.
    assert_eq!(up(r2.id, SupportChange::Deny(a), at).await.unwrap().unwrap().state, SupportState::Denied);
    assert_eq!(up(r3.id, SupportChange::Approve(b), NOW_MS + 2 + 86_400_000).await.unwrap(), None, "lapsed");
    // Revoked by the user or the backend: the end comes forward.
    assert_eq!(up(r1.id, SupportChange::Revoke(Some(b)), at + 5).await.unwrap(), None);
    let revoked = up(r1.id, SupportChange::Revoke(Some(a)), at + 5).await.unwrap().unwrap();
    assert_eq!((revoked.state, revoked.ends_ms, revoked.decided_ms), (SupportState::Revoked, Some(at + 5), Some(at)));
    assert!(!revoked.active_at(at + 5));
    assert_eq!(up(r1.id, SupportChange::Revoke(None), at + 6).await.unwrap(), None, "ended already");
    let cancelled = up(r3.id, SupportChange::Revoke(None), at).await.unwrap().unwrap();
    assert_eq!((cancelled.state, cancelled.status_at(at)), (SupportState::Revoked, "revoked"));

    store.account_erase(t, a, format!("support-{a}"), false, vec![]).await.unwrap();
    assert_eq!(store.support_request(r1.id).await.unwrap(), None);
    assert_eq!(store.support_requests(t, None, 10).await.unwrap(), vec![cancelled]);
}

/// Erasing an account removes its identity, devices, card, recovery, sessions, links, quota and windows, unnames the
/// files it committed, writes its event once, and leaves other accounts and the spaces' contents alone.
pub async fn account_erase_removes_the_account<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let (a, other) = (AccountId::new_random(), AccountId::new_random());
    let (d, id) = (DeviceId::new_random(), [7u8; 32]);
    let feed = FeedId(format!("erase-{}", SpaceId::new_v7(1)));
    for acc in [a, other] {
        let id = if acc == a { id } else { [8; 32] };
        store.device_register(t, acc, id, DeviceId::new_random(), [1; 32], vec![1], NOW_MS, vec![]).await.unwrap();
        assert!(store.account_card_set(t, acc, id, vec![1]).await.unwrap());
        assert!(store.recovery_set(t, acc, id, "code", vec![1]).await.unwrap());
        store.set_account_file_quota(t, acc, Some(1 << 20)).await.unwrap();
    }
    store.device_register(t, a, id, d, [2; 32], vec![2], NOW_MS, vec![]).await.unwrap();
    let now = NOW_MS.unsigned_abs();
    let session =
        NewSession { hash: [1; 32], family: [1; 16], account: a, device: Some(d), expires_at_ms: now + 60_000 };
    store.session_create(t, session, now).await.unwrap();
    let link = DeviceLink {
        id: [1; 16],
        public: [1; 32],
        pq: None,
        commitment: [2; 32],
        created_ms: NOW_MS,
        expires_ms: NOW_MS + 60_000,
        challenge: None,
        reveal: None,
        answer: None,
    };
    assert!(store.link_create(t, a, link.clone(), 1, NOW_MS).await.unwrap());
    let owner = Member { account: other, role: 1, state: MemberState::Active };
    let shared = new_space(SpaceMode::Readable, vec![owner]);
    let s = shared.id;
    store.create_space(t, shared).await.unwrap();
    store.blob_attach(t, s, [3; 16], 100, a, NOW_MS, None, vec![]).await.unwrap();
    let rec = RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(NOW_MS as u64) };
    store.window_put(t, "mine", "acct-a", s, &[rec], NOW_MS).await.unwrap();
    store.window_put(t, "mine", "acct-other", s, &[rec], NOW_MS).await.unwrap();

    assert!(store.account_erase(t, a, "acct-a".into(), false, vec![ev(&feed, None, 1)]).await.unwrap());
    assert_eq!(store.account_devices(t, a).await.unwrap(), vec![]);
    assert_eq!(store.device_key(t, a, d).await.unwrap(), None);
    assert_eq!(store.account_card(t, a).await.unwrap(), None);
    assert_eq!(store.account_by_identity(t, id).await.unwrap(), None);
    assert_eq!(store.recovery(t, a, "code").await.unwrap(), None);
    assert_eq!(store.account_file_quota(t, a).await.unwrap(), None);
    assert_eq!(
        store.session_rotate(t, [1; 32], [2; 32], now + 60_000, now, 0).await.unwrap(),
        SessionRotation::Unknown
    );
    assert_eq!(store.window_get(t, "mine", "acct-a").await.unwrap(), None);
    assert_eq!(store.account_blob_bytes(t, a).await.unwrap(), 0, "the file stays in the space, unnamed");
    assert_eq!(store.blob_spaces(t, [3; 16]).await.unwrap(), vec![s]);
    assert!(store.link_create(t, a, DeviceLink { id: [2; 16], ..link }, 1, NOW_MS).await.unwrap(), "no open link");
    store.link_delete(t, a, [2; 16]).await.unwrap();
    // Everyone else's is untouched.
    assert_eq!(store.account_card(t, other).await.unwrap(), Some(vec![1]));
    assert_eq!(store.account_file_quota(t, other).await.unwrap(), Some(1 << 20));
    assert_eq!(store.account_devices(t, other).await.unwrap().len(), 1);
    assert!(store.window_get(t, "mine", "acct-other").await.unwrap().is_some());
    assert_eq!(store.members(t, s).await.unwrap(), vec![owner]);
    // Once only: a repeat finds nothing and writes no event.
    assert!(!store.account_erase(t, a, "acct-a".into(), false, vec![ev(&feed, None, 2)]).await.unwrap());
    // An account the caller found elsewhere (in spaces only) gets its event though nothing here was left.
    assert!(store.account_erase(t, other, "acct-x".into(), false, vec![]).await.unwrap());
    assert!(store.account_erase(t, other, "acct-x".into(), true, vec![ev(&feed, None, 3)]).await.unwrap());
    let events = pending(store, &feed).await;
    assert_eq!(
        events.iter().map(|e| (e.space, e.seq, e.payload[0])).collect::<Vec<_>>(),
        vec![(SpaceId::nil(), Seq::ZERO, 1), (SpaceId::nil(), Seq::ZERO, 3)]
    );
}

/// Emptying Trash removes tombstones whose deleting change is older than the cutoff, and nothing else.
pub async fn purge_trash_empties_old_tombstones<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let coll = CollectionId(4);
    let (old, new, live) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    let d = DeviceId::new_random();
    let at = |ms: u64, n: u64| NewChange { hlc: Hlc::new(ms, 0), ..change(d, n, vec![]) };
    let up = |rec, deleted| RecordUpsert { key: RecordKey { coll, rec }, deleted, body: vec![1], redirect_to: None };
    let steps = [(1_000, vec![up(old, true), up(live, false)]), (5_000, vec![up(new, true)])];
    for (n, (ms, records)) in steps.into_iter().enumerate() {
        let batch =
            CommitBatch { entries: vec![BatchEntry::Accept(at(ms, n as u64 + 1))], records, ..CommitBatch::default() };
        commit(store, t, s, batch).await.unwrap();
    }
    assert_eq!(store.purge_trash(TenantId::new_random(), Hlc::new(10_000, 0)).await.unwrap(), 0);
    assert_eq!(store.purge_trash(t, Hlc::new(2_000, 0)).await.unwrap(), 1);
    let left = store.snapshot_page(t, s, coll, None, Limit::page(10)).await.unwrap().records;
    assert_eq!(left.iter().map(|r| r.key.rec).collect::<Vec<_>>(), vec![new, live]);
    assert_eq!(store.purge_trash(t, Hlc::new(2_000, 0)).await.unwrap(), 0, "idempotent");
}

/// Trash expiry (design §6.5) pages one collection's tombstones, removes only the ones still deleted at the seq it
/// read and remembers them as expired; the log stays whole.
pub async fn trash_expiry_drops_tombstones_still_unchanged<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    let (coll, other) = (CollectionId(4), CollectionId(5));
    let (a, b, c, live, elsewhere) =
        (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3), RecordId::new_v7(4), RecordId::new_v7(5));
    let d = DeviceId::new_random();
    let up =
        |coll, rec, deleted| RecordUpsert { key: RecordKey { coll, rec }, deleted, body: vec![1], redirect_to: None };
    let steps = [
        vec![up(coll, a, true), up(coll, b, true), up(coll, live, false), up(other, elsewhere, true)],
        vec![up(coll, c, true)],
    ];
    for (n, records) in steps.into_iter().enumerate() {
        let batch = CommitBatch { records, ..accepts(&[change(d, n as u64 + 1, vec![7; 10])]) };
        commit(store, t, s, batch).await.unwrap();
    }
    let keys = |rows: &[RecordRow]| rows.iter().map(|r| (r.key.rec, r.seq, r.deleted)).collect::<Vec<_>>();
    let page = store.trash_page(t, s, coll, None, 2).await.unwrap();
    assert_eq!(keys(&page), vec![(a, Seq(1), true), (b, Seq(1), true)], "tombstones only, in id order");
    let rest = store.trash_page(t, s, coll, Some(b), 10).await.unwrap();
    assert_eq!(keys(&rest), vec![(c, Seq(2), true)]);
    assert_eq!(store.trash_page(t, s, other, None, 10).await.unwrap().len(), 1);

    // b is restored after it was read: it stays. a goes; a stale seq for c does nothing.
    let restore = CommitBatch { records: vec![up(coll, b, false)], ..accepts(&[change(d, 3, vec![7; 10])]) };
    commit(store, t, s, restore).await.unwrap();
    let k = |rec| RecordKey { coll, rec };
    let due = [(k(a), Seq(1)), (k(b), Seq(1)), (k(c), Seq(1)), (k(live), Seq(1))];
    assert_eq!(store.trash_expire(t, s, &due).await.unwrap(), 1);
    assert_eq!(store.trash_expire(t, s, &due).await.unwrap(), 0, "idempotent");
    let left = store.snapshot_page(t, s, coll, None, Limit::page(10)).await.unwrap().records;
    assert_eq!(left.iter().map(|r| r.key.rec).collect::<Vec<_>>(), vec![b, c, live]);
    assert_eq!(store.trash_expire(t, s, &[(k(c), Seq(2))]).await.unwrap(), 1);
    assert_eq!(store.trash_page(t, s, coll, None, 10).await.unwrap(), vec![]);
    assert_eq!(
        store.snapshot_page(t, s, other, None, Limit::page(10)).await.unwrap().records.len(),
        1,
        "other collections stay"
    );

    let mut w = store.begin_write(t, s).await.unwrap();
    let mut expired = w.expired(&[k(a), k(b), k(c), k(live), RecordKey { coll: other, rec: a }]).await.unwrap();
    expired.sort();
    assert_eq!(expired, vec![k(a), k(c)], "remembered, so later writes are refused");
    assert_eq!(w.expired(&[]).await.unwrap(), vec![]);
    drop(w);

    let log = store.changes_after(t, s, Seq::ZERO, Limit::rows(10)).await.unwrap();
    assert_eq!(log.changes.len(), 3, "the log is left alone");
    assert_eq!(store.space(t, s).await.unwrap().unwrap().bytes, 30);

    let gone = SpaceId::new_v7(1);
    assert!(matches!(store.trash_page(t, gone, coll, None, 10).await, Err(StoreError::SpaceNotFound)));
    assert!(matches!(store.trash_expire(t, gone, &due).await, Err(StoreError::SpaceNotFound)));
}

/// A space's limits are replaced whole, read the same in and out of a write, cleared by empty limits and deleted
/// with the space; a write counts a collection's live records.
pub async fn space_limits_and_live_records<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    assert_eq!(store.space_limits(t, s).await.unwrap(), SpaceLimits::default());
    let plan = SpaceLimits {
        bytes: Some(u64::MAX),
        records: [(CollectionId(1), 3), (CollectionId(2), 0), (CollectionId(u32::MAX), 7)].into(),
    };
    store.set_space_limits(t, s, &plan).await.unwrap();
    let capped = SpaceLimits { bytes: Some(i64::MAX as u64), ..plan.clone() };
    assert_eq!(store.space_limits(t, s).await.unwrap(), capped, "bytes past i64::MAX are stored as i64::MAX");
    assert_eq!(store.begin_write(t, s).await.unwrap().limits().await.unwrap(), capped);
    assert_eq!(store.space_limits(TenantId::new_random(), s).await.unwrap(), SpaceLimits::default());

    let smaller = SpaceLimits { bytes: None, records: [(CollectionId(2), 5)].into() };
    store.set_space_limits(t, s, &smaller).await.unwrap();
    assert_eq!(store.space_limits(t, s).await.unwrap(), smaller, "replaced whole");
    store.set_space_limits(t, s, &SpaceLimits::default()).await.unwrap();
    assert_eq!(store.space_limits(t, s).await.unwrap(), SpaceLimits::default());
    let missing = store.set_space_limits(t, SpaceId::new_v7(1), &plan).await;
    assert!(matches!(missing, Err(StoreError::SpaceNotFound)));

    let up = |n: u64, coll, deleted| RecordUpsert {
        key: RecordKey { coll: CollectionId(coll), rec: RecordId::new_v7(n) },
        deleted,
        body: vec![1],
        redirect_to: None,
    };
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(DeviceId::new_random(), 1, vec![1]))],
        records: vec![up(1, 1, false), up(2, 1, false), up(3, 1, true), up(4, 2, false)],
        ..CommitBatch::default()
    };
    commit(store, t, s, batch).await.unwrap();
    let mut w = store.begin_write(t, s).await.unwrap();
    assert_eq!(w.live_records(CollectionId(1)).await.unwrap(), 2, "tombstones don't count");
    assert_eq!(w.live_records(CollectionId(2)).await.unwrap(), 1);
    assert_eq!(w.live_records(CollectionId(3)).await.unwrap(), 0);
    drop(w);

    store.set_space_limits(t, s, &plan).await.unwrap();
    store.space_delete(t, s, vec![]).await.unwrap();
    store
        .create_space(t, NewSpace { account: None, capped: false, id: s, ..new_space(SpaceMode::Readable, vec![]) })
        .await
        .unwrap();
    assert_eq!(store.space_limits(t, s).await.unwrap(), SpaceLimits::default(), "deleted with the space");
}

/// An account's limits are replaced whole; its totals follow the bytes, live records and number of the spaces that
/// count toward it through commits, prunes, space creation (a child takes its parent's account), moves, deletion and
/// erasure, and a rebuild counts the same. A device's space past the `spaces` limit isn't made.
pub async fn account_limits_and_totals_follow_spaces<S: SyncStore>(store: &S) {
    let (t, a, b) = (TenantId::new_random(), AccountId::new_random(), AccountId::new_random());
    let usage = |bytes, spaces, records: &[(u32, u64)]| AccountUsage {
        bytes,
        spaces,
        records: records.iter().map(|&(c, n)| (CollectionId(c), n)).collect(),
    };
    assert_eq!(store.account_limits(t, a).await.unwrap(), AccountLimits::default());
    assert_eq!(store.account_usage(t, a).await.unwrap(), AccountUsage::default());
    let plan = AccountLimits { bytes: Some(u64::MAX), spaces: Some(9), records: [(CollectionId(1), 3)].into() };
    store.set_account_limits(t, a, &plan).await.unwrap();
    let capped = AccountLimits { bytes: Some(i64::MAX as u64), ..plan.clone() };
    assert_eq!(store.account_limits(t, a).await.unwrap(), capped, "bytes past i64::MAX are stored as i64::MAX");
    assert_eq!(store.account_limits(TenantId::new_random(), a).await.unwrap(), AccountLimits::default());
    let smaller = AccountLimits { spaces: Some(2), ..AccountLimits::default() };
    store.set_account_limits(t, a, &smaller).await.unwrap();
    assert_eq!(store.account_limits(t, a).await.unwrap(), smaller, "replaced whole");

    // A space of the account, and a child that takes its parent's account.
    let parent = NewSpace { account: Some(a), ..new_space(SpaceMode::Readable, vec![]) };
    let p = parent.id;
    store.create_space(t, parent).await.unwrap();
    let child = NewSpace { parent: Some(p), ..new_space(SpaceMode::Readable, vec![]) };
    let c = child.id;
    store.create_space(t, child).await.unwrap();
    assert_eq!(store.space(t, c).await.unwrap().unwrap().account, Some(a));
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(0, 2, &[]));
    // A device's third space is past the limit; the backend's isn't held to it.
    let third = NewSpace { account: Some(a), capped: true, ..new_space(SpaceMode::Private, vec![]) };
    let e = store.create_space(t, third.clone()).await.unwrap_err();
    assert!(matches!(&e, StoreError::LimitReached(why) if why.starts_with("limit_reached")), "{e:?}");
    assert_eq!(e.kind(), ErrorKind::Quota);
    assert!(store.space(t, third.id).await.unwrap().is_none(), "nothing made");
    store.create_space(t, NewSpace { capped: false, ..third.clone() }).await.unwrap();
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(0, 3, &[]));
    store.space_delete(t, third.id, vec![]).await.unwrap();

    // Commits: change bytes and live records (tombstones don't count, the last upsert per key wins).
    let up = |n: u64, coll, deleted| RecordUpsert {
        key: RecordKey { coll: CollectionId(coll), rec: RecordId::from_bytes([n as u8; 16]) },
        deleted,
        body: vec![1],
        redirect_to: None,
    };
    let d = DeviceId::new_random();
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 1, vec![0; 10]))],
        records: vec![up(1, 1, false), up(2, 1, false), up(3, 1, true), up(4, 2, false), up(4, 2, true)],
        ..CommitBatch::default()
    };
    commit(store, t, p, batch).await.unwrap();
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(10, 2, &[(1, 2)]));
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 2, vec![0; 5]))],
        records: vec![up(1, 1, true), up(3, 1, false), up(5, 1, false), up(4, 2, false)],
        ..CommitBatch::default()
    };
    commit(store, t, p, batch).await.unwrap();
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(DeviceId::new_random(), 1, vec![0; 7]))],
        records: vec![up(9, 1, false)],
        ..CommitBatch::default()
    };
    commit(store, t, c, batch).await.unwrap();
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(22, 2, &[(1, 4), (2, 1)]));

    // A write into either space reads the totals, when the account has limits.
    assert_eq!(store.begin_write(t, p).await.unwrap().account_limits().await.unwrap().unwrap().usage.bytes, 22);
    let mut w = store.begin_write(t, c).await.unwrap();
    let held = w.account_limits().await.unwrap().unwrap();
    assert_eq!((held.account, held.limits, held.usage), (a, smaller, usage(22, 2, &[(1, 4), (2, 1)])));
    drop(w);
    store.set_account_limits(t, a, &AccountLimits::default()).await.unwrap();
    assert!(store.begin_write(t, p).await.unwrap().account_limits().await.unwrap().is_none(), "no limits");

    // A prune takes its bytes off the account too.
    assert_eq!(store.prune(t, p, Seq(2)).await.unwrap(), 1);
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(12, 2, &[(1, 4), (2, 1)]));
    assert_eq!(store.account_usage_rebuild(t, a).await.unwrap(), usage(12, 2, &[(1, 4), (2, 1)]));

    // Moving the child moves what it holds; moving it again to the same account changes nothing.
    assert_eq!(store.set_space_account(t, c, Some(b)).await.unwrap(), Some(a));
    assert_eq!(store.set_space_account(t, c, Some(b)).await.unwrap(), Some(b));
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(5, 1, &[(1, 3), (2, 1)]));
    assert_eq!(store.account_usage(t, b).await.unwrap(), usage(7, 1, &[(1, 1)]));
    assert!(matches!(store.set_space_account(t, SpaceId::new_v7(1), Some(b)).await, Err(StoreError::SpaceNotFound)));

    // A rebuild counts the same; one that drifted comes back.
    assert_eq!(store.account_usage_rebuild(t, b).await.unwrap(), usage(7, 1, &[(1, 1)]));
    assert_eq!(store.account_usage_rebuild(t, AccountId::new_random()).await.unwrap(), AccountUsage::default());

    // Deleting a space takes what it held off; so does making it count toward nobody.
    store.space_delete(t, c, vec![]).await.unwrap();
    assert_eq!(store.account_usage(t, b).await.unwrap(), usage(0, 0, &[]));
    assert_eq!(store.set_space_account(t, p, None).await.unwrap(), Some(a));
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(0, 0, &[]));
    assert_eq!(store.space(t, p).await.unwrap().unwrap().account, None);
    store.set_space_account(t, p, Some(a)).await.unwrap();
    assert_eq!(store.account_usage(t, a).await.unwrap(), usage(5, 1, &[(1, 3), (2, 1)]));

    // Erasing the account forgets its limits and totals, and its spaces count toward nobody.
    store.set_account_limits(t, a, &plan).await.unwrap();
    assert!(store.account_erase(t, a, "w".into(), false, vec![]).await.unwrap());
    assert_eq!(store.account_limits(t, a).await.unwrap(), AccountLimits::default());
    assert_eq!(store.account_usage(t, a).await.unwrap(), AccountUsage::default());
    assert_eq!(store.space(t, p).await.unwrap().unwrap().account, None);
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change(d, 3, vec![0; 3]))],
        records: vec![up(6, 1, false)],
        ..CommitBatch::default()
    };
    commit(store, t, p, batch).await.unwrap();
    assert_eq!(store.account_usage(t, a).await.unwrap(), AccountUsage::default());
}

/// Two spaces of one account written at once, each write adding a record only while the account's totals, read
/// under its lock, are below its limit: together they never pass it.
pub async fn account_totals_hold_under_concurrent_writers<S: SyncStore>(store: Arc<S>) {
    const CAP: u64 = 7;
    let (t, a) = (TenantId::new_random(), AccountId::new_random());
    let limits = AccountLimits { records: [(CollectionId(1), CAP)].into(), ..AccountLimits::default() };
    store.set_account_limits(t, a, &limits).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let ns = NewSpace { account: Some(a), ..new_space(SpaceMode::Readable, vec![]) };
        spaces.push(ns.id);
        store.create_space(t, ns).await.unwrap();
    }
    let writer = |store: Arc<S>, s: SpaceId| async move {
        let d = DeviceId::new_random();
        let mut added = 0u64;
        for _ in 0..CAP {
            let mut w = store.begin_write(t, s).await.unwrap();
            let held = w.account_limits().await.unwrap().unwrap();
            if held.usage.records.get(&CollectionId(1)).copied().unwrap_or(0) >= CAP {
                break;
            }
            tokio::task::yield_now().await;
            added += 1;
            let batch = CommitBatch {
                entries: vec![BatchEntry::Accept(change(d, added, vec![1]))],
                records: vec![RecordUpsert {
                    key: RecordKey { coll: CollectionId(1), rec: RecordId::new_v7(added) },
                    deleted: false,
                    body: vec![1],
                    redirect_to: None,
                }],
                ..CommitBatch::default()
            };
            w.commit(batch).await.unwrap();
        }
        added
    };
    let x = tokio::spawn(writer(store.clone(), spaces[0]));
    let y = tokio::spawn(writer(store.clone(), spaces[1]));
    let added = x.await.unwrap() + y.await.unwrap();
    assert_eq!(added, CAP, "the two writers together stop at the limit");
    let used = store.account_usage(t, a).await.unwrap();
    assert_eq!(used.records.get(&CollectionId(1)), Some(&CAP));
    assert_eq!(store.account_usage_rebuild(t, a).await.unwrap(), used);
}

/// A field key is remembered once per generation, and a destroyed scope stays destroyed, also one that had no key.
pub async fn field_keys_are_made_once_and_stay_destroyed<S: SyncStore>(store: &S) {
    let t = TenantId::new_random();
    let id = [7; 16];
    let (person, space) = (FieldKeyScope::Subject(id), FieldKeyScope::Space(SpaceId::from_bytes(id)));
    let name = |scope, generation| FieldKeyName { tenant: t, scope, generation };
    let made = |generation, wrapped: &[u8]| StoredFieldKey {
        generation,
        wrapped: wrapped.into(),
        created_ms: 5,
        shredded_ms: None,
    };
    assert_eq!(store.field_keys(t, person).await.unwrap(), vec![]);
    assert!(store.field_key_put(name(person, 1), vec![1, 2], 5).await.unwrap());
    assert!(!store.field_key_put(name(person, 1), vec![9], 6).await.unwrap(), "made once");
    assert!(store.field_key_put(name(space, 1), vec![], 5).await.unwrap(), "a space with the same id");
    assert_eq!(store.field_keys(t, person).await.unwrap(), vec![made(1, &[1, 2])]);
    assert_eq!(store.field_keys(TenantId::new_random(), person).await.unwrap(), vec![], "another tenant");

    assert_eq!(store.field_keys_shred(t, person, 10).await.unwrap(), vec![1]);
    let gone = StoredFieldKey { wrapped: vec![], shredded_ms: Some(10), ..made(1, &[]) };
    assert_eq!(store.field_keys(t, person).await.unwrap(), vec![gone.clone()]);
    assert_eq!(store.field_keys(t, space).await.unwrap(), vec![made(1, &[])], "the space's stays");
    assert!(!store.field_key_put(name(person, 1), vec![3], 11).await.unwrap());

    // A new generation after it, then both are destroyed; the first time stands.
    assert!(store.field_key_put(name(person, 2), vec![4], 5).await.unwrap());
    assert_eq!(store.field_keys_shred(t, person, 20).await.unwrap(), vec![1, 2]);
    let second = StoredFieldKey { wrapped: vec![], shredded_ms: Some(20), ..made(2, &[]) };
    assert_eq!(store.field_keys(t, person).await.unwrap(), vec![gone, second]);

    // Every destroyed key, a page at a time, whatever else the database holds.
    let (mut after, mut mine) = (None, Vec::new());
    loop {
        let page = store.field_keys_shredded(after, 1).await.unwrap();
        mine.extend(page.iter().copied().filter(|n| n.tenant == t));
        match page.last() {
            Some(last) => {
                assert!(after.is_none_or(|a: FieldKeyName| a.to_bytes() < last.to_bytes()), "in order");
                after = Some(*last);
            }
            None => break,
        }
    }
    assert_eq!(mine, vec![name(person, 1), name(person, 2)], "not the space's, which is in use");

    let never = FieldKeyScope::Subject([8; 16]);
    assert_eq!(store.field_keys_shred(t, never, 30).await.unwrap(), vec![1]);
    assert!(!store.field_key_put(name(never, 1), vec![5], 31).await.unwrap(), "destroyed before it was made");
    let left = store.field_keys(t, never).await.unwrap();
    assert_eq!((left[0].generation, left[0].shredded_ms), (1, Some(30)));
}

/// Servers making and destroying one scope's first key at once agree: one key is kept, and once a shred returned the
/// scope has no key in use.
pub async fn field_keys_race_to_one_outcome<S: SyncStore>(store: Arc<S>) {
    for round in 0..10u8 {
        let t = TenantId::new_random();
        let scope = FieldKeyScope::Subject([round; 16]);
        let name = FieldKeyName { tenant: t, scope, generation: 1 };
        let puts: Vec<_> = (0..4u8)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move { store.field_key_put(name, vec![i], 1).await.unwrap() })
            })
            .collect();
        let shred = (round % 2 == 1).then(|| {
            let store = store.clone();
            tokio::spawn(async move { store.field_keys_shred(t, scope, 2).await.unwrap() })
        });
        let mut won = 0;
        for p in puts {
            won += usize::from(p.await.unwrap());
        }
        let shredded = match shred {
            Some(s) => {
                assert_eq!(s.await.unwrap(), vec![1]);
                true
            }
            None => false,
        };
        let keys = store.field_keys(t, scope).await.unwrap();
        assert_eq!(keys.len(), 1, "round {round}");
        assert_eq!(keys[0].shredded_ms.is_some(), shredded, "round {round}");
        assert!(won == 1 || (shredded && won == 0), "round {round}: {won} made it");
    }
}

/// The audit log keeps entries in order, per tenant or all together.
pub async fn audit_log_appends_and_pages<S: SyncStore>(store: &S) {
    let (a, b) = (TenantId::new_random(), TenantId::new_random());
    let entry = |tenant, action: &str| AuditEntry {
        at_ms: NOW_MS,
        tenant,
        action: action.into(),
        target: "space".into(),
        request_id: Some("req-1".into()),
        detail: "{}".into(),
    };
    let first = store.audit_append(entry(Some(a), "space.create")).await.unwrap();
    let second = store.audit_append(entry(Some(b), "space.create")).await.unwrap();
    let third = store.audit_append(entry(Some(a), "space.delete")).await.unwrap();
    let fourth = store.audit_append(AuditEntry { request_id: None, ..entry(None, "trash.purge") }).await.unwrap();
    assert!(first < second && second < third && third < fourth);
    let mine = store.audit_page(Some(a), 0, 10).await.unwrap();
    assert_eq!(mine.iter().map(|r| r.id).collect::<Vec<_>>(), vec![first, third]);
    assert_eq!(mine[1].entry, entry(Some(a), "space.delete"));
    assert_eq!(store.audit_page(Some(a), first, 10).await.unwrap().len(), 1);
    let all = store.audit_page(None, first - 1, 3).await.unwrap();
    assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![first, second, third]);
    let last = store.audit_page(None, third, 10).await.unwrap();
    assert_eq!(last[0].id, fourth);
    assert_eq!((last[0].entry.tenant, last[0].entry.request_id.as_ref()), (None, None));
}

/// The storage size names each sized table once, in order, with bytes on disk that fit in the database's; the
/// change log's rows show up once written (at once on SQLite, within the statistics' delay elsewhere).
pub async fn storage_size_names_every_sized_table<S: SyncStore>(store: &S) {
    let (t, s) = fresh(store).await;
    fill(store, t, s, 20, 512).await;
    let mut size = store.storage_size().await.unwrap();
    // Up to 30 s: Postgres flushes its statistics when a connection goes idle, MySQL recounts in the background.
    for _ in 0..150 {
        if size.tables.iter().any(|x| x.table == "changes" && x.rows > 0) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        size = store.storage_size().await.unwrap();
    }
    let names: Vec<&str> = size.tables.iter().map(|x| x.table).collect();
    assert_eq!(names, crate::SIZED_TABLES, "{size:?}");
    assert!(size.tables.iter().all(|x| x.bytes > 0), "every table takes some room: {size:?}");
    let sum: u64 = size.tables.iter().map(|x| x.bytes).sum();
    assert!(size.database_bytes >= sum, "the database holds the tables: {size:?}");
    assert!(size.tables[0].rows > 0, "the change log's rows are counted: {size:?}");
}
