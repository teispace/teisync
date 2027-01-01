//! [`MeteredStore`]: any [`SyncStore`] with every call timed, every failure counted by kind, and its transaction
//! retries counted.

use std::future::Future;
use std::time::Instant;

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq, SpaceId,
    TenantId,
};
use teisync_storage::{
    AccountDevice, AccountFeed, AccountHold, AccountLimits, AccountUsage, ApiKeyRow, AuditEntry, AuditRecord,
    BackendEpoch, BlobGcDue, BlobHolder, BucketId, BucketPage, BucketRead, BucketUpsert, ChangePage, CommitBatch,
    CommitOutcome, ContactAsk, DeviceLink, DeviceRegistration, FeedId, FeedStats, IdentityRepin, KeyAppend, KeyBatch,
    KeyEventKind, KeyPage, KnownChange, KvKey, KvLatestRow, KvPage, Limit, LinkStep, Member, MemberState, MonthsBehind,
    MutationSwitch, NewIdentity, NewOutboxEvent, NewSession, NewSpace, NotifyJob, NotifyStats, OutboxEvent, OutboxPick,
    OutboxPos, OutboxState, PushTarget, RecordHead, RecordKey, RecordRow, RecordSlot, RecoveryPut, RestoreState,
    ScannedRecord, ScheduledNotify, SearchTerm, SearchUpsert, SeriesChunkRow, SeriesKey, SessionRotation, ShareLink,
    ShareOpen, SnapshotPage, SpaceAuthor, SpaceHead, SpaceInfo, SpaceInvite, SpaceLimits, SpaceMode, SpaceUpdate,
    SpaceWrite, StorageSize, StoreCaps, StoreError, StoredDevice, StoredFeed, StoredFieldKey, StoredIdentityChange,
    StoredKeyEvent, StoredWindow, SupportChange, SupportRequest, SyncStore,
};

use crate::metrics;

/// Times `f` as storage operation `op`.
async fn timed<T>(op: &'static str, f: impl Future<Output = Result<T, StoreError>>) -> Result<T, StoreError> {
    let start = Instant::now();
    let r = f.await;
    metrics().storage(op, start.elapsed(), r.as_ref().err().map(StoreError::kind));
    r
}

/// A store that records each call's latency (`teisync_storage_seconds{op}`) and failures
/// (`teisync_storage_errors_total{op, kind}`). `begin_write` includes the wait for the space's lock.
#[derive(Debug)]
pub struct MeteredStore<S>(S);

impl<S> MeteredStore<S> {
    /// Wraps `store`, and has the backend's transaction retries (`teisync_storage::retry`) counted in the
    /// process's metrics.
    pub fn new(store: S) -> Self {
        teisync_storage::set_retry_observer(metrics());
        Self(store)
    }

    /// The store underneath.
    pub const fn inner(&self) -> &S {
        &self.0
    }
}

/// A metered [`SpaceWrite`].
#[derive(Debug)]
pub struct MeteredWrite<W>(W);

impl<W: SpaceWrite + Send> SpaceWrite for MeteredWrite<W> {
    fn head(&self) -> Seq {
        self.0.head()
    }

    fn space(&self) -> &SpaceInfo {
        self.0.space()
    }

    async fn known_changes(&mut self, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        timed("known_changes", self.0.known_changes(ids)).await
    }

    async fn device_seqs(&mut self, devices: &[DeviceId]) -> Result<Vec<(DeviceId, DeviceSeq)>, StoreError> {
        timed("device_seqs", self.0.device_seqs(devices)).await
    }

    async fn restored(&mut self, device: DeviceId, since_ms: i64) -> Result<bool, StoreError> {
        timed("restored", self.0.restored(device, since_ms)).await
    }

    async fn authors(&mut self, devices: &[DeviceId]) -> Result<Vec<SpaceAuthor>, StoreError> {
        timed("authors", self.0.authors(devices)).await
    }

    async fn device_account(&mut self, device: DeviceId) -> Result<Option<AccountId>, StoreError> {
        timed("device_account", self.0.device_account(device)).await
    }

    async fn series_deleted(&mut self, series: &[SeriesKey]) -> Result<Vec<SeriesKey>, StoreError> {
        timed("series_deleted", self.0.series_deleted(series)).await
    }

    async fn expired(&mut self, records: &[RecordKey]) -> Result<Vec<RecordKey>, StoreError> {
        timed("expired", self.0.expired(records)).await
    }

    async fn limits(&mut self) -> Result<SpaceLimits, StoreError> {
        timed("limits", self.0.limits()).await
    }

    async fn account_limits(&mut self) -> Result<Option<AccountHold>, StoreError> {
        timed("write_account_limits", self.0.account_limits()).await
    }

    async fn live_records(&mut self, coll: CollectionId) -> Result<u64, StoreError> {
        timed("live_records", self.0.live_records(coll)).await
    }

    async fn record_heads(&mut self, keys: &[RecordKey], most: u64) -> Result<Vec<Option<RecordHead>>, StoreError> {
        timed("record_heads", self.0.record_heads(keys, most)).await
    }

    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        timed("read_records", self.0.read_records(keys)).await
    }

    async fn commit(self, batch: CommitBatch) -> Result<CommitOutcome, StoreError> {
        timed("commit", self.0.commit(batch)).await
    }
}

impl<S: SyncStore> SyncStore for MeteredStore<S> {
    type Write<'a> = MeteredWrite<S::Write<'a>>;

    fn caps(&self) -> &StoreCaps {
        self.0.caps()
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        timed("migrate", self.0.migrate()).await
    }

    async fn ping(&self) -> Result<(), StoreError> {
        timed("ping", self.0.ping()).await
    }

    async fn backend_epoch(&self) -> Result<BackendEpoch, StoreError> {
        // Cached after the first call: timing it would only blur the histogram.
        self.0.backend_epoch().await
    }

    async fn new_epoch(&self, now_ms: i64) -> Result<BackendEpoch, StoreError> {
        timed("new_epoch", self.0.new_epoch(now_ms)).await
    }

    async fn restore_state(&self) -> Result<RestoreState, StoreError> {
        timed("restore_state", self.0.restore_state()).await
    }

    async fn set_ledger_replayed(&self, restored_ms: i64) -> Result<(), StoreError> {
        timed("set_ledger_replayed", self.0.set_ledger_replayed(restored_ms)).await
    }

    async fn create_space_with(
        &self,
        t: TenantId,
        space: NewSpace,
        events: Vec<NewOutboxEvent>,
    ) -> Result<(), StoreError> {
        timed("create_space", self.0.create_space_with(t, space, events)).await
    }

    async fn space(&self, t: TenantId, s: SpaceId) -> Result<Option<SpaceInfo>, StoreError> {
        timed("space", self.0.space(t, s)).await
    }

    async fn update_space(&self, t: TenantId, s: SpaceId, update: SpaceUpdate) -> Result<SpaceInfo, StoreError> {
        timed("update_space", self.0.update_space(t, s, update)).await
    }

    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<Self::Write<'_>, StoreError> {
        timed("begin_write", self.0.begin_write(t, s)).await.map(MeteredWrite)
    }

    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: Limit) -> Result<ChangePage, StoreError> {
        timed("changes_after", self.0.changes_after(t, s, after, limit)).await
    }

    async fn space_head(&self, t: TenantId, s: SpaceId) -> Result<SpaceHead, StoreError> {
        timed("space_head", self.0.space_head(t, s)).await
    }

    async fn snapshot_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: Limit,
    ) -> Result<SnapshotPage, StoreError> {
        timed("snapshot_page", self.0.snapshot_page(t, s, coll, after, limit)).await
    }

    async fn bucket_page(
        &self,
        t: TenantId,
        s: SpaceId,
        b: BucketId,
        read: BucketRead,
    ) -> Result<BucketPage, StoreError> {
        timed("bucket_page", self.0.bucket_page(t, s, b, read)).await
    }

    async fn bucket_index(&self, t: TenantId, s: SpaceId, rows: &[(BucketUpsert, Seq)]) -> Result<(), StoreError> {
        timed("bucket_index", self.0.bucket_index(t, s, rows)).await
    }

    async fn records_scan(
        &self,
        coll: CollectionId,
        after: Option<(TenantId, SpaceId, RecordId)>,
        limit: u32,
    ) -> Result<Vec<ScannedRecord>, StoreError> {
        timed("records_scan", self.0.records_scan(coll, after, limit)).await
    }

    async fn search_index(&self, t: TenantId, s: SpaceId, rows: &[(SearchUpsert, Seq)]) -> Result<(), StoreError> {
        timed("search_index", self.0.search_index(t, s, rows)).await
    }

    async fn search(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        terms: &[SearchTerm],
        limit: u32,
    ) -> Result<Vec<RecordId>, StoreError> {
        timed("search", self.0.search(t, s, coll, terms, limit)).await
    }

    async fn search_built(&self) -> Result<Vec<(CollectionId, [u8; 16])>, StoreError> {
        timed("search_built", self.0.search_built()).await
    }

    async fn search_mark(&self, coll: CollectionId, spec: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        timed("search_mark", self.0.search_mark(coll, spec, now_ms)).await
    }

    async fn search_forget(&self, coll: CollectionId) -> Result<u64, StoreError> {
        timed("search_forget", self.0.search_forget(coll)).await
    }

    async fn rules_built(&self) -> Result<Vec<[u8; 16]>, StoreError> {
        timed("rules_built", self.0.rules_built()).await
    }

    async fn rule_built(&self, rule: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        timed("rule_built", self.0.rule_built(rule, now_ms)).await
    }

    async fn rules_retire(&self, keep: &[[u8; 16]]) -> Result<u64, StoreError> {
        timed("rules_retire", self.0.rules_retire(keep)).await
    }

    async fn membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        timed("membership", self.0.membership(t, s, a)).await
    }

    async fn account_spaces(&self, t: TenantId, a: AccountId) -> Result<Vec<(SpaceId, Member)>, StoreError> {
        timed("account_spaces", self.0.account_spaces(t, a)).await
    }

    async fn expired_members(&self, now_ms: i64, limit: u32) -> Result<Vec<(TenantId, SpaceId, Member)>, StoreError> {
        timed("expired_members", self.0.expired_members(now_ms, limit)).await
    }

    async fn member_expiries(&self, t: TenantId, s: SpaceId) -> Result<Vec<(AccountId, i64)>, StoreError> {
        timed("member_expiries", self.0.member_expiries(t, s)).await
    }

    async fn own_membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        timed("own_membership", self.0.own_membership(t, s, a)).await
    }

    async fn space_children(&self, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
        timed("space_children", self.0.space_children(t, s)).await
    }

    async fn account_space_infos(&self, t: TenantId, a: AccountId) -> Result<Vec<(SpaceInfo, Member)>, StoreError> {
        timed("account_space_infos", self.0.account_space_infos(t, a)).await
    }

    async fn account_spaces_since(
        &self,
        t: TenantId,
        a: AccountId,
        since: Option<i64>,
    ) -> Result<AccountFeed, StoreError> {
        timed("account_spaces_since", self.0.account_spaces_since(t, a, since)).await
    }

    async fn known_changes(&self, t: TenantId, s: SpaceId, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        timed("known_changes", self.0.known_changes(t, s, ids)).await
    }

    async fn account_space_count(
        &self,
        t: TenantId,
        a: AccountId,
        mode: SpaceMode,
        role: u16,
    ) -> Result<u64, StoreError> {
        timed("account_space_count", self.0.account_space_count(t, a, mode, role)).await
    }

    async fn account_spaces_in(
        &self,
        t: TenantId,
        a: AccountId,
        state: MemberState,
    ) -> Result<Vec<(SpaceId, Member)>, StoreError> {
        timed("account_spaces_in", self.0.account_spaces_in(t, a, state)).await
    }

    async fn link_create(
        &self,
        t: TenantId,
        a: AccountId,
        link: DeviceLink,
        max_open: u32,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        timed("link_create", self.0.link_create(t, a, link, max_open, now_ms)).await
    }

    async fn links(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<DeviceLink>, StoreError> {
        timed("links", self.0.links(t, a, now_ms)).await
    }

    async fn link(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        now_ms: i64,
    ) -> Result<Option<DeviceLink>, StoreError> {
        timed("link", self.0.link(t, a, id, now_ms)).await
    }

    async fn link_step(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        timed("link_step", self.0.link_step(t, a, id, step, value, now_ms)).await
    }

    async fn link_delete(&self, t: TenantId, a: AccountId, id: [u8; 16]) -> Result<bool, StoreError> {
        timed("link_delete", self.0.link_delete(t, a, id)).await
    }

    async fn invite_create(&self, t: TenantId, i: SpaceInvite, max: u32, now: i64) -> Result<bool, StoreError> {
        timed("invite_create", self.0.invite_create(t, i, max, now)).await
    }

    async fn invite(&self, t: TenantId, id: [u8; 16], now: i64) -> Result<Option<SpaceInvite>, StoreError> {
        timed("invite", self.0.invite(t, id, now)).await
    }

    async fn invite_claim(&self, t: TenantId, id: [u8; 16], a: AccountId, now: i64) -> Result<bool, StoreError> {
        timed("invite_claim", self.0.invite_claim(t, id, a, now)).await
    }

    async fn invites(&self, t: TenantId, s: SpaceId, now: i64) -> Result<Vec<SpaceInvite>, StoreError> {
        timed("invites", self.0.invites(t, s, now)).await
    }

    async fn invite_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        timed("invite_delete", self.0.invite_delete(t, s, id)).await
    }

    async fn share_create(
        &self,
        t: TenantId,
        l: ShareLink,
        body: Vec<u8>,
        max: u32,
        now: i64,
    ) -> Result<bool, StoreError> {
        timed("share_create", self.0.share_create(t, l, body, max, now)).await
    }

    async fn share(&self, t: TenantId, id: [u8; 16], now: i64) -> Result<Option<ShareLink>, StoreError> {
        timed("share", self.0.share(t, id, now)).await
    }

    async fn shares(&self, t: TenantId, s: SpaceId, now: i64) -> Result<Vec<ShareLink>, StoreError> {
        timed("shares", self.0.shares(t, s, now)).await
    }

    async fn share_open(
        &self,
        t: TenantId,
        id: [u8; 16],
        pin: Option<[u8; 32]>,
        max: u32,
        now: i64,
    ) -> Result<ShareOpen, StoreError> {
        timed("share_open", self.0.share_open(t, id, pin, max, now)).await
    }

    async fn share_purge(&self, t: TenantId, now: i64, limit: u32) -> Result<u64, StoreError> {
        timed("share_purge", self.0.share_purge(t, now, limit)).await
    }

    async fn share_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        timed("share_delete", self.0.share_delete(t, s, id)).await
    }

    async fn recovery_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
    ) -> Result<bool, StoreError> {
        timed("recovery_set", self.0.recovery_set(t, a, identity, method, envelope)).await
    }

    async fn session_create(&self, t: TenantId, s: NewSession, now_ms: u64) -> Result<(), StoreError> {
        timed("session_create", self.0.session_create(t, s, now_ms)).await
    }

    async fn session_rotate(
        &self,
        t: TenantId,
        old: [u8; 32],
        next: [u8; 32],
        next_expires_at_ms: u64,
        now_ms: u64,
        grace_ms: u64,
    ) -> Result<SessionRotation, StoreError> {
        timed("session_rotate", self.0.session_rotate(t, old, next, next_expires_at_ms, now_ms, grace_ms)).await
    }

    async fn session_end_device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<u64, StoreError> {
        timed("session_end_device", self.0.session_end_device(t, a, d)).await
    }

    async fn session_end_account(&self, t: TenantId, a: AccountId, unbound_only: bool) -> Result<u64, StoreError> {
        timed("session_end_account", self.0.session_end_account(t, a, unbound_only)).await
    }

    async fn api_key_create(&self, k: ApiKeyRow) -> Result<(), StoreError> {
        timed("api_key_create", self.0.api_key_create(k)).await
    }

    async fn api_key_rotate(
        &self,
        t: TenantId,
        old: [u8; 16],
        new: ApiKeyRow,
        old_ends_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        timed("api_key_rotate", self.0.api_key_rotate(t, old, new, old_ends_ms, now_ms)).await
    }

    async fn api_key(&self, id: [u8; 16]) -> Result<Option<ApiKeyRow>, StoreError> {
        timed("api_key", self.0.api_key(id)).await
    }

    async fn api_keys(&self, t: TenantId, a: Option<AccountId>, limit: u32) -> Result<Vec<ApiKeyRow>, StoreError> {
        timed("api_keys", self.0.api_keys(t, a, limit)).await
    }

    async fn api_key_end(&self, t: TenantId, id: [u8; 16], at_ms: i64) -> Result<Option<ApiKeyRow>, StoreError> {
        timed("api_key_end", self.0.api_key_end(t, id, at_ms)).await
    }

    async fn support_create(&self, r: SupportRequest) -> Result<(), StoreError> {
        timed("support_create", self.0.support_create(r)).await
    }

    async fn support_request(&self, id: [u8; 16]) -> Result<Option<SupportRequest>, StoreError> {
        timed("support_request", self.0.support_request(id)).await
    }

    async fn support_requests(
        &self,
        t: TenantId,
        a: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<SupportRequest>, StoreError> {
        timed("support_requests", self.0.support_requests(t, a, limit)).await
    }

    async fn support_update(
        &self,
        t: TenantId,
        id: [u8; 16],
        change: SupportChange,
        now_ms: i64,
    ) -> Result<Option<SupportRequest>, StoreError> {
        timed("support_update", self.0.support_update(t, id, change, now_ms)).await
    }

    async fn session_revoke(&self, t: TenantId, token: [u8; 32]) -> Result<bool, StoreError> {
        timed("session_revoke", self.0.session_revoke(t, token)).await
    }

    async fn recovery_put_capped(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
        prefix: &str,
        max: u32,
    ) -> Result<RecoveryPut, StoreError> {
        timed("recovery_put_capped", self.0.recovery_put_capped(t, a, identity, method, envelope, prefix, max)).await
    }

    async fn recovery_list(
        &self,
        t: TenantId,
        a: AccountId,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        timed("recovery_list", self.0.recovery_list(t, a, prefix)).await
    }

    async fn identity_repin(&self, t: TenantId, a: AccountId, repin: NewIdentity) -> Result<IdentityRepin, StoreError> {
        timed("identity_repin", self.0.identity_repin(t, a, repin)).await
    }

    async fn identity_changes(&self, t: TenantId, a: AccountId) -> Result<Vec<StoredIdentityChange>, StoreError> {
        timed("identity_changes", self.0.identity_changes(t, a)).await
    }

    async fn recovery_delete(&self, t: TenantId, a: AccountId, method: &str) -> Result<bool, StoreError> {
        timed("recovery_delete", self.0.recovery_delete(t, a, method)).await
    }

    async fn recovery(&self, t: TenantId, a: AccountId, method: &str) -> Result<Option<Vec<u8>>, StoreError> {
        timed("recovery", self.0.recovery(t, a, method)).await
    }

    async fn blob_attach(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        size: u64,
        a: AccountId,
        now_ms: i64,
        expires_ms: Option<i64>,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("blob_attach", self.0.blob_attach(t, s, blob, size, a, now_ms, expires_ms, events)).await
    }

    async fn blob_expire(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("blob_expire", self.0.blob_expire(t, s, blob, now_ms, events)).await
    }

    async fn blob_release(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        gc_due_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("blob_release", self.0.blob_release(t, s, blob, now_ms, gc_due_ms, events)).await
    }

    async fn blob_holders(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<BlobHolder>, StoreError> {
        timed("blob_holders", self.0.blob_holders(t, blob)).await
    }

    async fn blob_purge(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        released_before: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("blob_purge", self.0.blob_purge(t, s, blob, released_before, events)).await
    }

    async fn blob_claim(
        &self,
        t: TenantId,
        blob: [u8; 16],
        a: AccountId,
        gc_due_ms: i64,
    ) -> Result<Option<AccountId>, StoreError> {
        timed("blob_claim", self.0.blob_claim(t, blob, a, gc_due_ms)).await
    }

    async fn blob_gc_schedule(&self, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
        timed("blob_gc_schedule", self.0.blob_gc_schedule(t, blob, due_ms)).await
    }

    async fn blob_gc_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<BlobGcDue>, StoreError> {
        timed("blob_gc_lease", self.0.blob_gc_lease(now_ms, lease_ms, limit)).await
    }

    async fn blob_gc_done(&self, t: TenantId, blob: [u8; 16], leased_until_ms: i64) -> Result<(), StoreError> {
        timed("blob_gc_done", self.0.blob_gc_done(t, blob, leased_until_ms)).await
    }

    async fn account_blob_bytes(&self, t: TenantId, a: AccountId) -> Result<u64, StoreError> {
        timed("account_blob_bytes", self.0.account_blob_bytes(t, a)).await
    }

    async fn account_file_quota(&self, t: TenantId, a: AccountId) -> Result<Option<u64>, StoreError> {
        timed("account_file_quota", self.0.account_file_quota(t, a)).await
    }

    async fn set_account_file_quota(&self, t: TenantId, a: AccountId, bytes: Option<u64>) -> Result<(), StoreError> {
        timed("set_account_file_quota", self.0.set_account_file_quota(t, a, bytes)).await
    }

    async fn push_target_put(
        &self,
        t: TenantId,
        a: AccountId,
        p: &PushTarget,
        max_per_device: u32,
    ) -> Result<bool, StoreError> {
        timed("push_target_put", self.0.push_target_put(t, a, p, max_per_device)).await
    }

    async fn push_target_delete(&self, t: TenantId, a: AccountId, d: DeviceId, id: &str) -> Result<bool, StoreError> {
        timed("push_target_delete", self.0.push_target_delete(t, a, d, id)).await
    }

    async fn push_targets(&self, t: TenantId, a: AccountId) -> Result<Vec<PushTarget>, StoreError> {
        timed("push_targets", self.0.push_targets(t, a)).await
    }

    async fn notify_enqueue(&self, t: TenantId, payload: Vec<u8>, now_ms: i64) -> Result<u64, StoreError> {
        timed("notify_enqueue", self.0.notify_enqueue(t, payload, now_ms)).await
    }

    async fn notify_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<NotifyJob>, StoreError> {
        timed("notify_lease", self.0.notify_lease(now_ms, lease_ms, limit)).await
    }

    async fn notify_finish(
        &self,
        id: u64,
        tenant: TenantId,
        space: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("notify_finish", self.0.notify_finish(id, tenant, space, events)).await
    }

    async fn notify_retry(
        &self,
        id: u64,
        due_ms: i64,
        payload: Vec<u8>,
        tenant: TenantId,
        space: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("notify_retry", self.0.notify_retry(id, due_ms, payload, tenant, space, events)).await
    }

    async fn scheduled_put(&self, s: &ScheduledNotify, max_per_account: u32) -> Result<bool, StoreError> {
        timed("scheduled_put", self.0.scheduled_put(s, max_per_account)).await
    }

    async fn scheduled_get(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
    ) -> Result<Option<ScheduledNotify>, StoreError> {
        timed("scheduled_get", self.0.scheduled_get(t, a, name)).await
    }

    async fn scheduled_list(&self, t: TenantId, a: AccountId) -> Result<Vec<ScheduledNotify>, StoreError> {
        timed("scheduled_list", self.0.scheduled_list(t, a)).await
    }

    async fn scheduled_extend(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
        generation: i64,
        due_ms: i64,
    ) -> Result<bool, StoreError> {
        timed("scheduled_extend", self.0.scheduled_extend(t, a, name, generation, due_ms)).await
    }

    async fn scheduled_heard(
        &self,
        t: TenantId,
        a: AccountId,
        space: SpaceId,
        channel: &str,
        heard_ms: i64,
    ) -> Result<Option<i64>, StoreError> {
        timed("scheduled_heard", self.0.scheduled_heard(t, a, space, channel, heard_ms)).await
    }

    async fn scheduled_cancel(&self, t: TenantId, a: AccountId, name: &str) -> Result<bool, StoreError> {
        timed("scheduled_cancel", self.0.scheduled_cancel(t, a, name)).await
    }

    async fn scheduled_lease(
        &self,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> Result<Vec<ScheduledNotify>, StoreError> {
        timed("scheduled_lease", self.0.scheduled_lease(now_ms, lease_ms, limit)).await
    }

    async fn scheduled_fire(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
        generation: i64,
        notify: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        timed("scheduled_fire", self.0.scheduled_fire(t, a, name, generation, notify, now_ms)).await
    }

    async fn space_limits(&self, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
        timed("space_limits", self.0.space_limits(t, s)).await
    }

    async fn set_space_limits(&self, t: TenantId, s: SpaceId, limits: &SpaceLimits) -> Result<(), StoreError> {
        timed("set_space_limits", self.0.set_space_limits(t, s, limits)).await
    }

    async fn account_limits(&self, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
        timed("account_limits", self.0.account_limits(t, a)).await
    }

    async fn set_account_limits(&self, t: TenantId, a: AccountId, limits: &AccountLimits) -> Result<(), StoreError> {
        timed("set_account_limits", self.0.set_account_limits(t, a, limits)).await
    }

    async fn account_usage(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        timed("account_usage", self.0.account_usage(t, a)).await
    }

    async fn account_usage_rebuild(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        timed("account_usage_rebuild", self.0.account_usage_rebuild(t, a)).await
    }

    async fn set_space_account(
        &self,
        t: TenantId,
        s: SpaceId,
        account: Option<AccountId>,
    ) -> Result<Option<AccountId>, StoreError> {
        timed("set_space_account", self.0.set_space_account(t, s, account)).await
    }

    async fn blob_spaces(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<SpaceId>, StoreError> {
        timed("blob_spaces", self.0.blob_spaces(t, blob)).await
    }

    async fn device_register(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        d: DeviceId,
        sign_key: [u8; 32],
        cert: Vec<u8>,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<DeviceRegistration, StoreError> {
        timed("device_register", self.0.device_register(t, a, identity, d, sign_key, cert, now_ms, events)).await
    }

    async fn device_revoke(
        &self,
        t: TenantId,
        a: AccountId,
        d: DeviceId,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("device_revoke", self.0.device_revoke(t, a, d, now_ms, events)).await
    }

    async fn account_erase(
        &self,
        t: TenantId,
        a: AccountId,
        window_key: String,
        existed: bool,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        timed("account_erase", self.0.account_erase(t, a, window_key, existed, events)).await
    }

    async fn device_key(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        timed("device_key", self.0.device_key(t, a, d)).await
    }

    async fn space_authors(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        timed("space_authors", self.0.space_authors(t, s, after, limit)).await
    }

    async fn space_authors_of(
        &self,
        t: TenantId,
        s: SpaceId,
        devices: &[DeviceId],
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        timed("space_authors_of", self.0.space_authors_of(t, s, devices)).await
    }

    async fn account_devices(&self, t: TenantId, a: AccountId) -> Result<Vec<AccountDevice>, StoreError> {
        timed("account_devices", self.0.account_devices(t, a)).await
    }

    async fn device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<StoredDevice>, StoreError> {
        timed("device", self.0.device(t, a, d)).await
    }

    async fn window_put(
        &self,
        t: TenantId,
        stream: &str,
        key: &str,
        s: SpaceId,
        ids: &[RecordKey],
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        timed("window_put", self.0.window_put(t, stream, key, s, ids, now_ms)).await
    }

    async fn window_get(&self, t: TenantId, stream: &str, key: &str) -> Result<Option<StoredWindow>, StoreError> {
        timed("window_get", self.0.window_get(t, stream, key)).await
    }

    async fn records(&self, t: TenantId, s: SpaceId, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        timed("records", self.0.records(t, s, keys)).await
    }

    async fn records_within(
        &self,
        t: TenantId,
        s: SpaceId,
        keys: &[RecordKey],
        bytes: u32,
    ) -> Result<Vec<RecordSlot>, StoreError> {
        timed("records_within", self.0.records_within(t, s, keys, bytes)).await
    }

    async fn account_card_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        card: Vec<u8>,
    ) -> Result<bool, StoreError> {
        timed("account_card_set", self.0.account_card_set(t, a, identity, card)).await
    }

    async fn account_identity(&self, t: TenantId, a: AccountId) -> Result<Option<[u8; 32]>, StoreError> {
        timed("account_identity", self.0.account_identity(t, a)).await
    }

    async fn ask_create(&self, t: TenantId, ask: ContactAsk, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        timed("ask_create", self.0.ask_create(t, ask, max_open, now_ms)).await
    }

    async fn asks(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<ContactAsk>, StoreError> {
        timed("asks", self.0.asks(t, a, now_ms)).await
    }

    async fn ask(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ContactAsk>, StoreError> {
        timed("ask", self.0.ask(t, id, now_ms)).await
    }

    async fn ask_step(
        &self,
        t: TenantId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        timed("ask_step", self.0.ask_step(t, id, step, value, now_ms)).await
    }

    async fn ask_delete(&self, t: TenantId, id: [u8; 16]) -> Result<bool, StoreError> {
        timed("ask_delete", self.0.ask_delete(t, id)).await
    }

    async fn account_card(&self, t: TenantId, a: AccountId) -> Result<Option<Vec<u8>>, StoreError> {
        timed("account_card", self.0.account_card(t, a)).await
    }

    async fn identities_page(
        &self,
        t: TenantId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<AccountId>, StoreError> {
        timed("identities_page", self.0.identities_page(t, after, limit)).await
    }

    async fn account_by_identity(&self, t: TenantId, identity: [u8; 32]) -> Result<Option<AccountId>, StoreError> {
        timed("account_by_identity", self.0.account_by_identity(t, identity)).await
    }

    async fn key_append(&self, t: TenantId, s: SpaceId, batch: KeyBatch) -> Result<KeyAppend, StoreError> {
        timed("key_append", self.0.key_append(t, s, batch)).await
    }

    async fn key_events_after(
        &self,
        t: TenantId,
        s: SpaceId,
        a: AccountId,
        after: Seq,
        limit: Limit,
    ) -> Result<KeyPage, StoreError> {
        timed("key_events_after", self.0.key_events_after(t, s, a, after, limit)).await
    }

    async fn membership_log(&self, t: TenantId, s: SpaceId) -> Result<Vec<Vec<u8>>, StoreError> {
        timed("membership_log", self.0.membership_log(t, s)).await
    }

    async fn key_event_last(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        epoch: Option<u32>,
    ) -> Result<Option<StoredKeyEvent>, StoreError> {
        timed("key_event_last", self.0.key_event_last(t, s, kind, epoch)).await
    }

    async fn key_event_count(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        sender: AccountId,
        since_ms: i64,
    ) -> Result<u64, StoreError> {
        timed("key_event_count", self.0.key_event_count(t, s, kind, sender, since_ms)).await
    }

    async fn key_head(&self, t: TenantId, s: SpaceId) -> Result<Seq, StoreError> {
        timed("key_head", self.0.key_head(t, s)).await
    }

    async fn put_mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32, tree: &[u8]) -> Result<(), StoreError> {
        timed("put_mls_tree", self.0.put_mls_tree(t, s, epoch, tree)).await
    }

    async fn mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, StoreError> {
        timed("mls_tree", self.0.mls_tree(t, s, epoch)).await
    }

    async fn space_blob_bytes(&self, t: TenantId, s: SpaceId) -> Result<u64, StoreError> {
        timed("space_blob_bytes", self.0.space_blob_bytes(t, s)).await
    }

    async fn tenant_blob_bytes(&self, t: TenantId) -> Result<u64, StoreError> {
        timed("tenant_blob_bytes", self.0.tenant_blob_bytes(t)).await
    }

    async fn spaces_page(&self, t: TenantId, after: Option<SpaceId>, limit: u32) -> Result<Vec<SpaceInfo>, StoreError> {
        timed("spaces_page", self.0.spaces_page(t, after, limit)).await
    }

    async fn members_page(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<Member>, StoreError> {
        timed("members_page", self.0.members_page(t, s, after, limit)).await
    }

    async fn space_delete(
        &self,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<Vec<[u8; 16]>, StoreError> {
        timed("space_delete", self.0.space_delete(t, s, events)).await
    }

    async fn purge_trash(&self, t: TenantId, before: Hlc) -> Result<u64, StoreError> {
        timed("purge_trash", self.0.purge_trash(t, before)).await
    }

    async fn field_key_put(&self, name: FieldKeyName, wrapped: Vec<u8>, now_ms: i64) -> Result<bool, StoreError> {
        timed("field_key_put", self.0.field_key_put(name, wrapped, now_ms)).await
    }

    async fn field_keys(&self, t: TenantId, scope: FieldKeyScope) -> Result<Vec<StoredFieldKey>, StoreError> {
        timed("field_keys", self.0.field_keys(t, scope)).await
    }

    async fn field_keys_shred(&self, t: TenantId, scope: FieldKeyScope, now_ms: i64) -> Result<Vec<u32>, StoreError> {
        timed("field_keys_shred", self.0.field_keys_shred(t, scope, now_ms)).await
    }

    async fn field_keys_shredded(
        &self,
        after: Option<FieldKeyName>,
        limit: u32,
    ) -> Result<Vec<FieldKeyName>, StoreError> {
        timed("field_keys_shredded", self.0.field_keys_shredded(after, limit)).await
    }

    async fn switch_put(&self, switch: MutationSwitch) -> Result<(), StoreError> {
        timed("switch_put", self.0.switch_put(switch)).await
    }

    async fn switch_delete(
        &self,
        tenant: Option<TenantId>,
        name: &str,
        version: Option<u32>,
    ) -> Result<bool, StoreError> {
        timed("switch_delete", self.0.switch_delete(tenant, name, version)).await
    }

    async fn switches(&self) -> Result<Vec<MutationSwitch>, StoreError> {
        timed("switches", self.0.switches()).await
    }

    async fn audit_append(&self, entry: AuditEntry) -> Result<u64, StoreError> {
        timed("audit_append", self.0.audit_append(entry)).await
    }

    async fn audit_page(&self, t: Option<TenantId>, after: u64, limit: u32) -> Result<Vec<AuditRecord>, StoreError> {
        timed("audit_page", self.0.audit_page(t, after, limit)).await
    }

    async fn members(&self, t: TenantId, s: SpaceId) -> Result<Vec<Member>, StoreError> {
        timed("members", self.0.members(t, s)).await
    }

    async fn feed_put(&self, feed: &FeedId, spec: &str, now_ms: i64) -> Result<(), StoreError> {
        timed("feed_put", self.0.feed_put(feed, spec, now_ms)).await
    }

    async fn feed_delete(&self, feed: &FeedId) -> Result<bool, StoreError> {
        timed("feed_delete", self.0.feed_delete(feed)).await
    }

    async fn feeds(&self) -> Result<Vec<StoredFeed>, StoreError> {
        timed("feeds", self.0.feeds()).await
    }

    async fn outbox_read(
        &self,
        feed: &FeedId,
        state: OutboxState,
        after: OutboxPos,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        timed("outbox_read", self.0.outbox_read(feed, state, after, limit)).await
    }

    async fn outbox_lease(
        &self,
        feed: &FeedId,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        timed("outbox_lease", self.0.outbox_lease(feed, now_ms, lease_ms, limit)).await
    }

    async fn outbox_ack(&self, feed: &FeedId, events: &[OutboxPos], now_ms: i64) -> Result<u64, StoreError> {
        timed("outbox_ack", self.0.outbox_ack(feed, events, now_ms)).await
    }

    async fn outbox_fail(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        retry_at_ms: Option<i64>,
        error: &str,
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        timed("outbox_fail", self.0.outbox_fail(feed, events, retry_at_ms, error, now_ms)).await
    }

    async fn outbox_requeue(&self, feed: &FeedId, now_ms: i64) -> Result<u64, StoreError> {
        timed("outbox_requeue", self.0.outbox_requeue(feed, now_ms)).await
    }

    async fn outbox_redo(&self, feed: &FeedId, pick: &OutboxPick, now_ms: i64) -> Result<Vec<OutboxPos>, StoreError> {
        timed("outbox_redo", self.0.outbox_redo(feed, pick, now_ms)).await
    }

    async fn outbox_discard(&self, feed: &FeedId, events: Option<&[OutboxPos]>) -> Result<u64, StoreError> {
        timed("outbox_discard", self.0.outbox_discard(feed, events)).await
    }

    async fn outbox_purge(
        &self,
        feed: &FeedId,
        delivered_before_ms: i64,
        dead_before_ms: i64,
        limit: u32,
    ) -> Result<u64, StoreError> {
        timed("outbox_purge", self.0.outbox_purge(feed, delivered_before_ms, dead_before_ms, limit)).await
    }

    async fn notify_stats(&self) -> Result<NotifyStats, StoreError> {
        timed("notify_stats", self.0.notify_stats()).await
    }

    async fn outbox_stats(&self) -> Result<Vec<FeedStats>, StoreError> {
        timed("outbox_stats", self.0.outbox_stats()).await
    }

    async fn storage_size(&self) -> Result<StorageSize, StoreError> {
        timed("storage_size", self.0.storage_size()).await
    }

    async fn series_chunks(
        &self,
        t: TenantId,
        s: SpaceId,
        series: SeriesKey,
        after: Option<(u64, Seq)>,
        limit: u32,
    ) -> Result<Vec<SeriesChunkRow>, StoreError> {
        timed("series_chunks", self.0.series_chunks(t, s, series, after, limit)).await
    }

    async fn months_behind(
        &self,
        t: TenantId,
        after: Option<SpaceId>,
        limit: u32,
    ) -> Result<Vec<MonthsBehind>, StoreError> {
        timed("months_behind", self.0.months_behind(t, after, limit)).await
    }

    async fn index_months(
        &self,
        t: TenantId,
        behind: &MonthsBehind,
        through: Seq,
        rows: &[(Seq, [u8; 16])],
    ) -> Result<Option<u64>, StoreError> {
        timed("index_months", self.0.index_months(t, behind, through, rows)).await
    }

    async fn month_changes(
        &self,
        t: TenantId,
        s: SpaceId,
        months: &[[u8; 16]],
        after: Seq,
        limit: Limit,
    ) -> Result<ChangePage, StoreError> {
        timed("month_changes", self.0.month_changes(t, s, months, after, limit)).await
    }

    async fn first_seq_since(&self, t: TenantId, s: SpaceId, stamp: Hlc) -> Result<Seq, StoreError> {
        timed("first_seq_since", self.0.first_seq_since(t, s, stamp)).await
    }

    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError> {
        timed("prune", self.0.prune(t, s, before)).await
    }

    async fn trash_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: u32,
    ) -> Result<Vec<RecordRow>, StoreError> {
        timed("trash_page", self.0.trash_page(t, s, coll, after, limit)).await
    }

    async fn trash_expire(&self, t: TenantId, s: SpaceId, records: &[(RecordKey, Seq)]) -> Result<u64, StoreError> {
        timed("trash_expire", self.0.trash_expire(t, s, records)).await
    }

    async fn kv_expire(&self, t: TenantId, s: SpaceId, now_ms: u64, limit: u32) -> Result<u64, StoreError> {
        timed("kv_expire", self.0.kv_expire(t, s, now_ms, limit)).await
    }

    async fn kv_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<[u8; 16]>,
        limit: Limit,
    ) -> Result<KvPage, StoreError> {
        timed("kv_page", self.0.kv_page(t, s, coll, after, limit)).await
    }

    async fn kv_reindex(&self, t: TenantId, s: SpaceId, found: &[(KvKey, KvLatestRow)]) -> Result<u64, StoreError> {
        timed("kv_reindex", self.0.kv_reindex(t, s, found)).await
    }
}
