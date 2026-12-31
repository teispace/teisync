//! The storage traits (design §8.2) **[frozen: trait surface for third-party adapters]**.
//!
//! Methods return `impl Future + Send` so a multi-threaded server can hold them across tasks; implementations
//! write plain `async fn`.

use std::future::Future;

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq, SpaceId,
    TenantId,
};

use crate::error::StoreError;
use crate::types::RestoreState;
use crate::types::{
    AccountDevice, AccountFeed, AccountHold, AccountLimits, AccountUsage, ApiKeyRow, AuditEntry, AuditRecord,
    BackendEpoch, BlobGcDue, BlobHolder, BucketId, BucketPage, BucketRead, BucketUpsert, ChangePage, CommitBatch,
    CommitOutcome, ContactAsk, DeviceLink, DeviceRegistration, FeedId, FeedStats, IdentityRepin, KeyAppend, KeyBatch,
    KeyEventKind, KeyPage, KnownChange, KvKey, KvLatestRow, KvPage, Limit, LinkStep, Member, MemberState, MonthsBehind,
    MutationSwitch, NewIdentity, NewOutboxEvent, NewSession, NewSpace, NotifyJob, NotifyStats, OutboxEvent, OutboxPick,
    OutboxPos, OutboxState, PushTarget, RecordHead, RecordKey, RecordRow, RecordSlot, RecoveryPut, ScannedRecord,
    ScheduledNotify, SearchTerm, SearchUpsert, SeriesChunkRow, SeriesKey, SessionRotation, ShareLink, ShareOpen,
    SnapshotPage, SpaceAuthor, SpaceHead, SpaceInfo, SpaceInvite, SpaceLimits, SpaceMode, SpaceStatus, SpaceUpdate,
    StorageSize, StoreCaps, StoredDevice, StoredFeed, StoredFieldKey, StoredIdentityChange, StoredKeyEvent,
    StoredWindow, SupportChange, SupportRequest,
};

/// A server database. Every key starts with the tenant.
pub trait SyncStore: Send + Sync + 'static {
    /// An open write to one space; holds the space's lock until it commits or drops.
    type Write<'a>: SpaceWrite + Send + 'a
    where
        Self: 'a;

    /// What this backend can hold per call.
    fn caps(&self) -> &StoreCaps;

    /// Creates or upgrades the tables, and makes the backend epoch on first run. Safe to run on every start and
    /// from several nodes at once.
    fn migrate(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Checks the database answers (readiness probes). Cheap: one round trip, no locks.
    fn ping(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The database's epoch (made by the first `migrate`, then stable until [`SyncStore::new_epoch`]).
    fn backend_epoch(&self) -> impl Future<Output = Result<BackendEpoch, StoreError>> + Send;

    /// Gives a database restored from a backup (or to a point in time) a new epoch (design §6.5), so devices see it
    /// was restored, and marks every stored device sequence as restored at `now_ms`: the database lost the changes
    /// pushed after its restore point, so a device may go on past a gap once ([`SpaceWrite::restored`]). `migrate`
    /// does the same when it finds a database with device sequences and no epoch (one whose `backend_epoch` row was
    /// deleted after a restore). Run it with every node stopped: running nodes keep the epoch they read.
    fn new_epoch(&self, now_ms: i64) -> impl Future<Output = Result<BackendEpoch, StoreError>> + Send;

    /// When the database was last restored, and the restore the deletion ledger was last replayed for.
    fn restore_state(&self) -> impl Future<Output = Result<RestoreState, StoreError>> + Send;

    /// Notes that the deletion ledger was replayed for the restore marked at `restored_ms`.
    fn set_ledger_replayed(&self, restored_ms: i64) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Creates a space with its first members. Fails with [`StoreError::SpaceExists`] if the id is taken.
    fn create_space(&self, tenant: TenantId, space: NewSpace) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.create_space_with(tenant, space, Vec::new())
    }

    /// Creates a space with its first members and writes `events` to the outbox in the same transaction (seq 0).
    /// Fails with [`StoreError::SpaceExists`] if the id is taken; then nothing is written. The space counts toward
    /// [`NewSpace::account`], or its parent's account without one; a [`NewSpace::capped`] space past that account's
    /// `spaces` limit fails with [`StoreError::LimitReached`].
    fn create_space_with(
        &self,
        tenant: TenantId,
        space: NewSpace,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// A space, if it exists.
    fn space(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<Option<SpaceInfo>, StoreError>> + Send;

    /// Changes a space's status (admin). See [`SyncStore::update_space`].
    fn set_space_status(
        &self,
        tenant: TenantId,
        space: SpaceId,
        status: SpaceStatus,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let update = SpaceUpdate { status: Some(status), ..SpaceUpdate::default() };
        async move { self.update_space(tenant, space, update).await.map(drop) }
    }

    /// Changes a space itself and its members, in one transaction that holds the space's lock. It works whatever the
    /// space's status: status stops changes to the space's data, not its administration. Fails with
    /// [`StoreError::SpaceNotFound`], or [`StoreError::Invalid`] for a parent the space can't have; then nothing is
    /// written. Returns the space as it was before.
    fn update_space(
        &self,
        tenant: TenantId,
        space: SpaceId,
        update: SpaceUpdate,
    ) -> impl Future<Output = Result<SpaceInfo, StoreError>> + Send;

    /// Locks an active space for writing and reads its head. Concurrent writers to the same space wait here, so
    /// commits are ordered. Fails with [`StoreError::SpaceNotFound`] or [`StoreError::NotWritable`].
    fn begin_write(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<Self::Write<'_>, StoreError>> + Send;

    /// Changes after `after`, in seq order, within `limit`. Fails with [`StoreError::Pruned`] if changes right
    /// after `after` were pruned.
    fn changes_after(
        &self,
        tenant: TenantId,
        space: SpaceId,
        after: Seq,
        limit: Limit,
    ) -> impl Future<Output = Result<ChangePage, StoreError>> + Send;

    /// The space's head, floor and the backend epoch.
    fn space_head(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<SpaceHead, StoreError>> + Send;

    /// One page of a collection's materialised records after `after`, by record id. Pages are resumable across
    /// calls; the device pulls the log after the first page's `as_of` (field merges make re-applying safe). At most
    /// `limit` records and, past the first, [`PAGE_BYTES`](crate::PAGE_BYTES) of bodies.
    fn snapshot_page(
        &self,
        tenant: TenantId,
        space: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: u32,
    ) -> impl Future<Output = Result<SnapshotPage, StoreError>> + Send;

    /// One account's membership of a space: its own active (or banned) row, else the one it inherits from the space's
    /// parent (as an active member there, with its role there), else its own row in another state.
    fn membership(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
    ) -> impl Future<Output = Result<Option<Member>, StoreError>> + Send;

    /// The spaces an account is an active member of, itself or through a parent, with its membership.
    fn account_spaces(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<(SpaceId, Member)>, StoreError>> + Send {
        async move { Ok(self.account_space_infos(tenant, account).await?.into_iter().map(|(i, m)| (i.id, m)).collect()) }
    }

    /// The account feed (design §6.3): the spaces that moved for the account at or after `since_ms` in the
    /// database's clock (a commit, a status or parent change, a key append, a membership change, its own or through
    /// a parent), with that clock's time now, read first. `None` reads the clock only. A backend without the feed
    /// keeps this default: no time, and the server answers handshakes with the full list as before.
    fn account_spaces_since(
        &self,
        tenant: TenantId,
        account: AccountId,
        since_ms: Option<i64>,
    ) -> impl Future<Output = Result<AccountFeed, StoreError>> + Send {
        let _ = (tenant, account, since_ms);
        async { Ok(AccountFeed::default()) }
    }

    /// Active memberships whose expiry is at or before `now_ms`, across tenants, soonest first: the server removes
    /// them.
    fn expired_members(
        &self,
        now_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(TenantId, SpaceId, Member)>, StoreError>> + Send;

    /// The expiries set on a space's own members, by account id.
    fn member_expiries(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<(AccountId, i64)>, StoreError>> + Send;

    /// One account's own row in a space, without what it inherits from the space's parent.
    fn own_membership(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
    ) -> impl Future<Output = Result<Option<Member>, StoreError>> + Send;

    /// [`SyncStore::account_spaces`] with each space, in space id order: what a device is told of them.
    fn account_space_infos(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<(SpaceInfo, Member)>, StoreError>> + Send;

    /// The spaces whose parent is `space`, in id order.
    fn space_children(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<SpaceId>, StoreError>> + Send;

    /// The outcomes already stored for `ids` in `space`, whatever its status (unknown ids are left out): what a
    /// retried push into a space that takes no writes is answered with.
    fn known_changes(
        &self,
        tenant: TenantId,
        space: SpaceId,
        ids: &[ChangeId],
    ) -> impl Future<Output = Result<Vec<KnownChange>, StoreError>> + Send;

    /// How many spaces of `mode` an account is an active member of with `role` (for quotas: the private spaces it
    /// administers).
    fn account_space_count(
        &self,
        tenant: TenantId,
        account: AccountId,
        mode: SpaceMode,
        role: u16,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The spaces where an account's own membership is in `state` (for example its open invitations), without those it
    /// only inherits.
    fn account_spaces_in(
        &self,
        tenant: TenantId,
        account: AccountId,
        state: MemberState,
    ) -> impl Future<Output = Result<Vec<(SpaceId, Member)>, StoreError>> + Send;

    /// Records that `space` holds the file `blob` of `size` bytes, committed by `account` (whose quota pays). A
    /// space that had released it holds it again. Returns `true` when the space didn't hold it, and only then
    /// writes `events` to the outbox (with the space's head), in the same transaction. A file may be in several
    /// spaces.
    ///
    /// `expires_ms`: when the hold ends by its field's retention (design §9), for a hold this call makes (a hold
    /// already held keeps its own; one whose retention ended at `now_ms` counts as released, and is held again with
    /// the new one); the file is then scheduled for collection at that time, unless a later time is already set (an
    /// upload's expiry: objects other devices are still uploading stay until then).
    ///
    /// A file no space holds goes only to the account it is bound to ([`Self::blob_claim`]), and binds to `account`
    /// when it is bound to none, in the same transaction: [`StoreError::BlobTaken`] when another account's upload
    /// holds it, and then nothing is written. Once a space holds the file the binding goes.
    #[allow(clippy::too_many_arguments)]
    fn blob_attach(
        &self,
        tenant: TenantId,
        space: SpaceId,
        blob: [u8; 16],
        size: u64,
        account: AccountId,
        now_ms: i64,
        expires_ms: Option<i64>,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Binds `blob` to `account` while no space holds it, unless another account is bound to it already (the first
    /// wins): the account that first asks to upload a file is the only one that may commit it before a space holds
    /// it ([`Self::blob_attach`]), so a blob id seen in a record takes neither the upload nor the file (#188). Returns
    /// the account the file is bound to, or `None` when some space holds it (a hold, released or not), and then binds
    /// nothing. Either way it schedules a garbage-collection look at `gc_due_ms` in the same transaction (a later
    /// time already set wins); the look forgets a binding nobody committed ([`Self::blob_gc_done`]).
    fn blob_claim(
        &self,
        tenant: TenantId,
        blob: [u8; 16],
        account: AccountId,
        gc_due_ms: i64,
    ) -> impl Future<Output = Result<Option<AccountId>, StoreError>> + Send;

    /// Marks that `space` no longer needs `blob`: it stops counting for quotas, stays readable until garbage
    /// collection purges it, and the file is scheduled for collection at `gc_due_ms` (a later time already set
    /// wins). Returns `true` when the space held it, and only then writes `events`.
    fn blob_release(
        &self,
        tenant: TenantId,
        space: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        gc_due_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Every space's hold on `blob`, held or released, in space order.
    fn blob_holders(
        &self,
        tenant: TenantId,
        blob: [u8; 16],
    ) -> impl Future<Output = Result<Vec<BlobHolder>, StoreError>> + Send;

    /// Forgets `space`'s hold on `blob` if it was released at or before `released_before`; returns whether it
    /// did, and only then writes `events`.
    fn blob_purge(
        &self,
        tenant: TenantId,
        space: SpaceId,
        blob: [u8; 16],
        released_before: i64,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Forgets `space`'s hold on `blob` if its retention ended at or before `now_ms` (design §9); returns whether it
    /// did, and only then writes `events`.
    fn blob_expire(
        &self,
        tenant: TenantId,
        space: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Schedules a garbage-collection look at `blob` at `due_ms`; a later time already set wins.
    fn blob_gc_schedule(
        &self,
        tenant: TenantId,
        blob: [u8; 16],
        due_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Leases up to `limit` files due for collection at `now_ms`, oldest first: each is due again at
    /// `now_ms + lease_ms`, so a node that stops halfway leaves it for another to retry.
    fn blob_gc_lease(
        &self,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<BlobGcDue>, StoreError>> + Send;

    /// Ends a lease from [`Self::blob_gc_lease`]: forgets the file's schedule, and its upload's binding
    /// ([`Self::blob_claim`]), unless the schedule was moved past `leased_until_ms` meanwhile (a new release or
    /// upload).
    fn blob_gc_done(
        &self,
        tenant: TenantId,
        blob: [u8; 16],
        leased_until_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The bytes of files `account` committed that some space still holds, each file once (for quotas).
    fn account_blob_bytes(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The account's own file quota in bytes, when one is set (the plan the app's backend sold it).
    fn account_file_quota(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Option<u64>, StoreError>> + Send;

    /// The limits the app's backend set on a space (empty when none are set, or the space is absent).
    fn space_limits(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<SpaceLimits, StoreError>> + Send;

    /// Replaces a space's limits; empty limits remove them. [`StoreError::SpaceNotFound`] when absent.
    fn set_space_limits(
        &self,
        tenant: TenantId,
        space: SpaceId,
        limits: &SpaceLimits,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Sets the account's own file quota; `None` falls back to the server's default.
    fn set_account_file_quota(
        &self,
        tenant: TenantId,
        account: AccountId,
        bytes: Option<u64>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The limits the app's backend set on an account (empty when none are set).
    fn account_limits(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<AccountLimits, StoreError>> + Send;

    /// Replaces an account's limits; empty limits remove them. Spaces already past them keep what they hold.
    fn set_account_limits(
        &self,
        tenant: TenantId,
        account: AccountId,
        limits: &AccountLimits,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// What the spaces that count toward an account hold together: the running totals that commits, prunes, kv
    /// expiry and space creation, moves and deletion keep in the same transaction as the space's own counters.
    fn account_usage(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<AccountUsage, StoreError>> + Send;

    /// Counts an account's totals again from its spaces' data, under the account's lock, and returns them: a repair
    /// for totals that drifted (a database restored in part, a write by hand).
    fn account_usage_rebuild(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<AccountUsage, StoreError>> + Send;

    /// Makes a space count toward `account` (or none), moving what it holds from one account's totals to the other's
    /// in one transaction. Returns the account it counted toward before. [`StoreError::SpaceNotFound`] when absent.
    fn set_space_account(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: Option<AccountId>,
    ) -> impl Future<Output = Result<Option<AccountId>, StoreError>> + Send;

    /// Erases what the server keeps about an account itself, in one transaction: its pinned identity, devices, card,
    /// recovery envelopes, sessions, API keys, support requests, device links, file quota and the windows published
    /// under `window_key`. Its devices' bindings to spaces name the nil account from then on (records it wrote name no
    /// author), and stay, so no other account can take its device ids. Files it committed that spaces still hold no
    /// longer name it, and files it uploaded that no space holds yet stay bound, to the nil account
    /// ([`Self::blob_claim`]), so nobody takes their bytes before they are collected. Its spaces and memberships are
    /// the caller's to delete or end first; `existed` says the caller found some. Returns whether the account existed
    /// (`existed`, or any row here), and only then writes `events` (about no space, seq 0).
    fn account_erase(
        &self,
        tenant: TenantId,
        account: AccountId,
        window_key: String,
        existed: bool,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The spaces holding the file `blob`, released ones too until they are purged (members of any of them may
    /// read it).
    fn blob_spaces(
        &self,
        tenant: TenantId,
        blob: [u8; 16],
    ) -> impl Future<Output = Result<Vec<SpaceId>, StoreError>> + Send;

    /// Registers a device's signing key (design §7.2). The account's identity key is pinned at its first device;
    /// later devices must be certified by the same identity. `cert` is the certificate as the device sent it.
    /// `events` go to the outbox (about no space, seq 0) in the same transaction, only when the device is new. A
    /// device registering again with the same key replaces its stored certificate (it re-certified itself, with an
    /// ML-KEM key say).
    #[allow(clippy::too_many_arguments)]
    fn device_register(
        &self,
        tenant: TenantId,
        account: AccountId,
        identity: [u8; 32],
        device: DeviceId,
        sign_key: [u8; 32],
        cert: Vec<u8>,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<DeviceRegistration, StoreError>> + Send;

    /// Removes a device: its key stops verifying for good. Returns whether it was active. `events` go to the
    /// outbox (about no space, seq 0) in the same transaction, only when it was.
    fn device_revoke(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// An active device's signing key.
    fn device_key(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
    ) -> impl Future<Output = Result<Option<[u8; 32]>, StoreError>> + Send;

    /// A registered device, revoked or not (`None`: never registered).
    fn device(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
    ) -> impl Future<Output = Result<Option<StoredDevice>, StoreError>> + Send;

    /// Registers or replaces a push target of `target.device`. `false`, storing nothing, when the device already has
    /// `max_per_device` other targets. Revoking the device or erasing the account removes its targets.
    fn push_target_put(
        &self,
        tenant: TenantId,
        account: AccountId,
        target: &PushTarget,
        max_per_device: u32,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes a device's push target; whether it was there.
    fn push_target_delete(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        id: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// An account's push targets, by device and id.
    fn push_targets(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<PushTarget>, StoreError>> + Send;

    /// Queues a notification for the notify worker, due at once; returns its id.
    fn notify_enqueue(
        &self,
        tenant: TenantId,
        payload: Vec<u8>,
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Leases up to `limit` due notifications, oldest due first, across tenants: each one's attempts go up by one and
    /// it is not due again for `lease_ms`, so concurrent workers (other nodes) never hold the same one.
    fn notify_lease(
        &self,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<NotifyJob>, StoreError>> + Send;

    /// Removes a notification: sent, or given up on. Whether it was there; only then are `events` (what became of
    /// it, about `space` of `tenant`, carrying the space's head) written, in the same transaction.
    fn notify_finish(
        &self,
        id: u64,
        tenant: TenantId,
        space: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Puts a notification back, due at `due_ms`, with `payload` (what is left to send). Whether it was there; only
    /// then are `events` written, as [`SyncStore::notify_finish`] writes them.
    fn notify_retry(
        &self,
        id: u64,
        due_ms: i64,
        payload: Vec<u8>,
        tenant: TenantId,
        space: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Arms or re-arms the account's scheduled notification `s.name` (design §14.2 B6, dead-man alerts) with
    /// `s`'s space, due time, silence, payload, channel and heard time; re-arming keeps `created_ms` and raises
    /// the generation. `false`,
    /// storing nothing, when the account already has `max_per_account` other ones. Erasing the account or deleting
    /// the space removes them.
    fn scheduled_put(
        &self,
        s: &ScheduledNotify,
        max_per_account: u32,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// One of the account's scheduled notifications.
    fn scheduled_get(
        &self,
        tenant: TenantId,
        account: AccountId,
        name: &str,
    ) -> impl Future<Output = Result<Option<ScheduledNotify>, StoreError>> + Send;

    /// The account's scheduled notifications, by name.
    fn scheduled_list(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<ScheduledNotify>, StoreError>> + Send;

    /// Makes a scheduled notification due at `due_ms` and raises its generation, if its generation is still
    /// `generation` (the one the caller read). `false` when it isn't there (it fired or was cancelled) or was armed
    /// again since.
    fn scheduled_extend(
        &self,
        tenant: TenantId,
        account: AccountId,
        name: &str,
        generation: i64,
        due_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The account was heard on `channel` in `space` at `heard_ms`: raises the heard time of each of its silence
    /// timers that this channel extends to at least that, leaving their due time and generation (the timer loop
    /// reads it when one comes due). Returns the shortest silence among them, or `None` when there are none.
    fn scheduled_heard(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        channel: &str,
        heard_ms: i64,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send;

    /// Cancels a scheduled notification; whether it was there.
    fn scheduled_cancel(
        &self,
        tenant: TenantId,
        account: AccountId,
        name: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Leases up to `limit` due scheduled notifications, earliest first, across tenants: each one is not due again
    /// for `lease_ms` (its generation stays), so concurrent nodes never fire the same one at once, and one whose
    /// node died fires once the lease ends.
    fn scheduled_lease(
        &self,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<ScheduledNotify>, StoreError>> + Send;

    /// Fires a leased scheduled notification: in one transaction, removes it if its generation is still
    /// `generation` (no arm or extend since the lease) and it wasn't heard on its channel within its silence of
    /// `now_ms`, and then queues `notify` for the notify worker, due at once (nothing when `None`: it is dropped).
    /// Whether it fired; `false` leaves it as it is.
    fn scheduled_fire(
        &self,
        tenant: TenantId,
        account: AccountId,
        name: &str,
        generation: i64,
        notify: Option<Vec<u8>>,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The notify worker's backlog across tenants: how many notifications wait, when the oldest was queued and when the
    /// earliest is due, how many scheduled notifications are armed and when the earliest is due. For the metrics, every
    /// few seconds: both tables are small next to the change logs, and the earliest due time comes from an index.
    fn notify_stats(&self) -> impl Future<Output = Result<NotifyStats, StoreError>> + Send;

    /// The accounts the devices that wrote in a space write for (design §14.1, G1), in device id order after
    /// `after`, at most `limit`. Devices of erased accounts are left out.
    fn space_authors(
        &self,
        tenant: TenantId,
        space: SpaceId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SpaceAuthor>, StoreError>> + Send;

    /// The accounts of `devices` in a space (any order; devices that never wrote there, and those of erased accounts,
    /// are left out).
    fn space_authors_of(
        &self,
        tenant: TenantId,
        space: SpaceId,
        devices: &[DeviceId],
    ) -> impl Future<Output = Result<Vec<SpaceAuthor>, StoreError>> + Send;

    /// An account's devices, active and revoked, oldest first.
    fn account_devices(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<AccountDevice>, StoreError>> + Send;

    /// Publishes a window: the list of records stream `stream` shows under `key` (an account, a post, or `""` for
    /// everyone). Returns its new version.
    ///
    /// A device keeps the window with the higher version when it is sent another of the stream, so versions are
    /// ordered across the windows a reader may be sent one after the other (design §6.4), not only within one:
    ///
    /// - The first publish gives `now_ms`, or one more than everyone's window of the stream has when that is higher
    ///   (two nodes' clocks differ). Every later publish adds one.
    /// - A version below [`crate::WINDOW_VERSIONS_FROM`], counted from 1 by an older server, is moved up to what a
    ///   first publish would give.
    /// - [`Self::space_delete`] and [`Self::account_erase`] raise the windows that readers of a deleted one are sent
    ///   next (everyone's, and the accounts' when it had a key of the app's) above it.
    /// - [`Self::new_epoch`] raises every window to at least the time of the restore.
    fn window_put(
        &self,
        tenant: TenantId,
        stream: &str,
        key: &str,
        space: SpaceId,
        ids: &[RecordKey],
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// A published window.
    fn window_get(
        &self,
        tenant: TenantId,
        stream: &str,
        key: &str,
    ) -> impl Future<Output = Result<Option<StoredWindow>, StoreError>> + Send;

    /// Materialised records, read without the space's write lock (windows, fetches). Missing records are `None`.
    fn records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        keys: &[RecordKey],
    ) -> impl Future<Output = Result<Vec<Option<RecordRow>>, StoreError>> + Send;

    /// [`SyncStore::records`] as far as `bytes` of bodies go (one record at the least, if any is there): a slot per key,
    /// [`RecordSlot::Left`] for those to ask for again. `keys` names no record twice.
    fn records_within(
        &self,
        tenant: TenantId,
        space: SpaceId,
        keys: &[RecordKey],
        bytes: u32,
    ) -> impl Future<Output = Result<Vec<RecordSlot>, StoreError>> + Send;

    /// Stores an account's card (its signed box key, design §7.3) next to its pinned identity. Returns `false`
    /// when the account has no pinned identity or another one (register a device first).
    fn account_card_set(
        &self,
        tenant: TenantId,
        account: AccountId,
        identity: [u8; 32],
        card: Vec<u8>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The identity key pinned for an account (design §7.2), if any.
    fn account_identity(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Option<[u8; 32]>, StoreError>> + Send;

    /// An account's card, as it was stored.
    fn account_card(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;

    /// Stores an account's recovery envelope for `method` (design §7.4: the root key sealed under a recovery code,
    /// a passkey or another secret the server never sees). Returns `false` when the account has no pinned identity
    /// or another one.
    fn recovery_set(
        &self,
        tenant: TenantId,
        account: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// An account's recovery envelope for `method`, as it was stored.
    fn recovery(
        &self,
        tenant: TenantId,
        account: AccountId,
        method: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;

    /// As [`SyncStore::recovery_set`], but refused ([`RecoveryPut::Full`]) when the account already holds `max`
    /// envelopes whose method starts with `prefix` and `method` isn't one of them: a capped family of methods (a
    /// passkey per credential). The count and the write are one transaction, serialised per account, so racing
    /// writes never pass the cap. `prefix` is plain text (methods are `a-z`, `0-9` and `-`).
    #[allow(clippy::too_many_arguments)]
    fn recovery_put_capped(
        &self,
        tenant: TenantId,
        account: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
        prefix: &str,
        max: u32,
    ) -> impl Future<Output = Result<RecoveryPut, StoreError>> + Send;

    /// An account's recovery envelopes whose method starts with `prefix`, by method.
    fn recovery_list(
        &self,
        tenant: TenantId,
        account: AccountId,
        prefix: &str,
    ) -> impl Future<Output = Result<Vec<(String, Vec<u8>)>, StoreError>> + Send;

    /// Deletes an account's recovery envelope for `method`. Returns whether there was one.
    ///
    /// Re-pinning an account's identity ([`SyncStore::identity_repin`]) deletes every recovery envelope of the
    /// account in the same transaction: each one seals the old root key.
    fn recovery_delete(
        &self,
        tenant: TenantId,
        account: AccountId,
        method: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Moves an account to a new identity (design §7.3, "lock everything"), in one transaction: while
    /// `repin.old` is pinned, pins `repin.new`, replaces the card, deletes every recovery envelope (the account box
    /// too: each seals the old root key), revokes every active device not in `repin.keep` and ends its sessions
    /// (writing its events), and records the change. Serialised per account: of two racing re-pins from the same
    /// identity, one wins.
    fn identity_repin(
        &self,
        tenant: TenantId,
        account: AccountId,
        repin: NewIdentity,
    ) -> impl Future<Output = Result<IdentityRepin, StoreError>> + Send;

    /// An account's identity changes, oldest first.
    fn identity_changes(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<StoredIdentityChange>, StoreError>> + Send;

    /// Stores a new API key (#191). Its id is random; a clash fails as the database refuses it.
    fn api_key_create(&self, key: ApiKeyRow) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Rotates the tenant's key `old` in one transaction: stores `new` and ends `old` at `old_ends_ms` (unless it
    /// ends earlier), only while `old` works at `now_ms`. The old key as it is afterwards; `None`, with nothing
    /// stored, when the tenant has no such key working now.
    fn api_key_rotate(
        &self,
        tenant: TenantId,
        old: [u8; 16],
        new: ApiKeyRow,
        old_ends_ms: i64,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ApiKeyRow>, StoreError>> + Send;

    /// The API key with `id`, in whatever tenant (ids are unique), ended or not.
    fn api_key(&self, id: [u8; 16]) -> impl Future<Output = Result<Option<ApiKeyRow>, StoreError>> + Send;

    /// A tenant's API keys, or one account's, newest first, at most `limit`; ended and expired ones included.
    fn api_keys(
        &self,
        tenant: TenantId,
        account: Option<AccountId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<ApiKeyRow>, StoreError>> + Send;

    /// Ends the tenant's key `id` at `at_ms` (now, or later for a rotation's grace), unless it already ends
    /// earlier. The key as it is afterwards; `None` when the tenant has no such key.
    fn api_key_end(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        at_ms: i64,
    ) -> impl Future<Output = Result<Option<ApiKeyRow>, StoreError>> + Send;

    /// Stores a new support request (#191).
    fn support_create(&self, request: SupportRequest) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The support request with `id`, in whatever tenant (ids are unique).
    fn support_request(&self, id: [u8; 16]) -> impl Future<Output = Result<Option<SupportRequest>, StoreError>> + Send;

    /// The support requests of a tenant, or for one account, newest first, at most `limit`.
    fn support_requests(
        &self,
        tenant: TenantId,
        account: Option<AccountId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SupportRequest>, StoreError>> + Send;

    /// Applies `change` to the tenant's request `id` at `now_ms` in one transaction ([`SupportRequest::apply`]).
    /// The request afterwards; `None`, with nothing written, when the tenant has no such request or the change
    /// doesn't apply.
    fn support_update(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        change: SupportChange,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SupportRequest>, StoreError>> + Send;

    /// Stores a new session's refresh token (a sign-in), and drops the tenant's expired ones.
    fn session_create(
        &self,
        tenant: TenantId,
        session: NewSession,
        now_ms: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Rotates the refresh token hashed `old` to `next` (whose family, account and device are taken from `old`'s), in
    /// one transaction.
    ///
    /// A token used before is a retry when its successor in the same family is `next`, still unused, and was stored
    /// at most `grace_ms` before this rotation would store it (its expiry is at least `next_expires_at_ms -
    /// grace_ms`): the answer is [`SessionRotation::Repeated`] and nothing changes. Any other reuse ends the family
    /// ([`SessionRotation::Reused`]). `next` must therefore be a function of `old` (the server derives it).
    #[allow(clippy::too_many_arguments)]
    fn session_rotate(
        &self,
        tenant: TenantId,
        old: [u8; 32],
        next: [u8; 32],
        next_expires_at_ms: u64,
        now_ms: u64,
        grace_ms: u64,
    ) -> impl Future<Output = Result<SessionRotation, StoreError>> + Send;

    /// Ends every session issued to `device` of `account` (the device was removed). Returns how many refresh tokens
    /// were deleted.
    fn session_end_device(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Ends every session of `account`, or with `unbound_only` those issued to no device (a device of the account was
    /// removed, and a session that names none may be its). Returns how many refresh tokens were deleted.
    fn session_end_account(
        &self,
        tenant: TenantId,
        account: AccountId,
        unbound_only: bool,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Ends the family of the refresh token hashed `token` (sign-out). Returns whether there was one.
    fn session_revoke(
        &self,
        tenant: TenantId,
        token: [u8; 32],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// A page of the accounts with a pinned identity key (design §7.2), in account id order after `after`
    /// (`None`: from the start); for maintenance.
    fn identities_page(
        &self,
        tenant: TenantId,
        after: Option<AccountId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<AccountId>, StoreError>> + Send;

    /// The account whose pinned identity key is `identity`, or that moved away from it ([`SyncStore::identity_repin`]):
    /// key logs still name earlier identities.
    fn account_by_identity(
        &self,
        tenant: TenantId,
        identity: [u8; 32],
    ) -> impl Future<Output = Result<Option<AccountId>, StoreError>> + Send;

    /// Appends key events to a space's key log (design §7.3) and applies their membership changes, in one
    /// transaction that holds the space's lock, with the batch's outbox events (carrying the space's head). Events
    /// get the next key seqs in order. Fails with
    /// [`StoreError::SpaceNotFound`].
    fn key_append(
        &self,
        tenant: TenantId,
        space: SpaceId,
        batch: KeyBatch,
    ) -> impl Future<Output = Result<KeyAppend, StoreError>> + Send;

    /// The key events after `after` that `account` may see (those for every member and those addressed to it),
    /// at most `limit` and, past the first, [`PAGE_BYTES`](crate::PAGE_BYTES) of payloads.
    fn key_events_after(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
        after: Seq,
        limit: u32,
    ) -> impl Future<Output = Result<KeyPage, StoreError>> + Send;

    /// The space's membership log entries (payloads), by index.
    fn membership_log(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, StoreError>> + Send;

    /// The space's last key event of `kind`, or of `kind` and `epoch` when one is given (the rules policy that
    /// holds for an epoch, design §7.3). `None` when there is none.
    fn key_event_last(
        &self,
        tenant: TenantId,
        space: SpaceId,
        kind: KeyEventKind,
        epoch: Option<u32>,
    ) -> impl Future<Output = Result<Option<StoredKeyEvent>, StoreError>> + Send;

    /// How many key events of `kind` `sender` posted in the space at `since_ms` (Unix ms) or later (the server caps
    /// the MLS key packages an account posts in a window with it, #186).
    fn key_event_count(
        &self,
        tenant: TenantId,
        space: SpaceId,
        kind: KeyEventKind,
        sender: AccountId,
        since_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The last key seq of a space (0: none yet).
    fn key_head(&self, tenant: TenantId, space: SpaceId) -> impl Future<Output = Result<Seq, StoreError>> + Send;

    /// Stores the MLS ratchet tree of a space's `epoch` (#186), replacing one stored for that epoch, and deletes the
    /// space's trees of epochs [`MLS_TREES_KEPT`](crate::MLS_TREES_KEPT) or more before it: the newest are kept.
    /// Opaque to the store, up to `teisync_crypto::mls::MAX_MLS_TREE_BYTES` (the caller checks).
    fn put_mls_tree(
        &self,
        tenant: TenantId,
        space: SpaceId,
        epoch: u32,
        tree: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The MLS ratchet tree stored for a space's `epoch`, or `None`.
    fn mls_tree(
        &self,
        tenant: TenantId,
        space: SpaceId,
        epoch: u32,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;

    /// Stores a new device link for `account` unless it already has `max_open` that haven't lapsed (then `false`).
    /// Lapsed links of the account go first.
    fn link_create(
        &self,
        tenant: TenantId,
        account: AccountId,
        link: DeviceLink,
        max_open: u32,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// `account`'s device links that haven't lapsed, oldest first.
    fn links(
        &self,
        tenant: TenantId,
        account: AccountId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<DeviceLink>, StoreError>> + Send;

    /// One of `account`'s device links, if it hasn't lapsed.
    fn link(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<DeviceLink>, StoreError>> + Send;

    /// Writes one step of a link: only once, only after the step before it, and only while it hasn't lapsed.
    /// `false` when it couldn't.
    fn link_step(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes a link; `false` when there was none.
    fn link_delete(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Stores a recovery contact's ask unless `owner` already has `max_open` asks that haven't lapsed, or the id is
    /// taken (then `false`). Lapsed asks of the owner go first.
    fn ask_create(
        &self,
        tenant: TenantId,
        ask: ContactAsk,
        max_open: u32,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The asks that haven't lapsed where `account` is the owner or the contact, oldest first.
    fn asks(
        &self,
        tenant: TenantId,
        account: AccountId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<ContactAsk>, StoreError>> + Send;

    /// One ask, if it hasn't lapsed.
    fn ask(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ContactAsk>, StoreError>> + Send;

    /// Writes one step of an ask: only once, only after the step before it, and only while it hasn't lapsed.
    /// `false` when it couldn't.
    fn ask_step(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes an ask; `false` when there was none.
    fn ask_delete(&self, tenant: TenantId, id: [u8; 16]) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Stores a new invitation unless its space already has `max_open` that haven't lapsed, or the id is taken
    /// (then `false`). Lapsed invitations of the space go first.
    fn invite_create(
        &self,
        tenant: TenantId,
        invite: SpaceInvite,
        max_open: u32,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// An invitation by id, if it hasn't lapsed.
    fn invite(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SpaceInvite>, StoreError>> + Send;

    /// Claims an invitation for `account`: only one that hasn't lapsed and that nobody else claimed (the same
    /// account again is fine). `false` when it couldn't.
    fn invite_claim(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        account: AccountId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// A space's invitations that haven't lapsed, oldest first.
    fn invites(
        &self,
        tenant: TenantId,
        space: SpaceId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<SpaceInvite>, StoreError>> + Send;

    /// Deletes one of a space's invitations; `false` when there was none.
    fn invite_delete(
        &self,
        tenant: TenantId,
        space: SpaceId,
        id: [u8; 16],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Stores a new share link and its sealed body unless its space already has `max_live` that haven't lapsed, or
    /// the id is taken (then `false`). Lapsed links of the space go first.
    fn share_create(
        &self,
        tenant: TenantId,
        link: ShareLink,
        body: Vec<u8>,
        max_live: u32,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// A share link by id, if it hasn't lapsed (exhausted or locked ones too; the caller decides).
    fn share(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ShareLink>, StoreError>> + Send;

    /// A space's share links that haven't lapsed, oldest first.
    fn shares(
        &self,
        tenant: TenantId,
        space: SpaceId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<ShareLink>, StoreError>> + Send;

    /// Opens a share link with the reader's PIN check, in one transaction: decides with [`ShareLink::gate`] on the
    /// row as locked, then counts an open and returns the sealed body, or counts a wrong PIN. Concurrent opens
    /// can't overspend the opens or the PIN tries. The open that spends the last one also drops the body, which
    /// nothing can read any more.
    fn share_open(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        pin_check: Option<[u8; 32]>,
        max_pin_failures: u32,
        now_ms: i64,
    ) -> impl Future<Output = Result<ShareOpen, StoreError>> + Send;

    /// Deletes up to `limit` of a tenant's lapsed share links with their bodies; how many went.
    fn share_purge(
        &self,
        tenant: TenantId,
        now_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Deletes one of a space's share links and its body; `false` when there was none.
    fn share_delete(
        &self,
        tenant: TenantId,
        space: SpaceId,
        id: [u8; 16],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The bytes of files a space holds, released ones left out (for quotas).
    fn space_blob_bytes(
        &self,
        tenant: TenantId,
        space: SpaceId,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The bytes of files a tenant holds, each file counted once however many spaces hold it, released holds left
    /// out (for quotas).
    fn tenant_blob_bytes(&self, tenant: TenantId) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// A page of a tenant's spaces in id order, after `after` (`None`: from the start).
    fn spaces_page(
        &self,
        tenant: TenantId,
        after: Option<SpaceId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SpaceInfo>, StoreError>> + Send;

    /// A page of a space's own members (not the ones it inherits) in account id order, after `after` (`None`: from the
    /// start).
    fn members_page(
        &self,
        tenant: TenantId,
        space: SpaceId,
        after: Option<AccountId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Member>, StoreError>> + Send;

    /// Deletes a space and everything in it, in one transaction: its changes, dedupe and device rows, members,
    /// records, key log, windows, outbox events (pending or kept) and file references. Its children stay, without a
    /// parent. Then writes `events` to the
    /// outbox (with the space's last head). Returns the files no other space of the tenant holds, for the caller
    /// to delete from object storage. [`StoreError::SpaceNotFound`] when absent.
    fn space_delete(
        &self,
        tenant: TenantId,
        space: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> impl Future<Output = Result<Vec<[u8; 16]>, StoreError>> + Send;

    /// Empties Trash: deletes the tenant's tombstones (deleted records) whose deleting change is still in the log
    /// and is stamped before `before`. Returns how many went.
    fn purge_trash(&self, tenant: TenantId, before: Hlc) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Appends to the admin audit log; returns the entry's id (ids grow).
    fn audit_append(&self, entry: AuditEntry) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// A page of the audit log after id `after`, oldest first; one tenant's entries when `tenant` is given.
    fn audit_page(
        &self,
        tenant: Option<TenantId>,
        after: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<AuditRecord>, StoreError>> + Send;

    /// Every member of a space, by account id: its own rows, and its parent's active members (an account's own active
    /// row wins).
    fn members(&self, tenant: TenantId, space: SpaceId)
    -> impl Future<Output = Result<Vec<Member>, StoreError>> + Send;

    /// Registers a feed, or replaces its definition. Events are written only for registered feeds.
    fn feed_put(&self, feed: &FeedId, spec: &str, now_ms: i64) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes a feed and every event it holds. Returns whether it existed.
    fn feed_delete(&self, feed: &FeedId) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Every registered feed, by name.
    fn feeds(&self) -> impl Future<Output = Result<Vec<StoredFeed>, StoreError>> + Send;

    /// Events of `feed` in `state` after `after`, in position order, at most `limit` and, past the first,
    /// [`PAGE_BYTES`](crate::PAGE_BYTES) of payloads, so only an empty page is the end. Reading changes nothing:
    /// pending events stay pending until acknowledged. Positions can become visible out of order across spaces
    /// (see [`OutboxPos`]), so a consumer that reads this way starts again from [`OutboxPos::ZERO`] now and then.
    fn outbox_read(
        &self,
        feed: &FeedId,
        state: OutboxState,
        after: OutboxPos,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<OutboxEvent>, StoreError>> + Send;

    /// Leases up to `limit` due events of `feed` (and, past the first, [`PAGE_BYTES`](crate::PAGE_BYTES) of payloads)
    /// for delivery, in position order: pending events due at `now_ms`
    /// (see [`NewOutboxEvent::at_ms`] and [`SyncStore::outbox_fail`]) with no earlier pending event of the same
    /// space that is not due. Each leased event's attempts go up by one and it is not due again for `lease_ms`, so
    /// concurrent consumers (other nodes) never hold two events of one space at once and a space's events are
    /// delivered in order. Leases of one feed are serialised. An unregistered feed has nothing to lease.
    fn outbox_lease(
        &self,
        feed: &FeedId,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<OutboxEvent>, StoreError>> + Send;

    /// Marks pending events of `feed` delivered at `now_ms`; returns how many were pending.
    fn outbox_ack(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Records a failed delivery of pending events of `feed`: each is due again at `retry_at_ms`, or, with `None`,
    /// goes to the dead-letter state. `error` (cut to 1,000 bytes) is kept with them. Returns how many were pending.
    fn outbox_fail(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        retry_at_ms: Option<i64>,
        error: &str,
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Queues every dead event of `feed` again, due at `now_ms` with no attempts; returns how many.
    fn outbox_requeue(&self, feed: &FeedId, now_ms: i64) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Queues the finished events of `feed` that `pick` names again (dead letters, or a replay of delivered ones
    /// too), due at `now_ms` with no attempts; returns their positions, in order. Each space's events are still
    /// leased in position order, so a replayed event goes before the later pending ones of its space.
    fn outbox_redo(
        &self,
        feed: &FeedId,
        pick: &OutboxPick,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<OutboxPos>, StoreError>> + Send;

    /// Deletes dead events of `feed`: the listed ones, or with `None` every one; returns how many went.
    fn outbox_discard(
        &self,
        feed: &FeedId,
        events: Option<&[OutboxPos]>,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Deletes up to `limit` events of `feed` delivered before `delivered_before_ms` or given up on before
    /// `dead_before_ms`; returns how many went.
    fn outbox_purge(
        &self,
        feed: &FeedId,
        delivered_before_ms: i64,
        dead_before_ms: i64,
        limit: u32,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// How many events each feed holds, by state (feeds that hold none are left out).
    fn outbox_stats(&self) -> impl Future<Output = Result<Vec<FeedStats>, StoreError>> + Send;

    /// How big the database is: its bytes on disk and each of the [`SIZED_TABLES`](crate::SIZED_TABLES)' rows and
    /// bytes, for the storage-growth metrics. Cheap enough to ask for every few minutes: Postgres and MySQL answer
    /// from their catalogs and statistics (row counts are estimates there), SQLite counts.
    fn storage_size(&self) -> impl Future<Output = Result<StorageSize, StoreError>> + Send;

    /// One page of a sync rule's bucket (design §6.3): its rows after `read.after` in `(seq, coll, rec)` order, each
    /// with the record's state while it is in the bucket. The head and floor are read before the rows, in the
    /// same snapshot or an earlier one, so a page that ends the bucket is complete up to the head.
    fn bucket_page(
        &self,
        tenant: TenantId,
        space: SpaceId,
        bucket: BucketId,
        read: BucketRead,
    ) -> impl Future<Output = Result<BucketPage, StoreError>> + Send;

    /// Writes bucket rows outside a commit (building a new rule's buckets from existing records), each at its own
    /// seq unless the bucket already holds the record at a later one (a commit got there first).
    fn bucket_index(
        &self,
        tenant: TenantId,
        space: SpaceId,
        rows: &[(BucketUpsert, Seq)],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// A page of every tenant's materialised records of collection `coll`, in `(tenant, space, rec)` order after
    /// `after` (building a new rule's buckets): at most `limit` and, past the first, [`PAGE_BYTES`](crate::PAGE_BYTES)
    /// of bodies, so only an empty page is the end.
    fn records_scan(
        &self,
        coll: CollectionId,
        after: Option<(TenantId, SpaceId, RecordId)>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<ScannedRecord>, StoreError>> + Send;

    /// Writes search rows outside a commit (building a collection's search index from stored records, design §14.2
    /// B6), each with the seq of the record it was made from, unless the row holds a later one (a commit got there
    /// first). `terms: None` removes the row unless it is later. [`StoreError::SpaceNotFound`] when the space is gone.
    fn search_index(
        &self,
        tenant: TenantId,
        space: SpaceId,
        rows: &[(SearchUpsert, Seq)],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The records of collection `coll` in `space` whose search terms match every one of `terms`, in record id order,
    /// at most `limit` (1 to 1000). Unranked: a backend's ranking reads statistics of every tenant's rows, so the
    /// caller ranks from each record's own terms. Nothing when `terms` is empty or a term isn't
    /// [clean](SearchTerm::is_clean).
    fn search(
        &self,
        tenant: TenantId,
        space: SpaceId,
        coll: CollectionId,
        terms: &[SearchTerm],
        limit: u32,
    ) -> impl Future<Output = Result<Vec<RecordId>, StoreError>> + Send;

    /// The collections whose search index is built, with the spec it was built from
    /// (`teisync_schema::search::server_spec`).
    fn search_built(&self) -> impl Future<Output = Result<Vec<(CollectionId, [u8; 16])>, StoreError>> + Send;

    /// Marks collection `coll`'s search index as built from `spec`.
    fn search_mark(
        &self,
        coll: CollectionId,
        spec: [u8; 16],
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Forgets collection `coll`'s search index: its rows in every tenant and space, and its mark. Returns how many
    /// rows went.
    fn search_forget(&self, coll: CollectionId) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The rules (stream definitions) whose buckets are built.
    fn rules_built(&self) -> impl Future<Output = Result<Vec<[u8; 16]>, StoreError>> + Send;

    /// Marks a rule's buckets as built.
    fn rule_built(&self, rule: [u8; 16], now_ms: i64) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Drops the bucket rows and marks of every rule not in `keep` (changed or removed definitions). Returns how
    /// many rows went.
    fn rules_retire(&self, keep: &[[u8; 16]]) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// One page of a series' index (design §9b): the changes that hold its chunks, in `(chunk number, change seq)`
    /// order after `after`, at most `limit`.
    fn series_chunks(
        &self,
        tenant: TenantId,
        space: SpaceId,
        series: SeriesKey,
        after: Option<(u64, Seq)>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<SeriesChunkRow>, StoreError>> + Send;

    /// A page of the tenant's private spaces whose head is past their months mark, in id order after `after` (`None`:
    /// from the start): the ones whose log the months back-fill has still to read (design §6.3, §8.2).
    fn months_behind(
        &self,
        tenant: TenantId,
        after: Option<SpaceId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<MonthsBehind>, StoreError>> + Send;

    /// Indexes stored changes under blinded months (`(change seq, bucket)`), keeping rows already there, and moves the
    /// space's months mark from `behind.indexed` to `through`, in one transaction: the back-fill of changes a node
    /// accepted without indexing them (design §6.3, §8.2). `rows` are all the buckets of the changes after
    /// `behind.indexed` up to `through`. Seqs are given and committed under the space's lock, so nothing is stored at or
    /// below a head once read, and a mark that only passes changes read up to a head passes none unread. Returns how
    /// many rows were added, or `None`, writing nothing, when the mark isn't `behind.indexed` any more (another node
    /// moved it) or the space isn't the one read (deleted, made anew, or its head is below `through`).
    fn index_months(
        &self,
        tenant: TenantId,
        behind: &MonthsBehind,
        through: Seq,
        rows: &[(Seq, [u8; 16])],
    ) -> impl Future<Output = Result<Option<u64>, StoreError>> + Send;

    /// One page of the changes indexed under any of `months` (a sealed change's blinded months, design §6.3, §7.2), in
    /// seq order after `after`, within `limit`; a change under several of them comes once, and one that left the log
    /// is skipped. `head` is the space's head read first, so every indexed change up to it is in this page or a
    /// later one. [`StoreError::SpaceNotFound`] when absent.
    fn month_changes(
        &self,
        tenant: TenantId,
        space: SpaceId,
        months: &[[u8; 16]],
        after: Seq,
        limit: Limit,
    ) -> impl Future<Output = Result<ChangePage, StoreError>> + Send;

    /// The first kept seq whose change is stamped at or after `stamp`, or the head's next when there is none: every
    /// kept change below it is older than `stamp`. Reads from the floor up and stops at the first match, so it costs
    /// what a prune up to it would drop. [`StoreError::SpaceNotFound`] when absent.
    fn first_seq_since(
        &self,
        tenant: TenantId,
        space: SpaceId,
        stamp: Hlc,
    ) -> impl Future<Output = Result<Seq, StoreError>> + Send;

    /// Drops changes (and their dedupe rows) below `before`, once a snapshot covers them, and raises the floor.
    /// Bucket rows of records that left their bucket below it go too (a device behind the floor starts its
    /// buckets over). Device sequences stay, so an old retry is still refused. The change each key of a kv
    /// collection that keeps only its latest entries keeps (`kv_latest`) stays, below the floor too, with its index
    /// row and bytes: a snapshot sends it ([`SyncStore::kv_page`]), and a later write of the key or its lapse drops
    /// it as before. Returns how many changes were dropped.
    fn prune(
        &self,
        tenant: TenantId,
        space: SpaceId,
        before: Seq,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// One page of collection `coll`'s Trash in `space`: its tombstones (deleted records) in record id order after
    /// `after`, at most `limit` and, past the first, [`PAGE_BYTES`](crate::PAGE_BYTES) of bodies, so only an empty page
    /// is the end. Trash expiry (design §6.5) reads them to find the ones deleted long enough ago.
    /// [`StoreError::SpaceNotFound`] when absent.
    fn trash_page(
        &self,
        tenant: TenantId,
        space: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<RecordRow>, StoreError>> + Send;

    /// Expires records from Trash (design §6.5): under the space's lock, deletes each of `records` that is still a
    /// tombstone last written at the seq given with it, and remembers it as expired ([`SpaceWrite::expired`]), so
    /// later writes to it are refused. One written since (a restore, a late edit) stays. The log is left alone, so
    /// a device behind still gets the delete. Returns how many went. [`StoreError::SpaceNotFound`] when absent.
    fn trash_expire(
        &self,
        tenant: TenantId,
        space: SpaceId,
        records: &[(RecordKey, Seq)],
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Drops the entries of kv collections that keep only their latest entries (design §5) that lapsed at or before
    /// `now_ms`: under the space's lock, each one's change leaves the log and the space's byte count, at most `limit`
    /// in one call, the soonest lapsed first. The change at the head stays until another follows it, so a device
    /// behind always finds the head in the log; late writes a commit kept as its head (`kv_stale`) go once they
    /// aren't. Returns how many changes went. A device behind has nothing to miss: the older entry it may still
    /// hold for the key lapsed no later. [`StoreError::SpaceNotFound`] when absent.
    fn kv_expire(
        &self,
        tenant: TenantId,
        space: SpaceId,
        now_ms: u64,
        limit: u32,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// One page of the changes kv collection `coll` (one that keeps only its latest entries, design §5) keeps for
    /// its keys, in key digest order after `after`, at most `limit.rows` and, past the first change, `limit.bytes` of
    /// bodies: what a bootstrap snapshot sends for it (design §6.5). Below the floor too, since a prune leaves them.
    /// [`StoreError::SpaceNotFound`] when absent.
    fn kv_page(
        &self,
        tenant: TenantId,
        space: SpaceId,
        coll: CollectionId,
        after: Option<[u8; 16]>,
        limit: Limit,
    ) -> impl Future<Output = Result<KvPage, StoreError>> + Send;

    /// Indexes changes already in the log as the change their key keeps (design §6.5), for a kv collection that
    /// became `log = "latest"` after they were written: under the space's lock, each `(key, row)` whose change is
    /// still in the log becomes the key's kept change when its stamp beats the one indexed, or none is
    /// ([`crate::reindex_plan`]). A prune then keeps it below the floor. Nothing leaves the log. Returns how many keys
    /// it indexed. [`StoreError::SpaceNotFound`] when absent.
    fn kv_reindex(
        &self,
        tenant: TenantId,
        space: SpaceId,
        found: &[(KvKey, KvLatestRow)],
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Remembers a field key just made (design §5.1), unless its scope already has that generation (then `false`, and
    /// the one there stands: another server made it, or it was destroyed).
    fn field_key_put(
        &self,
        name: FieldKeyName,
        wrapped: Vec<u8>,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// A scope's field keys, destroyed ones too, by generation.
    fn field_keys(
        &self,
        tenant: TenantId,
        scope: FieldKeyScope,
    ) -> impl Future<Output = Result<Vec<StoredFieldKey>, StoreError>> + Send;

    /// Marks every field key of a scope destroyed and forgets what opened them, in one transaction. A scope with none
    /// gets a destroyed first generation, so a server about to make one loses to it. Returns every generation, for
    /// the caller to destroy at the key service. Doing it again is fine: the first time stands.
    fn field_keys_shred(
        &self,
        tenant: TenantId,
        scope: FieldKeyScope,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<u32>, StoreError>> + Send;

    /// A page of the field keys marked destroyed, every tenant's, in (tenant, scope code, scope id, generation) order
    /// after `after`: what to destroy again once the key service itself was restored from a copy.
    fn field_keys_shredded(
        &self,
        after: Option<FieldKeyName>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<FieldKeyName>, StoreError>> + Send;

    /// Turns a mutation off, or changes how (design §6.4): one switch per tenant (or none: every tenant), name and
    /// version (or none: every version); putting it again replaces it.
    fn switch_put(&self, switch: MutationSwitch) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Turns a mutation back on: removes the switch with exactly this tenant, name and version. Whether there was one.
    fn switch_delete(
        &self,
        tenant: Option<TenantId>,
        name: &str,
        version: Option<u32>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Every switch, of every tenant, ordered by tenant (every tenant's first), name and version (every version's
    /// first).
    fn switches(&self) -> impl Future<Output = Result<Vec<MutationSwitch>, StoreError>> + Send;
}

/// An open write to one space (design §4.5). Reads see the state under the lock. Dropping it without
/// [`SpaceWrite::commit`] rolls back.
pub trait SpaceWrite {
    /// The head read under the lock.
    fn head(&self) -> Seq;

    /// The space, read under the lock.
    fn space(&self) -> &SpaceInfo;

    /// Which of `ids` the space has already seen, accepted or refused (any order; unknown ids are left out).
    fn known_changes(&mut self, ids: &[ChangeId]) -> impl Future<Output = Result<Vec<KnownChange>, StoreError>> + Send;

    /// The last stored device seq of each of `devices` (any order; devices with none are left out).
    fn device_seqs(
        &mut self,
        devices: &[DeviceId],
    ) -> impl Future<Output = Result<Vec<(DeviceId, DeviceSeq)>, StoreError>> + Send;

    /// Whether `device`'s sequence in the space may go on past a gap ([`CommitBatch::restored`]): its last stored
    /// seq was marked by a restore ([`SyncStore::new_epoch`]) and nothing of it was committed since, or it has
    /// none in the space and the database was last restored at or after `since_ms`. Read only when a push leaves a
    /// gap.
    fn restored(&mut self, device: DeviceId, since_ms: i64) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The accounts `devices` write for in the space, read under the lock (any order; devices that never wrote
    /// there are left out). A device of an erased account names the nil account.
    fn authors(&mut self, devices: &[DeviceId]) -> impl Future<Output = Result<Vec<SpaceAuthor>, StoreError>> + Send;

    /// The account `device` writes for in any space of the tenant (the nil account once that account was erased),
    /// if it wrote in one since the server kept authors.
    fn device_account(
        &mut self,
        device: DeviceId,
    ) -> impl Future<Output = Result<Option<AccountId>, StoreError>> + Send;

    /// Which of `series` the space has deleted (any order; others are left out). Chunks of a deleted series are
    /// refused.
    fn series_deleted(
        &mut self,
        series: &[SeriesKey],
    ) -> impl Future<Output = Result<Vec<SeriesKey>, StoreError>> + Send;

    /// Which of `records` expired from Trash (any order; others are left out, design §6.5). Writes to them are
    /// refused.
    fn expired(&mut self, records: &[RecordKey]) -> impl Future<Output = Result<Vec<RecordKey>, StoreError>> + Send;

    /// The space's limits, read under the lock (empty when none are set).
    fn limits(&mut self) -> impl Future<Output = Result<SpaceLimits, StoreError>> + Send;

    /// The limits of the account the space counts toward and what that account's spaces hold, when it has limits
    /// (`None` otherwise). Takes the account's lock until the write ends, so a write into another of its spaces
    /// reads the totals after this one commits.
    fn account_limits(&mut self) -> impl Future<Output = Result<Option<AccountHold>, StoreError>> + Send;

    /// How many live (not deleted) materialised records collection `coll` holds in the space.
    fn live_records(&mut self, coll: CollectionId) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// The records under `keys` without their bodies, one slot per key in their order; `None` for one the space
    /// doesn't hold. The list may end after the record that takes the sizes past `most` bytes, where a database reads
    /// a whole row to find it (SQLite). `keys` names no record twice.
    fn record_heads(
        &mut self,
        keys: &[RecordKey],
        most: u64,
    ) -> impl Future<Output = Result<Vec<Option<RecordHead>>, StoreError>> + Send;

    /// Materialised records, one slot per key (readable and server spaces).
    fn read_records(
        &mut self,
        keys: &[RecordKey],
    ) -> impl Future<Output = Result<Vec<Option<RecordRow>>, StoreError>> + Send;

    /// Writes the batch in one transaction and assigns seqs `head+1..` to the accepted entries in order (see
    /// [`crate::plan_commit`]). The totals of the account the space counts toward follow its bytes and live records
    /// in the same transaction. On error nothing is written.
    fn commit(self, batch: CommitBatch) -> impl Future<Output = Result<CommitOutcome, StoreError>> + Send
    where
        Self: Sized;
}
