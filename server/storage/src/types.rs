//! Rows and batches that cross the storage trait.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, Hlc, RecordId, Seq, SpaceId, Stamp, TenantId,
};
pub use teisync_foundation::{BucketId, BucketPos, SeriesKey, SpaceMode, SpaceStatus};

/// What a backend can hold in one call. The engine splits batches to fit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreCaps {
    /// Most body bytes in one commit.
    pub max_batch_bytes: usize,
    /// Most entries (accepted plus rejected changes) in one commit.
    pub max_batch_changes: usize,
    /// Largest single change or record body; larger ones go to blob storage.
    pub max_value_bytes: usize,
    /// Longest a write transaction may stay open (5 s on FoundationDB).
    pub max_txn: Duration,
    /// Whether the database has a native notification channel a bus could use.
    pub native_notify: bool,
}

impl Default for StoreCaps {
    fn default() -> Self {
        Self {
            max_batch_bytes: 16 * 1024 * 1024,
            max_batch_changes: 1000,
            max_value_bytes: 4 * 1024 * 1024,
            max_txn: Duration::from_secs(30),
            native_notify: false,
        }
    }
}

/// A random id made when the server database is created. If it changes (a restore from backup), devices re-push
/// what the server lost (design §6.5).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BackendEpoch(pub [u8; 16]);

/// What the database knows of restores (design §6.5): when it was last given a new epoch after one, and the last
/// restore the deletion ledger was replayed for (both Unix milliseconds).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RestoreState {
    /// When [`SyncStore::new_epoch`](crate::SyncStore::new_epoch) (or `migrate` finding a deleted epoch row) last
    /// marked a restore; `None`: never restored.
    pub restored_ms: Option<i64>,
    /// The `restored_ms` the deletion ledger was last replayed for.
    pub replayed_ms: Option<i64>,
    /// The epoch the restored database had, when `new_epoch` found one (not after its row was deleted).
    pub restored_from: Option<[u8; 16]>,
}

impl fmt::Debug for BackendEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackendEpoch(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// A member's state in a space (design §14.1, G9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MemberState {
    /// Invited, not yet joined.
    Invited,
    /// A full member.
    Active,
    /// Left on their own.
    Left,
    /// Removed by an admin.
    Removed,
    /// Asked to join; an admin decides. Reads and writes nothing until then.
    Requested,
    /// Removed and kept out: it may not ask to join, and doesn't come in through the space's parent.
    Banned,
}

impl MemberState {
    /// The stored number.
    pub const fn code(self) -> i16 {
        match self {
            Self::Invited => 0,
            Self::Active => 1,
            Self::Left => 2,
            Self::Removed => 3,
            Self::Requested => 4,
            Self::Banned => 5,
        }
    }

    /// The state for a stored number.
    pub const fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Self::Invited),
            1 => Some(Self::Active),
            2 => Some(Self::Left),
            3 => Some(Self::Removed),
            4 => Some(Self::Requested),
            5 => Some(Self::Banned),
            _ => None,
        }
    }
}

/// What moved for an account since a time (the account feed, design §6.3).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AccountFeed {
    /// The spaces that moved, in id order: the account's own memberships (in any state) whose row or space changed,
    /// and the children of those memberships' spaces whose row changed or whose parent membership did. The server
    /// keeps those it still lists for the account and tells the device it left the rest.
    pub changed: Vec<SpaceId>,
    /// The database's clock now (Unix ms), read before the list: the next cursor. `None` from a backend without the
    /// feed, which lists nothing.
    pub now_ms: Option<i64>,
}

/// One account's membership of a space. Roles are numbered per space kind (design §14.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Member {
    /// The account.
    pub account: AccountId,
    /// Its role id, declared per space kind.
    pub role: u16,
    /// Its state.
    pub state: MemberState,
}

/// A space to create.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewSpace {
    /// Its id (UUIDv7, made on the device).
    pub id: SpaceId,
    /// The app-defined kind (`family`, `team`, `chat`…), which picks its roles and rules.
    pub kind: String,
    /// Its mode; fixed for the life of the space.
    pub mode: SpaceMode,
    /// The parent space, whose active members are members of it too. It must exist and have no parent itself.
    pub parent: Option<SpaceId>,
    /// Server time in Unix milliseconds (stores never read a database clock).
    pub created_ms: i64,
    /// Its first members.
    pub members: Vec<Member>,
    /// The account it counts toward (design §8.3, account limits). `None` takes the parent's, if it has one.
    pub account: Option<AccountId>,
    /// Whether the account's `spaces` limit holds this one back ([`StoreError::LimitReached`](crate::StoreError)):
    /// a device making a space. The app's backend and the personal space aren't held to it.
    pub capped: bool,
}

/// What happens to a space's parent (design §14.1, G9/G22).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ParentUpdate {
    /// Nothing.
    #[default]
    Keep,
    /// The space gets this parent (instead of the one it had): the parent's active members are members of it too.
    Attach(SpaceId),
    /// The space has no parent any more: only its own members are left.
    Detach,
}

/// What [`SyncStore::update_space`](crate::SyncStore::update_space) changes about a space, all in one transaction.
/// The default changes nothing.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SpaceUpdate {
    /// The new status.
    pub status: Option<SpaceStatus>,
    /// What happens to its parent. Parents are one level deep: a space with a parent can't be one.
    pub parent: ParentUpdate,
    /// Members to add or change. A member whose state changes loses the expiry it had.
    pub members: Vec<Member>,
    /// When memberships end, applied after `members`: an active member is removed then ([`SyncStore::expired_members`](crate::SyncStore::expired_members)). `None` takes an expiry off.
    pub expiries: Vec<(AccountId, Option<i64>)>,
    /// Outbox events to write with it (each carries the space's head).
    pub events: Vec<NewOutboxEvent>,
    /// A step of an ordered membership feed: applied only when it is the next of its stream, which it then becomes
    /// ([`StoreError::FeedOrder`](crate::StoreError::FeedOrder) otherwise, and nothing is written).
    pub feed: Option<FeedStep>,
    /// What the update expects of memberships first; when one isn't so, it fails with
    /// [`StoreError::MemberChanged`](crate::StoreError::MemberChanged) and writes nothing.
    pub expect: Vec<Expect>,
}

/// One event of an external membership feed (design §14.1 G9): its stream is the source and the space, and its
/// sequence numbers go 1, 2, 3…
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeedStep {
    /// The feed's source (CloudEvents `source`).
    pub source: String,
    /// The event's number in the stream.
    pub seq: u64,
}

/// An account's own membership as an update expects it ([`SpaceUpdate::expect`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Expect {
    /// The account.
    pub account: AccountId,
    /// Its row: `None` for none.
    pub member: Option<Member>,
    /// When set, its expiry is at or before this (Unix milliseconds).
    pub expired_by: Option<i64>,
}

impl Expect {
    /// Whether the stored row (`member`, `expires_ms`) is what this expects.
    pub fn holds(&self, member: Option<Member>, expires_ms: Option<i64>) -> bool {
        member == self.member && self.expired_by.is_none_or(|by| expires_ms.is_some_and(|at| at <= by))
    }
}

/// A stored space.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpaceInfo {
    /// Its id.
    pub id: SpaceId,
    /// The app-defined kind.
    pub kind: String,
    /// Its mode.
    pub mode: SpaceMode,
    /// Its status.
    pub status: SpaceStatus,
    /// The parent space.
    pub parent: Option<SpaceId>,
    /// The head: the last assigned seq (0 = nothing yet).
    pub seq: Seq,
    /// The lowest seq still kept; changes below it were pruned.
    pub floor: Seq,
    /// When it was created (Unix milliseconds).
    pub created_ms: i64,
    /// The bytes of the changes it stores (bodies, below the head and from the floor; files count apart).
    pub bytes: u64,
    /// The account it counts toward, if any (design §8.3, account limits).
    pub account: Option<AccountId>,
}

/// A private space whose log holds changes the months back-fill hasn't read yet (design §6.3, load by recency).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MonthsBehind {
    /// The space.
    pub space: SpaceInfo,
    /// The back-fill's mark: every change up to it is indexed by month, or carries no months index.
    pub indexed: Seq,
}

/// The limits the app's backend set on one space (design §8.3): what its plan allows. An empty value means none
/// are set and only the server's own `[limits]` apply.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SpaceLimits {
    /// The most bytes of changes the space may store (`None`: no limit of its own).
    pub bytes: Option<u64>,
    /// The most live (not deleted) records each collection may hold; collections left out have no limit. Only
    /// readable and server spaces can be held to it: the server can't count a private space's records.
    pub records: BTreeMap<CollectionId, u64>,
}

impl SpaceLimits {
    /// The row item that stands for [`SpaceLimits::bytes`]; any other item is a collection id.
    pub const BYTES_ITEM: i64 = -1;

    /// Whether no limit is set.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_none() && self.records.is_empty()
    }

    /// The limits as `(item, max)` rows, the way every backend stores them: [`SpaceLimits::BYTES_ITEM`] for the
    /// bytes, a collection id for its records. Maxima past `i64::MAX` are stored as `i64::MAX`.
    pub fn to_rows(&self) -> Vec<(i64, i64)> {
        let max = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        self.bytes
            .map(|n| (Self::BYTES_ITEM, max(n)))
            .into_iter()
            .chain(self.records.iter().map(|(c, n)| (i64::from(c.0), max(*n))))
            .collect()
    }

    /// The limits from stored `(item, max)` rows; [`StoreError::Corrupt`](crate::StoreError::Corrupt) on an item
    /// or maximum out of range.
    pub fn from_rows(rows: impl IntoIterator<Item = (i64, i64)>) -> Result<Self, crate::StoreError> {
        let corrupt = || crate::StoreError::Corrupt("space limit".into());
        let mut out = Self::default();
        for (item, max) in rows {
            let max = u64::try_from(max).map_err(|_| corrupt())?;
            if item == Self::BYTES_ITEM {
                out.bytes = Some(max);
            } else {
                out.records.insert(CollectionId(u32::try_from(item).map_err(|_| corrupt())?), max);
            }
        }
        Ok(out)
    }
}

/// The limits the app's backend set on an account (design §8.3): caps summed across the spaces that count toward it
/// ([`SpaceInfo::account`]). An empty value means none are set.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct AccountLimits {
    /// The most bytes of changes its spaces may store together.
    pub bytes: Option<u64>,
    /// The most spaces that may count toward it, checked when a device makes one.
    pub spaces: Option<u64>,
    /// The most live records each collection may hold across its readable and server spaces.
    pub records: BTreeMap<CollectionId, u64>,
}

impl AccountLimits {
    /// The row item that stands for [`AccountLimits::bytes`] (and [`AccountUsage::bytes`]); any item from 0 up is a
    /// collection id.
    pub const BYTES_ITEM: i64 = -1;
    /// The row item that stands for [`AccountLimits::spaces`] (and [`AccountUsage::spaces`]).
    pub const SPACES_ITEM: i64 = -2;

    /// Whether no limit is set.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_none() && self.spaces.is_none() && self.records.is_empty()
    }

    /// The limits as `(item, max)` rows, the way every backend stores them. Maxima past `i64::MAX` are stored as
    /// `i64::MAX`.
    pub fn to_rows(&self) -> Vec<(i64, i64)> {
        let max = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        let bytes = self.bytes.map(|n| (Self::BYTES_ITEM, max(n)));
        let spaces = self.spaces.map(|n| (Self::SPACES_ITEM, max(n)));
        spaces.into_iter().chain(bytes).chain(self.records.iter().map(|(c, n)| (i64::from(c.0), max(*n)))).collect()
    }

    /// The limits from stored `(item, max)` rows; [`StoreError::Corrupt`](crate::StoreError::Corrupt) on an item or
    /// maximum out of range.
    pub fn from_rows(rows: impl IntoIterator<Item = (i64, i64)>) -> Result<Self, crate::StoreError> {
        let mut out = Self::default();
        for (item, n) in usage_rows(rows, "account limit")? {
            match item {
                UsageItem::Bytes => out.bytes = Some(n),
                UsageItem::Spaces => out.spaces = Some(n),
                UsageItem::Records(c) => {
                    out.records.insert(c, n);
                }
            }
        }
        Ok(out)
    }
}

/// What the spaces that count toward an account hold together (design §8.3): running totals kept with each space's
/// own counters.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct AccountUsage {
    /// The bytes of changes they store.
    pub bytes: u64,
    /// How many spaces count toward it.
    pub spaces: u64,
    /// The live records of each collection, in readable and server spaces; collections with none are left out.
    pub records: BTreeMap<CollectionId, u64>,
}

impl AccountUsage {
    /// The usage from stored `(item, used)` rows (items as in [`AccountLimits`]); rows of 0 records are left out.
    pub fn from_rows(rows: impl IntoIterator<Item = (i64, i64)>) -> Result<Self, crate::StoreError> {
        let mut out = Self::default();
        for (item, n) in usage_rows(rows, "account usage")? {
            match item {
                UsageItem::Bytes => out.bytes = n,
                UsageItem::Spaces => out.spaces = n,
                UsageItem::Records(_) if n == 0 => {}
                UsageItem::Records(c) => {
                    out.records.insert(c, n);
                }
            }
        }
        Ok(out)
    }
}

/// An account's limits and what its spaces hold, read under the account's lock by a write that is held to them
/// ([`SpaceWrite::account_limits`](crate::SpaceWrite::account_limits)).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct AccountHold {
    /// The account.
    pub account: AccountId,
    /// Its limits (never empty).
    pub limits: AccountLimits,
    /// What its spaces hold, the space being written included.
    pub usage: AccountUsage,
}

enum UsageItem {
    Bytes,
    Spaces,
    Records(CollectionId),
}

fn usage_rows(
    rows: impl IntoIterator<Item = (i64, i64)>,
    what: &str,
) -> Result<Vec<(UsageItem, u64)>, crate::StoreError> {
    let corrupt = || crate::StoreError::Corrupt(what.into());
    rows.into_iter()
        .map(|(item, n)| {
            let n = u64::try_from(n).map_err(|_| corrupt())?;
            let item = match item {
                AccountLimits::BYTES_ITEM => UsageItem::Bytes,
                AccountLimits::SPACES_ITEM => UsageItem::Spaces,
                c => UsageItem::Records(CollectionId(u32::try_from(c).map_err(|_| corrupt())?)),
            };
            Ok((item, n))
        })
        .collect()
}

/// A space's head, for cursors and "cursor too old" checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpaceHead {
    /// The last assigned seq (0 = nothing yet).
    pub seq: Seq,
    /// The lowest seq still kept.
    pub floor: Seq,
    /// The server database's epoch.
    pub backend_epoch: BackendEpoch,
}

/// A change to append: the engine has accepted it, and the store assigns its seq.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewChange {
    /// Its id, the idempotency key.
    pub change_id: ChangeId,
    /// The writing device.
    pub device_id: DeviceId,
    /// The device's own count in this space; must be exactly one past the last one stored.
    pub device_seq: DeviceSeq,
    /// The change's stamp.
    pub hlc: Hlc,
    /// The opaque body: an encoded change set, or a sealed change in private spaces.
    pub body: Vec<u8>,
    /// When the change holds only chunks of one series: the series and its first chunk number. The store indexes
    /// it, so deleting the series drops the change (design §9b).
    pub series: Option<(SeriesKey, u64)>,
    /// When the change writes one key of a kv collection that keeps only its latest entries (design §5): the key and
    /// when its entry lapses. The store keeps the change with the highest stamp per key and drops the others.
    pub kv: Option<KvLatest>,
    /// The blinded months its records were made in, from a sealed change's months index (design §6.3, §7.2), 16
    /// bytes each: the store indexes the change under each, so a member's device can take back an old record's
    /// changes ([`SyncStore::month_changes`](crate::SyncStore::month_changes)). Empty for any other change.
    pub months: Vec<[u8; 16]>,
}

/// A key of a kv collection that keeps only its latest entries, as stores index it (design §5): the collection and a
/// 16-byte digest of the key, blinded in private spaces (§7.2), so the server matches keys without holding them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct KvKey {
    /// The kv collection.
    pub coll: CollectionId,
    /// The key's digest.
    pub key: [u8; 16],
}

/// What a change that writes one key of a kv collection keeping only its latest entries tells the store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KvLatest {
    /// The key.
    pub key: KvKey,
    /// When the entry lapses on the server, in Unix milliseconds (its stamp's time plus the collection's `ttl_ms`):
    /// [`SyncStore::kv_expire`](crate::SyncStore::kv_expire) drops the change then. `None` keeps it until replaced.
    pub lapses_ms: Option<u64>,
}

/// The change a store keeps for a key of a kv collection that keeps only its latest entries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KvLatestRow {
    /// The change's seq.
    pub change: Seq,
    /// The change's stamp: its stamp's time and writing device, the order devices merge entries in.
    pub stamp: Stamp,
    /// The change's stored bytes.
    pub bytes: u64,
    /// When the entry lapses, in Unix milliseconds.
    pub lapses_ms: Option<u64>,
}

/// A series chunk change in a store's index (design §9b).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SeriesChunkRow {
    /// The first chunk number the change holds.
    pub seq: u64,
    /// The change's seq in the space's log.
    pub change: Seq,
    /// The change's stored bytes.
    pub bytes: u64,
}

/// Most bytes of a refusal's message a store keeps ([`Rejection::message`]).
pub const MAX_REFUSAL_MESSAGE: usize = 1024;

/// A change the engine refused for good. It takes no seq, but uses up its device seq and is remembered, so a retry
/// gets the same answer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rejection {
    /// Its id.
    pub change_id: ChangeId,
    /// The writing device.
    pub device_id: DeviceId,
    /// The device's own count; must be exactly one past the last one stored.
    pub device_seq: DeviceSeq,
    /// The stable error code (`forbidden`, `invalid`…).
    pub code: String,
    /// The message the device is told, at most [`MAX_REFUSAL_MESSAGE`] bytes and without NULs (Postgres can't store
    /// them). `None` keeps the code alone.
    pub message: Option<String>,
}

/// One change set's result in a commit, in push order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BatchEntry {
    /// Append it and assign the next seq.
    Accept(NewChange),
    /// Remember the refusal.
    Reject(Rejection),
}

impl BatchEntry {
    /// The change's id.
    pub fn change_id(&self) -> ChangeId {
        match self {
            Self::Accept(c) => c.change_id,
            Self::Reject(r) => r.change_id,
        }
    }

    /// The writing device.
    pub fn device_id(&self) -> DeviceId {
        match self {
            Self::Accept(c) => c.device_id,
            Self::Reject(r) => r.device_id,
        }
    }

    /// The device's own count.
    pub fn device_seq(&self) -> DeviceSeq {
        match self {
            Self::Accept(c) => c.device_seq,
            Self::Reject(r) => r.device_seq,
        }
    }
}

/// A materialised record's key (readable and server spaces).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RecordKey {
    /// The collection.
    pub coll: CollectionId,
    /// The record.
    pub rec: RecordId,
}

/// A materialised record to write.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecordUpsert {
    /// Its key.
    pub key: RecordKey,
    /// Whether it is a tombstone.
    pub deleted: bool,
    /// The opaque encoded record.
    pub body: Vec<u8>,
    /// The record that stands for this one, when a redirect made it a duplicate (design §4.3).
    pub redirect_to: Option<RecordId>,
}

/// A stored materialised record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecordRow {
    /// Its key.
    pub key: RecordKey,
    /// The seq of the commit that last wrote it.
    pub seq: Seq,
    /// Whether it is a tombstone.
    pub deleted: bool,
    /// The opaque encoded record.
    pub body: Vec<u8>,
    /// The record that stands for this one, when a redirect made it a duplicate (design §4.3).
    pub redirect_to: Option<RecordId>,
}

/// What a stored materialised record is without its body ([`SpaceWrite::record_heads`](crate::SpaceWrite::record_heads)).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordHead {
    /// The size of its body in bytes.
    pub bytes: u64,
    /// Whether it is a tombstone.
    pub deleted: bool,
    /// The record that stands for this one, when a redirect made it a duplicate (design §4.3).
    pub redirect_to: Option<RecordId>,
}

/// A record's search terms in a readable or server space (design §14.2 B6), written with a commit
/// ([`CommitBatch::search`]) or by a build ([`SyncStore::search_index`](crate::SyncStore::search_index)): the ASCII
/// words `teisync_schema::search::server_terms` makes of its searchable fields. `None` takes the record out of the
/// index (it was deleted, or holds nothing to search).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SearchUpsert {
    /// The record.
    pub key: RecordKey,
    /// Its terms, separated by spaces.
    pub terms: Option<String>,
}

/// One word of a search ([`SyncStore::search`](crate::SyncStore::search)): a record matches it when its terms hold
/// any of `any`, each as a prefix when `prefix`. Terms are ASCII letters and digits; a search with any other
/// character in a term finds nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SearchTerm {
    /// The terms that match the word.
    pub any: Vec<String>,
    /// Whether each is a prefix.
    pub prefix: bool,
}

impl SearchTerm {
    /// Whether every term is non-empty ASCII letters and digits, so a backend may put it in its query syntax.
    pub fn is_clean(&self) -> bool {
        !self.any.is_empty() && self.any.iter().all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric()))
    }
}

/// A record's membership of one bucket of a sync rule (design §6.3), written with a commit. The store stamps it
/// with the commit's head, so a device reading the bucket from an older position gets it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BucketUpsert {
    /// The bucket.
    pub bucket: BucketId,
    /// The rule (stream definition) the bucket belongs to.
    pub rule: [u8; 16],
    /// The record.
    pub key: RecordKey,
    /// Whether the record is in the bucket now (`false`: it left, and devices holding it drop it).
    pub present: bool,
    /// The value of the rule's `since` field, for time windows.
    pub sort: Option<i64>,
}

/// One row of a bucket, as read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BucketRow {
    /// The record.
    pub key: RecordKey,
    /// The commit that last put it in or took it out.
    pub seq: Seq,
    /// Whether it is in the bucket.
    pub present: bool,
    /// The rule's `since` field value.
    pub sort: Option<i64>,
    /// The record's materialised state, when it is in the bucket.
    pub body: Option<Vec<u8>>,
}

/// What to read of a bucket.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BucketRead {
    /// Rows after this position.
    pub after: BucketPos,
    /// Only rows in the bucket (a device starting from nothing has nothing to drop).
    pub present_only: bool,
    /// Only rows whose `since` value is at least this (with `present_only`).
    pub min_sort: Option<i64>,
    /// Page size.
    pub limit: Limit,
}

/// A page of a bucket.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BucketPage {
    /// Rows in `(seq, coll, rec)` order.
    pub rows: Vec<BucketRow>,
    /// The space's head, read before the rows: once nothing more follows, the device is complete up to here.
    pub head: Seq,
    /// The space's floor: removals below it were pruned, so a device positioned below it starts over.
    pub floor: Seq,
    /// Whether more rows follow the last one.
    pub more: bool,
}

/// What [`SyncStore::records_within`](crate::SyncStore::records_within) says of one record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RecordSlot {
    /// There is no such record.
    Missing,
    /// The record.
    Read(RecordRow),
    /// Not read: the others fill the read. Ask for it again.
    Left,
}

/// A materialised record found by a scan across tenants (rebuilding a new rule's buckets).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScannedRecord {
    /// Its tenant.
    pub tenant: TenantId,
    /// Its space.
    pub space: SpaceId,
    /// The record.
    pub row: RecordRow,
}

/// A named outbox feed: one consumer of events (a webhook endpoint, or a backend that pulls). Each feed has its own
/// copy of every event it takes, with its own delivery state.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct FeedId(pub String);

/// A position in the outbox: grows with every event written. Positions are allocated before commit, so across
/// spaces a lower one can become visible after a higher one; within one space they follow the commit order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct OutboxPos(pub u64);

impl OutboxPos {
    /// Before every event.
    pub const ZERO: Self = Self(0);
}

/// An event to write to the outbox in the same transaction as the change it reports, so it is never lost and never
/// written for a change that rolled back.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewOutboxEvent {
    /// The feed it goes to.
    pub feed: FeedId,
    /// In a commit: the batch entry (an index into [`CommitBatch::entries`]) whose seq the event carries. Otherwise,
    /// or `None`, the event carries the space's head after the write (0 for events about no space).
    pub entry: Option<u32>,
    /// Server time in Unix milliseconds; the event is due for delivery from then on.
    pub at_ms: i64,
    /// Opaque payload.
    pub payload: Vec<u8>,
}

/// Where an outbox event is in its delivery.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum OutboxState {
    /// Waiting to be delivered (or leased to a consumer that hasn't answered yet).
    Pending,
    /// Delivered (or acknowledged); kept until the feed's retention ends.
    Delivered,
    /// Given up on after too many failed attempts (the dead-letter state); can be queued again.
    Dead,
}

impl OutboxState {
    /// The stored number.
    pub const fn code(self) -> i16 {
        match self {
            Self::Pending => 0,
            Self::Delivered => 1,
            Self::Dead => 2,
        }
    }

    /// The state for a stored number.
    pub const fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Self::Pending),
            1 => Some(Self::Delivered),
            2 => Some(Self::Dead),
            _ => None,
        }
    }
}

/// A stored outbox event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OutboxEvent {
    /// Its position.
    pub pos: OutboxPos,
    /// The feed.
    pub feed: FeedId,
    /// The tenant of the write that made it.
    pub tenant: TenantId,
    /// The space it is about; all zero for events about no space (devices).
    pub space: SpaceId,
    /// The seq it carries (see [`NewOutboxEvent::entry`]).
    pub seq: Seq,
    /// When it was written (Unix milliseconds).
    pub created_ms: i64,
    /// Its delivery state.
    pub state: OutboxState,
    /// How many times it was leased for delivery.
    pub attempts: u32,
    /// Why the last attempt failed.
    pub last_error: Option<String>,
    /// Opaque payload.
    pub payload: Vec<u8>,
}

/// Folds `(feed, state code, count, oldest created_ms)` rows (a `GROUP BY feed, state`) into stats per feed, by
/// name. Unknown states are ignored.
pub fn feed_stats(rows: impl IntoIterator<Item = (String, i16, u64, Option<i64>)>) -> Vec<FeedStats> {
    let mut by_feed: std::collections::BTreeMap<String, FeedStats> = std::collections::BTreeMap::new();
    for (feed, state, n, oldest) in rows {
        let st =
            by_feed.entry(feed.clone()).or_insert_with(|| FeedStats { feed: FeedId(feed), ..FeedStats::default() });
        match OutboxState::from_code(state) {
            Some(OutboxState::Pending) => {
                st.pending += n;
                st.oldest_pending_ms = oldest;
            }
            Some(OutboxState::Delivered) => st.delivered += n,
            Some(OutboxState::Dead) => st.dead += n,
            _ => {}
        }
    }
    by_feed.into_values().collect()
}

/// The most bytes of an error an outbox event keeps.
pub const MAX_OUTBOX_ERROR: usize = 1000;

/// `error` cut to [`MAX_OUTBOX_ERROR`] bytes on a character boundary.
pub fn outbox_error(error: &str) -> &str {
    let mut end = error.len().min(MAX_OUTBOX_ERROR);
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    &error[..end]
}

/// A registered feed: its name and its definition, which the store keeps as opaque text (the server's JSON).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredFeed {
    /// Its name.
    pub feed: FeedId,
    /// Its definition.
    pub spec: String,
    /// When it was last written (Unix milliseconds).
    pub updated_ms: i64,
}

/// Which finished events of a feed to queue again ([`SyncStore::outbox_redo`](crate::SyncStore::outbox_redo)):
/// its dead letters, and with `delivered` its delivered events too (a replay), positioned after `after` and up to
/// `until`, created at or after `since_ms`, and, when `events` is given, only those; at most `limit`, in position
/// order.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct OutboxPick {
    /// Delivered events as well as dead ones.
    pub delivered: bool,
    /// Only these positions.
    pub events: Option<Vec<OutboxPos>>,
    /// Positions after this one.
    pub after: OutboxPos,
    /// Positions up to this one, inclusive.
    pub until: Option<OutboxPos>,
    /// Events created at or after this time, in Unix milliseconds.
    pub since_ms: Option<i64>,
    /// The most events queued.
    pub limit: u32,
}

/// Positions as SQL integer literals, comma-separated, for an `IN (…)` list (backends build their own SQL from it;
/// numbers can't inject anything).
pub fn outbox_ids(events: &[OutboxPos]) -> String {
    events.iter().map(|p| p.0.to_string()).collect::<Vec<_>>().join(",")
}

/// How many events a feed holds in each state.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct FeedStats {
    /// The feed.
    pub feed: FeedId,
    /// Events waiting for delivery.
    pub pending: u64,
    /// Delivered events still kept.
    pub delivered: u64,
    /// Events given up on.
    pub dead: u64,
    /// When the oldest pending event was written (Unix milliseconds).
    pub oldest_pending_ms: Option<i64>,
}

/// How big one of the [`SIZED_TABLES`](crate::SIZED_TABLES) is.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct TableSize {
    /// The table.
    pub table: &'static str,
    /// Its rows: counted on SQLite, the statistics' estimate on Postgres and MySQL.
    pub rows: u64,
    /// Its bytes on disk, indexes included.
    pub bytes: u64,
}

/// How big the database is, for the storage-growth metrics: what the backend can tell cheaply, from its catalog
/// and statistics rather than by reading the tables.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct StorageSize {
    /// The whole database on disk: every table and index (on SQLite, the main file).
    pub database_bytes: u64,
    /// Each of the [`SIZED_TABLES`](crate::SIZED_TABLES), in that order.
    pub tables: Vec<TableSize>,
}

/// The notify worker's backlog, for the notify metrics: queued notifications and armed scheduled ones.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NotifyStats {
    /// Notifications waiting for the notify worker: queued, leased or waiting for a retry.
    pub jobs: u64,
    /// When the oldest of them was queued (Unix milliseconds).
    pub oldest_job_ms: Option<i64>,
    /// When the earliest of them is due (Unix milliseconds; while one is leased, when its lease ends; a retry is
    /// due after its backoff).
    pub next_job_ms: Option<i64>,
    /// Scheduled notifications armed, across tenants.
    pub timers: u64,
    /// When the earliest of them is due (Unix milliseconds; while one is leased, when its lease ends).
    pub next_timer_ms: Option<i64>,
}

/// Builds a [`StorageSize`] from `(table, rows, bytes)` rows in any order: every one of the
/// [`SIZED_TABLES`](crate::SIZED_TABLES) once, in order, zero when no row names it; other tables are ignored.
pub fn storage_size(database_bytes: u64, rows: impl IntoIterator<Item = (String, u64, u64)>) -> StorageSize {
    let mut tables: Vec<TableSize> =
        crate::SIZED_TABLES.iter().map(|&table| TableSize { table, ..TableSize::default() }).collect();
    for (name, n, bytes) in rows {
        if let Some(t) = tables.iter_mut().find(|t| t.table == name) {
            t.rows = n;
            t.bytes = bytes;
        }
    }
    StorageSize { database_bytes, tables }
}

/// Everything one space write commits, in one transaction.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CommitBatch {
    /// Change results in push order; accepted ones get `head+1..` in this order.
    pub entries: Vec<BatchEntry>,
    /// Materialised records (readable and server spaces).
    pub records: Vec<RecordUpsert>,
    /// Membership changes, applied after the entries.
    pub members: Vec<Member>,
    /// Outbox events, written in the same transaction.
    pub outbox: Vec<NewOutboxEvent>,
    /// Sync rule bucket rows (design §6.3), stamped with the commit's head.
    pub buckets: Vec<BucketUpsert>,
    /// Series deleted by the accepted changes, applied after the entries: each series' indexed changes leave the
    /// log (and the space's byte count), and the series is remembered as deleted (design §9b).
    pub series_deleted: Vec<SeriesKey>,
    /// Devices that wrote in the space for the first time, bound to the account they wrote for (design §14.1, G1).
    /// A device already bound keeps its account.
    pub authors: Vec<SpaceAuthor>,
    /// Search terms of the records the commit wrote, in collections the server indexes (design §14.2 B6), stamped
    /// with the commit's head.
    pub search: Vec<SearchUpsert>,
    /// Devices whose sequence goes on past a gap after a restore (design §6.5): the database lost changes they
    /// had pushed and they no longer hold them, so each one's first entry here may skip ahead of its stored last
    /// seq ([`SpaceWrite::restored`](crate::SpaceWrite::restored) says which devices may). Never one at or below it.
    pub restored: Vec<DeviceId>,
}

impl CommitBatch {
    /// Body bytes of the accepted changes: what the commit adds to [`SpaceInfo::bytes`].
    pub fn change_bytes(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| match e {
                BatchEntry::Accept(c) => c.body.len() as u64,
                BatchEntry::Reject(_) => 0,
            })
            .sum()
    }

    /// Total body bytes of the changes and records.
    pub fn body_bytes(&self) -> usize {
        let changes: usize = self
            .entries
            .iter()
            .map(|e| match e {
                BatchEntry::Accept(c) => c.body.len(),
                BatchEntry::Reject(_) => 0,
            })
            .sum();
        changes + self.records.iter().map(|r| r.body.len()).sum::<usize>()
    }
}

/// What a commit assigned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommitOutcome {
    /// The space's head after the commit.
    pub head: Seq,
    /// Per entry, in order: its seq, or `None` for a rejection.
    pub seqs: Vec<Option<Seq>>,
}

/// What the store remembers about a change it has seen.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KnownOutcome {
    /// Accepted at this seq.
    Accepted(Seq),
    /// Refused.
    Rejected {
        /// The error code.
        code: String,
        /// The message the device was told; `None` when it wasn't kept, as in rows from before stores kept it.
        message: Option<String>,
    },
}

/// A change the store has seen, for dedupe.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KnownChange {
    /// Its id.
    pub change_id: ChangeId,
    /// The writing device.
    pub device_id: DeviceId,
    /// The device's own count.
    pub device_seq: DeviceSeq,
    /// What happened to it.
    pub outcome: KnownOutcome,
}

/// A stored change, as delivered.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredChange {
    /// Its seq.
    pub seq: Seq,
    /// Its id.
    pub change_id: ChangeId,
    /// The writing device.
    pub device_id: DeviceId,
    /// The device's own count.
    pub device_seq: DeviceSeq,
    /// The change's stamp.
    pub hlc: Hlc,
    /// The opaque body.
    pub body: Vec<u8>,
}

impl StoredChange {
    /// The body's size in bytes.
    pub fn size(&self) -> usize {
        self.body.len()
    }
}

/// The most body bytes a page holds where its read takes no byte limit (records, key events, outbox events); its first
/// row comes back whatever its size. No smaller than any page a node may be set to send.
pub const PAGE_BYTES: u32 = 8 << 20;

/// How much one read may return. At least one row comes back whatever `bytes` says, so a large change never
/// blocks delivery.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limit {
    /// Most rows.
    pub rows: u32,
    /// Most body bytes.
    pub bytes: u32,
}

impl Limit {
    /// A row limit with no byte limit.
    pub const fn rows(rows: u32) -> Self {
        Self { rows, bytes: u32::MAX }
    }
}

/// A page of a space's log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChangePage {
    /// Changes in seq order, gap-free from the requested position.
    pub changes: Vec<StoredChange>,
    /// The head when read.
    pub head: Seq,
    /// Whether more changes follow the last one returned.
    pub has_more: bool,
}

/// A page of a space's materialised records, for bootstrap.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SnapshotPage {
    /// The head when this page was read. A device pulls the log after the first page's `as_of`.
    pub as_of: Seq,
    /// Records in id order (tombstones included).
    pub records: Vec<RecordRow>,
    /// Where the next page starts, if any.
    pub next: Option<RecordId>,
}

/// A page of the changes a kv collection that keeps only its latest entries keeps for its keys (design §6.5), for
/// bootstrap.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KvPage {
    /// The head when this page was read.
    pub as_of: Seq,
    /// Each key's kept change, in key digest order. Below the floor too: a prune leaves them.
    pub changes: Vec<StoredChange>,
    /// The key digest the next page starts after, if any.
    pub next: Option<[u8; 16]>,
}

/// What registering a device's key did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRegistration {
    /// The key is registered (or already was).
    Registered,
    /// The account's devices are certified by another identity key (pinned at its first device).
    OtherIdentity,
    /// The device is registered with another signing key.
    KeyChanged,
    /// The device was removed or locked; it can't come back.
    Revoked,
}

/// A registered device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredDevice {
    /// Its signing key.
    pub sign_key: [u8; 32],
    /// When it was revoked (Unix milliseconds); `None` while active.
    pub revoked_ms: Option<i64>,
}

/// Where push notifications reach a device (design §14.2 B6): a token of one platform, registered by the device. A
/// device has a few (its app, a Live Activity). The token is a credential of sorts: never logged, so `Debug` leaves it
/// out.
#[derive(Clone, PartialEq, Eq)]
pub struct PushTarget {
    /// The device it reaches.
    pub device: DeviceId,
    /// Its name, chosen by the device: unique per device.
    pub id: String,
    /// The platform: `apns`, `apns_sandbox`, `fcm` or `webpush`.
    pub platform: String,
    /// The platform's address for it: a device token, a registration token, or a Web Push subscription (JSON).
    pub token: String,
    /// The APNs topic (the app's bundle id, or its `.push-type.liveactivity` form), when the platform needs one.
    pub topic: Option<String>,
    /// `device` (the app) or `live_activity`.
    pub kind: String,
    /// When it was last registered (Unix milliseconds).
    pub updated_ms: i64,
}

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushTarget")
            .field("device", &self.device)
            .field("id", &self.id)
            .field("platform", &self.platform)
            .field("token", &"<redacted>")
            .field("topic", &self.topic)
            .field("kind", &self.kind)
            .field("updated_ms", &self.updated_ms)
            .finish()
    }
}

/// A notification waiting to be pushed (design §14.2 B6), as the notify worker leased it. Storage keeps its payload
/// opaque: what to send and to whom is the worker's.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NotifyJob {
    /// Its id, unique on the server.
    pub id: u64,
    /// The tenant it belongs to.
    pub tenant: TenantId,
    /// When it was queued (Unix milliseconds).
    pub created_ms: i64,
    /// How many times it was leased, this time included.
    pub attempts: u32,
    /// What to send, for the worker.
    pub payload: Vec<u8>,
}

/// A notification an account armed to go out later (design §14.2 B6, dead-man alerts): at a set time, or once the
/// account has been silent for a while. Storage keeps its payload opaque, like a [`NotifyJob`]'s.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScheduledNotify {
    /// The tenant it belongs to.
    pub tenant: TenantId,
    /// The account that armed it, which alone extends or cancels it.
    pub account: AccountId,
    /// Its name, chosen by the account (1 to 64 bytes), unique per account.
    pub name: String,
    /// The space whose members it notifies.
    pub space: SpaceId,
    /// When it fires (Unix milliseconds); while leased, when the lease ends.
    pub due_ms: i64,
    /// How long a silence fires it, in milliseconds: every extend makes it due that long from then. 0 for a timer
    /// that fires at a set time.
    pub silence_ms: i64,
    /// Goes up with every arm and extend, so a firing that raced one of them doesn't go through.
    pub generation: i64,
    /// When it was first armed (Unix milliseconds).
    pub created_ms: i64,
    /// What to send, for the server.
    pub payload: Vec<u8>,
    /// For a silence timer, the ephemeral channel of its space whose messages from the account count as extends
    /// (design §14.2 B6); `None` when only extends do.
    pub channel: Option<String>,
    /// When the account was last heard on [`ScheduledNotify::channel`] (Unix milliseconds; 0 when not since it was
    /// armed): the timer doesn't fire before this plus its silence.
    pub heard_ms: i64,
}

/// The account a device writes for in a space (design §14.1, G1): bound when the space first takes a change of the
/// device's, from the session's account. It gives a record's `created_by` and `updated_by` from the device of its
/// stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpaceAuthor {
    /// The device.
    pub device: DeviceId,
    /// Its account.
    pub account: AccountId,
}

/// One of an account's devices, as registered (design §7.3: the account lists them to hand its box key to the
/// devices it keeps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDevice {
    /// The device.
    pub device: DeviceId,
    /// Its certificate, as the device sent it.
    pub cert: Vec<u8>,
    /// When it registered (Unix milliseconds).
    pub created_ms: i64,
    /// When it was revoked; `None` while active.
    pub revoked_ms: Option<i64>,
}

/// A list of records the app's backend published for a stream (design §6.4): a ranked feed, a post's comments.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredWindow {
    /// The space the records are in.
    pub space: SpaceId,
    /// Which of two windows of a stream is the newer: a window's first publish gives it the time in Unix milliseconds
    /// (see [`crate::SyncStore::window_put`]), every later one adds one. It never goes down.
    pub version: u64,
    /// The records, in order.
    pub ids: Vec<RecordKey>,
}

/// The lowest version a window's first publish gives in practice (a time in Unix milliseconds, in 2001). A stored
/// version below it was counted from 1 by a server built before versions started at the time;
/// [`crate::SyncStore::window_put`] moves it up.
pub const WINDOW_VERSIONS_FROM: i64 = 1_000_000_000_000;

/// A window's ids as stored: 20 bytes each (the collection, little-endian, then the record id).
pub fn window_ids(ids: &[RecordKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len() * 20);
    for k in ids {
        out.extend_from_slice(&k.coll.0.to_le_bytes());
        out.extend_from_slice(k.rec.as_bytes());
    }
    out
}

/// The ids [`window_ids`] stored.
pub fn window_ids_from(b: &[u8]) -> Result<Vec<RecordKey>, crate::StoreError> {
    let bad = || crate::StoreError::Corrupt("window ids".into());
    if !b.len().is_multiple_of(20) {
        return Err(bad());
    }
    b.as_chunks::<20>()
        .0
        .iter()
        .map(|c| {
            let coll = u32::from_le_bytes(c[..4].try_into().map_err(|_| bad())?);
            let rec = RecordId::from_slice(&c[4..]).ok_or_else(bad)?;
            Ok(RecordKey { coll: CollectionId(coll), rec })
        })
        .collect()
}

/// What a key event is (design §7.3). The server reads membership entries and certificates; wrapped keys are
/// opaque to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyEventKind {
    /// An entry of the space's membership log.
    Member,
    /// A member device's certificate.
    Device,
    /// An epoch key wrapped to one account.
    Epoch,
    /// A claim of an invite code, written by the server for the space's admins.
    Claim,
    /// A notice that a member account started fresh (a new identity on its sign-in alone), written by the server.
    Reset,
    /// The space's rules policy for one epoch, signed by an admin (design §7.3). The server enforces it.
    Policy,
    /// A request to the space's admins to remove an account the app's backend removed or banned, written by the
    /// server (#188).
    Removal,
    /// An MLS commit that starts an epoch of a space whose keys come from an MLS group (#186). Opaque to the server.
    MlsCommit,
    /// An MLS welcome for joining devices: to one account, or to every member. Opaque to the server.
    MlsWelcome,
    /// An MLS group info, signed by its epoch's committer, for devices that join by an external commit. Opaque to
    /// the server; the newest is what a joiner reads.
    MlsGroupInfo,
    /// An MLS key package of one of its sender's devices, so that any member can add the device to the group.
    /// Opaque to the server; for every member.
    MlsKeyPackage,
}

impl KeyEventKind {
    /// The stored number.
    pub const fn code(self) -> i16 {
        match self {
            Self::Member => 1,
            Self::Device => 2,
            Self::Epoch => 3,
            Self::Claim => 4,
            Self::Reset => 5,
            Self::Policy => 6,
            Self::Removal => 7,
            Self::MlsCommit => 8,
            Self::MlsWelcome => 9,
            Self::MlsGroupInfo => 10,
            Self::MlsKeyPackage => 11,
        }
    }

    /// The kind for a stored number.
    pub const fn from_code(code: i16) -> Option<Self> {
        match code {
            1 => Some(Self::Member),
            2 => Some(Self::Device),
            3 => Some(Self::Epoch),
            4 => Some(Self::Claim),
            5 => Some(Self::Reset),
            6 => Some(Self::Policy),
            7 => Some(Self::Removal),
            8 => Some(Self::MlsCommit),
            9 => Some(Self::MlsWelcome),
            10 => Some(Self::MlsGroupInfo),
            11 => Some(Self::MlsKeyPackage),
            _ => None,
        }
    }
}

/// A key event to store.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewKeyEvent {
    /// What it is.
    pub kind: KeyEventKind,
    /// For membership entries: the entry's index in the log. A taken index fails the whole append.
    pub member_index: Option<u64>,
    /// For wrapped keys: the only account that receives it. `None`: every member.
    pub recipient: Option<AccountId>,
    /// The account that sent it.
    pub sender: AccountId,
    /// The key epoch it concerns.
    pub epoch: u32,
    /// The signed event (opaque bytes).
    pub payload: Vec<u8>,
    /// Server time in Unix milliseconds.
    pub created_ms: i64,
}

/// Key events to append to one space in one transaction, with the membership changes they make.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct KeyBatch {
    /// The events, in order; they get the space's next key seqs.
    pub events: Vec<NewKeyEvent>,
    /// Membership changes, applied in the same transaction.
    pub members: Vec<Member>,
    /// What happens to the space's parent, in the same transaction.
    pub parent: ParentUpdate,
    /// Outbox events, written in the same transaction when the events are appended.
    pub outbox: Vec<NewOutboxEvent>,
    /// For a batch with a rules policy (design §7.3): the seq of the space's newest rules policy it was checked
    /// against (`Seq::ZERO`: none). When another one was stored since, nothing is stored
    /// ([`KeyAppend::IndexTaken`]), so two admins' policies never take the same number. `None`: not checked.
    pub policy_after: Option<Seq>,
}

/// What appending key events did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KeyAppend {
    /// Stored at these key seqs, in order.
    Appended(Vec<Seq>),
    /// Another writer took one of the membership indexes first; nothing was stored.
    IndexTaken,
}

/// A stored key event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredKeyEvent {
    /// Its place in the space's key log (its own sequence, separate from changes).
    pub seq: Seq,
    /// What it is.
    pub kind: KeyEventKind,
    /// The key epoch it concerns.
    pub epoch: u32,
    /// The signed event.
    pub payload: Vec<u8>,
}

/// One page of the key events an account may see.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyPage {
    /// Events for every member, and those addressed to the account, in seq order.
    pub events: Vec<StoredKeyEvent>,
    /// How far this page read: the account has seen everything meant for it up to here.
    pub upto: Seq,
    /// Whether more events follow.
    pub has_more: bool,
}

/// An admin action, for the audit log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AuditEntry {
    /// When (Unix milliseconds).
    pub at_ms: i64,
    /// The tenant it touched, if one.
    pub tenant: Option<TenantId>,
    /// What was done: `space.create`, `space.delete`, `members.set`…
    pub action: String,
    /// What it was done to (a space id, a stream name).
    pub target: String,
    /// The HTTP request's id, to match it with the logs.
    pub request_id: Option<String>,
    /// More about it, as JSON (never record values).
    pub detail: String,
}

/// A stored audit entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AuditRecord {
    /// Its id; ids grow.
    pub id: u64,
    /// The entry.
    pub entry: AuditEntry,
}

/// A key for server-side field encryption (design §5.1), as the sync database remembers it. The key itself is with the
/// key service.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredFieldKey {
    /// Its generation: a scope's keys count from 1.
    pub generation: u32,
    /// What the key service needs to open it again; empty once destroyed, and for services that keep it all.
    pub wrapped: Vec<u8>,
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it was destroyed, if it was.
    pub shredded_ms: Option<i64>,
}

/// A mutation the operator turned off (design §6.4, the kill switch). Devices' calls to it are refused while the
/// switch is there: for now (`retryable`: devices push it again later, holding the space's later changes) or for
/// good (the call goes to the device's "Couldn't sync" list with `message`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MutationSwitch {
    /// The tenant it applies to; `None`: every tenant.
    pub tenant: Option<TenantId>,
    /// The mutation's name (`order.place`), at most 128 bytes.
    pub name: String,
    /// The version it applies to; `None`: every version.
    pub version: Option<u32>,
    /// Refused for now rather than for good.
    pub retryable: bool,
    /// What the app may show its user, at most 500 bytes.
    pub message: String,
    /// When it was set (Unix milliseconds).
    pub updated_ms: i64,
}

/// A request to link a new device from a trusted one (design §7.4). The server relays it and checks each step;
/// it never sees a key. Each step is written once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceLink {
    /// Its id, made by the new device.
    pub id: [u8; 16],
    /// The new device's box public key.
    pub public: [u8; 32],
    /// The new device's ML-KEM-768 public key, beside its box key (#129); `None` from a device made before, which
    /// gets the classic seal.
    pub pq: Option<Vec<u8>>,
    /// The new device's commitment to its nonce.
    pub commitment: [u8; 32],
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// The trusted device's nonce.
    pub challenge: Option<[u8; 32]>,
    /// The new device's nonce, revealed after the challenge.
    pub reveal: Option<[u8; 32]>,
    /// The trusted device's signed answer (the root key sealed to the new device).
    pub answer: Option<Vec<u8>>,
}

/// A recovery contact's ask (design §7.4): a new device of `owner` asks `contact` for its share, through the
/// steps of a device link (the new device's key and commitment, the contact's nonce, the reveal, the answer).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContactAsk {
    /// The account getting its key back.
    pub owner: AccountId,
    /// The contact asked.
    pub contact: AccountId,
    /// The exchange.
    pub link: DeviceLink,
}

/// An invitation to a private space by code (#127), filed under an id derived from the code. The server keeps what
/// it can't open (the sealed offer, the invite key sealed under an epoch key) and who claimed it, once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpaceInvite {
    /// Its id.
    pub id: [u8; 16],
    /// The space.
    pub space: SpaceId,
    /// The admin who made it.
    pub created_by: AccountId,
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// The epoch whose key sealed `escrow`.
    pub epoch: u32,
    /// The offer, sealed under the invite key.
    pub offer: Vec<u8>,
    /// The invite key, sealed under the epoch key.
    pub escrow: Vec<u8>,
    /// The account that claimed it.
    pub claimed_by: Option<AccountId>,
}

impl SpaceInvite {
    /// An invitation from its stored columns, in table order (for backends).
    #[allow(clippy::too_many_arguments)] // one per column
    pub fn from_columns(
        id: &[u8],
        space: &[u8],
        created_by: &[u8],
        created_ms: i64,
        expires_ms: i64,
        epoch: i64,
        offer: Vec<u8>,
        escrow: Vec<u8>,
        claimed_by: Option<&[u8]>,
    ) -> Result<Self, crate::StoreError> {
        fn fixed(b: &[u8], what: &str) -> Result<[u8; 16], crate::StoreError> {
            b.try_into().map_err(|_| crate::StoreError::Corrupt(format!("bad invitation {what}")))
        }
        Ok(Self {
            id: fixed(id, "id")?,
            space: SpaceId::from_bytes(fixed(space, "space")?),
            created_by: AccountId::from_bytes(fixed(created_by, "account")?),
            created_ms,
            expires_ms,
            epoch: u32::try_from(epoch).map_err(|_| crate::StoreError::Corrupt("bad invitation epoch".into()))?,
            offer,
            escrow,
            claimed_by: claimed_by.map(|c| fixed(c, "claimant").map(AccountId::from_bytes)).transpose()?,
        })
    }
}

/// A share link (#173): a sealed snapshot anyone holding the link opens without an account. The server keeps the
/// sealed body (stored apart, [`SyncStore::share_open`](crate::SyncStore::share_open)) and these limits; the
/// link's key stays in the URL's fragment, which never reaches it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareLink {
    /// Its id (random, chosen by the device).
    pub id: [u8; 16],
    /// The space it was made from.
    pub space: SpaceId,
    /// The account that made it.
    pub created_by: AccountId,
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// The most opens it allows (`None`: no cap).
    pub max_opens: Option<u32>,
    /// How many times it was opened.
    pub opens: u32,
    /// What a reader sends to show it knows the PIN, when the link has one (the server only compares it).
    pub pin_check: Option<[u8; 32]>,
    /// Wrong PINs so far.
    pub pin_failures: u32,
    /// The ephemeral channel its holders follow, when it has a live part.
    pub live: Option<ShareLive>,
}

/// A share link's live part (#173): the ephemeral channel of its space whose messages its holders follow, as copies
/// the sending devices seal for the link.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareLive {
    /// The channel, as the schema declares it.
    pub channel: String,
    /// `SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body)`: what a holder who opened the link sends to follow it.
    pub proof: [u8; 32],
}

impl ShareLink {
    /// A share link from its stored columns, in table order (for backends). `max_opens` 0 is no cap.
    #[allow(clippy::too_many_arguments)] // one per column
    pub fn from_columns(
        id: &[u8],
        space: &[u8],
        created_by: &[u8],
        created_ms: i64,
        expires_ms: i64,
        max_opens: i64,
        opens: i64,
        pin_check: Option<&[u8]>,
        pin_failures: i64,
    ) -> Result<Self, crate::StoreError> {
        let bad = |what: &str| crate::StoreError::Corrupt(format!("bad share link {what}"));
        let fixed =
            |b: &[u8], what: &str| -> Result<[u8; 16], crate::StoreError> { b.try_into().map_err(|_| bad(what)) };
        let count = |n: i64, what: &str| u32::try_from(n).map_err(|_| bad(what));
        Ok(Self {
            id: fixed(id, "id")?,
            space: SpaceId::from_bytes(fixed(space, "space")?),
            created_by: AccountId::from_bytes(fixed(created_by, "account")?),
            created_ms,
            expires_ms,
            max_opens: Some(count(max_opens, "max opens")?).filter(|&n| n > 0),
            opens: count(opens, "opens")?,
            pin_check: pin_check.map(|p| p.try_into().map_err(|_| bad("pin check"))).transpose()?,
            pin_failures: count(pin_failures, "pin failures")?,
            live: None,
        })
    }

    /// The live part from its stored columns (for backends): both or neither.
    pub fn with_live_columns(
        mut self,
        channel: Option<String>,
        proof: Option<&[u8]>,
    ) -> Result<Self, crate::StoreError> {
        self.live = match (channel, proof) {
            (None, None) => None,
            (Some(channel), Some(proof)) => Some(ShareLive {
                channel,
                proof: proof.try_into().map_err(|_| crate::StoreError::Corrupt("bad share link live proof".into()))?,
            }),
            _ => return Err(crate::StoreError::Corrupt("half a share link's live part".into())),
        };
        Ok(self)
    }

    /// The live channel as stored (`NULL` without a live part).
    pub fn live_channel_column(&self) -> Option<&str> {
        self.live.as_ref().map(|l| l.channel.as_str())
    }

    /// The live proof as stored (`NULL` without a live part).
    pub fn live_proof_column(&self) -> Option<&[u8]> {
        self.live.as_ref().map(|l| &l.proof[..])
    }

    /// `max_opens` as stored: 0 for no cap.
    pub fn max_opens_column(&self) -> i64 {
        self.max_opens.map_or(0, i64::from)
    }

    /// What an open with `pin_check` does to this link at `now_ms` (for backends, which apply it in the same
    /// transaction that read the row, so concurrent opens can't get past the caps).
    pub fn gate(&self, pin_check: Option<&[u8; 32]>, max_pin_failures: u32, now_ms: i64) -> ShareGate {
        if self.expires_ms <= now_ms
            || self.max_opens.is_some_and(|max| self.opens >= max)
            || self.pin_failures >= max_pin_failures
        {
            return ShareGate::Gone;
        }
        match (&self.pin_check, pin_check) {
            (None, _) => ShareGate::Open,
            (Some(_), None) => ShareGate::NeedsPin,
            (Some(want), Some(given)) if same_32(want, given) => ShareGate::Open,
            (Some(_), Some(_)) => ShareGate::WrongPin,
        }
    }
}

/// Equal, in time that doesn't depend on where they differ.
fn same_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What [`ShareLink::gate`] decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShareGate {
    /// Count an open and return the body.
    Open,
    /// The link needs its PIN check; nothing counted.
    NeedsPin,
    /// A wrong PIN check: count a failure.
    WrongPin,
    /// Lapsed, spent or locked.
    Gone,
}

/// What [`SyncStore::share_open`](crate::SyncStore::share_open) did.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ShareOpen {
    /// One open counted: the sealed body.
    Opened(Vec<u8>),
    /// The link needs its PIN check and none came; nothing counted.
    NeedsPin,
    /// The PIN check was wrong; counted. `left` tries remain.
    WrongPin {
        /// Wrong PINs still allowed before the link stops opening.
        left: u32,
    },
    /// No such link, or it lapsed, ran out of opens or is locked.
    Gone,
}

impl DeviceLink {
    /// A link from its stored columns, in [`crate::row::LINK_COLUMNS`] order (for backends).
    #[allow(clippy::too_many_arguments)] // one per column
    pub fn from_columns(
        id: &[u8],
        public: &[u8],
        commitment: &[u8],
        created_ms: i64,
        expires_ms: i64,
        challenge: Option<&[u8]>,
        reveal: Option<&[u8]>,
        answer: Option<Vec<u8>>,
        pq: Option<Vec<u8>>,
    ) -> Result<Self, crate::StoreError> {
        fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], crate::StoreError> {
            b.try_into().map_err(|_| crate::StoreError::Corrupt(format!("bad link {what}")))
        }
        Ok(Self {
            id: fixed(id, "id")?,
            public: fixed(public, "public key")?,
            pq,
            commitment: fixed(commitment, "commitment")?,
            created_ms,
            expires_ms,
            challenge: challenge.map(|c| fixed(c, "challenge")).transpose()?,
            reveal: reveal.map(|r| fixed(r, "reveal")).transpose()?,
            answer,
        })
    }
}

impl LinkStep {
    /// Its column, and the column that must be set before it (none for the first).
    pub const fn columns(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Challenge => ("challenge", None),
            Self::Reveal => ("reveal", Some("challenge")),
            Self::Answer => ("answer", Some("reveal")),
        }
    }
}

/// A step of a [`DeviceLink`], each written once and in this order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkStep {
    /// The trusted device's nonce.
    Challenge,
    /// The new device's nonce.
    Reveal,
    /// The trusted device's answer.
    Answer,
}

/// An API key of a server device (#191): what the server keeps of it. The key itself is never stored, only
/// `hash`, so `Debug` leaves the hash out too.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKeyRow {
    /// The key id, from the key's text; unique across tenants.
    pub id: [u8; 16],
    /// The tenant it signs in to.
    pub tenant: TenantId,
    /// The account it signs in as.
    pub account: AccountId,
    /// The device it is bound to: its `Hello` must name this device.
    pub device: DeviceId,
    /// A label for people (`"nightly export"`).
    pub name: String,
    /// The hash of the key's secret.
    pub hash: [u8; 32],
    /// The key may only read.
    pub read_only: bool,
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it expires, if it does.
    pub expires_ms: Option<i64>,
    /// When it stops working because it was revoked or rotated (may be ahead: a rotation's grace).
    pub ended_ms: Option<i64>,
}

impl ApiKeyRow {
    /// Whether the key works at `now_ms`.
    pub fn live_at(&self, now_ms: i64) -> bool {
        self.expires_ms.is_none_or(|t| now_ms < t) && self.ended_ms.is_none_or(|t| now_ms < t)
    }

    /// When it stops working, if it does: the earlier of its expiry and its end.
    pub fn ends_ms(&self) -> Option<i64> {
        match (self.expires_ms, self.ended_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

impl std::fmt::Debug for ApiKeyRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyRow")
            .field("tenant", &self.tenant)
            .field("account", &self.account)
            .field("device", &self.device)
            .field("read_only", &self.read_only)
            .field("expires_ms", &self.expires_ms)
            .field("ended_ms", &self.ended_ms)
            .finish_non_exhaustive()
    }
}

/// Where a support request stands (#191).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SupportState {
    /// Waiting for the user: lapses at `expires_ms`.
    Pending,
    /// The user approved: access until `ends_ms`.
    Approved,
    /// The user turned it down.
    Denied,
    /// Ended early, by the user or the app's backend.
    Revoked,
}

impl SupportState {
    /// The stored code.
    pub const fn code(self) -> i16 {
        match self {
            Self::Pending => 0,
            Self::Approved => 1,
            Self::Denied => 2,
            Self::Revoked => 3,
        }
    }

    /// The state stored as `code`.
    pub const fn from_code(code: i16) -> Option<Self> {
        Some(match code {
            0 => Self::Pending,
            1 => Self::Approved,
            2 => Self::Denied,
            3 => Self::Revoked,
            _ => return None,
        })
    }
}

/// A support operator's request to act for a user, and the access it led to (#191). Secrets are stored only as
/// hashes, so `Debug` leaves them out.
#[derive(Clone, PartialEq, Eq)]
pub struct SupportRequest {
    /// Its id; also the key id of its request token and its access token.
    pub id: [u8; 16],
    /// The tenant.
    pub tenant: TenantId,
    /// The user it acts for.
    pub account: AccountId,
    /// The device the access signs in as (a fresh one, so the user tells it apart from their own).
    pub device: DeviceId,
    /// Who acts, as the app's backend names its staff member.
    pub operator: String,
    /// Why, shown to the user.
    pub reason: String,
    /// The access may only read.
    pub read_only: bool,
    /// How long access lasts once approved (milliseconds).
    pub ttl_ms: i64,
    /// When it was asked for (Unix milliseconds).
    pub created_ms: i64,
    /// When a pending request lapses.
    pub expires_ms: i64,
    /// Where it stands.
    pub state: SupportState,
    /// When the user (or the backend) decided.
    pub decided_ms: Option<i64>,
    /// When access ends (set on approval; brought forward by a revocation).
    pub ends_ms: Option<i64>,
    /// The hash of the request token, which the backend exchanges.
    pub request_hash: [u8; 32],
    /// The hash of the access token last issued, if any.
    pub token_hash: Option<[u8; 32]>,
    /// When the access token was last used (written at most once a minute).
    pub used_ms: Option<i64>,
}

/// A change to a [`SupportRequest`], applied by [`SupportRequest::apply`] (and stored by
/// [`crate::SyncStore::support_update`] in one transaction).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SupportChange {
    /// The user approves a pending request.
    Approve(AccountId),
    /// The user turns a pending request down.
    Deny(AccountId),
    /// The user (`Some`) or the backend (`None`) ends a pending or active one.
    Revoke(Option<AccountId>),
    /// An access token was issued for an active request: its hash replaces any earlier token's.
    Issue([u8; 32]),
    /// The access token was used now (kept at most once a minute).
    Used,
}

/// How often [`SupportChange::Used`] is written, at most (milliseconds).
pub const SUPPORT_USED_EVERY_MS: i64 = 60_000;

impl SupportRequest {
    /// Whether access is on at `now_ms`.
    pub fn active_at(&self, now_ms: i64) -> bool {
        self.state == SupportState::Approved && self.ends_ms.is_some_and(|t| now_ms < t)
    }

    /// Whether the user may still decide it at `now_ms`.
    pub fn pending_at(&self, now_ms: i64) -> bool {
        self.state == SupportState::Pending && now_ms < self.expires_ms
    }

    /// Its status at `now_ms`, for people: `pending`, `lapsed`, `active`, `ended`, `denied` or `revoked`.
    pub fn status_at(&self, now_ms: i64) -> &'static str {
        match self.state {
            SupportState::Pending if self.pending_at(now_ms) => "pending",
            SupportState::Pending => "lapsed",
            SupportState::Approved if self.active_at(now_ms) => "active",
            SupportState::Approved => "ended",
            SupportState::Denied => "denied",
            SupportState::Revoked => "revoked",
        }
    }

    /// The request after `change` at `now_ms`, or `None` when the change doesn't apply (another account's request,
    /// decided already, lapsed, not active, or nothing to write).
    pub fn apply(&self, change: &SupportChange, now_ms: i64) -> Option<Self> {
        let mut next = self.clone();
        match change {
            SupportChange::Approve(a) | SupportChange::Deny(a) if *a != self.account || !self.pending_at(now_ms) => {
                return None;
            }
            SupportChange::Approve(_) => {
                next.state = SupportState::Approved;
                next.decided_ms = Some(now_ms);
                next.ends_ms = Some(now_ms.saturating_add(self.ttl_ms));
            }
            SupportChange::Deny(_) => {
                next.state = SupportState::Denied;
                next.decided_ms = Some(now_ms);
            }
            SupportChange::Revoke(by) => {
                if by.is_some_and(|a| a != self.account) || !(self.pending_at(now_ms) || self.active_at(now_ms)) {
                    return None;
                }
                next.state = SupportState::Revoked;
                next.decided_ms = next.decided_ms.or(Some(now_ms));
                next.ends_ms = Some(self.ends_ms.map_or(now_ms, |t| t.min(now_ms)));
            }
            SupportChange::Issue(hash) => {
                if !self.active_at(now_ms) {
                    return None;
                }
                next.token_hash = Some(*hash);
            }
            SupportChange::Used => {
                let due = self.used_ms.is_none_or(|t| now_ms.saturating_sub(t) >= SUPPORT_USED_EVERY_MS);
                if !self.active_at(now_ms) || !due {
                    return None;
                }
                next.used_ms = Some(now_ms);
            }
        }
        Some(next)
    }
}

impl std::fmt::Debug for SupportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupportRequest")
            .field("tenant", &self.tenant)
            .field("account", &self.account)
            .field("state", &self.state)
            .field("read_only", &self.read_only)
            .field("ends_ms", &self.ends_ms)
            .finish_non_exhaustive()
    }
}

/// A refresh token to store: what the server keeps of a session (design: server-issued sessions).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewSession {
    /// SHA-256 of the token's random part; the token itself is never stored.
    pub hash: [u8; 32],
    /// The sign-in it descends from; reusing a rotated token ends the whole family.
    pub family: [u8; 16],
    /// Whose session it is.
    pub account: AccountId,
    /// The device it was issued to, when the device said.
    pub device: Option<DeviceId>,
    /// When it expires (Unix milliseconds).
    pub expires_at_ms: u64,
}

/// What rotating a refresh token found.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SessionRotation {
    /// The token was live: it is now used, and the new one (same family, account and device) is stored.
    Rotated {
        /// Whose session it is.
        account: AccountId,
        /// The device it was issued to.
        device: Option<DeviceId>,
        /// The sign-in it descends from.
        family: [u8; 16],
    },
    /// The token was rotated to this same `next` within the grace window, and `next` is still unused: the device
    /// lost the answer and asks again. Nothing changes; the device gets the pair it missed.
    Repeated {
        /// Whose session it is.
        account: AccountId,
        /// The device it was issued to.
        device: Option<DeviceId>,
        /// The sign-in it descends from.
        family: [u8; 16],
        /// When `next` expires (Unix milliseconds), as stored at the rotation.
        expires_at_ms: u64,
    },
    /// The token was already used, outside the grace window or for another successor: the whole family is gone
    /// (someone else has a copy).
    Reused,
    /// No such token, or it expired.
    Unknown,
}

/// A space's hold on a file (design §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobHolder {
    /// The space.
    pub space: SpaceId,
    /// The file's size in bytes.
    pub size: u64,
    /// The account that committed it to this space (its quota pays), when known.
    pub account: Option<AccountId>,
    /// When the space released it (Unix ms); `None` while held. A released file still counts for reads until its
    /// grace period ends, and no longer counts for quotas.
    pub released_ms: Option<i64>,
    /// When the hold ends by its field's retention (Unix ms); `None` to keep it until released. Past it the file
    /// can't be read through this space, and garbage collection forgets the hold.
    pub expires_ms: Option<i64>,
}

/// A file whose objects may need deleting: uploaded and never committed, or released by its last space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobGcDue {
    /// The tenant.
    pub tenant: TenantId,
    /// The file.
    pub blob: [u8; 16],
    /// The due time this lease set; pass it to [`crate::SyncStore::blob_gc_done`].
    pub leased_until_ms: i64,
}

/// A new identity for an account (design §7.3, "lock everything"), for [`crate::SyncStore::identity_repin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewIdentity {
    /// The pinned identity it replaces: the re-pin happens only while this one is pinned.
    pub old: [u8; 32],
    /// The new identity key.
    pub new: [u8; 32],
    /// The account's new card, signed by the new identity.
    pub card: Vec<u8>,
    /// The statement of the change, as the device sent it (kept for the devices the account keeps).
    pub statement: Vec<u8>,
    /// Whether the old identity signed the move.
    pub signed: bool,
    /// The devices the account keeps; every other active device is revoked and its sessions end.
    pub keep: Vec<DeviceId>,
    /// When (Unix milliseconds).
    pub now_ms: i64,
    /// Outbox events (about no space, seq 0) for each device it may revoke, written only for those it does.
    pub events: Vec<(DeviceId, Vec<NewOutboxEvent>)>,
}

/// What [`crate::SyncStore::identity_repin`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRepin {
    /// Re-pinned: the card replaced, every recovery envelope deleted, and these devices revoked.
    Repinned {
        /// The devices revoked.
        revoked: Vec<DeviceId>,
    },
    /// The account has no pinned identity, or another one than [`NewIdentity::old`]; nothing changed.
    NotPinned,
}

/// One stored identity change of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredIdentityChange {
    /// The identity it replaced.
    pub old: [u8; 32],
    /// The identity pinned by it.
    pub new: [u8; 32],
    /// The statement, as stored.
    pub statement: Vec<u8>,
    /// Whether the old identity signed the move.
    pub signed: bool,
    /// When (Unix milliseconds).
    pub created_ms: i64,
}

/// What [`crate::SyncStore::recovery_put_capped`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecoveryPut {
    /// Stored (new, or replacing the method's earlier envelope).
    Stored,
    /// The account has no pinned identity, or another one.
    NotPinned,
    /// The account already holds the most envelopes of this prefix; nothing changed.
    Full,
}
