//! Reading rows, once for every backend.
//!
//! Each backend reads columns its own way (rusqlite, tokio-postgres, mysql_async) but stores the same tables with
//! the same columns. A backend implements [`Columns`] for its row type: a handful of typed reads by position. The
//! decoders here turn those columns into the contract's types and check them the same way everywhere, so a corrupt
//! or out-of-range value is refused alike on every backend.
//!
//! The row types belong to the drivers, so a backend implements `Columns<B>` with a marker type `B` of its own (the
//! orphan rule allows that); the decoders are generic over it and infer it from the row.

use std::collections::{BTreeMap, HashMap};

use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq, SpaceId,
    Stamp, TenantId,
};

use crate::{
    ApiKeyRow, ContactAsk, DeviceLink, FeedId, KeyEventKind, KeyPage, KvKey, KvLatestRow, Member, MemberState,
    MonthsBehind, MutationSwitch, NotifyJob, OutboxEvent, OutboxPos, OutboxState, PushTarget, RecordHead, RecordKey,
    RecordRow, RecordSlot, ScheduledNotify, ShareLink, SnapshotPage, SpaceInfo, SpaceInvite, SpaceMode, SpaceStatus,
    StoreError, StoredChange, StoredFieldKey, StoredKeyEvent, SupportRequest, SupportState,
};

/// One row a backend read, its columns by position (from 0).
///
/// Every read fails with a [`StoreError`] when the column is missing, `NULL` where a value is required, or of
/// another type. `B` is the backend's own marker type (see the module docs).
pub trait Columns<B> {
    /// A binary column.
    fn bytes(&self, i: usize) -> Result<Vec<u8>, StoreError>;
    /// A binary column that may be `NULL`.
    fn opt_bytes(&self, i: usize) -> Result<Option<Vec<u8>>, StoreError>;
    /// An integer column of any width.
    fn int(&self, i: usize) -> Result<i64, StoreError>;
    /// A boolean column.
    fn bool(&self, i: usize) -> Result<bool, StoreError>;
    /// A text column.
    fn text(&self, i: usize) -> Result<String, StoreError>;
    /// A text column that may be `NULL`.
    fn opt_text(&self, i: usize) -> Result<Option<String>, StoreError>;
    /// A `BIGINT` column that may be `NULL`.
    fn opt_int(&self, i: usize) -> Result<Option<i64>, StoreError>;

    /// A fixed-size id, parsed by `from` (`what` names it when it doesn't parse).
    fn id<T>(&self, i: usize, from: fn(&[u8]) -> Option<T>, what: &str) -> Result<T, StoreError> {
        from(&self.bytes(i)?).ok_or_else(|| corrupt(what))
    }

    /// A sequence number (stored from a `u64`).
    fn seq(&self, i: usize) -> Result<Seq, StoreError> {
        Ok(Seq(self.int(i)? as u64))
    }

    /// An integer that must fit `T` (`what` names it when it doesn't).
    fn int_as<T: TryFrom<i64>>(&self, i: usize, what: &str) -> Result<T, StoreError> {
        T::try_from(self.int(i)?).map_err(|_| corrupt(what))
    }

    /// A small integer code (a mode, state or kind).
    fn code(&self, i: usize, what: &str) -> Result<i16, StoreError> {
        self.int_as(i, what)
    }
}

/// The error for a stored value that doesn't decode.
pub fn corrupt(what: &str) -> StoreError {
    StoreError::Corrupt(format!("bad {what}"))
}

/// A `u64` (a chunk number or seq) as an SQL `BIGINT`: numbers past `i64::MAX` are clamped.
pub fn sql_u64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The account and device of a stored session.
pub fn session_owner(account: &[u8], device: Option<&[u8]>) -> Result<(AccountId, Option<DeviceId>), StoreError> {
    let account = AccountId::from_slice(account).ok_or_else(|| corrupt("account id"))?;
    let device = device.map(|d| DeviceId::from_slice(d).ok_or_else(|| corrupt("device id"))).transpose()?;
    Ok((account, device))
}

/// A session's family, as stored.
pub fn session_family(family: &[u8]) -> Result<[u8; 16], StoreError> {
    family.try_into().map_err(|_| corrupt("session family"))
}

/// The columns [`space_at`] reads, in its order (without the space id).
pub const SPACE_COLUMNS: &str = "kind, mode, status, parent, seq, floor, created, bytes, account_id";

/// Space `id` from [`SPACE_COLUMNS`] starting at column `at`.
pub fn space_at<B>(r: &impl Columns<B>, id: SpaceId, at: usize) -> Result<SpaceInfo, StoreError> {
    Ok(SpaceInfo {
        id,
        kind: r.text(at)?,
        mode: SpaceMode::from_code(r.code(at + 1, "space mode")?).ok_or_else(|| corrupt("space mode"))?,
        status: SpaceStatus::from_code(r.code(at + 2, "space status")?).ok_or_else(|| corrupt("space status"))?,
        parent: r
            .opt_bytes(at + 3)?
            .map(|p| SpaceId::from_slice(&p).ok_or_else(|| corrupt("parent id")))
            .transpose()?,
        seq: r.seq(at + 4)?,
        floor: r.seq(at + 5)?,
        created_ms: r.int(at + 6)?,
        bytes: r.int_as(at + 7, "space bytes")?,
        account: r
            .opt_bytes(at + 8)?
            .map(|a| AccountId::from_slice(&a).ok_or_else(|| corrupt("space account")))
            .transpose()?,
    })
}

/// A space the months back-fill is behind on: its id, [`SPACE_COLUMNS`], then its mark (`months_seq`).
pub fn behind_at<B>(r: &impl Columns<B>) -> Result<MonthsBehind, StoreError> {
    let space = space_at(r, r.id(0, SpaceId::from_slice, "space id")?, 1)?;
    Ok(MonthsBehind { space, indexed: r.seq(10)? })
}

/// A member from columns `at` (account id), `at + 1` (role) and `at + 2` (state).
pub fn member_at<B>(r: &impl Columns<B>, at: usize) -> Result<Member, StoreError> {
    Ok(Member {
        account: r.id(at, AccountId::from_slice, "account id")?,
        role: r.int_as(at + 1, "role")?,
        state: MemberState::from_code(r.code(at + 2, "member state")?).ok_or_else(|| corrupt("member state"))?,
    })
}

/// A space's members with the ones it inherits: `own` rows, and the `parent`'s active members. An account's own active
/// row wins (it may give another role); a row that isn't active doesn't keep out a member of the parent, unless it is a
/// ban.
pub fn with_inherited(own: Vec<Member>, parent: Vec<Member>) -> Vec<Member> {
    let mut all: BTreeMap<AccountId, Member> = own.into_iter().map(|m| (m.account, m)).collect();
    for p in parent {
        let m = all.entry(p.account).or_insert(p);
        // A ban keeps the parent's member out too.
        if !matches!(m.state, MemberState::Active | MemberState::Banned) {
            *m = p;
        }
    }
    all.into_values().collect()
}

/// An account's spaces with the ones it inherits: those it has an `own` active row in, and the `children` of those.
/// Its own row in a child wins, as in [`with_inherited`]. In space id order.
pub fn with_children(own: Vec<(SpaceInfo, Member)>, children: Vec<(SpaceInfo, Member)>) -> Vec<(SpaceInfo, Member)> {
    let mut all: BTreeMap<SpaceId, (SpaceInfo, Member)> = own.into_iter().map(|(i, m)| (i.id, (i, m))).collect();
    for (i, m) in children {
        all.entry(i.id).or_insert((i, m));
    }
    all.into_values().collect()
}

/// Why a space can't have this parent, if it can't: `parent` as stored, whether the space `is_parent` itself.
pub fn check_parent(space: SpaceId, parent: Option<&SpaceInfo>, is_parent: bool) -> Result<(), StoreError> {
    let refuse = |why: &str| Err(StoreError::Invalid(why.into()));
    match parent {
        None => refuse("no such parent space"),
        Some(p) if p.id == space => refuse("a space can't be its own parent"),
        Some(p) if p.parent.is_some() => refuse("the parent has a parent itself: parents are one level deep"),
        Some(_) if is_parent => refuse("the space has children: it can't have a parent too"),
        Some(_) => Ok(()),
    }
}

/// The columns [`record_at`] reads, in its order.
pub const RECORD_COLUMNS: &str = "coll, rec, seq, deleted, body, redirect_to";

/// A record from columns `at..at + 6`: collection id, record id, seq, deleted, body, redirect target.
pub fn record_at<B>(r: &impl Columns<B>, at: usize) -> Result<RecordRow, StoreError> {
    Ok(RecordRow {
        key: RecordKey {
            coll: CollectionId(r.int_as(at, "collection id")?),
            rec: r.id(at + 1, RecordId::from_slice, "record id")?,
        },
        seq: r.seq(at + 2)?,
        deleted: r.bool(at + 3)?,
        body: r.bytes(at + 4)?,
        redirect_to: target(r, at + 5)?,
    })
}

/// A record's key and head from five columns at `at`: collection, record, the body's size, deleted, redirect target.
pub fn head_at<B>(r: &impl Columns<B>, at: usize) -> Result<(RecordKey, RecordHead), StoreError> {
    let key = RecordKey {
        coll: CollectionId(r.int_as(at, "collection id")?),
        rec: r.id(at + 1, RecordId::from_slice, "record id")?,
    };
    let head = RecordHead {
        bytes: r.int_as(at + 2, "record size")?,
        deleted: r.bool(at + 3)?,
        redirect_to: target(r, at + 4)?,
    };
    Ok((key, head))
}

/// A redirect target, if the column holds one.
fn target<B>(r: &impl Columns<B>, at: usize) -> Result<Option<RecordId>, StoreError> {
    r.opt_bytes(at)?.map(|b| RecordId::from_slice(&b).ok_or_else(|| corrupt("redirect target"))).transpose()
}

/// The columns [`outbox_event`] reads, in its order.
pub const OUTBOX_COLUMNS: &str = "id, feed, tenant_id, space_id, seq, created_ms, state, attempts, last_error, payload";

/// An outbox event from a row of [`OUTBOX_COLUMNS`].
pub fn outbox_event<B>(r: &impl Columns<B>) -> Result<OutboxEvent, StoreError> {
    Ok(OutboxEvent {
        pos: OutboxPos(r.int(0)? as u64),
        feed: FeedId(r.text(1)?),
        tenant: r.id(2, TenantId::from_slice, "tenant id")?,
        space: r.id(3, SpaceId::from_slice, "space id")?,
        seq: r.seq(4)?,
        created_ms: r.int(5)?,
        state: OutboxState::from_code(r.code(6, "outbox state")?).ok_or_else(|| corrupt("outbox state"))?,
        attempts: r.int_as(7, "outbox attempts")?,
        last_error: r.opt_text(8)?,
        payload: r.bytes(9)?,
    })
}

/// A change of the log from columns `at` (seq), change id, device id, device seq, hlc and body.
pub fn change_at<B>(r: &impl Columns<B>, at: usize) -> Result<StoredChange, StoreError> {
    Ok(StoredChange {
        seq: r.seq(at)?,
        change_id: r.id(at + 1, ChangeId::from_slice, "change id")?,
        device_id: r.id(at + 2, DeviceId::from_slice, "device id")?,
        device_seq: DeviceSeq(r.int(at + 3)? as u64),
        hlc: Hlc::from_u64(r.int(at + 4)? as u64),
        body: r.bytes(at + 5)?,
    })
}

/// A page of a collection's records from up to `limit + 1` read: the extra one only says there is more, as `cut` does
/// (the byte limit left some out).
pub fn snapshot(as_of: Seq, mut records: Vec<RecordRow>, limit: u32, cut: bool) -> SnapshotPage {
    let more = cut || records.len() > limit as usize;
    records.truncate(limit as usize);
    let next = records.last().filter(|_| more).map(|r| r.key.rec);
    SnapshotPage { as_of, records, next }
}

/// What a read of `keys` in key order found: `rows`, having looked as far as key `upto` (`None`: at all of them).
pub fn record_slots(keys: &[RecordKey], rows: Vec<RecordRow>, upto: Option<RecordKey>) -> Vec<RecordSlot> {
    let mut found: HashMap<RecordKey, RecordRow> = rows.into_iter().map(|r| (r.key, r)).collect();
    keys.iter()
        .map(|k| match found.remove(k) {
            Some(row) => RecordSlot::Read(row),
            None if upto.is_some_and(|u| *k > u) => RecordSlot::Left,
            None => RecordSlot::Missing,
        })
        .collect()
}

/// The columns [`invite`] reads, in its order.
pub const INVITE_COLUMNS: &str =
    "invite_id, space_id, account_id, created_ms, expires_ms, epoch, offer, escrow, claimed_by";

/// An invitation from a row of [`INVITE_COLUMNS`].
pub fn invite<B>(r: &impl Columns<B>) -> Result<SpaceInvite, StoreError> {
    SpaceInvite::from_columns(
        &r.bytes(0)?,
        &r.bytes(1)?,
        &r.bytes(2)?,
        r.int(3)?,
        r.int(4)?,
        r.int(5)?,
        r.bytes(6)?,
        r.bytes(7)?,
        r.opt_bytes(8)?.as_deref(),
    )
}

/// The columns [`share_link`] reads, in its order.
pub const SHARE_COLUMNS: &str = "link_id, space_id, account_id, created_ms, expires_ms, max_opens, opens, pin_check, \
     pin_failures, live_channel, live_proof";

/// A share link from a row of [`SHARE_COLUMNS`].
pub fn share_link<B>(r: &impl Columns<B>) -> Result<ShareLink, StoreError> {
    ShareLink::from_columns(
        &r.bytes(0)?,
        &r.bytes(1)?,
        &r.bytes(2)?,
        r.int(3)?,
        r.int(4)?,
        r.int(5)?,
        r.int(6)?,
        r.opt_bytes(7)?.as_deref(),
        r.int(8)?,
    )?
    .with_live_columns(r.opt_text(9)?, r.opt_bytes(10)?.as_deref())
}

/// The columns [`api_key`] reads, in its order.
pub const API_KEY_COLUMNS: &str =
    "id, tenant_id, account_id, device_id, name, hash, read_only, created_ms, expires_ms, ended_ms";

/// An API key from a row of [`API_KEY_COLUMNS`].
pub fn api_key<B>(r: &impl Columns<B>) -> Result<ApiKeyRow, StoreError> {
    Ok(ApiKeyRow {
        id: r.id(0, |b| <[u8; 16]>::try_from(b).ok(), "API key id")?,
        tenant: r.id(1, TenantId::from_slice, "tenant id")?,
        account: r.id(2, AccountId::from_slice, "account id")?,
        device: r.id(3, DeviceId::from_slice, "device id")?,
        name: r.text(4)?,
        hash: r.id(5, |b| <[u8; 32]>::try_from(b).ok(), "API key hash")?,
        read_only: r.bool(6)?,
        created_ms: r.int(7)?,
        expires_ms: r.opt_int(8)?,
        ended_ms: r.opt_int(9)?,
    })
}

/// The columns [`support_request`] reads, in its order.
pub const SUPPORT_COLUMNS: &str = "id, tenant_id, account_id, device_id, operator, reason, read_only, ttl_ms, \
     created_ms, expires_ms, state, decided_ms, ends_ms, request_hash, token_hash, used_ms";

/// A support request from a row of [`SUPPORT_COLUMNS`].
pub fn support_request<B>(r: &impl Columns<B>) -> Result<SupportRequest, StoreError> {
    let hash = |b: &[u8]| <[u8; 32]>::try_from(b).ok();
    Ok(SupportRequest {
        id: r.id(0, |b| <[u8; 16]>::try_from(b).ok(), "support request id")?,
        tenant: r.id(1, TenantId::from_slice, "tenant id")?,
        account: r.id(2, AccountId::from_slice, "account id")?,
        device: r.id(3, DeviceId::from_slice, "device id")?,
        operator: r.text(4)?,
        reason: r.text(5)?,
        read_only: r.bool(6)?,
        ttl_ms: r.int(7)?,
        created_ms: r.int(8)?,
        expires_ms: r.int(9)?,
        state: SupportState::from_code(r.code(10, "support state")?).ok_or_else(|| corrupt("support state"))?,
        decided_ms: r.opt_int(11)?,
        ends_ms: r.opt_int(12)?,
        request_hash: r.id(13, hash, "support request hash")?,
        token_hash: r.opt_bytes(14)?.map(|b| hash(&b).ok_or_else(|| corrupt("support token hash"))).transpose()?,
        used_ms: r.opt_int(15)?,
    })
}

/// The columns [`link`] reads, in its order.
pub const LINK_COLUMNS: &str = "link_id, public, commitment, created_ms, expires_ms, challenge, reveal, answer, pq";

/// A device link from a row of [`LINK_COLUMNS`].
pub fn link<B>(r: &impl Columns<B>) -> Result<DeviceLink, StoreError> {
    DeviceLink::from_columns(
        &r.bytes(0)?,
        &r.bytes(1)?,
        &r.bytes(2)?,
        r.int(3)?,
        r.int(4)?,
        r.opt_bytes(5)?.as_deref(),
        r.opt_bytes(6)?.as_deref(),
        r.opt_bytes(7)?,
        r.opt_bytes(8)?,
    )
}

/// The columns [`contact_ask`] reads: a link's, then the owner and the contact.
pub const ASK_COLUMNS: &str =
    "link_id, public, commitment, created_ms, expires_ms, challenge, reveal, answer, pq, account_id, contact_id";

/// A recovery contact's ask from a row of [`ASK_COLUMNS`].
pub fn contact_ask<B>(r: &impl Columns<B>) -> Result<ContactAsk, StoreError> {
    Ok(ContactAsk {
        link: link(r)?,
        owner: r.id(9, AccountId::from_slice, "account id")?,
        contact: r.id(10, AccountId::from_slice, "account id")?,
    })
}

/// The columns [`push_target`] reads.
pub const PUSH_COLUMNS: &str = "device_id, target_id, platform, token, topic, kind, updated_ms";

/// A push target from a row of [`PUSH_COLUMNS`].
pub fn push_target<B>(r: &impl Columns<B>) -> Result<PushTarget, StoreError> {
    Ok(PushTarget {
        device: r.id(0, DeviceId::from_slice, "device id")?,
        id: r.text(1)?,
        platform: r.text(2)?,
        token: r.text(3)?,
        topic: r.opt_text(4)?,
        kind: r.text(5)?,
        updated_ms: r.int(6)?,
    })
}

/// The columns [`field_key_name`] reads.
pub const FIELD_KEY_NAME_COLUMNS: &str = "tenant_id, scope_kind, scope_id, generation";

/// A field key's name from a row of [`FIELD_KEY_NAME_COLUMNS`].
pub fn field_key_name<B>(r: &impl Columns<B>) -> Result<FieldKeyName, StoreError> {
    let id = r.id(2, |b| <[u8; 16]>::try_from(b).ok(), "field key scope")?;
    Ok(FieldKeyName {
        tenant: r.id(0, TenantId::from_slice, "tenant id")?,
        scope: FieldKeyScope::from_parts(r.int_as(1, "field key scope")?, id)
            .ok_or_else(|| corrupt("field key scope"))?,
        generation: r.int_as(3, "field key generation")?,
    })
}

/// The columns [`mutation_switch`] reads. A switch for every tenant stores the nil tenant, and one for every
/// version stores version -1, so both can be part of the primary key.
pub const SWITCH_COLUMNS: &str = "tenant_id, name, version, retryable, message, updated_ms";

/// A mutation switch from a row of [`SWITCH_COLUMNS`].
pub fn mutation_switch<B>(r: &impl Columns<B>) -> Result<MutationSwitch, StoreError> {
    let tenant: TenantId = r.id(0, TenantId::from_slice, "tenant id")?;
    let version = r.int(2)?;
    Ok(MutationSwitch {
        tenant: (tenant != TenantId::nil()).then_some(tenant),
        name: r.text(1)?,
        version: if version < 0 { None } else { Some(r.int_as(2, "mutation version")?) },
        retryable: r.bool(3)?,
        message: r.text(4)?,
        updated_ms: r.int(5)?,
    })
}

/// How a switch's tenant and version are stored (see [`SWITCH_COLUMNS`]).
pub fn switch_key(tenant: Option<TenantId>, version: Option<u32>) -> ([u8; 16], i64) {
    (*tenant.unwrap_or_else(TenantId::nil).as_bytes(), version.map_or(-1, i64::from))
}

/// The columns [`field_key`] reads.
pub const FIELD_KEY_COLUMNS: &str = "generation, wrapped, created_ms, shredded_ms";

/// A field key from a row of [`FIELD_KEY_COLUMNS`].
pub fn field_key<B>(r: &impl Columns<B>) -> Result<StoredFieldKey, StoreError> {
    Ok(StoredFieldKey {
        generation: r.int_as(0, "field key generation")?,
        wrapped: r.bytes(1)?,
        created_ms: r.int(2)?,
        shredded_ms: Some(r.int(3)?).filter(|ms| *ms != 0),
    })
}

/// The columns [`kv_latest`] reads.
pub const KV_LATEST_COLUMNS: &str = "coll, kv_key, change_seq, hlc, device_id, bytes, lapses_ms";

/// A key of a kv collection that keeps only its latest entries and the change kept for it, from a row of
/// [`KV_LATEST_COLUMNS`] (`lapses_ms` 0: never).
pub fn kv_latest<B>(r: &impl Columns<B>) -> Result<(KvKey, KvLatestRow), StoreError> {
    let key = KvKey {
        coll: CollectionId(r.int_as(0, "collection id")?),
        key: <[u8; 16]>::try_from(r.bytes(1)?.as_slice()).map_err(|_| corrupt("kv key"))?,
    };
    let row = KvLatestRow {
        change: r.seq(2)?,
        stamp: Stamp::new(Hlc::from_u64(r.int(3)? as u64), r.id(4, DeviceId::from_slice, "device id")?),
        bytes: r.int_as(5, "change bytes")?,
        lapses_ms: Some(r.int_as::<u64>(6, "lapse time")?).filter(|ms| *ms != 0),
    };
    Ok((key, row))
}

/// The columns [`notify_job`] reads.
pub const NOTIFY_COLUMNS: &str = "job_id, tenant_id, created_ms, attempts, payload";

/// A leased notification from a row of [`NOTIFY_COLUMNS`].
pub fn notify_job<B>(r: &impl Columns<B>) -> Result<NotifyJob, StoreError> {
    Ok(NotifyJob {
        id: r.int(0)? as u64,
        tenant: r.id(1, TenantId::from_slice, "tenant id")?,
        created_ms: r.int(2)?,
        attempts: r.int_as(3, "attempts")?,
        payload: r.bytes(4)?,
    })
}

/// The columns [`scheduled`] reads.
pub const SCHEDULED_COLUMNS: &str =
    "tenant_id, account_id, name, space_id, due_ms, silence_ms, generation, created_ms, payload, channel, heard_ms";

/// A scheduled notification from a row of [`SCHEDULED_COLUMNS`].
pub fn scheduled<B>(r: &impl Columns<B>) -> Result<ScheduledNotify, StoreError> {
    Ok(ScheduledNotify {
        tenant: r.id(0, TenantId::from_slice, "tenant id")?,
        account: r.id(1, AccountId::from_slice, "account id")?,
        name: r.text(2)?,
        space: r.id(3, SpaceId::from_slice, "space id")?,
        due_ms: r.int(4)?,
        silence_ms: r.int(5)?,
        generation: r.int(6)?,
        created_ms: r.int(7)?,
        payload: r.bytes(8)?,
        channel: r.opt_text(9)?,
        heard_ms: r.int(10)?,
    })
}

/// A key event from columns seq, kind, epoch, payload.
pub fn key_event<B>(r: &impl Columns<B>) -> Result<StoredKeyEvent, StoreError> {
    Ok(StoredKeyEvent {
        seq: r.seq(0)?,
        kind: KeyEventKind::from_code(r.code(1, "key event kind")?).ok_or_else(|| corrupt("key event kind"))?,
        epoch: r.int_as(2, "key epoch")?,
        payload: r.bytes(3)?,
    })
}

/// A page of key events from up to `limit + 1` events read past the account's cursor (each decoded with
/// [`key_event`]): the extra one only says there is more, as `cut` does (the byte limit left some out). `head` is the
/// log's head as the read saw it.
pub fn key_page(mut events: Vec<StoredKeyEvent>, limit: u32, cut: bool, head: Seq) -> KeyPage {
    let has_more = cut || events.len() > limit as usize;
    events.truncate(limit as usize);
    let upto = if has_more { events.last().map_or(head, |e| e.seq) } else { head };
    KeyPage { events, upto, has_more }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row of plain values, as a backend would hand them over.
    enum V {
        B(Vec<u8>),
        I(i64),
        T(String),
        Null,
    }

    struct Row(Vec<V>);

    impl Columns<()> for Row {
        fn bytes(&self, i: usize) -> Result<Vec<u8>, StoreError> {
            match self.0.get(i) {
                Some(V::B(b)) => Ok(b.clone()),
                _ => Err(corrupt("column")),
            }
        }
        fn opt_bytes(&self, i: usize) -> Result<Option<Vec<u8>>, StoreError> {
            match self.0.get(i) {
                Some(V::Null) => Ok(None),
                _ => self.bytes(i).map(Some),
            }
        }
        fn int(&self, i: usize) -> Result<i64, StoreError> {
            match self.0.get(i) {
                Some(V::I(n)) => Ok(*n),
                _ => Err(corrupt("column")),
            }
        }
        fn bool(&self, i: usize) -> Result<bool, StoreError> {
            self.int(i).map(|n| n != 0)
        }
        fn text(&self, i: usize) -> Result<String, StoreError> {
            match self.0.get(i) {
                Some(V::T(t)) => Ok(t.clone()),
                _ => Err(corrupt("column")),
            }
        }
        fn opt_text(&self, i: usize) -> Result<Option<String>, StoreError> {
            match self.0.get(i) {
                Some(V::Null) => Ok(None),
                _ => self.text(i).map(Some),
            }
        }
        fn opt_int(&self, i: usize) -> Result<Option<i64>, StoreError> {
            match self.0.get(i) {
                Some(V::Null) => Ok(None),
                _ => self.int(i).map(Some),
            }
        }
    }

    fn space_row(mode: i64, bytes: i64) -> Row {
        Row(vec![
            V::T("notes".into()),
            V::I(mode),
            V::I(SpaceStatus::Active.code().into()),
            V::Null,
            V::I(7),
            V::I(2),
            V::I(1_700_000_000_000),
            V::I(bytes),
            V::Null,
        ])
    }

    #[test]
    fn a_space_decodes_and_bad_values_are_refused() {
        let id = SpaceId::from_bytes([3; 16]);
        let s = space_at(&space_row(SpaceMode::Readable.code().into(), 42), id, 0).unwrap();
        assert_eq!(
            (s.id, s.kind.as_str(), s.mode, s.parent, s.seq, s.floor, s.bytes),
            (id, "notes", SpaceMode::Readable, None, Seq(7), Seq(2), 42)
        );
        assert_eq!(s.account, None);
        let mut billed = space_row(SpaceMode::Readable.code().into(), 42);
        billed.0[8] = V::B(vec![5; 16]);
        assert_eq!(space_at(&billed, id, 0).unwrap().account, Some(AccountId::from_bytes([5; 16])));
        billed.0[8] = V::B(vec![5; 3]);
        assert!(matches!(space_at(&billed, id, 0), Err(StoreError::Corrupt(_))), "short account id");
        assert!(matches!(space_at(&space_row(99, 42), id, 0), Err(StoreError::Corrupt(_))), "unknown mode");
        assert!(matches!(space_at(&space_row(1, -1), id, 0), Err(StoreError::Corrupt(_))), "negative bytes");
        assert!(matches!(space_at(&space_row(1 << 20, 0), id, 0), Err(StoreError::Corrupt(_))), "mode past i16");
    }

    #[test]
    fn members_records_and_sessions_check_their_ids() {
        let m = member_at(&Row(vec![V::Null, V::B(vec![1; 16]), V::I(2), V::I(MemberState::Active.code().into())]), 1)
            .unwrap();
        assert_eq!((m.account, m.role, m.state), (AccountId::from_bytes([1; 16]), 2, MemberState::Active));
        assert!(member_at(&Row(vec![V::B(vec![1; 15]), V::I(2), V::I(1)]), 0).is_err(), "short account id");
        assert!(member_at(&Row(vec![V::B(vec![1; 16]), V::I(1 << 20), V::I(1)]), 0).is_err(), "role past u16");

        let row = |to: V| Row(vec![V::I(4), V::B(vec![9; 16]), V::I(11), V::I(1), V::B(b"body".to_vec()), to]);
        let r = record_at(&row(V::Null), 0).unwrap();
        assert_eq!((r.key.coll, r.seq, r.deleted, r.body.as_slice()), (CollectionId(4), Seq(11), true, &b"body"[..]));
        assert_eq!(r.redirect_to, None);
        assert_eq!(record_at(&row(V::B(vec![1; 16])), 0).unwrap().redirect_to, Some(RecordId::from_bytes([1; 16])));
        assert!(record_at(&row(V::B(vec![1; 3])), 0).is_err(), "short redirect target");
        assert!(
            record_at(&Row(vec![V::I(-1), V::B(vec![9; 16]), V::I(1), V::I(0), V::B(vec![]), V::Null]), 0).is_err()
        );

        assert_eq!(session_owner(&[5; 16], None).unwrap(), (AccountId::from_bytes([5; 16]), None));
        assert!(session_owner(&[5; 16], Some(&[1; 3])).is_err(), "short device id");
    }

    #[test]
    fn a_key_page_says_whether_there_is_more() {
        let ev = |seq| Row(vec![V::I(seq), V::I(KeyEventKind::Epoch.code().into()), V::I(1), V::B(vec![])]);
        let page = |rows: &[Row], limit, cut| {
            key_page(rows.iter().map(key_event).collect::<Result<_, _>>().unwrap(), limit, cut, Seq(9))
        };
        let full = page(&[ev(3), ev(5), ev(8)], 2, false);
        assert_eq!((full.events.len(), full.upto, full.has_more), (2, Seq(5), true));
        let cut = page(&[ev(3)], 2, true);
        assert_eq!((cut.events.len(), cut.upto, cut.has_more), (1, Seq(3), true));
        let last = page(&[ev(3)], 2, false);
        assert_eq!((last.events.len(), last.upto, last.has_more), (1, Seq(9), false));
        assert_eq!(sql_u64(u64::MAX), i64::MAX);
    }
}
