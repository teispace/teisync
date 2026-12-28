//! Conversions between `teisync.client.v1` messages and the engine's types. Pure and safe.

use std::collections::BTreeMap;

use teisync::{
    AccountId, ChangeId, ChangeTags, Points, RecordId, Row, Schema, SeriesRead, SpaceGrant, SpaceId, SpaceMode,
    SpaceStatus, SyncStatus, UploadState, Value, Window, keys,
};
use teisync_client_proto::ValueMsg;
use teisync_client_proto::pb::{self, write_op};
use teisync_foundation::{ErrorKind, collect_map};
use teisync_merge::ChangeSet;

/// A failed call's reply.
pub(crate) type Fail = pb::Error;

/// An `Invalid` error.
pub(crate) fn invalid(message: impl Into<String>) -> Fail {
    pb::Error::new(ErrorKind::Invalid, message)
}

/// A 16-byte space id.
pub(crate) fn space(bytes: &[u8]) -> Result<SpaceId, Fail> {
    SpaceId::from_slice(bytes).ok_or_else(|| invalid(format!("space has {} bytes, expected 16", bytes.len())))
}

/// A 16-byte record id.
pub(crate) fn record(bytes: &[u8]) -> Result<RecordId, Fail> {
    RecordId::from_slice(bytes).ok_or_else(|| invalid(format!("record id has {} bytes, expected 16", bytes.len())))
}

/// A change id as bytes; empty when there was no change.
pub(crate) fn change_id(change: Option<ChangeId>) -> Vec<u8> {
    change.map(|c| c.as_bytes().to_vec()).unwrap_or_default()
}

/// Series points from the host (design §9b).
pub(crate) fn points(msg: Option<pb::SeriesPoints>) -> Result<Points, Fail> {
    let msg = msg.ok_or_else(|| invalid("no points"))?;
    Points::new(msg.columns as usize, msg.values).map_err(|e| invalid(e.to_string()))
}

/// A series read for the host.
pub(crate) fn series(read: SeriesRead) -> pb::ReadSeriesReply {
    let parts = read
        .parts
        .into_iter()
        .map(|p| pb::SeriesPart {
            seq: p.seq,
            points: Some(pb::SeriesPoints { columns: p.points.columns() as u32, values: p.points.into_values() }),
        })
        .collect();
    pb::ReadSeriesReply { parts, more: read.more }
}

/// A sealed payload's purpose; an empty signature label is the engine's default.
pub(crate) fn purpose(p: &pb::SealPurpose) -> keys::SealPurpose<'_> {
    let purpose = keys::SealPurpose::new(&p.label);
    if p.sign_label.is_empty() { purpose } else { purpose.signed_as(&p.sign_label) }
}

/// A 16-byte account id.
pub(crate) fn account(bytes: &[u8]) -> Result<AccountId, Fail> {
    AccountId::from_slice(bytes).ok_or_else(|| invalid(format!("account has {} bytes, expected 16", bytes.len())))
}

/// Exactly `N` bytes, such as a 32-byte key.
pub(crate) fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], Fail> {
    bytes.try_into().map_err(|_| invalid(format!("{what} has {} bytes, expected {N}", bytes.len())))
}

/// A member role for the membership log: admin, writer, reader, or an app-defined role id from 4 that the space
/// kind declares (design §14.1 Rules; the server refuses one the kind doesn't).
pub(crate) fn role(role: i32) -> Result<u16, Fail> {
    match pb::Role::try_from(role) {
        Ok(pb::Role::Admin) => Ok(keys::ROLE_ADMIN),
        Ok(pb::Role::Writer) => Ok(keys::ROLE_WRITER),
        Ok(pb::Role::Reader) => Ok(keys::ROLE_READER),
        _ => u16::try_from(role)
            .ok()
            .filter(|r| *r >= 4)
            .ok_or_else(|| invalid(format!("role {role} is not admin, writer, reader or an app's role (4 and up)"))),
    }
}

/// Values by name, such as a subscription's parameters.
pub(crate) fn params(map: BTreeMap<String, ValueMsg>) -> Result<BTreeMap<String, Value>, Fail> {
    Ok(collect_map(map.into_iter().map(|(k, v)| Ok((k, value(Some(v))?))).collect::<Result<_, Fail>>()?))
}

/// A value; an absent message is `Null`.
pub(crate) fn value(msg: Option<ValueMsg>) -> Result<Value, Fail> {
    msg.map_or(Ok(Value::Null), |m| Value::try_from(m).map_err(|e| invalid(e.to_string())))
}

/// One write op, checked and converted before the transaction starts.
#[derive(Debug)]
pub(crate) enum Op {
    Create { coll: String, id: Option<RecordId>, fields: Vec<(String, Value)> },
    Set { coll: String, id: RecordId, field: String, value: Value },
    Resolve { coll: String, id: RecordId, field: String, value: Value },
    Reset { coll: String, id: RecordId, field: String, value: Value },
    Add { coll: String, id: RecordId, field: String, delta: i64 },
    SetAdd { coll: String, id: RecordId, field: String, elem: Value },
    SetRemove { coll: String, id: RecordId, field: String, elem: Value },
    Put { coll: String, id: RecordId, field: String, key: String, value: Value },
    Del { coll: String, id: RecordId, field: String, key: String },
    MapAdd { coll: String, id: RecordId, field: String, key: String, delta: i64 },
    MapSetAdd { coll: String, id: RecordId, field: String, key: String, elem: Value },
    MapSetRemove { coll: String, id: RecordId, field: String, key: String, elem: Value },
    Delete { coll: String, id: RecordId },
    Restore { coll: String, id: RecordId },
    KvPut { coll: String, key: Vec<u8>, value: Value, expires_at: Option<u64> },
    KvDel { coll: String, key: Vec<u8> },
    Append { coll: String, items: Vec<Value> },
    Ensure { coll: String, key: Vec<u8>, fields: Vec<(String, Value)> },
    Redirect { coll: String, id: RecordId, to: RecordId },
}

impl TryFrom<pb::WriteOp> for Op {
    type Error = Fail;

    fn try_from(op: pb::WriteOp) -> Result<Self, Fail> {
        use write_op::Op as W;
        Ok(match op.op.ok_or_else(|| invalid("a write op is empty"))? {
            W::Create(c) => Self::Create {
                id: if c.id.is_empty() { None } else { Some(record(&c.id)?) },
                fields: c.fields.into_iter().map(|(k, v)| Ok((k, value(Some(v))?))).collect::<Result<_, Fail>>()?,
                coll: c.collection,
            },
            W::Set(s) => Self::Set { id: record(&s.id)?, value: value(s.value)?, coll: s.collection, field: s.field },
            W::Resolve(s) => {
                Self::Resolve { id: record(&s.id)?, value: value(s.value)?, coll: s.collection, field: s.field }
            }
            W::Reset(s) => {
                Self::Reset { id: record(&s.id)?, value: value(s.value)?, coll: s.collection, field: s.field }
            }
            W::Add(a) => Self::Add { id: record(&a.id)?, delta: a.delta, coll: a.collection, field: a.field },
            W::SetAdd(e) => {
                Self::SetAdd { id: record(&e.id)?, elem: value(e.elem)?, coll: e.collection, field: e.field }
            }
            W::SetRemove(e) => {
                Self::SetRemove { id: record(&e.id)?, elem: value(e.elem)?, coll: e.collection, field: e.field }
            }
            W::Put(p) => {
                Self::Put { id: record(&p.id)?, value: value(p.value)?, coll: p.collection, field: p.field, key: p.key }
            }
            W::Del(d) => Self::Del { id: record(&d.id)?, coll: d.collection, field: d.field, key: d.key },
            W::MapAdd(a) => {
                Self::MapAdd { id: record(&a.id)?, delta: a.delta, coll: a.collection, field: a.field, key: a.key }
            }
            W::MapSetAdd(e) => Self::MapSetAdd {
                id: record(&e.id)?,
                elem: value(e.elem)?,
                coll: e.collection,
                field: e.field,
                key: e.key,
            },
            W::MapSetRemove(e) => Self::MapSetRemove {
                id: record(&e.id)?,
                elem: value(e.elem)?,
                coll: e.collection,
                field: e.field,
                key: e.key,
            },
            W::Delete(r) => Self::Delete { id: record(&r.id)?, coll: r.collection },
            W::Restore(r) => Self::Restore { id: record(&r.id)?, coll: r.collection },
            W::KvPut(k) => {
                Self::KvPut { value: value(k.value)?, coll: k.collection, key: k.key, expires_at: k.expires_at_ms }
            }
            W::KvDel(k) => Self::KvDel { coll: k.collection, key: k.key },
            W::Append(a) => Self::Append {
                items: a.items.into_iter().map(|v| value(Some(v))).collect::<Result<_, _>>()?,
                coll: a.collection,
            },
            W::Ensure(e) => Self::Ensure {
                fields: e.fields.into_iter().map(|(k, v)| Ok((k, value(Some(v))?))).collect::<Result<_, Fail>>()?,
                coll: e.collection,
                key: e.key,
            },
            W::Redirect(r) => Self::Redirect { id: record(&r.id)?, to: record(&r.to)?, coll: r.collection },
        })
    }
}

/// A row for the wire.
pub(crate) fn row(r: Row) -> pb::Row {
    pb::Row {
        space: r.space.as_bytes().to_vec(),
        id: r.id.as_bytes().to_vec(),
        deleted: r.deleted,
        fields: collect_map(r.fields.into_iter().map(|(k, v)| (k, v.into())).collect()),
        created_hlc: r.created.map_or(0, |s| s.hlc.as_u64()),
        updated_hlc: r.updated.hlc.as_u64(),
        created_by: r.created_by.map(|a| a.to_bytes()).unwrap_or_default(),
        updated_by: r.updated_by.map(|a| a.to_bytes()).unwrap_or_default(),
        redirected_from: r.redirected_from.map(|id| id.as_bytes().to_vec()).unwrap_or_default(),
    }
}

/// A history entry for the wire (#172).
pub(crate) fn history_entry(e: teisync::HistoryEntry) -> pb::HistoryEntry {
    let msg = |v: Value| (v != Value::Null).then(|| v.into());
    pb::HistoryEntry {
        change_id: e.change_id.as_bytes().to_vec(),
        device: e.device.as_bytes().to_vec(),
        author: e.author.map(|a| a.to_bytes()).unwrap_or_default(),
        hlc: e.hlc.as_u64(),
        created: e.created,
        deleted: e.deleted,
        fields: e
            .fields
            .into_iter()
            .map(|f| pb::FieldChange { field: f.field, before: msg(f.before), after: msg(f.after) })
            .collect(),
    }
}

/// What an undo did, for the wire.
pub(crate) fn undone(u: teisync::Undone) -> pb::UndoReply {
    pb::UndoReply {
        undone: u.undone,
        change_id: change_id(u.change),
        space: u.space.map(|s| s.as_bytes().to_vec()).unwrap_or_default(),
        skipped: u
            .skipped
            .into_iter()
            .map(|s| pb::UndoSkip {
                collection: s.collection,
                id: s.id.as_bytes().to_vec(),
                field: s.field,
                reason: s.reason.as_str().into(),
            })
            .collect(),
    }
}

/// A Trash entry for the wire.
pub(crate) fn trash_item(t: teisync::TrashItem) -> pb::TrashItem {
    pb::TrashItem {
        collection: t.collection,
        row: Some(row(t.row)),
        deleted_ms: t.deleted_ms,
        expires_ms: t.expires_ms,
    }
}

/// A window for the wire.
pub(crate) fn window(w: Window) -> pb::Window {
    pb::Window {
        id: w.id,
        stream: w.stream,
        params: collect_map(w.params.into_iter().map(|(k, v)| (k, v.into())).collect()),
        space: w.space.map(|s| s.as_bytes().to_vec()).unwrap_or_default(),
        list_version: w.list_version,
        updated_ms: w.updated_ms,
        error: w.error,
        rows: w.rows.into_iter().map(row).collect(),
        next_cursor: w.next_cursor.unwrap_or_default(),
    }
}

/// What an export wrote or an import read.
pub(crate) fn export_counts(c: teisync::ExportCounts) -> pb::ExportCounts {
    pb::ExportCounts { records: c.records, items: c.items, kv: c.kv, series: c.series, skipped: c.skipped }
}

/// A private space's state for the wire.
pub(crate) fn private_state(s: teisync::PrivateState) -> pb::PrivateState {
    use teisync::PrivateState as S;
    match s {
        S::NotOpened => pb::PrivateState::NotOpened,
        S::Waiting => pb::PrivateState::Waiting,
        S::Private => pb::PrivateState::Private,
        S::NotPrivateOnServer => pb::PrivateState::NotPrivateOnServer,
        S::NotAdmin => pb::PrivateState::NotAdmin,
        S::NotMember => pb::PrivateState::NotMember,
        S::NeedsUpdate => pb::PrivateState::NeedsUpdate,
        // A state this binding doesn't know yet.
        _ => pb::PrivateState::Unspecified,
    }
}

/// An upload's state for the wire.
pub(crate) fn upload_state(s: UploadState) -> pb::UploadState {
    let (phase, attempts, error) = match s {
        UploadState::Queued { attempts, error } => (pb::UploadPhase::Queued, attempts, error),
        UploadState::Done => (pb::UploadPhase::Done, 0, None),
        UploadState::Failed(why) => (pb::UploadPhase::Failed, 0, Some(why)),
    };
    pb::UploadState { phase: phase.into(), attempts, error }
}

/// A member of a private space for the wire. Roles keep their number, known to this library or not.
pub(crate) fn member(identity: keys::SignPublic, m: keys::Member) -> pb::Member {
    pb::Member { identity: identity.0.to_vec(), box_key: m.boxk.0.to_vec(), role: i32::from(m.role) }
}

/// An account card for the wire.
pub(crate) fn card(card: &keys::AccountCard) -> Result<pb::AccountCardReply, Fail> {
    let bytes = card.to_bytes().map_err(|e| pb::Error::new(e.kind(), e.to_string()))?;
    Ok(pb::AccountCardReply { card: bytes, identity: card.identity().0.to_vec() })
}

/// The sync status for the wire.
pub(crate) fn status(s: SyncStatus) -> pb::SyncStatus {
    match s {
        SyncStatus::Stopped => pb::SyncStatus::Stopped,
        SyncStatus::Offline => pb::SyncStatus::Offline,
        SyncStatus::Connecting => pb::SyncStatus::Connecting,
        SyncStatus::Live => pb::SyncStatus::Live,
        SyncStatus::Revoked => pb::SyncStatus::Revoked,
    }
}

/// What changed, with collection names from the schema.
pub(crate) fn changes(schema: &Schema, tags: &ChangeTags) -> pb::ChangesItem {
    let name = |c| schema.by_id(c).map(|c| c.name.clone()).unwrap_or_default();
    pb::ChangesItem {
        records: tags
            .records
            .iter()
            .map(|((s, c), ids)| pb::Touched {
                space: s.as_bytes().to_vec(),
                collection: name(*c),
                ids: ids.iter().map(|id| id.as_bytes().to_vec()).collect(),
            })
            .collect(),
        kv: tags
            .kv
            .iter()
            .map(|(s, c)| pb::Touched { space: s.as_bytes().to_vec(), collection: name(*c), ids: vec![] })
            .collect(),
        lagged: false,
        left_spaces: tags.left.iter().map(|s| s.as_bytes().to_vec()).collect(),
        lost_claims: tags.lost_claims.iter().map(|c| c.as_bytes().to_vec()).collect(),
        outbox: tags.outbox,
    }
}

/// A lost `first_wins` claim for the wire.
pub(crate) fn lost_claim(l: teisync::LostClaim) -> pb::LostClaim {
    pb::LostClaim {
        change_id: l.change.as_bytes().to_vec(),
        space: l.space.as_bytes().to_vec(),
        collection: l.collection,
        id: l.id.as_bytes().to_vec(),
        field: l.field,
        value: Some(l.value.into()),
        winner: Some(l.winner.into()),
        at_ms: l.at_ms,
    }
}

/// A space this device dropped because the account lost access to it.
pub(crate) fn left_space(l: teisync::LeftSpace) -> pb::LeftSpace {
    pb::LeftSpace { space: l.space.as_bytes().to_vec(), kind: l.kind, left_ms: l.left_ms, couldnt_sync: l.couldnt_sync }
}

/// An ephemeral message for the wire; a "left" has no value.
pub(crate) fn ephemeral(e: teisync::Ephemeral) -> pb::Ephemeral {
    pb::Ephemeral {
        space: e.space.as_bytes().to_vec(),
        channel: e.channel,
        device: e.device.as_bytes().to_vec(),
        account: e.account.as_bytes().to_vec(),
        value: e.value.map(Into::into),
        expires_at_ms: e.expires_at_ms,
    }
}

/// What the server did with one ephemeral message sent over HTTP, for the wire.
pub(crate) fn published(p: teisync::Published) -> pb::EphemeralPublished {
    let watchers = p.watchers;
    let (delivery, error) = match p.delivery {
        teisync::Delivery::Sent => (pb::EphemeralDelivery::Sent, None),
        teisync::Delivery::Superseded => (pb::EphemeralDelivery::Superseded, None),
        teisync::Delivery::Dropped => (pb::EphemeralDelivery::Dropped, None),
        teisync::Delivery::Refused { kind, message } => {
            (pb::EphemeralDelivery::Refused, Some(pb::Error::new(kind, message)))
        }
        _ => (pb::EphemeralDelivery::Unspecified, None),
    };
    pb::EphemeralPublished { delivery: delivery.into(), error, watchers }
}

/// A space grant for the wire.
pub(crate) fn grant(g: SpaceGrant) -> pb::SpaceGrant {
    let mode = match g.mode {
        SpaceMode::Private => pb::SpaceMode::Private,
        SpaceMode::Readable => pb::SpaceMode::Readable,
        SpaceMode::Server => pb::SpaceMode::Server,
        _ => pb::SpaceMode::Unspecified,
    };
    let status = match g.status {
        SpaceStatus::Active => pb::SpaceStatus::Active,
        SpaceStatus::ReadOnly => pb::SpaceStatus::ReadOnly,
        SpaceStatus::Frozen => pb::SpaceStatus::Frozen,
        SpaceStatus::Archived => pb::SpaceStatus::Archived,
        SpaceStatus::Deleting => pb::SpaceStatus::Deleting,
        _ => pb::SpaceStatus::Unspecified,
    };
    pb::SpaceGrant {
        space: g.space.as_bytes().to_vec(),
        kind: g.kind,
        mode: mode.into(),
        status: status.into(),
        role: g.role,
        parent: g.parent.map(|p| p.as_bytes().to_vec()).unwrap_or_default(),
    }
}

/// An invitation for the wire. The role keeps its number, known to this library or not.
pub(crate) fn invitation(i: keys::Invitation) -> pb::Invitation {
    pb::Invitation { space: i.space.as_bytes().to_vec(), role: i32::from(i.role), by: i.by.0.to_vec() }
}

/// A local change set for the wire: the collections and records its ops write, in op order, without repeats.
pub(crate) fn local_change(schema: &Schema, c: &ChangeSet) -> pb::LocalChange {
    let name = |id| schema.by_id(id).map(|c| c.name.clone()).unwrap_or_default();
    let space = c.space_id.as_bytes().to_vec();
    let mut records: Vec<pb::Touched> = Vec::new();
    let mut kv: Vec<pb::Touched> = Vec::new();
    for op in &c.ops {
        let collection = name(op.collection());
        // Series ops touch their parent's series, not a record of their own.
        let touched = match op {
            teisync_merge::Op::DeleteSeries { parent, .. } => Some(*parent),
            op => op.series_chunk().map(|(k, _)| k.parent).or_else(|| op.record()),
        };
        match touched {
            Some(rec) => {
                let rec = rec.as_bytes().to_vec();
                match records.iter_mut().find(|t| t.collection == collection) {
                    Some(t) if !t.ids.contains(&rec) => t.ids.push(rec),
                    Some(_) => {}
                    None => records.push(pb::Touched { space: space.clone(), collection, ids: vec![rec] }),
                }
            }
            None if !kv.iter().any(|t| t.collection == collection) => {
                kv.push(pb::Touched { space: space.clone(), collection, ids: vec![] });
            }
            None => {}
        }
    }
    pb::LocalChange {
        change_id: c.change_id.as_bytes().to_vec(),
        space,
        device_seq: c.device_seq.0,
        hlc: c.hlc.as_u64(),
        mutation: c.mutation.as_ref().map(|m| pb::MutationCall {
            name: m.name.clone(),
            version: m.version,
            args: Some(m.args.clone().into()),
        }),
        records,
        kv,
    }
}

/// A record's signature for the wire (design §7.8).
pub(crate) fn record_signature(s: teisync::RecordSignature) -> pb::RecordSignature {
    use teisync::SignatureStatus as S;
    let status = match s.status {
        S::Unsigned => pb::SignatureStatus::Unsigned,
        S::Intact => pb::SignatureStatus::Intact,
        S::Edited => pb::SignatureStatus::Edited,
        S::Invalid => pb::SignatureStatus::Invalid,
        // A status this binding doesn't know yet.
        _ => pb::SignatureStatus::Unspecified,
    };
    pb::RecordSignature {
        status: status.into(),
        device: s.device.map(|d| d.as_bytes().to_vec()).unwrap_or_default(),
        identity: s.identity.map(|k| k.0.to_vec()).unwrap_or_default(),
        signed_ms: s.signed_ms,
        signed: collect_map(s.signed.into_iter().map(|(k, v)| (k, v.into())).collect()),
        edited: s.edited,
        problem: s.problem.unwrap_or_default().into(),
    }
}
