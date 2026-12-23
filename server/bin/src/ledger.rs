//! The deletion ledger (design §6.5, #184): the deletes and removals a restore to an earlier point would bring back,
//! kept outside the database and applied again after a restore.
//!
//! An event feed of the server's own, `teisync.ledger` (a pull feed defined like a configuration's), takes every
//! `record.deleted`, `member.changed`, `space.deleted`, `device.revoked` and `account.erased` event in the transaction
//! of the write that makes it. A worker on each node leases them and writes them, a batch per object, to the file
//! store under `ledger/<epoch>/`, then acknowledges them. So the ledger lives in the file store (S3 or the local
//! disk), which a database restore doesn't roll back.
//!
//! At start, after a restore the ledger wasn't replayed for ([`SyncStore::restore_state`]), the server reads the
//! whole ledger, oldest first, and applies again what the restored database lacks, before it serves:
//!
//! - accounts erased: erased again (memberships end, the spaces only they were in go);
//! - spaces deleted: deleted again;
//! - memberships: each member's latest state in the ledger, where the database has another;
//! - devices revoked: revoked again;
//! - records the app's backend deleted (the admin API, a handler's follow-up, housekeeping) after the restore point:
//!   deleted again, as the server, where the restored log ends before the delete and the record is there. Devices
//!   push their own deletes again themselves.
//!
//! Lines the restored database already has (its own `teisync.ledger` events, delivered or not) are skipped, as is
//! everything older than the newest of them. Trash expiry needs nothing: the next retention pass expires again, by
//! the deletes' stamps, what the restore brought back.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, Clock, DeviceId, RecordId, SpaceId, TenantId};
use teisync_server_core::events::{Actor, FeedKind, OnFull, Origin};
use teisync_server_core::{FeedSpec, ops_from_json};
use teisync_storage::{FeedId, Member, MemberState, OutboxPos, OutboxState, RecordKey, SyncStore};
use tracing::{info, warn};

use crate::BoxError;
use crate::admin::{Admin, Objects};

/// The ledger's feed.
pub(crate) const FEED: &str = "teisync.ledger";

/// Where the ledger's objects go in the file store.
const PREFIX: &str = "ledger";

/// The most events one object holds.
const BATCH: u32 = 500;

/// How long a lease holds the events a worker is writing.
const LEASE_MS: i64 = 60_000;

/// The kinds the ledger keeps.
const KINDS: [&str; 5] = ["record.deleted", "member.changed", "space.deleted", "device.revoked", "account.erased"];

/// The ledger feed's definition: a pull feed only this server reads, that never blocks a write.
pub(crate) fn spec() -> FeedSpec {
    FeedSpec {
        kind: FeedKind::Pull,
        kinds: KINDS.iter().map(|k| (*k).to_owned()).collect(),
        max_pending: Some(1_000_000),
        on_full: OnFull::Drop,
        origin: Origin::Config,
        ..FeedSpec::default()
    }
}

/// One line of a ledger object: an event, with where it stands in the log of the database that made it.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Line {
    /// The database's epoch, in hex.
    epoch: String,
    /// The event's position in that database's outbox.
    pos: u64,
    /// The seq it carries: its change's for a record, the space's head for the others.
    seq: u64,
    /// When it was written (Unix milliseconds).
    created_ms: i64,
    /// The event as feeds get it.
    event: Json,
}

fn hex(b: &[u8]) -> String {
    crate::api_keys::hex(b)
}

/// Starts the worker that writes the ledger feed's events to the file store.
pub(crate) fn start<S: SyncStore>(store: Arc<S>, objects: Arc<dyn Objects>, clock: Arc<dyn Clock>) {
    tokio::spawn(async move {
        loop {
            match drain(&*store, &*objects, &*clock).await {
                Ok(n) if n == BATCH as usize => {}
                Ok(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                Err(e) => {
                    warn!(error = %e, "the deletion ledger couldn't be written; trying again");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

/// Writes one batch of the ledger feed's events to the file store and acknowledges them; returns how many.
pub(crate) async fn drain<S: SyncStore>(
    store: &S,
    objects: &dyn Objects,
    clock: &dyn Clock,
) -> Result<usize, BoxError> {
    let feed = FeedId(FEED.to_owned());
    let now = i64::try_from(clock.now_ms()).unwrap_or(i64::MAX);
    let leased = store.outbox_lease(&feed, now, LEASE_MS, BATCH).await?;
    let Some(first) = leased.first() else { return Ok(0) };
    let epoch = hex(&store.backend_epoch().await?.0);
    let mut body = Vec::new();
    for e in &leased {
        let event: Json = serde_json::from_slice(&e.payload).unwrap_or(Json::Null);
        let line = Line { epoch: epoch.clone(), pos: e.pos.0, seq: e.seq.0, created_ms: e.created_ms, event };
        serde_json::to_writer(&mut body, &line)?;
        body.push(b'\n');
    }
    // Named by when and where it starts: a batch written again after a lost acknowledgement replaces itself.
    let key = format!("{PREFIX}/{epoch}/{:013}-{:020}.jsonl", first.created_ms.max(0), first.pos.0);
    objects.put(&key, body).await?;
    let positions: Vec<OutboxPos> = leased.iter().map(|e| e.pos).collect();
    store.outbox_ack(&feed, &positions, now).await?;
    Ok(leased.len())
}

/// What a replay applied again.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Replayed {
    /// Ledger lines read.
    pub lines: u64,
    /// Accounts erased again.
    pub accounts: u64,
    /// Spaces deleted again.
    pub spaces: u64,
    /// Memberships set back to their latest state.
    pub members: u64,
    /// Devices revoked again.
    pub devices: u64,
    /// Records deleted again.
    pub records: u64,
}

/// After a restore the ledger wasn't replayed for: applies again what the restored database lacks (see the module
/// documentation) and notes the replay. `None` when there was nothing to replay for.
pub(crate) async fn replay<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    objects: &dyn Objects,
) -> Result<Option<Replayed>, BoxError> {
    let store = &admin.store;
    let state = store.restore_state().await?;
    let Some(restored) = state.restored_ms else { return Ok(None) };
    if state.replayed_ms == Some(restored) {
        return Ok(None);
    }
    let mut lines = Vec::new();
    for key in objects.list(PREFIX).await? {
        if !std::path::Path::new(&key).extension().is_some_and(|e| e.eq_ignore_ascii_case("jsonl")) {
            continue;
        }
        let Some(mut body) = objects.get(&key).await? else { continue };
        let mut bytes = Vec::new();
        {
            use futures_util::StreamExt;
            while let Some(part) = body.next().await {
                bytes.extend_from_slice(&part.map_err(|e| e.to_string())?);
            }
        }
        for l in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            match serde_json::from_slice::<Line>(l) {
                Ok(line) => lines.push(line),
                Err(e) => warn!(key, error = %e, "a deletion ledger line doesn't read; skipped"),
            }
        }
    }
    let done = apply(admin, lines, since(&**store).await?).await?;
    store.set_ledger_replayed(restored).await?;
    Ok(Some(done))
}

/// When the newest ledger event the restored database holds was written: the ledger lines up to it are in it.
async fn since<S: SyncStore>(store: &S) -> Result<i64, BoxError> {
    let feed = FeedId(FEED.to_owned());
    let mut newest = i64::MIN;
    for state in [OutboxState::Pending, OutboxState::Delivered, OutboxState::Dead] {
        let mut after = OutboxPos::ZERO;
        loop {
            let page = store.outbox_read(&feed, state, after, 1000).await?;
            let Some(last) = page.last() else { break };
            after = last.pos;
            newest = page.iter().map(|e| e.created_ms).fold(newest, i64::max);
            if page.len() < 1000 {
                break;
            }
        }
    }
    Ok(newest)
}

/// A field of an event, as text.
fn text<'a>(event: &'a Json, field: &str) -> Option<&'a str> {
    event.get(field).and_then(Json::as_str)
}

fn parsed<T: std::str::FromStr>(event: &Json, field: &str) -> Option<T> {
    text(event, field).and_then(|s| s.parse().ok())
}

/// Applies the ledger `lines` written after `since` (Unix milliseconds) to the database `admin` writes to.
async fn apply<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    mut lines: Vec<Line>,
    since: i64,
) -> Result<Replayed, BoxError> {
    let mut done = Replayed { lines: lines.len() as u64, ..Replayed::default() };
    lines.retain(|l| l.created_ms > since);
    lines.sort_by_key(|l| (l.created_ms, l.pos));
    let current = hex(&admin.store.backend_epoch().await?.0);
    // The database the restore went back on: the latest epoch the ledger has besides the current one. Record seqs
    // compare with the restored log only for its lines.
    let before = lines.iter().rev().find(|l| l.epoch != current).map(|l| l.epoch.clone());
    let mut erased: BTreeMap<(TenantId, AccountId), String> = BTreeMap::new();
    let mut gone: BTreeSet<(TenantId, SpaceId)> = BTreeSet::new();
    let mut members: BTreeMap<(TenantId, SpaceId, AccountId), Member> = BTreeMap::new();
    let mut revoked: BTreeSet<(TenantId, AccountId, DeviceId)> = BTreeSet::new();
    let mut deleted: BTreeMap<(TenantId, SpaceId, String, RecordId), u64> = BTreeMap::new();
    for l in &lines {
        let e = &l.event;
        let Some(tenant) = parsed::<TenantId>(e, "tenant") else { continue };
        match text(e, "kind") {
            Some("account.erased") => {
                if let Some(account) = parsed(e, "account") {
                    erased.insert((tenant, account), text(e, "subject").unwrap_or_default().to_owned());
                }
            }
            Some("space.deleted") => gone.extend(parsed(e, "space").map(|s| (tenant, s))),
            Some("device.revoked") => {
                if let (Some(account), Some(device)) = (parsed(e, "account"), parsed(e, "device")) {
                    revoked.insert((tenant, account, device));
                }
            }
            Some("member.changed") => {
                let (Some(space), Some(m)) = (parsed::<SpaceId>(e, "space"), e.get("member")) else { continue };
                let account = m.get("account").and_then(Json::as_str).and_then(|a| a.parse().ok());
                let role = m.get("role").and_then(Json::as_u64).and_then(|r| u16::try_from(r).ok());
                let state = m.get("state").and_then(Json::as_str).and_then(state_of);
                if let (Some(account), Some(role), Some(state)) = (account, role, state) {
                    members.insert((tenant, space, account), Member { account, role, state });
                }
            }
            Some("record.deleted") if Some(&l.epoch) == before.as_ref() && text(e, "source") != Some("device") => {
                let (Some(space), Some(coll), Some(rec)) =
                    (parsed(e, "space"), text(e, "collection"), parsed(e, "record"))
                else {
                    continue;
                };
                deleted.insert((tenant, space, coll.to_owned(), rec), l.seq);
            }
            _ => {}
        }
    }
    for ((tenant, account), subject) in erased {
        if admin.erase(tenant, account, &subject).await.map_err(|_| "erasing an account again failed")?.is_some() {
            done.accounts += 1;
        }
    }
    for (tenant, space) in gone {
        if let Some(info) = admin.store.space(tenant, space).await? {
            admin.remove_space(tenant, &info, Actor::system()).await.map_err(|_| "deleting a space again failed")?;
            done.spaces += 1;
        }
    }
    for ((tenant, space, account), member) in members {
        if admin.store.space(tenant, space).await?.is_none() {
            continue;
        }
        let now = admin.store.members(tenant, space).await?.into_iter().find(|m| m.account == account);
        if now != Some(member) {
            admin.write_members(tenant, space, &[member], Actor::system()).await?;
            done.members += 1;
        }
    }
    for (tenant, account, device) in revoked {
        if admin.gw.server.revoke_device_as(tenant, account, device, Actor::system()).await? {
            admin.gw.publish_device_removed(tenant, account, device).await;
            done.devices += 1;
        }
    }
    let schema = admin.gw.server.schema().cloned();
    for ((tenant, space, coll, rec), seq) in deleted {
        let Some(c) = schema.as_deref().and_then(|s| s.collection(&coll)) else { continue };
        let Ok(head) = admin.store.space_head(tenant, space).await else { continue };
        let rows = admin.store.records(tenant, space, &[RecordKey { coll: c.id, rec }]).await?;
        // In the restored log already, or not there (made after the restore point, and gone again).
        if seq <= head.seq.0 || rows.first().is_none_or(|r| r.as_ref().is_none_or(|r| r.deleted)) {
            continue;
        }
        let Some(schema) = schema.as_deref() else { continue };
        let op = serde_json::json!([{ "op": "delete", "collection": coll, "id": rec.to_string() }]);
        let ops = ops_from_json(schema, &op).map_err(|(_, why)| why)?;
        let pushed = admin.gw.server.write_as_server(tenant, space, ops).await?;
        admin.gw.publish(tenant, pushed).await;
        done.records += 1;
    }
    Ok(done)
}

fn state_of(name: &str) -> Option<MemberState> {
    Some(match name {
        "invited" => MemberState::Invited,
        "active" => MemberState::Active,
        "left" => MemberState::Left,
        "removed" => MemberState::Removed,
        "requested" => MemberState::Requested,
        "banned" => MemberState::Banned,
        _ => return None,
    })
}

/// At start: replays the ledger when a restore calls for it (before the server serves), then starts its worker.
pub(crate) async fn at_start<S: SyncStore, A: Authenticator, B: Bus>(
    store: &Arc<S>,
    gw: &Arc<teisync_gateway::Gateway<S, A, B>>,
    issuers: std::collections::HashMap<TenantId, Vec<crate::admin::Issuer>>,
    objects: &Arc<dyn Objects>,
    clock: &Arc<dyn Clock>,
) -> Result<(), BoxError> {
    let replayer = Admin {
        store: store.clone(),
        gw: gw.clone(),
        token: None,
        tenant_tokens: Vec::new(),
        residency: crate::admin::Residency::default(),
        issuers,
        objects: Some(objects.clone()),
    };
    replay_at_start(&replayer, &**objects).await?;
    start(store.clone(), objects.clone(), clock.clone());
    Ok(())
}

/// Replays the ledger at start when a restore calls for it, and logs what it did.
pub(crate) async fn replay_at_start<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    objects: &dyn Objects,
) -> Result<(), BoxError> {
    if let Some(r) = replay(admin, objects).await? {
        info!(
            lines = r.lines,
            accounts = r.accounts,
            spaces = r.spaces,
            members = r.members,
            devices = r.devices,
            records = r.records,
            "the deletion ledger was applied again after a restore"
        );
    }
    Ok(())
}
