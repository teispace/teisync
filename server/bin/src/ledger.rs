//! The deletion ledger (design §6.5, #184): the deletes and removals a restore to an earlier point would bring back,
//! kept outside the database and applied again after a restore.
//!
//! An event feed of the server's own, `teisync.ledger` (a pull feed defined like a configuration's), takes every
//! `record.deleted`, `member.changed`, `space.deleted`, `device.revoked` and `account.erased` event in the transaction
//! of the write that makes it. A worker on each node leases them and writes them, a batch per object, to the file
//! store under `ledger/<epoch>/`, then acknowledges them. The events of an object the store refuses go one to an object,
//! so one event that is always refused holds back only the later ones of its own space; it is tried again until it is
//! written. So the ledger lives in the file store (S3 or the local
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
use sha2::{Digest as _, Sha256};
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, Clock, DeviceId, RecordId, SpaceId, TenantId};
use teisync_server_core::events::{Actor, FeedKind, OnFull, Origin};
use teisync_server_core::{FeedSpec, ops_from_json};
use teisync_storage::{FeedId, Member, MemberState, OutboxPos, OutboxState, RecordKey, SpaceMode, SyncStore};
use tracing::{info, warn};

use crate::BoxError;
use crate::admin::{Admin, Objects};

/// The ledger's feed.
pub(crate) const FEED: &str = "teisync.ledger";

/// Where the ledger's objects go in the file store.
const PREFIX: &str = "ledger";

/// The most events one object holds.
const BATCH: u32 = 500;

/// How long a lease holds the events a worker is writing: a node stopped while it held one leaves that space's later
/// events waiting this long.
const LEASE_MS: i64 = 15_000;

/// The longest an event refused on its own waits before it is tried again.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The kinds the ledger keeps.
const KINDS: [&str; 5] = ["record.deleted", "member.changed", "space.deleted", "device.revoked", "account.erased"];

/// The ledger feed's definition: a pull feed only this server reads. A ledger that can't be written for long (a
/// million events behind) holds the writes that would add to it back (`retry`) rather than miss a delete.
pub(crate) fn spec() -> FeedSpec {
    FeedSpec {
        kind: FeedKind::Pull,
        kinds: KINDS.iter().map(|k| (*k).to_owned()).collect(),
        max_pending: Some(1_000_000),
        on_full: OnFull::Block,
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
        let mut alone = 0;
        loop {
            match drain_all(&*store, &*objects, &*clock, &mut alone).await {
                Ok(()) => tokio::time::sleep(Duration::from_secs(2)).await,
                Err(e) => {
                    warn!(error = %e, "the deletion ledger couldn't be written; trying again");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

/// Writes the ledger feed's due events to the file store, a batch at a time, until none is left. (A batch of large events
/// is short of [`BATCH`] though more wait.)
async fn drain_all<S: SyncStore>(
    store: &S,
    objects: &dyn Objects,
    clock: &dyn Clock,
    alone: &mut usize,
) -> Result<(), BoxError> {
    while drain(store, objects, clock, alone).await? > 0 {}
    Ok(())
}

/// Writes one batch of the ledger feed's events to the file store and acknowledges them; returns how many. `alone` is how
/// many events go one to an object before the next batch: as many as the last refused batch held.
async fn drain<S: SyncStore>(
    store: &S,
    objects: &dyn Objects,
    clock: &dyn Clock,
    alone: &mut usize,
) -> Result<usize, BoxError> {
    let feed = FeedId(FEED.to_owned());
    let now = i64::try_from(clock.now_ms()).unwrap_or(i64::MAX);
    let leased = store.outbox_lease(&feed, now, LEASE_MS, if *alone > 0 { 1 } else { BATCH }).await?;
    let Some(first) = leased.first() else {
        *alone = 0;
        return Ok(0);
    };
    let epoch = hex(&store.backend_epoch().await?.0);
    let mut body = Vec::new();
    for e in &leased {
        let mut event: Json = serde_json::from_slice(&e.payload).unwrap_or(Json::Null);
        // An erased account's subject (often an email) never goes to the ledger: its id is all a replay needs.
        if let Some(o) = event.as_object_mut() {
            o.remove("subject");
        }
        let line = Line { epoch: epoch.clone(), pos: e.pos.0, seq: e.seq.0, created_ms: e.created_ms, event };
        serde_json::to_writer(&mut body, &line)?;
        body.push(b'\n');
    }
    // Named by when and where it starts, and by what it holds: a batch written again after a lost acknowledgement
    // replaces itself, and no object replaces one with other events (another node may lease some of these when a put
    // outlasts its lease).
    let holds = hex(Sha256::digest(&body).get(..8).unwrap_or_default());
    let key = format!("{PREFIX}/{epoch}/{:013}-{:020}-{holds}.jsonl", first.created_ms.max(0), first.pos.0);
    let positions: Vec<OutboxPos> = leased.iter().map(|e| e.pos).collect();
    if let Err(e) = objects.put(&key, body).await {
        let mut retry_ms = now;
        if leased.len() > 1 {
            *alone = leased.len();
        } else {
            *alone = alone.saturating_sub(1);
            let wait = crate::events::backoff(first.attempts, MAX_BACKOFF);
            retry_ms = now.saturating_add(i64::try_from(wait.as_millis()).unwrap_or(i64::MAX));
        }
        store.outbox_fail(&feed, &positions, Some(retry_ms), &e, now).await?;
        return Err(e.into());
    }
    *alone = alone.saturating_sub(leased.len());
    store.outbox_ack(&feed, &positions, now).await?;
    Ok(leased.len())
}

/// What a replay applied again.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Replayed {
    /// Ledger lines read.
    pub lines: u64,
    /// Lines the restored database lacked.
    pub lacked: u64,
    /// Accounts erased again.
    pub accounts: u64,
    /// Spaces deleted again.
    pub spaces: u64,
    /// Members removed again.
    pub members: u64,
    /// Devices revoked again.
    pub devices: u64,
    /// Records deleted again.
    pub records: u64,
    /// What couldn't be applied (logged one by one).
    pub failed: u64,
}

/// A replay due after a restore, worked out at start before anything writes: the restore it is for, the epoch the
/// restored database had, and the ledger events that database holds (its own `teisync.ledger` outbox rows).
pub(crate) struct Due {
    restored_ms: i64,
    from: Option<String>,
    kept: BTreeSet<u64>,
    newest_ms: Option<i64>,
}

/// [`due`], when the server keeps a ledger (`on`: it has a file store).
pub(crate) async fn due_with<S: SyncStore>(store: &S, on: bool) -> Result<Option<Due>, BoxError> {
    if on { due(store).await } else { Ok(None) }
}

/// The replay due after a restore the ledger wasn't applied for, if any. Read before any task writes, so the
/// outbox rows it reads are the restored database's own.
pub(crate) async fn due<S: SyncStore>(store: &S) -> Result<Option<Due>, BoxError> {
    let state = store.restore_state().await?;
    let Some(restored_ms) = state.restored_ms else { return Ok(None) };
    if state.replayed_ms == Some(restored_ms) {
        return Ok(None);
    }
    let feed = FeedId(FEED.to_owned());
    let (mut kept, mut newest_ms) = (BTreeSet::new(), None::<i64>);
    for state in [OutboxState::Pending, OutboxState::Delivered, OutboxState::Dead] {
        let mut after = OutboxPos::ZERO;
        loop {
            let page = store.outbox_read(&feed, state, after, 1000).await?;
            let Some(last) = page.last() else { break };
            after = last.pos;
            for e in &page {
                kept.insert(e.pos.0);
                newest_ms = Some(newest_ms.map_or(e.created_ms, |n| n.max(e.created_ms)));
            }
        }
    }
    Ok(Some(Due { restored_ms, from: state.restored_from.map(|e| hex(&e)), kept, newest_ms }))
}

/// Applies the ledger again for `due` (see the module documentation) and notes the replay. What can't be applied is
/// logged and counted, and the rest goes on: the server starts either way.
pub(crate) async fn replay<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    objects: &dyn Objects,
    due: Due,
) -> Result<Replayed, BoxError> {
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
    let mut done = Replayed { lines: lines.len() as u64, ..Replayed::default() };
    let current = hex(&admin.store.backend_epoch().await?.0);
    let (lacked, from) = lacked(lines, &due, &current);
    done.lacked = lacked.len() as u64;
    apply(admin, &lacked, from.as_deref(), &mut done).await?;
    // Something that couldn't be applied: the next start tries the whole replay again (each step holds when done
    // twice).
    if done.failed == 0 {
        admin.store.set_ledger_replayed(due.restored_ms).await?;
    }
    Ok(done)
}

/// The ledger lines the restored database lacks, oldest first. The epoch it had (else the latest one the ledger has
/// besides the current one), returned too: the lines its outbox doesn't hold, above the oldest it still holds (older ones were
/// purged after delivery). Other epochs before the current one: the lines written after its newest ledger event.
/// The current epoch's: none (written since the restore).
fn lacked(mut lines: Vec<Line>, due: &Due, current: &str) -> (Vec<Line>, Option<String>) {
    let known = |e: &str| lines.iter().any(|l| l.epoch == e);
    let from = due.from.clone().filter(|f| known(f)).or_else(|| {
        let latest = lines.iter().filter(|l| l.epoch != current).max_by_key(|l| (l.created_ms, l.pos));
        latest.map(|l| l.epoch.clone())
    });
    let oldest = due.kept.first().copied();
    lines.retain(|l| {
        if l.epoch == current {
            false
        } else if Some(&l.epoch) == from.as_ref() {
            !due.kept.contains(&l.pos) && oldest.is_none_or(|o| l.pos > o)
        } else {
            due.newest_ms.is_none_or(|n| l.created_ms > n)
        }
    });
    lines.sort_by_key(|l| (l.created_ms, l.pos));
    (lines, from)
}

/// A field of an event, as text.
fn text<'a>(event: &'a Json, field: &str) -> Option<&'a str> {
    event.get(field).and_then(Json::as_str)
}

fn parsed<T: std::str::FromStr>(event: &Json, field: &str) -> Option<T> {
    text(event, field).and_then(|s| s.parse().ok())
}

/// What the lines ask for, each the last word on its subject.
#[derive(Default, Debug, PartialEq)]
struct Asked {
    erased: BTreeSet<(TenantId, AccountId)>,
    gone: BTreeSet<(TenantId, SpaceId)>,
    members: BTreeMap<(TenantId, SpaceId, AccountId), Member>,
    revoked: BTreeSet<(TenantId, AccountId, DeviceId)>,
    /// By record: the delete's seq when it is of the restored database's epoch (it compares with that log), and
    /// when it was made.
    deleted: BTreeMap<RecordAt, (Option<u64>, u64)>,
}

/// A record, by tenant, space, collection name and id.
type RecordAt = (TenantId, SpaceId, String, RecordId);

fn asked(lines: &[Line], from: Option<&str>) -> Asked {
    let mut a = Asked::default();
    for l in lines {
        let e = &l.event;
        let Some(tenant) = parsed::<TenantId>(e, "tenant") else { continue };
        match text(e, "kind") {
            Some("account.erased") => a.erased.extend(parsed(e, "account").map(|acc| (tenant, acc))),
            Some("space.deleted") => a.gone.extend(parsed(e, "space").map(|s| (tenant, s))),
            Some("device.revoked") => {
                if let (Some(account), Some(device)) = (parsed(e, "account"), parsed(e, "device")) {
                    a.revoked.insert((tenant, account, device));
                }
            }
            Some("member.changed") => {
                let (Some(space), Some(m)) = (parsed::<SpaceId>(e, "space"), e.get("member")) else { continue };
                let account = m.get("account").and_then(Json::as_str).and_then(|a| a.parse().ok());
                let role = m.get("role").and_then(Json::as_u64).and_then(|r| u16::try_from(r).ok());
                let state = m.get("state").and_then(Json::as_str).and_then(state_of);
                if let (Some(account), Some(role), Some(state)) = (account, role, state) {
                    a.members.insert((tenant, space, account), Member { account, role, state });
                }
            }
            // Devices push their own deletes again.
            Some("record.deleted") if text(e, "source") != Some("device") => {
                let (Some(space), Some(coll), Some(rec)) =
                    (parsed(e, "space"), text(e, "collection"), parsed(e, "record"))
                else {
                    continue;
                };
                let at = e.get("at_ms").and_then(Json::as_u64).unwrap_or(0);
                let seq = (Some(l.epoch.as_str()) == from).then_some(l.seq);
                a.deleted.insert((tenant, space, coll.to_owned(), rec), (seq, at));
            }
            _ => {}
        }
    }
    a
}

/// Counts and logs one thing a replay couldn't apply.
fn failed(done: &mut Replayed, what: &str, e: &dyn std::fmt::Display) {
    done.failed += 1;
    warn!(what, error = %e, "the deletion ledger couldn't apply this again after a restore");
}

/// Applies `lines` again to the database `admin` writes to.
async fn apply<S: SyncStore, A: Authenticator, B: Bus>(
    admin: &Admin<S, A, B>,
    lines: &[Line],
    from: Option<&str>,
    done: &mut Replayed,
) -> Result<(), BoxError> {
    let a = asked(lines, from);
    for (tenant, account) in a.erased {
        match admin.erase(tenant, account, "").await {
            Ok(Some(_)) => done.accounts += 1,
            Ok(None) => {}
            Err(_) => failed(done, "account.erased", &account),
        }
    }
    for (tenant, space) in a.gone {
        if let Some(info) = admin.store.space(tenant, space).await? {
            match admin.remove_space(tenant, &info, Actor::system()).await {
                Ok(_) => done.spaces += 1,
                Err(_) => failed(done, "space.deleted", &space),
            }
        }
    }
    // Only what ends a membership: one that began or changed after the restore point is a write the restore lost,
    // like others. Private spaces' members are in their signed log, which their devices post again.
    for ((tenant, space, account), member) in a.members {
        if !matches!(member.state, MemberState::Removed | MemberState::Banned | MemberState::Left) {
            continue;
        }
        let Some(info) = admin.store.space(tenant, space).await? else { continue };
        if info.mode == SpaceMode::Private {
            continue;
        }
        let now = admin.store.members(tenant, space).await?.into_iter().find(|m| m.account == account);
        // A ban holds whatever the row says now (none, left, removed); a removal or a leave ends what goes on.
        let due = match member.state {
            MemberState::Banned => now.is_none_or(|m| m.state != MemberState::Banned),
            _ => now.is_some_and(|m| {
                matches!(m.state, MemberState::Active | MemberState::Invited | MemberState::Requested)
            }),
        };
        if due {
            match admin.write_members(tenant, space, &[member], Actor::system()).await {
                Ok(()) => done.members += 1,
                Err(e) => failed(done, "member.changed", &e),
            }
        }
    }
    for (tenant, account, device) in a.revoked {
        match admin.gw.server.revoke_device_as(tenant, account, device, Actor::system()).await {
            Ok(true) => {
                admin.gw.publish_device_removed(tenant, account, device).await;
                done.devices += 1;
            }
            Ok(false) => {}
            Err(e) => failed(done, "device.revoked", &e),
        }
    }
    let schema = admin.gw.server.schema().cloned();
    for ((tenant, space, coll, rec), (seq, at_ms)) in a.deleted {
        let Some(schema) = schema.as_deref() else { break };
        let Some(c) = schema.collection(&coll) else { continue };
        let Ok(head) = admin.store.space_head(tenant, space).await else { continue };
        let rows = admin.store.records(tenant, space, &[RecordKey { coll: c.id, rec }]).await?;
        // In the restored log already (a seq of its own log), or not there (made after the restore point, and gone
        // again), or deleted already.
        if seq.is_some_and(|s| s <= head.seq.0) || rows.first().is_none_or(|r| r.as_ref().is_none_or(|r| r.deleted)) {
            continue;
        }
        let op = serde_json::json!([{ "op": "delete", "collection": coll, "id": rec.to_string() }]);
        let ops = match ops_from_json(schema, &op) {
            Ok(ops) => ops,
            Err((_, why)) => {
                failed(done, "record.deleted", &why);
                continue;
            }
        };
        // Stamped when it was first written: a later write a device pushes again still wins.
        match admin.gw.server.write_as_server_at(tenant, space, ops, Some(at_ms).filter(|a| *a > 0)).await {
            Ok(pushed) => {
                admin.gw.publish(tenant, pushed).await;
                done.records += 1;
            }
            Err(e) => failed(done, "record.deleted", &e),
        }
    }
    Ok(())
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

/// At start, once the server is built and before it serves: applies the ledger again when `due` says a restore
/// calls for it, logs what it did, then starts the ledger's worker.
pub(crate) async fn at_start<S: SyncStore, A: Authenticator, B: Bus>(
    store: &Arc<S>,
    gw: &Arc<teisync_gateway::Gateway<S, A, B>>,
    issuers: std::collections::HashMap<TenantId, Vec<crate::admin::Issuer>>,
    (objects, due): (Option<&Arc<dyn Objects>>, Option<Due>),
    clock: &Arc<dyn Clock>,
) -> Result<(), BoxError> {
    let Some(objects) = objects else { return Ok(()) };
    if let Some(due) = due {
        let replayer = Admin {
            store: store.clone(),
            gw: gw.clone(),
            token: None,
            tenant_tokens: Vec::new(),
            residency: crate::admin::Residency::default(),
            issuers,
            objects: Some(objects.clone()),
        };
        let r = replay(&replayer, &**objects, due).await?;
        info!(
            lines = r.lines,
            lacked = r.lacked,
            accounts = r.accounts,
            spaces = r.spaces,
            members = r.members,
            devices = r.devices,
            records = r.records,
            failed = r.failed,
            "the deletion ledger was applied again after a restore"
        );
    }
    start(store.clone(), objects.clone(), clock.clone());
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use teisync_blobstore::ObjectStream;
    use teisync_foundation::SystemClock;
    use teisync_storage::{NewOutboxEvent, NewSpace};
    use teisync_storage_sqlite::SqliteStore;

    use super::*;

    /// The lines of each object put, and what an object it always refuses holds.
    #[derive(Default)]
    struct Puts(Mutex<Vec<usize>>, Option<&'static str>);

    type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

    impl Objects for Puts {
        fn delete_prefix<'a>(&'a self, _: &'a str) -> Answer<'a, u64> {
            Box::pin(async { Ok(0) })
        }
        fn put<'a>(&'a self, _: &'a str, bytes: Vec<u8>) -> Answer<'a, ()> {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if self.1.is_some_and(|bad| text.contains(bad)) {
                return Box::pin(async { Err("refused".to_owned()) });
            }
            self.0.lock().unwrap().push(bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count());
            Box::pin(async { Ok(()) })
        }
        fn list<'a>(&'a self, _: &'a str) -> Answer<'a, Vec<String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn get<'a>(&'a self, _: &'a str) -> Answer<'a, Option<ObjectStream>> {
            Box::pin(async { Ok(None) })
        }
    }

    /// Large events come a few MiB a read: the ledger takes every one without waiting, and a replay after a restore
    /// counts every one the restored database has.
    #[tokio::test]
    async fn large_events_are_all_written_and_all_found_after_a_restore() {
        let (store, path) = outbox().await;
        space_with(&store, &vec!["x".repeat(1 << 20); 20]).await;

        store.new_epoch(2).await.unwrap();
        assert_eq!(due(&store).await.unwrap().unwrap().kept.len(), 20);

        let puts = Puts::default();
        drain_all(&store, &puts, &SystemClock, &mut 0).await.unwrap();
        let puts = puts.0.into_inner().unwrap();
        assert_eq!((puts.iter().sum::<usize>(), puts.len()), (20, 3), "{puts:?}");
        close(store, &path);
    }

    /// An event the store always refuses holds back its own space's later events, and no other's; it is tried again, and
    /// written once the store takes it.
    #[tokio::test]
    async fn an_event_the_store_refuses_holds_back_only_its_space() {
        let (store, path) = outbox().await;
        for n in 0..20 {
            let id = if n == 7 { "no hex".to_owned() } else { format!("good {n}") };
            space_with(&store, &[id, "after".to_owned()]).await;
        }
        let clock = Later(AtomicU64::new(1_000));
        let mut puts = Puts(Mutex::default(), Some("no hex"));
        let mut alone = 0;
        let mut failed = 0;
        // The worker's rounds, one every few seconds.
        for _ in 0..10 {
            failed += usize::from(drain_all(&store, &puts, &clock, &mut alone).await.is_err());
            clock.0.fetch_add(5_000, Ordering::Relaxed);
        }
        assert!(failed >= 2, "the batch, then the event");
        assert_eq!(puts.0.lock().unwrap().iter().sum::<usize>(), 38);
        let feed = FeedId(FEED.to_owned());
        let left = store.outbox_read(&feed, OutboxState::Pending, OutboxPos::ZERO, 100).await.unwrap();
        assert_eq!(left.len(), 2);

        puts.1 = None;
        clock.0.fetch_add(60_000, Ordering::Relaxed);
        drain_all(&store, &puts, &clock, &mut alone).await.unwrap();
        assert_eq!(puts.0.lock().unwrap().iter().sum::<usize>(), 40);
        close(store, &path);
    }

    /// Objects by key, each put when the test says so.
    #[derive(Default)]
    struct Slow(Mutex<BTreeMap<String, Vec<u8>>>, Mutex<Vec<tokio::sync::oneshot::Sender<()>>>);

    impl Slow {
        /// Waits until `n` puts wait.
        async fn waiting(&self, n: usize) {
            while self.1.lock().unwrap().len() < n {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        /// Lets the put that waited longest through.
        fn land(&self) {
            self.1.lock().unwrap().remove(0).send(()).unwrap();
        }
    }

    impl Objects for Slow {
        fn delete_prefix<'a>(&'a self, _: &'a str) -> Answer<'a, u64> {
            Box::pin(async { Ok(0) })
        }
        fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> Answer<'a, ()> {
            let (go, wait) = tokio::sync::oneshot::channel();
            self.1.lock().unwrap().push(go);
            Box::pin(async move {
                wait.await.unwrap();
                self.0.lock().unwrap().insert(key.to_owned(), bytes);
                Ok(())
            })
        }
        fn list<'a>(&'a self, _: &'a str) -> Answer<'a, Vec<String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn get<'a>(&'a self, _: &'a str) -> Answer<'a, Option<ObjectStream>> {
            Box::pin(async { Ok(None) })
        }
    }

    /// A batch takes longer to put than its lease lasts, and another node puts its first event alone meanwhile. Every
    /// event acknowledged stays in the ledger, whichever object lands last.
    #[tokio::test]
    async fn an_object_never_replaces_one_that_holds_more() {
        for batch_first in [true, false] {
            let (store, path) = outbox().await;
            let ids: Vec<String> = (0..10).map(|n| format!("event {n}")).collect();
            space_with(&store, &ids).await;
            let (clock, slow) = (Later(AtomicU64::new(1_000)), Slow::default());
            let (mut none, mut one) = (0, 1);
            let mut batch = Box::pin(drain(&store, &slow, &clock, &mut none));
            tokio::select! { _ = &mut batch => panic!(), () = slow.waiting(1) => {} }
            clock.0.fetch_add(LEASE_MS as u64 + 1, Ordering::Relaxed);
            let mut alone = Box::pin(drain(&store, &slow, &clock, &mut one));
            tokio::select! { _ = &mut alone => panic!(), () = slow.waiting(2) => {} }
            if !batch_first {
                slow.1.lock().unwrap().reverse();
            }
            slow.land();
            slow.land();
            let (batch, alone) = tokio::join!(batch, alone);
            assert_eq!((batch.unwrap(), alone.unwrap()), (10, 1));

            let left = store.outbox_read(&FeedId(FEED.to_owned()), OutboxState::Pending, OutboxPos::ZERO, 100).await;
            assert_eq!(left.unwrap(), []);
            let objects = slow.0.into_inner().unwrap();
            let kept: BTreeSet<String> = objects
                .values()
                .flat_map(|o| o.split(|b| *b == b'\n').filter(|l| !l.is_empty()))
                .map(|l| serde_json::from_slice::<Line>(l).unwrap().event["id"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(kept, ids.into_iter().collect());
            close(store, &path);
        }
    }

    /// Lines that are in the ledger twice (a batch written again, under another name by another node) ask for what they
    /// ask for once, whatever order they are read in.
    #[test]
    fn a_line_read_twice_counts_once() {
        let (tenant, space) = (TenantId::new_random(), SpaceId::new_v7(1));
        let (account, rec) = (AccountId::new_random(), RecordId::new_v7(2));
        let member = |state: &str| {
            serde_json::json!({ "kind": "member.changed", "tenant": tenant.to_string(), "space": space.to_string(),
                "member": { "account": account.to_string(), "state": state, "role": 1 } })
        };
        let deleted = serde_json::json!({ "kind": "record.deleted", "tenant": tenant.to_string(),
            "space": space.to_string(), "collection": "note", "record": rec.to_string(), "source": "server" });
        let erased = serde_json::json!({ "kind": "account.erased", "tenant": tenant.to_string(),
            "account": account.to_string() });
        let events = [member("active"), member("removed"), deleted, erased];
        let lines: Vec<Line> = (1..)
            .zip(events)
            .map(|(pos, event)| Line { epoch: "a".into(), pos, seq: pos, created_ms: 7, event })
            .collect();
        let due = || Due { restored_ms: 9, from: Some("a".into()), kept: BTreeSet::new(), newest_ms: None };
        let once = asked(&lacked(lines.clone(), &due(), "b").0, Some("a"));
        assert_eq!((once.members.len(), once.deleted.len(), once.erased.len()), (1, 1, 1));
        assert!(once.members.values().all(|m| m.state == MemberState::Removed));
        let twice = lines.iter().rev().chain(&lines).cloned().collect();
        assert_eq!(asked(&lacked(twice, &due(), "b").0, Some("a")), once);
    }

    struct Later(AtomicU64);

    impl Clock for Later {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    /// A database with the ledger's feed.
    async fn outbox() -> (SqliteStore, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("teisync-ledger-{}.db", uuid::Uuid::new_v4()));
        let store = SqliteStore::open(&path).await.unwrap();
        store.migrate().await.unwrap();
        store.feed_put(&FeedId(FEED.to_owned()), "{}", 1).await.unwrap();
        (store, path)
    }

    /// A space whose creation made events with these ids.
    async fn space_with(store: &SqliteStore, ids: &[String]) {
        let event = |id: &String| NewOutboxEvent {
            feed: FeedId(FEED.to_owned()),
            entry: None,
            at_ms: 1,
            payload: serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap(),
        };
        let space = NewSpace {
            account: None,
            capped: false,
            id: SpaceId::new_v7(1),
            kind: "t".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![],
        };
        store.create_space_with(TenantId::new_random(), space, ids.iter().map(event).collect()).await.unwrap();
    }

    fn close(store: SqliteStore, path: &std::path::Path) {
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}
