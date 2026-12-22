//! The sync inspector (#194, design §14.2 B7): what an operator needs to debug "my phone doesn't sync", without
//! one private value.
//!
//! - `GET /v1/admin/inspect?tenant=…&account=…` (or `subject=…[&issuer=…]` instead of `account`, `[&device=…]` for
//!   one device): the account's devices (registered, revoked, connected, last seen and why it closed, schema version,
//!   push targets with the platform and the last result only), its open sync connections on every node (since when,
//!   last frames each way, the spaces it follows, its subscriptions with their bucket positions), per space the
//!   membership (state, role, end) and status, the head and key head against where each device is, the recent
//!   refusals (rate limits, rejected pushes with their reasons and counts, errors), the account's limits and use, its
//!   timers, API keys and support requests (state only). `checks` walks the checklist per device: registered → not
//!   removed → connected → in its spaces → caught up → pushes accepted → not rate-limited → no other refusals →
//!   push notifications reach it; each step is `ok`, `warn` or `fail`, with a `cause` code and a line of detail.
//!   Every lookup goes to the audit log (`inspect.account`).
//! - `GET /v1/admin/inspector`: a page that asks for the admin token (kept in memory only) and walks that checklist.
//!   Static HTML, script and style from this server only, under a CSP that allows nothing else.
//!
//! Classes (docs/security-model.md §6.9): ids, words the server chose, counts and times, and the server's own error
//! messages. Never a record value, a payload, a push token, a key or a token's hash, stream parameters, the reason of
//! a support request, or what a push service replied. Each node keeps its connections and recent events in memory
//! (`teisync_gateway::Inspect`); the answer merges every node that replies within [`WAIT`], and says how many did.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{AccountId, DeviceId, SpaceId, TenantId};
use teisync_gateway::{DeviceSeen, EventView, PosView, RequestId};
use teisync_server_core::events::status_name;
use teisync_storage::{Member, MemberState, SpaceInfo, SpaceMode, SpaceStatus, SyncStore};

use crate::admin::{Admin, fail, mode_name, now_ms, parse, state_name, store_fail};
use crate::api_keys::hex;

/// How long the other nodes have to answer.
const WAIT: Duration = Duration::from_millis(750);
/// The most spaces listed.
const MAX_SPACES: usize = 500;
/// How recent a rate limit or refusal must be to fail a check (milliseconds).
const RECENT_MS: u64 = 15 * 60 * 1000;
/// How far behind a connected device may be before it counts (a change in flight).
const SLACK: u64 = 0;

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/inspect", get(inspect::<S, A, B>))
        .route("/v1/admin/inspector", get(|| async { asset("text/html; charset=utf-8", PAGE_HTML) }))
        .route("/v1/admin/inspector.js", get(|| async { asset("text/javascript; charset=utf-8", PAGE_JS) }))
        .route("/v1/admin/inspector.css", get(|| async { asset("text/css; charset=utf-8", PAGE_CSS) }))
        .with_state(admin)
}

const PAGE_HTML: &str = include_str!("inspector/index.html");
const PAGE_JS: &str = include_str!("inspector/inspector.js");
const PAGE_CSS: &str = include_str!("inspector/inspector.css");
/// The page runs only its own script and style and talks only to this server.
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A page file, kept to itself: no framing, no referrer, no caching of what it shows.
fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct InspectQuery {
    /// The tenant (UUID text).
    tenant: String,
    /// The account id.
    account: Option<String>,
    /// Or the subject it signs in with, and its issuer when the tenant trusts several.
    subject: Option<String>,
    /// The issuer `subject` is from; needed only when the tenant trusts several.
    issuer: Option<String>,
    /// Only this device.
    device: Option<String>,
}

/// A step of the checklist.
fn check(step: &str, status: &str, cause: &str, detail: impl Into<String>) -> Value {
    json!({ "step": step, "status": status, "cause": cause, "detail": detail.into() })
}

/// One space as the account holds it.
struct Held {
    info: SpaceInfo,
    member: Member,
    expires_ms: Option<i64>,
    key_head: Option<u64>,
}

/// Inspects why an account's devices do or don't sync.
///
/// `GET /v1/admin/inspect`: see the module docs. The account's devices with the checklist per device, its open
/// connections on every node that answered, its spaces, recent refusals, limits, timers, API keys and support
/// requests: ids, states, counts and times, never a private value. Audited as `inspect.account`.
#[utoipa::path(
    get,
    path = "/v1/admin/inspect",
    operation_id = "inspectAccount",
    tag = "admin-ops",
    params(InspectQuery),
    responses(
        (status = 200, description = "What the server knows of the account's sync", body = Inspection),
        (status = 404, description = "Unknown tenant", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn inspect<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Query(q): Query<InspectQuery>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    a.guard(&headers)?;
    let tenant = parse::<TenantId>("tenant", &q.tenant)?;
    let account = match (&q.account, &q.subject) {
        (Some(acc), None) => parse::<AccountId>("account", acc)?,
        (None, Some(sub)) => a.account(tenant, q.issuer.as_deref(), sub)?,
        _ => return Err(fail(StatusCode::BAD_REQUEST, "give account or subject")),
    };
    let only = q.device.as_deref().map(|d| parse::<DeviceId>("device", d)).transpose()?;
    let store = &a.store;
    let registered = store.account_devices(tenant, account).await.map_err(|e| store_fail(&e))?;
    let targets = store.push_targets(tenant, account).await.map_err(|e| store_fail(&e))?;
    let held = held_spaces(&a, tenant, account).await?;
    let gathered = a.gw.inspect.gather(&*a.gw.bus, tenant, account, WAIT).await;
    let now = now_ms();

    let mut events: Vec<EventView> = gathered.views.iter().flat_map(|v| v.events.iter().cloned()).collect();
    events.sort_by_key(|e| e.last_ms);
    let connections: Vec<&teisync_gateway::ConnView> = gathered.views.iter().flat_map(|v| &v.connections).collect();
    // What the nodes last knew of each device: the latest connection.
    let mut seen: HashMap<String, DeviceSeen> = HashMap::new();
    for d in gathered.views.iter().flat_map(|v| &v.devices) {
        if seen.get(&d.device).is_none_or(|s| s.connected_ms < d.connected_ms) {
            seen.insert(d.device.clone(), d.clone());
        }
    }
    let mut results: HashMap<(String, String), &teisync_gateway::TargetResult> = HashMap::new();
    for r in gathered.views.iter().flat_map(|v| &v.targets) {
        let key = (r.device.clone(), r.target.clone());
        if results.get(&key).is_none_or(|old| old.at_ms < r.at_ms) {
            results.insert(key, r);
        }
    }

    // Every device anyone knows of: registered, connected, seen, or named by an event.
    let mut ids: BTreeSet<String> = registered.iter().map(|d| d.device.to_string()).collect();
    ids.extend(connections.iter().map(|c| c.device.clone()));
    ids.extend(seen.keys().cloned());
    ids.extend(events.iter().filter_map(|e| e.device.clone()));
    ids.extend(targets.iter().map(|t| t.device.to_string()));
    if let Some(d) = only {
        ids = BTreeSet::from([d.to_string()]);
    }
    let devices: Vec<Value> = ids
        .iter()
        .map(|id| {
            let reg = registered.iter().find(|d| d.device.to_string() == *id);
            let conns: Vec<&&teisync_gateway::ConnView> = connections.iter().filter(|c| c.device == *id).collect();
            let push = push_rows(id, &targets, &results);
            let dev_events: Vec<&EventView> = events.iter().filter(|e| e.device.as_deref() == Some(id)).collect();
            let device = DeviceFacts {
                registered: reg.map(|r| (r.created_ms, r.revoked_ms)),
                conns: &conns,
                seen: seen.get(id),
                held: &held,
                events: &dev_events,
                push: &push,
                now,
            };
            json!({
                "device": id,
                "registered_ms": reg.map(|r| r.created_ms),
                "revoked_ms": reg.and_then(|r| r.revoked_ms),
                "connected": !conns.is_empty(),
                "last_seen": seen.get(id),
                "push_targets": push,
                "checks": device.checks(),
            })
        })
        .collect();

    let spaces: Vec<Value> = held.iter().map(held_json).collect();
    let mut out = json!({
        "tenant": tenant.to_string(),
        "account": account.to_string(),
        "at_ms": now,
        "node": a.gw.inspect.node_id(),
        "nodes": { "up": gathered.nodes, "answered": gathered.views.len() },
        "devices": devices,
        "connections": connections,
        "spaces": spaces,
        "spaces_truncated": held.len() >= MAX_SPACES,
        "events": events,
    });
    account_state(&a, tenant, account, now, &mut out).await?;
    let detail = json!({ "device": only.map(|d| d.to_string()), "nodes_answered": gathered.views.len() });
    a.audit(rid, Some(tenant), "inspect.account", account, detail).await;
    Ok(Json(out).into_response())
}

/// A step of a device's checklist.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `check` writes it with `json!`
struct InspectCheck {
    /// `registered`, `not_revoked`, `connected`, `spaces`, `caught_up`, `pushes`, `rate_limit`, `refusals` or
    /// `push_notifications`.
    step: String,
    /// `ok`, `warn` or `fail`.
    status: String,
    /// A code for why.
    cause: String,
    /// A line for a person.
    detail: String,
}

/// A push target of a device, with its last result: never its token.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `push_rows` writes it with `json!`
struct InspectPushTarget {
    /// The target's name on the device.
    id: String,
    /// `apns`, `fcm`, `webpush`, …
    platform: String,
    /// The target's kind; `null` for one deleted after its push service said it was gone.
    kind: Option<String>,
    /// When it was last set (Unix milliseconds); `null` for a deleted one.
    updated_ms: Option<i64>,
    /// Whether it was deleted after its push service said it was gone.
    removed: bool,
    /// The last push's result on any node that answered.
    last_result: Option<String>,
    /// When that result came (Unix milliseconds).
    last_result_ms: Option<u64>,
    /// When a push last went out to it (Unix milliseconds).
    last_sent_ms: Option<u64>,
}

/// A device of the account, and its checklist.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `inspect` writes it with `json!`
struct InspectDevice {
    /// The device id.
    device: String,
    /// When it registered its key (Unix milliseconds); `null` when it never did.
    registered_ms: Option<i64>,
    /// When it was removed (Unix milliseconds).
    revoked_ms: Option<i64>,
    /// Whether it has an open sync connection on a node that answered.
    connected: bool,
    /// What the nodes last knew of it: `device`, `connected_ms`, `closed_ms`, `close_reason`, `schema`, `positions`.
    #[schema(value_type = Option<Object>)]
    last_seen: serde_json::Value,
    /// Its push targets.
    push_targets: Vec<InspectPushTarget>,
    /// The checklist, in order.
    checks: Vec<InspectCheck>,
}

/// A space the account is, was, or is asked to be in.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `held_json` writes it with `json!`
struct InspectSpace {
    /// The space id.
    space: String,
    /// Its kind.
    kind: String,
    /// `private`, `readable` or `server`.
    mode: String,
    /// `active`, `read_only`, `frozen`, `archived` or `deleting`.
    status: String,
    /// Its parent.
    parent: Option<String>,
    /// The account's role there.
    role: u16,
    /// The account's membership state.
    state: String,
    /// When the membership ends (Unix milliseconds).
    expires_ms: Option<i64>,
    /// The space's log head.
    head: u64,
    /// Where its log starts (compacted below).
    floor: u64,
    /// Its key log's head (private spaces).
    key_head: Option<u64>,
}

/// How many nodes there are and how many answered in time.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `inspect` writes it with `json!`
struct InspectNodes {
    /// Nodes known to be up.
    up: u64,
    /// Nodes that answered.
    answered: u64,
}

/// What the server knows of an account's sync (design §14.2 B7).
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `inspect` writes it with `json!`
struct Inspection {
    /// The tenant.
    tenant: String,
    /// The account.
    account: String,
    /// When this was gathered (Unix milliseconds).
    at_ms: u64,
    /// The node that answered.
    node: String,
    /// The nodes asked.
    nodes: InspectNodes,
    /// Every device anyone knows of (or the one asked for).
    devices: Vec<InspectDevice>,
    /// Open sync connections on every node that answered: `node`, `id`, `device`, `since_ms`, `last_in_ms`,
    /// `last_out_ms`, `read_only`, `schema`, `spaces`, `positions`, `subscriptions`.
    #[schema(value_type = Vec<Object>)]
    connections: Vec<serde_json::Value>,
    /// The spaces.
    spaces: Vec<InspectSpace>,
    /// Whether `spaces` stopped at 500.
    spaces_truncated: bool,
    /// Recent refusals, oldest last seen first: `what`, `op`, `kind`, `device`, `space`, `message`,
    /// `retry_after_ms`, `count`, `first_ms`, `last_ms`.
    #[schema(value_type = Vec<Object>)]
    events: Vec<serde_json::Value>,
    /// The account's limits and use.
    limits: crate::admin_limits::AccountLimitsOut,
    /// Its scheduled notifications: `name`, `space`, `due_ms`, `silence_ms`, `created_ms`, `heard_ms`, `on_channel`.
    #[schema(value_type = Vec<Object>)]
    timers: Vec<serde_json::Value>,
    /// Its API keys: `id`, `device`, `name`, `read_only`, `created_ms`, `expires_ms`, `ended_ms`, `live`.
    #[schema(value_type = Vec<Object>)]
    api_keys: Vec<serde_json::Value>,
    /// Its support requests (state only): `id`, `device`, `operator`, `state`, `read_only`, `created_ms`,
    /// `expires_ms`, `decided_ms`, `ends_ms`, `used_ms`.
    #[schema(value_type = Vec<Object>)]
    support: Vec<serde_json::Value>,
}

/// A device's push targets with the last result of each, and the targets deleted after a push service said they
/// were gone. Platform, kind, names, results and times only: never a token.
fn push_rows(
    id: &str,
    targets: &[teisync_storage::PushTarget],
    results: &HashMap<(String, String), &teisync_gateway::TargetResult>,
) -> Vec<Value> {
    let mut push: Vec<Value> = targets
        .iter()
        .filter(|t| t.device.to_string() == *id)
        .map(|t| {
            let r = results.get(&(id.to_owned(), t.id.clone()));
            json!({
                "id": t.id,
                "platform": t.platform,
                "kind": t.kind,
                "updated_ms": t.updated_ms,
                "removed": false,
                "last_result": r.map(|r| r.result.clone()),
                "last_result_ms": r.map(|r| r.at_ms),
                "last_sent_ms": r.and_then(|r| r.sent_ms),
            })
        })
        .collect();
    // Targets a push service said are gone were deleted: their last result is the news.
    let stored = |r: &&teisync_gateway::TargetResult| {
        targets.iter().any(|t| t.device.to_string() == r.device && t.id == r.target)
    };
    push.extend(results.values().filter(|r| r.device == *id && !stored(r)).map(|r| {
        json!({
            "id": r.target,
            "platform": r.platform,
            "kind": null,
            "updated_ms": null,
            "removed": true,
            "last_result": r.result,
            "last_result_ms": r.at_ms,
            "last_sent_ms": r.sent_ms,
        })
    }));
    push
}

/// A space as the account holds it.
fn held_json(h: &Held) -> Value {
    let i = &h.info;
    json!({
        "space": i.id.to_string(),
        "kind": i.kind,
        "mode": mode_name(i.mode),
        "status": status_name(i.status),
        "parent": i.parent.map(|p| p.to_string()),
        "role": h.member.role,
        "state": state_name(h.member.state),
        "expires_ms": h.expires_ms,
        "head": i.seq.0,
        "floor": i.floor.0,
        "key_head": h.key_head,
    })
}

/// The account's limits and use, timers, API keys and support requests, into `out`: states and times only.
async fn account_state<S: SyncStore, A, B>(
    a: &Admin<S, A, B>,
    tenant: TenantId,
    account: AccountId,
    now: u64,
    out: &mut Value,
) -> Result<(), Response> {
    let store = &a.store;
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    let limits = store.account_limits(tenant, account).await.map_err(|e| store_fail(&e))?;
    let used = store.account_usage(tenant, account).await.map_err(|e| store_fail(&e))?;
    let schema = a.gw.server.schema().map(|s| &**s);
    let timers: Vec<Value> = store
        .scheduled_list(tenant, account)
        .await
        .map_err(|e| store_fail(&e))?
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "space": t.space.to_string(),
                "due_ms": t.due_ms,
                "silence_ms": t.silence_ms,
                "created_ms": t.created_ms,
                "heard_ms": t.heard_ms,
                "on_channel": t.channel.is_some(),
            })
        })
        .collect();
    let keys: Vec<Value> = store
        .api_keys(tenant, Some(account), 100)
        .await
        .map_err(|e| store_fail(&e))?
        .iter()
        .map(|k| {
            json!({
                "id": hex(&k.id),
                "device": k.device.to_string(),
                "name": k.name,
                "read_only": k.read_only,
                "created_ms": k.created_ms,
                "expires_ms": k.expires_ms,
                "ended_ms": k.ended_ms,
                "live": k.live_at(now),
            })
        })
        .collect();
    let support: Vec<Value> = store
        .support_requests(tenant, Some(account), 50)
        .await
        .map_err(|e| store_fail(&e))?
        .iter()
        .map(|r| {
            json!({
                "id": hex(&r.id),
                "device": r.device.to_string(),
                "operator": r.operator,
                "state": r.status_at(now),
                "read_only": r.read_only,
                "created_ms": r.created_ms,
                "expires_ms": r.expires_ms,
                "decided_ms": r.decided_ms,
                "ends_ms": r.ends_ms,
                "used_ms": r.used_ms,
            })
        })
        .collect();

    out["limits"] = json!({
        "bytes": limits.bytes,
        "spaces": limits.spaces,
        "records": crate::admin_limits::by_name(schema, &limits.records),
        "used": crate::admin_limits::usage_json(schema, &used),
    });
    out["timers"] = timers.into();
    out["api_keys"] = keys.into();
    out["support"] = support.into();
    Ok(())
}

/// The spaces the account is in, or was in and is no longer (removed, left, banned), and those it was invited to or
/// asked to join; at most [`MAX_SPACES`].
async fn held_spaces<S: SyncStore, A, B>(
    a: &Admin<S, A, B>,
    tenant: TenantId,
    account: AccountId,
) -> Result<Vec<Held>, Response> {
    let store = &a.store;
    let mut out: BTreeMap<SpaceId, (SpaceInfo, Member)> = BTreeMap::new();
    for (info, member) in store.account_space_infos(tenant, account).await.map_err(|e| store_fail(&e))? {
        out.insert(info.id, (info, member));
    }
    for state in
        [MemberState::Invited, MemberState::Requested, MemberState::Removed, MemberState::Left, MemberState::Banned]
    {
        for (space, member) in store.account_spaces_in(tenant, account, state).await.map_err(|e| store_fail(&e))? {
            if out.len() >= MAX_SPACES || out.contains_key(&space) {
                continue;
            }
            if let Some(info) = store.space(tenant, space).await.map_err(|e| store_fail(&e))? {
                out.insert(space, (info, member));
            }
        }
    }
    let mut held = Vec::with_capacity(out.len());
    for (_, (info, member)) in out.into_iter().take(MAX_SPACES) {
        let expires_ms = if member.state == MemberState::Active && info.mode != SpaceMode::Private {
            let ends = store.member_expiries(tenant, info.id).await.map_err(|e| store_fail(&e))?;
            ends.into_iter().find(|(acc, _)| *acc == account).map(|(_, at)| at)
        } else {
            None
        };
        let key_head = if info.mode == SpaceMode::Private {
            Some(store.key_head(tenant, info.id).await.map_err(|e| store_fail(&e))?.0)
        } else {
            None
        };
        held.push(Held { info, member, expires_ms, key_head });
    }
    Ok(held)
}

/// What is known of one device, for its checklist.
struct DeviceFacts<'a> {
    /// When it registered, and when it was revoked.
    registered: Option<(i64, Option<i64>)>,
    conns: &'a [&'a &'a teisync_gateway::ConnView],
    seen: Option<&'a DeviceSeen>,
    held: &'a [Held],
    events: &'a [&'a EventView],
    push: &'a [Value],
    now: u64,
}

impl DeviceFacts<'_> {
    /// Where the device is in each space: its open connections' positions, else what was last seen.
    fn positions(&self) -> HashMap<String, u64> {
        let mut at: HashMap<String, u64> = HashMap::new();
        let list: Vec<&PosView> = if self.conns.is_empty() {
            self.seen.map(|s| s.positions.iter().collect()).unwrap_or_default()
        } else {
            self.conns.iter().flat_map(|c| &c.positions).collect()
        };
        for p in list {
            let pos = p.cursor.unwrap_or(0).max(p.served.unwrap_or(0));
            let e = at.entry(p.space.clone()).or_default();
            *e = (*e).max(pos);
        }
        at
    }

    fn recent(&self, what: &[&str]) -> Vec<&&EventView> {
        self.events
            .iter()
            .filter(|e| what.contains(&e.what.as_str()) && self.now.saturating_sub(e.last_ms) <= RECENT_MS)
            .collect()
    }

    #[allow(clippy::too_many_lines)] // the checklist, in order
    fn checks(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let known = self.registered.is_some() || !self.conns.is_empty() || self.seen.is_some();
        // 1. Registered, and not removed.
        out.push(match self.registered {
            Some((at, _)) => check("registered", "ok", "registered", format!("registered at {at}")),
            None if known => check(
                "registered",
                "warn",
                "not_registered",
                "the device syncs but registered no key: it can't join private spaces",
            ),
            None => check("registered", "fail", "unknown_device", "the server has never seen this device"),
        });
        out.push(match self.registered {
            Some((_, Some(at))) => check("not_revoked", "fail", "device_revoked", format!("removed at {at}")),
            _ => check("not_revoked", "ok", "active", "not removed"),
        });
        // 2. Connected.
        out.push(if let Some(c) = self.conns.first() {
            check(
                "connected",
                "ok",
                "connected",
                format!("{} connection(s); since {} on node {}", self.conns.len(), c.since_ms, c.node),
            )
        } else if let Some(s) = self.seen {
            let why = s.close_reason.as_deref().unwrap_or("unknown");
            check(
                "connected",
                "fail",
                "not_connected",
                format!("last connected at {}, closed at {} ({why})", s.connected_ms, s.closed_ms.unwrap_or(0)),
            )
        } else {
            check("connected", "fail", "not_connected", "no connection since the nodes started")
        });
        // 3. In its spaces: taken out of one the device still holds fails; one it left on its own is no fault.
        let at = self.positions();
        let taken_out = |h: &&Held| matches!(h.member.state, MemberState::Removed | MemberState::Banned);
        let (held_out, other_out): (Vec<&Held>, Vec<&Held>) =
            self.held.iter().filter(taken_out).partition(|h| at.contains_key(&h.info.id.to_string()));
        let name = |h: &&Held| format!("{} ({})", h.info.id, state_name(h.member.state));
        let out_of: Vec<String> = held_out.iter().map(name).collect();
        let was_in: Vec<String> = other_out.iter().map(name).collect();
        let stopped: Vec<String> = self
            .held
            .iter()
            .filter(|h| h.member.state == MemberState::Active && h.info.status != SpaceStatus::Active)
            .map(|h| format!("{} ({})", h.info.id, status_name(h.info.status)))
            .collect();
        out.push(if !out_of.is_empty() {
            check("spaces", "fail", "removed_from_space", format!("no longer a member of {}", out_of.join(", ")))
        } else if !stopped.is_empty() {
            check("spaces", "warn", "space_not_active", format!("takes no writes: {}", stopped.join(", ")))
        } else if !was_in.is_empty() {
            check("spaces", "warn", "removed_from_space", format!("taken out of {}", was_in.join(", ")))
        } else {
            let n = self.held.iter().filter(|h| h.member.state == MemberState::Active).count();
            check("spaces", "ok", "member", format!("an active member of {n} space(s)"))
        });
        // 4. Caught up.
        let mut behind = Vec::new();
        let mut unknown = 0;
        for h in self.held.iter().filter(|h| h.member.state == MemberState::Active) {
            match at.get(&h.info.id.to_string()) {
                Some(pos) if h.info.seq.0 > pos + SLACK => {
                    behind.push(format!("{} by {} (at {pos} of {})", h.info.id, h.info.seq.0 - pos, h.info.seq.0));
                }
                Some(_) => {}
                None => unknown += 1,
            }
        }
        out.push(if !behind.is_empty() {
            check("caught_up", "fail", "behind", format!("behind in {}", behind.join(", ")))
        } else if at.is_empty() {
            check("caught_up", "warn", "no_positions", "no position known: the device hasn't connected to these nodes")
        } else if unknown > 0 {
            check("caught_up", "ok", "caught_up", format!("caught up where known; {unknown} space(s) not seen yet"))
        } else {
            check("caught_up", "ok", "caught_up", "at the head of every space")
        });
        // 5. Pushes accepted.
        let rejected = self.recent(&["push_rejected"]);
        let waiting = self.recent(&["push_waiting"]);
        out.push(if let Some(e) = rejected.last() {
            let n: u64 = rejected.iter().map(|e| e.count).sum();
            check(
                "pushes",
                "fail",
                "push_rejected",
                format!("{n} change(s) refused for good, last: {} ({})", e.message.as_deref().unwrap_or(""), kind(e)),
            )
        } else if let Some(e) = waiting.last() {
            let n: u64 = waiting.iter().map(|e| e.count).sum();
            check(
                "pushes",
                "warn",
                "push_waiting",
                format!("{n} change(s) waiting, last: {} ({})", e.message.as_deref().unwrap_or(""), kind(e)),
            )
        } else {
            check("pushes", "ok", "accepted", "no refused change lately")
        });
        // 6. Not rate-limited.
        let limited = self.recent(&["rate_limited"]);
        out.push(if let Some(e) = limited.last() {
            let n: u64 = limited.iter().map(|e| e.count).sum();
            check(
                "rate_limit",
                "fail",
                "rate_limited",
                format!(
                    "{n} request(s) refused, last on {}: {} (wait {} ms)",
                    e.op,
                    e.message.as_deref().unwrap_or(""),
                    e.retry_after_ms
                ),
            )
        } else {
            check("rate_limit", "ok", "within_limits", "no rate limit lately")
        });
        // 7. No other refusals (a schema the server doesn't know yet, a removed device, a forbidden request).
        let errors = self.recent(&["error", "stream_error"]);
        out.push(if let Some(e) = errors.last() {
            let cause = match e.kind.as_deref() {
                Some("upgrade_required") => "upgrade_required",
                Some("unauthorized") => "unauthorized",
                Some("forbidden") => "forbidden",
                _ => "refused",
            };
            check(
                "refusals",
                "fail",
                cause,
                format!("on {}: {} ({})", e.op, e.message.as_deref().unwrap_or(""), kind(e)),
            )
        } else {
            check("refusals", "ok", "none", "no refusal lately")
        });
        // 8. Push notifications reach it: a target that takes them, else why none does.
        let results: Vec<&str> = self.push.iter().filter_map(|t| t["last_result"].as_str()).collect();
        let current: Vec<&Value> = self.push.iter().filter(|t| t["removed"] != true).collect();
        out.push(if current.iter().any(|t| t["last_result"] == "sent") {
            check("push_notifications", "ok", "reaching", format!("last results: {}", results.join(", ")))
        } else if results.iter().any(|r| *r == "failed" || *r == "gone") {
            check("push_notifications", "fail", "push_failing", format!("last results: {}", results.join(", ")))
        } else if results.contains(&"retry") {
            check("push_notifications", "warn", "push_retrying", format!("last results: {}", results.join(", ")))
        } else if current.is_empty() {
            check("push_notifications", "warn", "no_push_targets", "no push target registered")
        } else if results.is_empty() {
            check(
                "push_notifications",
                "ok",
                "not_sent_yet",
                format!("{} target(s), none sent to lately", self.push.len()),
            )
        } else {
            check("push_notifications", "ok", "reaching", format!("last results: {}", results.join(", ")))
        });
        out
    }
}

fn kind(e: &EventView) -> &str {
    e.kind.as_deref().unwrap_or("unknown")
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(inspect))]
pub(crate) struct Doc;
