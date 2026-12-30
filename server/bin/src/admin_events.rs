//! The admin API's event routes (design §8.5): define feeds, pull and acknowledge a pull feed's events, browse a
//! feed's events by state (its dead letters, say) and send dead letters again.
//!
//! - `GET /v1/admin/events/feeds`: every feed with its backlog. Secrets are never returned.
//! - `PUT /v1/admin/events/feeds/{feed}`: create or replace a feed. A webhook given no secret keeps its old one, or
//!   gets a new one, returned this once. Feeds from the configuration file can't be changed here.
//! - `DELETE /v1/admin/events/feeds/{feed}`: remove a feed and its events.
//! - `POST /v1/admin/events/feeds/{feed}/rotate`: a webhook's new secret, returned this once; the old one keeps
//!   signing beside it for `keep_old_secs`.
//! - `GET /v1/admin/events/{feed}?state=&after=&limit=`: events in position order, a page at a time.
//! - `POST /v1/admin/events/{feed}/lease`: a pull feed's due events, held for this consumer for `lease_secs`.
//! - `POST /v1/admin/events/{feed}/ack`: a pull feed's events, handled.
//! - `POST /v1/admin/events/{feed}/redeliver`: a feed's dead letters (all, or `{"events": [pos, …]}`), pending
//!   again.
//! - `POST /v1/admin/events/{feed}/discard`: a feed's dead letters (`{"events": [pos, …]}`, or `{"all": true}`),
//!   deleted.
//! - `POST /v1/admin/events/{feed}/replay`: a feed's delivered events and dead letters from a cursor (`after` a
//!   position, `until` one, `since_ms` a time), pending again, at most `limit` and the feed's free room.
//!
//! Feed changes, redeliveries, discards and replays go to the audit log; pulls and acknowledgements, which are
//! delivery, don't.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::{Value, json};
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::TenantId;
use teisync_gateway::{RequestId, answer};
use teisync_server_core::events::{MAX_OLD_SECRETS, Origin, WHSEC, render, valid_feed_name};
use teisync_server_core::{FeedKind, FeedSpec, Format, OldSecret, OnFull, ReadRoom};
use teisync_storage::{FeedId, OutboxEvent, OutboxPick, OutboxPos, OutboxState, SyncStore};
use teisync_telemetry::metrics;

use crate::admin::{Admin, Scope, fail, now_ms, store_fail};

/// The most events one read or lease returns, and the default.
const MAX_EVENTS: u32 = 1000;
const DEFAULT_EVENTS: u32 = 100;
/// The most events one replay queues, and the default.
const MAX_REPLAY: u32 = 10_000;
/// The longest a pull lease lasts.
const MAX_LEASE_SECS: u64 = 3600;
/// Serialises this node's feed changes, so a rotation retried while the first is still running doesn't lose one of
/// the two secrets it handed out. (Nodes don't serialise with each other: the last write wins, as for every admin
/// definition.)
static FEED_CHANGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a rotated-out secret keeps signing, by default and at most.
const DEFAULT_KEEP_OLD_SECS: u64 = 24 * 3600;
const MAX_KEEP_OLD_SECS: u64 = 30 * 24 * 3600;

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/events/feeds", get(list_feeds::<S, A, B>))
        .route("/v1/admin/events/feeds/{feed}", put(put_feed::<S, A, B>).delete(delete_feed::<S, A, B>))
        .route("/v1/admin/events/feeds/{feed}/rotate", post(rotate_secret::<S, A, B>))
        .route("/v1/admin/events/{feed}", get(read_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/lease", post(lease_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/ack", post(ack_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/redeliver", post(redeliver::<S, A, B>))
        .route("/v1/admin/events/{feed}/discard", post(discard::<S, A, B>))
        .route("/v1/admin/events/{feed}/replay", post(replay::<S, A, B>))
        .with_state(admin)
}

/// A feed's definition as the admin API takes it.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EventFeedPut)]
pub(crate) struct FeedIn {
    /// `webhook` (default): the server posts to `url`; `pull`: the backend leases and acknowledges.
    #[serde(default)]
    #[schema(value_type = EventFeedKind)]
    kind: FeedKind,
    /// Webhooks: where to post (`https://…`; `http://` only for local development).
    url: Option<String>,
    /// Webhooks: the signing secret; absent: the feed keeps its secret, or a new `whsec_` one is made and returned
    /// this once.
    secret: Option<String>,
    /// Only this tenant's events (UUID text); absent: every tenant's (a tenant's admin token: its own).
    tenant: Option<String>,
    /// Only these event kinds (`record.changed`, or `record.*`); empty: all.
    #[serde(default)]
    kinds: Vec<String>,
    /// Only events about spaces of these kinds; empty: all.
    #[serde(default)]
    space_kinds: Vec<String>,
    /// Only events about these spaces (UUID text); empty: all.
    #[serde(default)]
    spaces: Vec<String>,
    /// Only record and entry events of these collections; empty: all.
    #[serde(default)]
    collections: Vec<String>,
    /// Collections whose field values the events carry (`*`: every one); readable and server spaces only.
    #[serde(default)]
    values: Vec<String>,
    /// The most undelivered events the feed holds before `on_full` applies; absent: the server's default.
    max_pending: Option<u64>,
    /// What happens to new events while the feed is full: `drop` (default) or `block`.
    #[serde(default)]
    #[schema(value_type = EventFeedOnFull)]
    on_full: OnFull,
    /// Webhooks: `teisync` (default), `cloudevents`, `cloudevents_structured` or `cloudevents_binary`.
    #[serde(default)]
    #[schema(value_type = EventFeedFormat)]
    format: Format,
    /// Webhooks: whether posts also carry the deprecated `teisync-signature` header (default true).
    teisync_signature: Option<bool>,
}

/// How a feed is consumed.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[allow(dead_code)] // a description: `FeedKind` is what the server reads
enum EventFeedKind {
    /// The server posts its events to a URL, signed.
    Webhook,
    /// The backend pulls its events and acknowledges them.
    Pull,
}

/// What happens to new events while a feed holds `max_pending` undelivered ones.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[allow(dead_code)] // a description: `OnFull` is what the server reads
enum EventFeedOnFull {
    /// The feed misses them (counted); writes go on.
    Drop,
    /// Writes that would emit to it are refused with `retry` until it drains.
    Block,
}

/// How a webhook feed's posts are shaped.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[allow(dead_code)] // a description: `Format` is what the server reads
enum EventFeedFormat {
    /// `{"events": […]}`, `application/json`.
    Teisync,
    /// A CloudEvents 1.0 batch, `application/cloudevents-batch+json`.
    Cloudevents,
    /// One CloudEvent per post, structured mode.
    CloudeventsStructured,
    /// One CloudEvent per post, binary mode.
    CloudeventsBinary,
}

/// Where a feed was defined.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[allow(dead_code)] // a description: `Origin` is what the server writes
enum EventFeedOrigin {
    /// The admin API; changed there.
    Admin,
    /// The server's configuration file; changed there.
    Config,
}

/// A secret a webhook signed with before a rotation, as shown: only when it stops signing.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `spec_json` writes it with `json!`
struct EventFeedOldSecret {
    /// When it stops signing, in Unix milliseconds; `null`: while it is listed (a feed from the configuration file).
    until_ms: Option<i64>,
}

/// A feed's definition as shown, with its name: never its secrets.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `put_feed` and `rotate_secret` write it with `json!`
struct EventFeed {
    /// The feed's name.
    name: String,
    /// Webhook or pull.
    kind: EventFeedKind,
    /// Webhooks: where it posts.
    url: Option<String>,
    /// Only this tenant's events.
    tenant: Option<String>,
    /// Only these event kinds (absent: all).
    kinds: Option<Vec<String>>,
    /// Only events about spaces of these kinds (absent: all).
    space_kinds: Option<Vec<String>>,
    /// Only events about these spaces (absent: all).
    spaces: Option<Vec<String>>,
    /// Only record and entry events of these collections (absent: all).
    collections: Option<Vec<String>>,
    /// Collections whose field values the events carry.
    values: Option<Vec<String>>,
    /// The most undelivered events it holds (absent: the server's default).
    max_pending: Option<u64>,
    /// What happens when it is full.
    on_full: EventFeedOnFull,
    /// Webhooks: how posts are shaped (absent: `teisync`).
    format: Option<EventFeedFormat>,
    /// Whether it has a signing secret.
    has_secret: bool,
    /// Secrets still signing beside the current one after a rotation (absent: none).
    old_secrets: Option<Vec<EventFeedOldSecret>>,
    /// Webhooks: whether posts also carry the deprecated `teisync-signature` header.
    teisync_signature: bool,
    /// Where it was defined.
    origin: EventFeedOrigin,
    /// A secret the server just made: returned this once, never again.
    secret: Option<String>,
}

/// A feed as listed: its definition (or why it can't be read) and its backlog.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list_feeds` writes it with `json!`
struct EventFeedListed {
    /// The feed's name.
    name: String,
    /// When it was last defined, in Unix milliseconds.
    updated_ms: i64,
    /// Events waiting to be delivered.
    pending: u64,
    /// Events delivered and kept.
    delivered: u64,
    /// Dead letters: events that ran out of tries.
    dead: u64,
    /// When the oldest pending event was made (Unix milliseconds).
    oldest_pending_ms: Option<i64>,
    /// Whether it holds `max_pending` undelivered events (on this node's last count).
    full: bool,
    /// Events it missed while full (`on_full: drop`), on this node since it started.
    dropped: u64,
    /// Why the stored definition can't be read (then the definition's fields are absent).
    invalid: Option<String>,
    /// Webhook or pull.
    kind: Option<EventFeedKind>,
    /// Webhooks: where it posts.
    url: Option<String>,
    /// Only this tenant's events.
    tenant: Option<String>,
    /// Only these event kinds (absent: all).
    kinds: Option<Vec<String>>,
    /// Only events about spaces of these kinds (absent: all).
    space_kinds: Option<Vec<String>>,
    /// Only events about these spaces (absent: all).
    spaces: Option<Vec<String>>,
    /// Only record and entry events of these collections (absent: all).
    collections: Option<Vec<String>>,
    /// Collections whose field values the events carry.
    values: Option<Vec<String>>,
    /// The most undelivered events it holds (absent: the server's default).
    max_pending: Option<u64>,
    /// What happens when it is full.
    on_full: Option<EventFeedOnFull>,
    /// Webhooks: how posts are shaped (absent: `teisync`).
    format: Option<EventFeedFormat>,
    /// Whether it has a signing secret.
    has_secret: Option<bool>,
    /// Secrets still signing beside the current one after a rotation.
    old_secrets: Option<Vec<EventFeedOldSecret>>,
    /// Webhooks: whether posts also carry the deprecated `teisync-signature` header.
    teisync_signature: Option<bool>,
    /// Where it was defined.
    origin: Option<EventFeedOrigin>,
}

/// Every feed.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `list_feeds` writes it with `json!`
struct EventFeeds {
    /// The feeds, by name.
    feeds: Vec<EventFeedListed>,
}

/// An event as the admin API shows it (design §8.5): the event's own fields, which depend on its `kind` (`space`,
/// `collection`, `record`, `account`, `fields`…), plus where it stands in the feed.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `shown` writes it with `json!`
struct FeedEvent {
    /// The event's id (a UUID), the same in every feed and on every try.
    id: String,
    /// What happened: `record.changed`, `member.changed`, `space.created`, …
    kind: String,
    /// When, in Unix milliseconds.
    at_ms: u64,
    /// Who made it happen: `device`, `admin`, `server`.
    source: Option<String>,
    /// The tenant.
    tenant: String,
    /// Its number in the feed's sequence.
    seq: u64,
    /// Its position in the feed: what `after`, acknowledgements and dead-letter calls name.
    pos: u64,
    /// Delivery tries so far.
    attempts: u32,
    /// `pending`, `delivered` or `dead`.
    state: String,
    /// The last delivery error, if any.
    last_error: Option<String>,
    /// The event's own fields, by its `kind`: `space`, `collection`, `record`, `account`, `fields`, …
    #[serde(flatten)]
    rest: std::collections::BTreeMap<String, serde_json::Value>,
}

/// A page of a feed's events.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `read_events` writes it with `json!`
struct FeedEventPage {
    /// The events, in position order.
    events: Vec<FeedEvent>,
    /// The position to pass as `after` for the next page; `null` on the last.
    next: Option<u64>,
}

/// Events leased to this consumer.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `lease_events` writes it with `json!`
struct LeasedEvents {
    /// The due events, held for `lease_secs`; acknowledge each by `pos`. Fewer than `limit` doesn't mean that no more
    /// wait: only an empty list does.
    events: Vec<FeedEvent>,
}

/// How many events were acknowledged.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `ack_events` writes it with `json!`
struct AckedEvents {
    /// Events handled now (already handled or unknown ones aren't counted).
    acked: u64,
}

/// How many events are pending again.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `redeliver` writes it with `json!`
struct RequeuedEvents {
    /// Events pending again.
    requeued: u64,
}

/// How many dead letters went.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `discard` writes it with `json!`
struct DiscardedEvents {
    /// Dead letters deleted.
    discarded: u64,
}

/// What a replay queued.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `replay` writes it with `json!`
struct ReplayedEvents {
    /// Events pending again.
    requeued: u64,
    /// Where to replay from next (`after`) when more may follow; `null` when the replay is done.
    next: Option<u64>,
}

/// Whether a feed was deleted.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `delete_feed` writes it with `json!`
struct FeedDeleted {
    /// Whether it existed and is gone now, with its events.
    deleted: bool,
}

/// A webhook secret rotation.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EventFeedRotate)]
pub(crate) struct RotateIn {
    /// The new secret; absent: a new `whsec_` one, returned this once.
    secret: Option<String>,
    /// How long the current secret keeps signing beside the new one (default a day, at most 30 days; 0: a clean cut,
    /// which also ends every earlier rotation's window).
    keep_old_secs: Option<u64>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct ReadQuery {
    /// `pending` (default), `delivered` or `dead`.
    state: Option<String>,
    /// A position: events after it.
    after: Option<u64>,
    /// The most events returned (default 100, at most 1000).
    limit: Option<u32>,
}

/// A lease of a pull feed's due events.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EventLease)]
pub(crate) struct LeaseIn {
    /// The most events leased (default 100, at most 1000); fewer come when they hold 8 MiB.
    limit: Option<u32>,
    /// How long the events stay this consumer's; unacknowledged ones go again after it (default 60).
    lease_secs: Option<u64>,
}

/// Events a pull consumer handled.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EventAck)]
pub(crate) struct AckIn {
    /// The events' positions (`pos`).
    events: Vec<u64>,
}

/// Which dead letters a redelivery or discard takes.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = DeadLetterPick)]
pub(crate) struct PickIn {
    /// The events' positions (`pos`).
    events: Option<Vec<u64>>,
    /// Discard: every dead letter.
    #[serde(default)]
    all: bool,
}

/// Which delivered events and dead letters a replay queues again.
#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = EventReplay)]
pub(crate) struct ReplayIn {
    /// Events positioned after this one (default: from the start of what is kept).
    after: Option<u64>,
    /// Events positioned up to this one, inclusive.
    until: Option<u64>,
    /// Events created at or after this time, in Unix milliseconds (an event's `at_ms`).
    since_ms: Option<i64>,
    /// The most events queued (default and at most 10,000).
    limit: Option<u32>,
}

/// A JSON body, or the defaults when it is empty.
fn body_or_default<T: serde::de::DeserializeOwned + Default>(body: &[u8]) -> Result<T, Response> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| fail(StatusCode::BAD_REQUEST, e.to_string()))
}

/// A position from a request: storage keeps them as signed 64-bit integers.
fn position(p: u64) -> Result<OutboxPos, Response> {
    if i64::try_from(p).is_err() {
        return Err(fail(StatusCode::BAD_REQUEST, "no such position"));
    }
    Ok(OutboxPos(p))
}

/// Positions from a request, at most [`MAX_EVENTS`].
fn positions(events: &[u64]) -> Result<Vec<OutboxPos>, Response> {
    if events.len() > MAX_EVENTS as usize {
        return Err(fail(StatusCode::BAD_REQUEST, "at most 1000 events per request"));
    }
    events.iter().map(|p| position(*p)).collect()
}

/// A Standard Webhooks secret: `whsec_` and 32 random bytes in base64, which any of that standard's libraries takes
/// as it is.
fn new_secret() -> Result<String, Response> {
    use base64::Engine;
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "no randomness"))?;
    Ok(format!("{WHSEC}{}", base64::engine::general_purpose::STANDARD.encode(raw)))
}

/// The old secrets still signing at `now`.
fn live_old_secrets(spec: &FeedSpec, now: i64) -> Vec<OldSecret> {
    spec.old_secrets.iter().filter(|o| o.until_ms.is_none_or(|u| u > now)).cloned().collect()
}

fn feed_id(name: &str) -> Result<FeedId, Response> {
    if valid_feed_name(name) {
        Ok(FeedId(name.to_owned()))
    } else {
        Err(fail(StatusCode::BAD_REQUEST, "a feed name is 1 to 64 letters, digits, '-', '_' or '.'"))
    }
}

const fn state_name(s: OutboxState) -> &'static str {
    match s {
        OutboxState::Pending => "pending",
        OutboxState::Delivered => "delivered",
        OutboxState::Dead => "dead",
        _ => "other",
    }
}

/// An event as the admin API shows it: its payload with `seq`, `pos` and `attempts`, plus its delivery state.
fn shown(e: &OutboxEvent) -> Value {
    let mut v = render(e, true);
    if let Value::Object(o) = &mut v {
        o.insert("state".into(), state_name(e.state).into());
        if let Some(err) = &e.last_error {
            o.insert("last_error".into(), err.clone().into());
        }
    }
    v
}

/// A page of events as JSON, written one at a time: `{"events"}`, with `next` when given.
fn events_page(events: Vec<OutboxEvent>, next: Option<&Value>, room: ReadRoom) -> Response {
    let mut out = b"{\"events\":[".to_vec();
    for (i, e) in events.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        // Writing JSON to a Vec can't fail.
        let _ = serde_json::to_writer(&mut out, &shown(&e));
    }
    out.push(b']');
    if let Some(next) = next {
        out.extend_from_slice(format!(",\"next\":{next}").as_bytes());
    }
    out.push(b'}');
    answer("application/json", out, room)
}

/// A feed's definition as shown: never its secrets; for old ones, only when each stops signing.
fn spec_json(spec: &FeedSpec) -> Value {
    let mut v = serde_json::to_value(spec).unwrap_or_default();
    if let Value::Object(o) = &mut v {
        o.remove("secret");
        o.insert("has_secret".into(), spec.secret.is_some().into());
        o.remove("old_secrets");
        if !spec.old_secrets.is_empty() {
            let old: Vec<Value> = spec.old_secrets.iter().map(|s| json!({ "until_ms": s.until_ms })).collect();
            o.insert("old_secrets".into(), old.into());
        }
        o.insert("teisync_signature".into(), spec.teisync_signature.into());
    }
    v
}

/// The most feeds a tenant's own admin token defines for its tenant (feed names are the server's).
const MAX_TENANT_FEEDS: usize = 16;

/// The tenant a feed is limited to, when it names one.
fn feed_tenant(spec: &FeedSpec) -> Option<TenantId> {
    spec.tenant.as_deref().and_then(|t| t.parse().ok())
}

/// Whether the token may see and manage the feed: the server's token every feed, a tenant's token only the feeds
/// limited to its tenant (a feed of every tenant would show it the others' events).
fn covers(scope: Scope, spec: &FeedSpec) -> bool {
    scope.only().is_none_or(|t| feed_tenant(spec) == Some(t))
}

impl<S: SyncStore, A, B> Admin<S, A, B> {
    /// The stored feed named `id`, parsed.
    async fn stored_feed(&self, id: &FeedId) -> Result<Option<FeedSpec>, Response> {
        let feeds = self.store.feeds().await.map_err(|e| store_fail(&e))?;
        Ok(feeds.into_iter().find(|f| f.feed == *id).and_then(|f| serde_json::from_str(&f.spec).ok()))
    }

    /// The feed, which must exist and be the token's to see (404), and be a pull feed when `pull` (409).
    async fn feed_of(&self, scope: Scope, name: &str, pull: bool) -> Result<(FeedId, FeedSpec), Response> {
        let id = feed_id(name)?;
        let spec = self
            .stored_feed(&id)
            .await?
            .filter(|spec| covers(scope, spec))
            .ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such feed"))?;
        if pull && spec.kind != FeedKind::Pull {
            return Err(fail(
                StatusCode::CONFLICT,
                "a webhook feed is delivered by the server; lease and ack a pull feed",
            ));
        }
        Ok((id, spec))
    }

    /// What a tenant's own token may define: pull feeds only (a webhook would have this server post to any
    /// address the tenant names, inside the operator's network), at most [`MAX_TENANT_FEEDS`] of them, each holding
    /// no more than the server's `max_pending`.
    async fn tenant_feed_rules(
        &self,
        tenant: TenantId,
        kind: FeedKind,
        max_pending: Option<u64>,
        before: Option<&FeedSpec>,
    ) -> Result<(), Response> {
        if kind != FeedKind::Pull || before.is_some_and(|b| b.kind != FeedKind::Pull) {
            return Err(fail(
                StatusCode::FORBIDDEN,
                "a tenant's admin token defines pull feeds; webhooks are the operator's",
            ));
        }
        if max_pending.is_some_and(|m| m > self.gw.server.events().limits().max_pending) {
            return Err(fail(StatusCode::BAD_REQUEST, "max_pending is at most the server's"));
        }
        if before.is_none() {
            let feeds = self.store.feeds().await.map_err(|e| store_fail(&e))?;
            let mine = feeds
                .iter()
                .filter_map(|f| serde_json::from_str::<FeedSpec>(&f.spec).ok())
                .filter(|f| feed_tenant(f) == Some(tenant))
                .count();
            if mine >= MAX_TENANT_FEEDS {
                return Err(fail(StatusCode::CONFLICT, format!("a tenant defines at most {MAX_TENANT_FEEDS} feeds")));
            }
        }
        Ok(())
    }

    /// Reloads the feeds into this node's core at once (other nodes within their next refresh).
    async fn reload_feeds(&self) {
        if let Err(e) = crate::events::load(&*self.store, self.gw.server.events()).await {
            tracing::warn!("reloading the event feeds: {e}");
        }
    }
}

/// Lists the event feeds with their backlog.
#[utoipa::path(
    get,
    path = "/v1/admin/events/feeds",
    operation_id = "listEventFeeds",
    tag = "admin-events",
    responses((status = 200, description = "Every feed with its backlog; secrets are never returned", body = EventFeeds)),
    security(("admin" = [])),
)]
async fn list_feeds<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    let scope = match a.guard(&headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (feeds, stats) = match tokio::try_join!(a.store.feeds(), a.store.outbox_stats()) {
        Ok(x) => x,
        Err(e) => return store_fail(&e),
    };
    let core = a.gw.server.events();
    let mine = |spec: &str| serde_json::from_str::<FeedSpec>(spec).is_ok_and(|s| covers(scope, &s));
    let list: Vec<Value> = feeds
        .iter()
        .filter(|f| scope == Scope::All || mine(&f.spec))
        .map(|f| {
            let st = stats.iter().find(|s| s.feed == f.feed);
            let live = core.feed(&f.feed);
            let mut v = match serde_json::from_str::<FeedSpec>(&f.spec) {
                Ok(spec) => spec_json(&spec),
                Err(e) => json!({ "invalid": e.to_string() }),
            };
            if let Value::Object(o) = &mut v {
                o.insert("name".into(), f.feed.0.clone().into());
                o.insert("updated_ms".into(), f.updated_ms.into());
                o.insert("pending".into(), st.map_or(0, |s| s.pending).into());
                o.insert("delivered".into(), st.map_or(0, |s| s.delivered).into());
                o.insert("dead".into(), st.map_or(0, |s| s.dead).into());
                o.insert("oldest_pending_ms".into(), st.and_then(|s| s.oldest_pending_ms).into());
                o.insert("full".into(), live.as_ref().is_some_and(|l| l.is_full()).into());
                o.insert("dropped".into(), live.as_ref().map_or(0, |l| l.dropped()).into());
            }
            v
        })
        .collect();
    Json(json!({ "feeds": list })).into_response()
}

/// Creates or replaces an event feed.
///
/// A webhook given no secret keeps its old one, or gets a new one, returned this once. Feeds from the configuration
/// file can't be changed here.
///
/// A tenant's admin token defines pull feeds of its own tenant only: at most 16, each holding no more than the
/// server's `max_pending`.
#[utoipa::path(
    put,
    path = "/v1/admin/events/feeds/{feed}",
    operation_id = "putEventFeed",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = FeedIn,
    responses(
        (status = 200, description = "Replaced", body = EventFeed),
        (status = 201, description = "Created", body = EventFeed),
        (status = 403, description = "A tenant's admin token naming another tenant, or defining a webhook (a tenant's token defines pull feeds only)", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The feed is defined in the server's configuration file, its name is taken by a feed this token can't see, or the tenant already defines 16 feeds", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn put_feed<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<FeedIn>,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let id = feed_id(&name)?;
        let _change = FEED_CHANGES.lock().await;
        let before = a.stored_feed(&id).await?;
        // Feed names are the server's: a tenant's token can't take over another tenant's (or every tenant's) feed.
        if before.as_ref().is_some_and(|b| !covers(scope, b)) {
            return Err(fail(StatusCode::CONFLICT, "that feed name is taken"));
        }
        // A tenant's token makes feeds of its own tenant only.
        let tenant = scope.optional(body.tenant.as_deref())?.map(|t| t.to_string()).or(body.tenant);
        if before.as_ref().is_some_and(|b| b.origin == Origin::Config) {
            return Err(fail(StatusCode::CONFLICT, "this feed is defined in the server's configuration file"));
        }
        if let Some(own) = scope.only() {
            a.tenant_feed_rules(own, body.kind, body.max_pending, before.as_ref()).await?;
        }
        let mut generated = None;
        let kept = before.as_ref().and_then(|b| b.secret.clone());
        let secret = match (body.kind, body.secret) {
            (FeedKind::Webhook, None) if kept.is_some() => kept,
            (FeedKind::Webhook, None) => {
                let s = new_secret()?;
                generated = Some(s.clone());
                Some(s)
            }
            (_, s) => s,
        };
        let changed_secret = secret != before.as_ref().and_then(|b| b.secret.clone());
        // A rotation's old secrets go on signing while the secret stays; a new secret here is a clean cut.
        let old_secrets = match &before {
            Some(b) if !changed_secret && body.kind == FeedKind::Webhook => live_old_secrets(b, now_ms() as i64),
            _ => Vec::new(),
        };
        let spec = FeedSpec {
            kind: body.kind,
            url: body.url,
            secret,
            tenant,
            kinds: body.kinds,
            space_kinds: body.space_kinds,
            spaces: body.spaces,
            collections: body.collections,
            values: body.values,
            max_pending: body.max_pending,
            on_full: body.on_full,
            format: body.format,
            old_secrets,
            teisync_signature: body.teisync_signature.unwrap_or(true),
            origin: Origin::Admin,
        };
        spec.validate().map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
        // The events a feed holds were taken for its tenant: moving it would show them to another.
        if before.as_ref().is_some_and(|b| feed_tenant(b) != feed_tenant(&spec)) {
            return Err(fail(StatusCode::CONFLICT, "a feed's tenant doesn't change: delete it and make it again"));
        }
        let text = serde_json::to_string(&spec).map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        a.store.feed_put(&id, &text, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        a.reload_feeds().await;
        let mut detail = spec_json(&spec);
        if let Value::Object(o) = &mut detail {
            o.insert("secret_changed".into(), changed_secret.into());
        }
        a.audit(rid, feed_tenant(&spec), "event_feed.put", &id.0, detail).await;
        let mut out = spec_json(&spec);
        if let Value::Object(o) = &mut out {
            o.insert("name".into(), id.0.clone().into());
            if let Some(s) = generated {
                o.insert("secret".into(), s.into());
            }
        }
        let status = if before.is_some() { StatusCode::OK } else { StatusCode::CREATED };
        Ok((status, Json(out)).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Rotates a webhook feed's signing secret.
///
/// The new secret is returned this once when the server makes it; the old one keeps signing beside it for
/// `keep_old_secs`. An empty body takes the defaults.
#[utoipa::path(
    post,
    path = "/v1/admin/events/feeds/{feed}/rotate",
    operation_id = "rotateEventFeedSecret",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = Option<RotateIn>,
    responses(
        (status = 200, description = "Rotated; `secret` is set when the server made it", body = EventFeed),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "Not a webhook, or defined in the configuration file", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn rotate_secret<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let body: RotateIn = body_or_default(&body)?;
        let _change = FEED_CHANGES.lock().await;
        let (id, mut spec) = a.feed_of(scope, &name, false).await?;
        if spec.origin == Origin::Config {
            return Err(fail(StatusCode::CONFLICT, "this feed is defined in the server's configuration file"));
        }
        if spec.kind != FeedKind::Webhook {
            return Err(fail(StatusCode::CONFLICT, "only a webhook has a secret"));
        }
        let keep = body.keep_old_secs.unwrap_or(DEFAULT_KEEP_OLD_SECS);
        if keep > MAX_KEEP_OLD_SECS {
            return Err(fail(StatusCode::BAD_REQUEST, "keep_old_secs: at most 2592000 (30 days)"));
        }
        let (secret, generated) = match body.secret {
            Some(s) => (s, false),
            None => (new_secret()?, true),
        };
        if spec.secret.as_deref() == Some(secret.as_str()) {
            return Err(fail(StatusCode::BAD_REQUEST, "the new secret is the current one"));
        }
        let now = now_ms() as i64;
        // Without a window, nothing but the new secret signs (a leaked secret is cut off at once).
        let mut old = if keep > 0 { live_old_secrets(&spec, now) } else { Vec::new() };
        old.retain(|o| o.secret != secret);
        if let Some(current) = spec.secret.take().filter(|_| keep > 0) {
            old.insert(0, OldSecret { secret: current, until_ms: Some(now.saturating_add((keep * 1000) as i64)) });
        }
        // The newest old secrets stay when there are too many.
        old.truncate(MAX_OLD_SECRETS);
        spec.secret = Some(secret.clone());
        spec.old_secrets = old;
        spec.validate_as_stored().map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
        let text = serde_json::to_string(&spec).map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        a.store.feed_put(&id, &text, now).await.map_err(|e| store_fail(&e))?;
        a.reload_feeds().await;
        let shown = spec_json(&spec);
        a.audit(
            rid,
            feed_tenant(&spec),
            "event_feed.rotate",
            &id.0,
            json!({ "keep_old_secs": keep, "old_secrets": shown["old_secrets"] }),
        )
        .await;
        let mut out = shown;
        if let Value::Object(o) = &mut out {
            o.insert("name".into(), id.0.clone().into());
            if generated {
                o.insert("secret".into(), secret.into());
            }
        }
        Ok(Json(out).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Deletes an event feed and its events.
#[utoipa::path(
    delete,
    path = "/v1/admin/events/feeds/{feed}",
    operation_id = "deleteEventFeed",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    responses(
        (status = 200, description = "Deleted, with its events", body = FeedDeleted),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The feed is defined in the server's configuration file", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn delete_feed<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let _change = FEED_CHANGES.lock().await;
        let (id, spec) = a.feed_of(scope, &name, false).await?;
        if spec.origin == Origin::Config {
            return Err(fail(StatusCode::CONFLICT, "this feed is defined in the server's configuration file"));
        }
        let deleted = a.store.feed_delete(&id).await.map_err(|e| store_fail(&e))?;
        a.reload_feeds().await;
        a.audit(rid, feed_tenant(&spec), "event_feed.delete", &id.0, json!({ "kind": spec.kind })).await;
        Ok(Json(json!({ "deleted": deleted })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Reads a feed's events by state, a page at a time.
///
/// Pending events by default; `state=dead` lists its dead letters. Reading doesn't lease or acknowledge. A page of large
/// events may be shorter than `limit`: `next` says whether more follow.
#[utoipa::path(
    get,
    path = "/v1/admin/events/{feed}",
    operation_id = "readEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`"), ReadQuery),
    responses(
        (status = 200, description = "A page of events in position order", body = FeedEventPage),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn read_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    Query(q): Query<ReadQuery>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let state = match q.state.as_deref().unwrap_or("pending") {
            "pending" => OutboxState::Pending,
            "delivered" => OutboxState::Delivered,
            "dead" => OutboxState::Dead,
            _ => return Err(fail(StatusCode::BAD_REQUEST, "state is pending, delivered or dead")),
        };
        let (id, _) = a.feed_of(scope, &name, false).await?;
        let limit = q.limit.unwrap_or(DEFAULT_EVENTS).clamp(1, MAX_EVENTS);
        let after = OutboxPos(q.after.unwrap_or(0));
        let room = a.read_room().await?;
        let events = a.store.outbox_read(&id, state, after, limit).await.map_err(|e| store_fail(&e))?;
        let next = match events.last() {
            Some(last) if events.len() == limit as usize => Some(last.pos.0),
            // A page of large events may be short of its rows.
            Some(last) => {
                let more = a.store.outbox_read(&id, state, last.pos, 1).await.map_err(|e| store_fail(&e))?;
                (!more.is_empty()).then_some(last.pos.0)
            }
            None => None,
        };
        Ok(events_page(events, Some(&json!(next)), room))
    };
    result.await.unwrap_or_else(|r| r)
}

/// Leases a pull feed's due events to this consumer.
///
/// They stay this consumer's for `lease_secs`; those not acknowledged by then are due again. A lease holds 8 MiB of
/// events at most, so it may return fewer than `limit` while more wait: lease again until it returns none.
#[utoipa::path(
    post,
    path = "/v1/admin/events/{feed}/lease",
    operation_id = "leaseEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = Option<LeaseIn>,
    responses(
        (status = 200, description = "The leased events", body = LeasedEvents),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A webhook feed: the server delivers it", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn lease_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Option<Json<LeaseIn>>,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let body = body.map(|Json(b)| b).unwrap_or_default();
        let (id, _) = a.feed_of(scope, &name, true).await?;
        let limit = body.limit.unwrap_or(DEFAULT_EVENTS).clamp(1, MAX_EVENTS);
        // Before the lease: refused, no event is anyone's.
        let room = a.read_room().await?;
        let secs = body.lease_secs.unwrap_or(60).clamp(1, MAX_LEASE_SECS);
        let events = a
            .store
            .outbox_lease(&id, now_ms() as i64, (secs * 1000) as i64, limit)
            .await
            .map_err(|e| store_fail(&e))?;
        Ok(events_page(events, None, room))
    };
    result.await.unwrap_or_else(|r| r)
}

/// Acknowledges a pull feed's events as handled.
#[utoipa::path(
    post,
    path = "/v1/admin/events/{feed}/ack",
    operation_id = "ackEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = AckIn,
    responses(
        (status = 200, description = "Acknowledged", body = AckedEvents),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "A webhook feed: the server delivers it", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn ack_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AckIn>,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        if body.events.len() > MAX_EVENTS as usize {
            return Err(fail(StatusCode::BAD_REQUEST, "at most 1000 events per acknowledgement"));
        }
        let (id, _) = a.feed_of(scope, &name, true).await?;
        let pos: Vec<OutboxPos> = body.events.iter().copied().map(OutboxPos).collect();
        let n = a.store.outbox_ack(&id, &pos, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        metrics().events_acked(&id.0, n as usize);
        Ok(Json(json!({ "acked": n })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Sends a feed's dead letters again.
///
/// Every dead letter with an empty body, or those `events` names.
#[utoipa::path(
    post,
    path = "/v1/admin/events/{feed}/redeliver",
    operation_id = "redeliverEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = Option<PickIn>,
    responses(
        (status = 200, description = "The dead letters are pending again", body = RequeuedEvents),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn redeliver<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let body: PickIn = body_or_default(&body)?;
        if body.all {
            return Err(fail(StatusCode::BAD_REQUEST, "redeliver takes events, or nothing for every dead letter"));
        }
        let (id, spec) = a.feed_of(scope, &name, false).await?;
        let now = now_ms() as i64;
        let n = match &body.events {
            None => a.store.outbox_requeue(&id, now).await.map_err(|e| store_fail(&e))?,
            Some(events) => {
                let events = positions(events)?;
                let pick = OutboxPick { limit: events.len() as u32, events: Some(events), ..OutboxPick::default() };
                a.store.outbox_redo(&id, &pick, now).await.map_err(|e| store_fail(&e))?.len() as u64
            }
        };
        a.audit(
            rid,
            feed_tenant(&spec),
            "event_feed.redeliver",
            &id.0,
            json!({ "events": n, "listed": body.events.is_some() }),
        )
        .await;
        Ok(Json(json!({ "requeued": n })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Deletes a feed's dead letters.
///
/// Those `events` names, or every one with `all: true`.
#[utoipa::path(
    post,
    path = "/v1/admin/events/{feed}/discard",
    operation_id = "discardEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = Option<PickIn>,
    responses(
        (status = 200, description = "The dead letters are deleted", body = DiscardedEvents),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn discard<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let body: PickIn = body_or_default(&body)?;
        // Deleting is for good: the caller names the events, or says all.
        let events = match (&body.events, body.all) {
            (Some(e), false) => Some(positions(e)?),
            (None, true) => None,
            _ => return Err(fail(StatusCode::BAD_REQUEST, "discard takes events, or all: true")),
        };
        let (id, spec) = a.feed_of(scope, &name, false).await?;
        let n = a.store.outbox_discard(&id, events.as_deref()).await.map_err(|e| store_fail(&e))?;
        a.audit(rid, feed_tenant(&spec), "event_feed.discard", &id.0, json!({ "events": n, "all": body.all })).await;
        Ok(Json(json!({ "discarded": n })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// Replays a feed's delivered events and dead letters from a cursor.
///
/// From `after` a position, up to `until`, or `since_ms` a time; at most `limit` and the feed's free room. When
/// `next` is set, replay again from it.
#[utoipa::path(
    post,
    path = "/v1/admin/events/{feed}/replay",
    operation_id = "replayEvents",
    tag = "admin-events",
    params(("feed" = String, Path, description = "The feed's name: 1 to 64 letters, digits, `-`, `_` or `.`")),
    request_body = Option<ReplayIn>,
    responses(
        (status = 200, description = "The events are pending again", body = ReplayedEvents),
        (status = 404, description = "No such feed", body = teisync_gateway::openapi::Error),
        (status = 409, description = "The feed is full: let it drain first", body = teisync_gateway::openapi::Error),
    ),
    security(("admin" = [])),
)]
async fn replay<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let result = async {
        let scope = a.guard(&headers)?;
        let body: ReplayIn = body_or_default(&body)?;
        let after = position(body.after.unwrap_or(0))?;
        let until = body.until.map(position).transpose()?;
        if until.is_some_and(|u| u <= after) {
            return Err(fail(StatusCode::BAD_REQUEST, "until must come after after"));
        }
        // One replay at a time on this node, so two don't both take the same room.
        let _change = FEED_CHANGES.lock().await;
        let (id, spec) = a.feed_of(scope, &name, false).await?;
        // Never past the feed's room: a replay mustn't fill a feed, which would drop new events or block writes.
        // (Writes meanwhile, or a replay on another node, can still go over it, as the backlog count itself lags.)
        let stats = a.store.outbox_stats().await.map_err(|e| store_fail(&e))?;
        let pending = stats.iter().find(|s| s.feed == id).map_or(0, |s| s.pending);
        let max = spec.max_pending.unwrap_or(a.gw.server.events().limits().max_pending);
        let room = max.saturating_sub(pending);
        if room == 0 {
            return Err(fail(StatusCode::CONFLICT, "the feed is full: let it drain first"));
        }
        let asked = body.limit.unwrap_or(MAX_REPLAY).clamp(1, MAX_REPLAY);
        let limit = u32::try_from(room).unwrap_or(u32::MAX).min(asked);
        let pick = OutboxPick { delivered: true, events: None, after, until, since_ms: body.since_ms, limit };
        let queued = a.store.outbox_redo(&id, &pick, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        // More may follow: replay again from `next` (none once the page reached `until`).
        let next = queued
            .last()
            .filter(|last| queued.len() == limit as usize && until.is_none_or(|u| **last < u))
            .map(|p| p.0);
        let detail = json!({
            "after": body.after, "until": body.until, "since_ms": body.since_ms, "events": queued.len(), "next": next,
        });
        a.audit(rid, feed_tenant(&spec), "event_feed.replay", &id.0, detail).await;
        Ok(Json(json!({ "requeued": queued.len(), "next": next })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    list_feeds,
    put_feed,
    rotate_secret,
    delete_feed,
    read_events,
    lease_events,
    ack_events,
    redeliver,
    discard,
    replay
))]
pub(crate) struct Doc;
