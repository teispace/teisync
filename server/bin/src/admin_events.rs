//! The admin API's event routes (design §8.5): define feeds, pull and acknowledge a pull feed's events, browse a
//! feed's events by state (its dead letters, say) and send dead letters again.
//!
//! - `GET /v1/admin/events/feeds`: every feed with its backlog. Secrets are never returned.
//! - `PUT /v1/admin/events/feeds/{feed}`: create or replace a feed. A webhook given no secret keeps its old one, or
//!   gets a new one, returned this once. Feeds from the configuration file can't be changed here.
//! - `DELETE /v1/admin/events/feeds/{feed}`: remove a feed and its events.
//! - `GET /v1/admin/events/{feed}?state=&after=&limit=`: events in position order, a page at a time.
//! - `POST /v1/admin/events/{feed}/lease`: a pull feed's due events, held for this consumer for `lease_secs`.
//! - `POST /v1/admin/events/{feed}/ack`: a pull feed's events, handled.
//! - `POST /v1/admin/events/{feed}/redeliver`: a feed's dead letters, pending again.
//!
//! Feed changes and redeliveries go to the audit log; pulls and acknowledgements, which are delivery, don't.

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
use teisync_gateway::RequestId;
use teisync_server_core::events::{Origin, render, valid_feed_name};
use teisync_server_core::{FeedKind, FeedSpec, Format, OnFull};
use teisync_storage::{FeedId, OutboxEvent, OutboxPos, OutboxState, SyncStore};
use teisync_telemetry::metrics;

use crate::admin::{Admin, fail, now_ms, store_fail};

/// The most events one read or lease returns, and the default.
const MAX_EVENTS: u32 = 1000;
const DEFAULT_EVENTS: u32 = 100;
/// The longest a pull lease lasts.
const MAX_LEASE_SECS: u64 = 3600;

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/events/feeds", get(list_feeds::<S, A, B>))
        .route("/v1/admin/events/feeds/{feed}", put(put_feed::<S, A, B>).delete(delete_feed::<S, A, B>))
        .route("/v1/admin/events/{feed}", get(read_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/lease", post(lease_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/ack", post(ack_events::<S, A, B>))
        .route("/v1/admin/events/{feed}/redeliver", post(redeliver::<S, A, B>))
        .with_state(admin)
}

/// A feed's definition as the admin API takes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FeedIn {
    #[serde(default)]
    kind: FeedKind,
    url: Option<String>,
    secret: Option<String>,
    tenant: Option<String>,
    #[serde(default)]
    kinds: Vec<String>,
    #[serde(default)]
    space_kinds: Vec<String>,
    #[serde(default)]
    collections: Vec<String>,
    #[serde(default)]
    values: Vec<String>,
    max_pending: Option<u64>,
    #[serde(default)]
    on_full: OnFull,
    /// Webhooks: `teisync` (default) or `cloudevents`.
    #[serde(default)]
    format: Format,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadQuery {
    /// `pending` (default), `delivered` or `dead`.
    state: Option<String>,
    /// A position: events after it.
    after: Option<u64>,
    limit: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseIn {
    limit: Option<u32>,
    /// How long the events stay this consumer's; unacknowledged ones go again after it (default 60).
    lease_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AckIn {
    /// The events' positions (`pos`).
    events: Vec<u64>,
}

/// 32 random bytes, hex.
fn new_secret() -> Result<String, Response> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "no randomness"))?;
    Ok(raw.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    }))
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

/// A feed's definition as shown: never its secret.
fn spec_json(spec: &FeedSpec) -> Value {
    let mut v = serde_json::to_value(spec).unwrap_or_default();
    if let Value::Object(o) = &mut v {
        o.remove("secret");
        o.insert("has_secret".into(), spec.secret.is_some().into());
    }
    v
}

impl<S: SyncStore, A, B> Admin<S, A, B> {
    /// The stored feed named `id`, parsed.
    async fn stored_feed(&self, id: &FeedId) -> Result<Option<FeedSpec>, Response> {
        let feeds = self.store.feeds().await.map_err(|e| store_fail(&e))?;
        Ok(feeds.into_iter().find(|f| f.feed == *id).and_then(|f| serde_json::from_str(&f.spec).ok()))
    }

    /// The feed, which must exist (404) and be a pull feed when `pull` (409).
    async fn feed_of(&self, name: &str, pull: bool) -> Result<(FeedId, FeedSpec), Response> {
        let id = feed_id(name)?;
        let spec = self.stored_feed(&id).await?.ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such feed"))?;
        if pull && spec.kind != FeedKind::Pull {
            return Err(fail(
                StatusCode::CONFLICT,
                "a webhook feed is delivered by the server; lease and ack a pull feed",
            ));
        }
        Ok((id, spec))
    }

    /// Reloads the feeds into this node's core at once (other nodes within their next refresh).
    async fn reload_feeds(&self) {
        if let Err(e) = crate::events::load(&*self.store, self.gw.server.events()).await {
            tracing::warn!("reloading the event feeds: {e}");
        }
    }
}

async fn list_feeds<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = a.guard(&headers) {
        return r;
    }
    let (feeds, stats) = match tokio::try_join!(a.store.feeds(), a.store.outbox_stats()) {
        Ok(x) => x,
        Err(e) => return store_fail(&e),
    };
    let core = a.gw.server.events();
    let list: Vec<Value> = feeds
        .iter()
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

async fn put_feed<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    Json(body): Json<FeedIn>,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        let id = feed_id(&name)?;
        let before = a.stored_feed(&id).await?;
        if before.as_ref().is_some_and(|b| b.origin == Origin::Config) {
            return Err(fail(StatusCode::CONFLICT, "this feed is defined in the server's configuration file"));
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
        let spec = FeedSpec {
            kind: body.kind,
            url: body.url,
            secret,
            tenant: body.tenant,
            kinds: body.kinds,
            space_kinds: body.space_kinds,
            collections: body.collections,
            values: body.values,
            max_pending: body.max_pending,
            on_full: body.on_full,
            format: body.format,
            origin: Origin::Admin,
        };
        spec.validate().map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
        let text = serde_json::to_string(&spec).map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        a.store.feed_put(&id, &text, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        a.reload_feeds().await;
        let mut detail = spec_json(&spec);
        if let Value::Object(o) = &mut detail {
            o.insert("secret_changed".into(), changed_secret.into());
        }
        a.audit(rid, None, "event_feed.put", &id.0, detail).await;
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

async fn delete_feed<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        let (id, spec) = a.feed_of(&name, false).await?;
        if spec.origin == Origin::Config {
            return Err(fail(StatusCode::CONFLICT, "this feed is defined in the server's configuration file"));
        }
        let deleted = a.store.feed_delete(&id).await.map_err(|e| store_fail(&e))?;
        a.reload_feeds().await;
        a.audit(rid, None, "event_feed.delete", &id.0, json!({ "kind": spec.kind })).await;
        Ok(Json(json!({ "deleted": deleted })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

async fn read_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    Query(q): Query<ReadQuery>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        let state = match q.state.as_deref().unwrap_or("pending") {
            "pending" => OutboxState::Pending,
            "delivered" => OutboxState::Delivered,
            "dead" => OutboxState::Dead,
            _ => return Err(fail(StatusCode::BAD_REQUEST, "state is pending, delivered or dead")),
        };
        let (id, _) = a.feed_of(&name, false).await?;
        let limit = q.limit.unwrap_or(DEFAULT_EVENTS).clamp(1, MAX_EVENTS);
        let after = OutboxPos(q.after.unwrap_or(0));
        let events = a.store.outbox_read(&id, state, after, limit).await.map_err(|e| store_fail(&e))?;
        let next = (events.len() == limit as usize).then(|| events.last().map(|e| e.pos.0)).flatten();
        Ok(Json(json!({ "events": events.iter().map(shown).collect::<Vec<_>>(), "next": next })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

async fn lease_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Option<Json<LeaseIn>>,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        let body = body.map(|Json(b)| b).unwrap_or_default();
        let (id, _) = a.feed_of(&name, true).await?;
        let limit = body.limit.unwrap_or(DEFAULT_EVENTS).clamp(1, MAX_EVENTS);
        let secs = body.lease_secs.unwrap_or(60).clamp(1, MAX_LEASE_SECS);
        let events = a
            .store
            .outbox_lease(&id, now_ms() as i64, (secs * 1000) as i64, limit)
            .await
            .map_err(|e| store_fail(&e))?;
        Ok(Json(json!({ "events": events.iter().map(shown).collect::<Vec<_>>() })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

async fn ack_events<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AckIn>,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        if body.events.len() > MAX_EVENTS as usize {
            return Err(fail(StatusCode::BAD_REQUEST, "at most 1000 events per acknowledgement"));
        }
        let (id, _) = a.feed_of(&name, true).await?;
        let pos: Vec<OutboxPos> = body.events.iter().copied().map(OutboxPos).collect();
        let n = a.store.outbox_ack(&id, &pos, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        metrics().events_acked(&id.0, n as usize);
        Ok(Json(json!({ "acked": n })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}

async fn redeliver<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(name): Path<String>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        a.guard(&headers)?;
        let (id, _) = a.feed_of(&name, false).await?;
        let n = a.store.outbox_requeue(&id, now_ms() as i64).await.map_err(|e| store_fail(&e))?;
        a.audit(rid, None, "event_feed.redeliver", &id.0, json!({ "events": n })).await;
        Ok(Json(json!({ "requeued": n })).into_response())
    };
    result.await.unwrap_or_else(|r| r)
}
