//! The external membership feed (design §14.1 G9): spaces of a kind declared `members = "external"` take their
//! members only from an authority outside teisync (an organisation's identity service), through
//! `POST /v1/admin/membership/events`, with the admin token.
//!
//! The body is a [CloudEvents 1.0](https://cloudevents.io) batch (`application/cloudevents-batch+json`; one event alone
//! is taken too). Each event:
//!
//! - `type` `teisync.member.set`, an `id`, a `source` (the authority), `subject` the space's id;
//! - `sequence` (the CloudEvents sequence extension, a decimal string or a number): 1, 2, 3… per source and space;
//! - `data`: `{"tenant", "subject", "issuer"?, "role", "state", "expires_ms"?}`: the account by the subject it signs
//!   in with, its role, `active`, `removed` or `banned`, and when an active membership ends.
//!
//! **Ordered and idempotent.** An event applies only as the next of its stream (`source` and space), in the same
//! transaction as the membership it sets. One already applied answers `duplicate` and changes nothing, so the authority
//! sends again whatever it isn't sure of. One past the next answers `out_of_order` with the `expected` number; the
//! authority sends from there. One in its place that can't apply (an unknown subject, a bad role) answers `refused`
//! and still takes its place, so the stream goes on. Other streams in the batch go on too.
//!
//! The answer is 200 with one result per event, in order: `{"id", "status"}` with `status` `applied`, `duplicate`,
//! `out_of_order` (and `expected`) or `refused` (and `error`). Each change writes `member.changed` with
//! `cause: "external"`, and open connections follow at once. The batch is audited as `members.feed`.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Value, json};
use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_foundation::{SpaceId, TenantId};
use teisync_gateway::RequestId;
use teisync_schema::MembershipSource;
use teisync_server_core::events::SpaceRef;
use teisync_server_core::{Actor, CoreError};
use teisync_storage::{FeedStep, Member, MemberState, SpaceMode, SpaceUpdate, StoreError, SyncStore};

use crate::admin::{Admin, Scope, fail, now_ms};

/// The most events in one post.
const MAX_EVENTS: usize = 1000;

/// What a change from the feed looks like in events.
const EXTERNAL: Actor = Actor { source: "admin", account: None, device: None, cause: Some("external") };

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new().route("/v1/admin/membership/events", post(feed::<S, A, B>)).with_state(admin)
}

#[derive(Deserialize)]
struct Event {
    source: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    sequence: Option<Value>,
    data: Data,
}

/// The membership a `teisync.member.set` event sets.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = MembershipEventData)]
struct Data {
    /// The tenant (UUID text).
    tenant: String,
    /// The subject (`sub`) the account signs in with.
    subject: String,
    /// The issuer that subject is from; needed only when the tenant trusts several.
    #[serde(default)]
    issuer: Option<String>,
    /// 1 admin, 2 writer, 3 reader, or a role the space kind declares.
    role: u16,
    /// `active`, `removed` or `banned`.
    state: String,
    /// When an active membership ends (Unix milliseconds).
    #[serde(default)]
    expires_ms: Option<i64>,
}

/// A CloudEvents 1.0 event that sets one membership of a space whose kind takes its members from outside.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `feed` reads the event as JSON and then as `Event`
struct MembershipEvent {
    /// The event's id, echoed in its result.
    id: String,
    /// `teisync.member.set`.
    #[schema(rename = "type")]
    kind: String,
    /// The authority: with the space, the stream the event is ordered in (1 to 255 bytes).
    source: String,
    /// The space's id.
    subject: String,
    /// The event's number in its stream (1, 2, 3…): a decimal string or a number.
    sequence: serde_json::Value,
    /// The CloudEvents version (`1.0`); not checked.
    specversion: Option<String>,
    /// The membership.
    data: Data,
}

/// One event's result.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `feed` writes it with `json!`
struct MembershipEventResult {
    /// The event's id.
    id: String,
    /// `applied`, `duplicate` (already applied: nothing changed), `out_of_order` (send from `expected`) or `refused`
    /// (it can't apply, and took its place in the stream).
    status: String,
    /// With `out_of_order`: the number the stream expects next.
    expected: Option<u64>,
    /// With `refused`: why.
    error: Option<String>,
}

/// The results of a batch, one per event, in order.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)] // a description: `feed` writes it with `json!`
struct MembershipEventResults {
    /// One result per event, in the order sent.
    results: Vec<MembershipEventResult>,
}

/// One event's answer.
enum Outcome {
    Applied,
    Duplicate,
    OutOfOrder(u64),
    Refused(String),
}

/// Applies a batch of membership events from an external authority.
///
/// A CloudEvents batch of `teisync.member.set` events (one event alone is taken too), at most 1000. Each applies only
/// as the next of its stream (`source` and space); the answer has one result per event, in order. See the module
/// docs.
#[utoipa::path(
    post,
    path = "/v1/admin/membership/events",
    operation_id = "feedMemberships",
    tag = "admin-events",
    request_body(
        description = "A CloudEvents batch (a JSON array), or one event",
        content(
            (Vec<MembershipEvent> = "application/cloudevents-batch+json"),
            (Vec<MembershipEvent> = "application/json"),
        ),
    ),
    responses((status = 200, description = "One result per event, in order", body = MembershipEventResults)),
    security(("admin" = [])),
)]
async fn feed<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    rid: Option<Extension<RequestId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let scope = match a.guard(&headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let events: Vec<Value> = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Array(list)) => list,
        Ok(one @ Value::Object(_)) => vec![one],
        _ => return fail(StatusCode::BAD_REQUEST, "send a CloudEvents batch (a JSON array of events)"),
    };
    if events.is_empty() || events.len() > MAX_EVENTS {
        return fail(StatusCode::BAD_REQUEST, format!("send 1 to {MAX_EVENTS} events"));
    }
    let mut results = Vec::with_capacity(events.len());
    let mut applied = 0u64;
    let mut tenants = std::collections::BTreeSet::new();
    for raw in events {
        let id = raw.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
        let outcome = match serde_json::from_value::<Event>(raw) {
            Ok(_) if id.is_empty() => Outcome::Refused("an event needs an id".into()),
            Ok(e) => a.feed_one(scope, e, &mut tenants).await,
            Err(e) => Outcome::Refused(format!("not a teisync.member.set event: {e}")),
        };
        results.push(match outcome {
            Outcome::Applied => {
                applied += 1;
                json!({ "id": id, "status": "applied" })
            }
            Outcome::Duplicate => json!({ "id": id, "status": "duplicate" }),
            Outcome::OutOfOrder(expected) => json!({ "id": id, "status": "out_of_order", "expected": expected }),
            Outcome::Refused(why) => json!({ "id": id, "status": "refused", "error": why }),
        });
    }
    let total = results.len();
    for tenant in tenants {
        let detail = json!({ "events": total, "applied": applied });
        a.audit(rid.clone(), Some(tenant), "members.feed", "membership", detail).await;
    }
    Json(json!({ "results": results })).into_response()
}

impl<S: SyncStore, A: Authenticator, B: Bus> Admin<S, A, B> {
    async fn feed_one(&self, scope: Scope, e: Event, tenants: &mut std::collections::BTreeSet<TenantId>) -> Outcome {
        let refused = |why: &str| Outcome::Refused(why.to_owned());
        if e.kind != "teisync.member.set" {
            return refused("type must be teisync.member.set");
        }
        let seq = match &e.sequence {
            Some(Value::String(s)) => s.parse::<u64>().ok(),
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        };
        let Some(seq) = seq.filter(|n| *n > 0) else { return refused("sequence must be a number from 1") };
        let (Ok(tenant), Some(Ok(space))) =
            (e.data.tenant.parse::<TenantId>(), e.subject.as_deref().map(str::parse::<SpaceId>))
        else {
            return refused("subject must be a space id, and data.tenant a tenant id");
        };
        if scope.check(tenant).is_err() {
            return refused("this admin token acts for another tenant");
        }
        if e.source.is_empty() || e.source.len() > 255 {
            return refused("source must be 1 to 255 bytes");
        }
        let info = match self.store.space(tenant, space).await {
            Ok(Some(i)) => i,
            Ok(None) => return refused("no such space"),
            Err(e) => return refused(&e.to_string()),
        };
        if info.mode == SpaceMode::Private || !self.external(&info.kind) {
            return refused("the space's kind doesn't take its members from outside (members = \"external\")");
        }
        tenants.insert(tenant);
        let step = FeedStep { source: e.source, seq };
        // An event of the stream that can't apply still takes its place, so the ones after it aren't held up.
        let member = match self.feed_member(tenant, &info.kind, &e.data) {
            Ok(m) => m,
            Err(why) => return self.feed_skip(tenant, space, step, why).await,
        };
        let events =
            match self.gw.server.events().members(tenant, &SpaceRef::from(&info), EXTERNAL, &[member], now_ms()) {
                Ok(ev) => ev,
                Err(e) => return refused(&e.to_string()),
            };
        let update = SpaceUpdate {
            members: vec![member],
            expiries: vec![(member.account, e.data.expires_ms)],
            events,
            feed: Some(step),
            ..SpaceUpdate::default()
        };
        match self.store.update_space(tenant, space, update).await {
            Ok(_) => {
                self.gw.publish_members(tenant, space, &[member]).await;
                Outcome::Applied
            }
            Err(StoreError::FeedOrder { expected }) if seq < expected => Outcome::Duplicate,
            Err(StoreError::FeedOrder { expected }) => Outcome::OutOfOrder(expected),
            Err(e) => refused(&CoreError::from(e).to_string()),
        }
    }

    /// The membership an event sets, or why it can't.
    fn feed_member(&self, tenant: TenantId, kind: &str, d: &Data) -> Result<Member, &'static str> {
        let state = match d.state.as_str() {
            "active" => MemberState::Active,
            "removed" => MemberState::Removed,
            "banned" => MemberState::Banned,
            _ => return Err("state must be active, removed or banned"),
        };
        if !self.takes_role(kind, d.role) {
            return Err("role must be 1 (admin), 2 (writer), 3 (reader) or one the space kind declares");
        }
        if d.expires_ms.is_some() && state != MemberState::Active {
            return Err("only an active membership ends");
        }
        let account = self.account(tenant, d.issuer.as_deref(), &d.subject).map_err(|_| "unknown issuer or subject")?;
        Ok(Member { account, role: d.role, state })
    }

    /// Takes `step` for an event that can't apply: it is refused with `why`, and the stream moves on.
    async fn feed_skip(&self, tenant: TenantId, space: SpaceId, step: FeedStep, why: &str) -> Outcome {
        let seq = step.seq;
        let update = SpaceUpdate { feed: Some(step), ..SpaceUpdate::default() };
        match self.store.update_space(tenant, space, update).await {
            Ok(_) => Outcome::Refused(why.to_owned()),
            Err(StoreError::FeedOrder { expected }) if seq < expected => Outcome::Duplicate,
            Err(StoreError::FeedOrder { expected }) => Outcome::OutOfOrder(expected),
            Err(e) => Outcome::Refused(e.to_string()),
        }
    }

    /// Whether spaces of `kind` take their members only from the external feed.
    pub(crate) fn external(&self, kind: &str) -> bool {
        self.gw.server.schema().is_some_and(|s| s.membership(kind) == MembershipSource::External)
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths(feed))]
pub(crate) struct Doc;
