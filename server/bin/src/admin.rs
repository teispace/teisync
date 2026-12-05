//! The admin API (`/v1/admin`, bearer token): create spaces and set members. Accounts are named by the issuer's
//! subject, so an admin doesn't need to know derived account ids.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use serde::Deserialize;
use teisync_auth::{Authenticator, account_id};
use teisync_bus::Bus;
use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_gateway::Gateway;
use teisync_server_core::{CoreError, account_key, ops_from_json};
use teisync_storage::{
    CommitBatch, Member, MemberState, NewSpace, RecordKey, SpaceMode, SpaceWrite, StoreError, SyncStore,
};

pub(crate) struct Admin<S, A, B> {
    pub store: Arc<S>,
    /// Writes as the server and publishes to connected devices.
    pub gw: Arc<Gateway<S, A, B>>,
    pub token: String,
    /// Each tenant's issuer, to turn subjects into accounts.
    pub issuers: HashMap<TenantId, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberIn {
    /// The subject (`sub`) the account signs in with.
    subject: String,
    /// 1 admin, 2 writer, 3 reader.
    role: u16,
    #[serde(default)]
    removed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpaceIn {
    tenant: String,
    id: Option<String>,
    kind: String,
    /// `private`, `readable` or `server`.
    mode: String,
    parent: Option<String>,
    #[serde(default)]
    members: Vec<MemberIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MembersIn {
    tenant: String,
    members: Vec<MemberIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangesIn {
    tenant: String,
    /// Ops in the JSON form of `teisync_server_core::ops_from_json`.
    ops: serde_json::Value,
}

pub(crate) fn routes<S: SyncStore, A: Authenticator, B: Bus>(admin: Arc<Admin<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces", post(create_space::<S, A, B>))
        .route("/v1/admin/spaces/{space}/members", put(set_members::<S, A, B>))
        .route("/v1/admin/spaces/{space}/changes", post(write_changes::<S, A, B>))
        .route("/v1/admin/windows/{stream}", put(put_window::<S, A, B>))
        .with_state(admin)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowIn {
    tenant: String,
    space: String,
    /// One account's list, by the subject it signs in with.
    #[serde(default)]
    subject: Option<String>,
    /// Any other key the app subscribes with (a post id for its comments); neither means everyone.
    #[serde(default)]
    key: Option<String>,
    /// The records in order: `{"collection": "post", "id": "<uuid>"}`.
    ids: Vec<WindowIdIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowIdIn {
    collection: String,
    id: String,
}

/// The app's backend publishes a window: a ranked feed, a post's comments, one account's list.
async fn put_window<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(stream): Path<String>,
    headers: HeaderMap,
    Json(body): Json<WindowIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let space: SpaceId = parse("space", &body.space)?;
        let key = match (&body.subject, &body.key) {
            (Some(_), Some(_)) => return Err(fail(StatusCode::BAD_REQUEST, "give subject or key, not both")),
            (Some(sub), None) => {
                let issuer = a.issuers.get(&tenant).ok_or_else(|| fail(StatusCode::NOT_FOUND, "unknown tenant"))?;
                account_key(account_id(tenant, issuer, sub))
            }
            (None, Some(k)) => k.clone(),
            (None, None) => String::new(),
        };
        let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
        let ids = body
            .ids
            .iter()
            .map(|i| {
                let coll = schema
                    .collection(&i.collection)
                    .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "unknown collection"))?;
                Ok(RecordKey { coll: coll.id, rec: parse("record", &i.id)? })
            })
            .collect::<Result<Vec<_>, Response>>()?;
        Ok::<_, Response>((tenant, space, key, ids))
    })();
    let (tenant, space, key, ids) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.gw.publish_window(tenant, &stream, &key, space, &ids).await {
        Ok(version) => (StatusCode::OK, Json(serde_json::json!({ "version": version }))).into_response(),
        Err(CoreError::Store(e)) => store_fail(&e),
        Err(e) => fail(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// The app's backend writes into a readable or server space as the server device; connected devices get the
/// change live.
async fn write_changes<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ChangesIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let space: SpaceId = parse("space", &space)?;
        let schema = a.gw.server.schema().ok_or_else(|| fail(StatusCode::BAD_REQUEST, "the server has no schema"))?;
        let ops = ops_from_json(schema, &body.ops).map_err(|(_, why)| fail(StatusCode::BAD_REQUEST, why))?;
        Ok::<_, Response>((tenant, space, ops))
    })();
    let (tenant, space, ops) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    match a.gw.server.write_as_server(tenant, space, ops).await {
        Ok(pushed) => {
            let seq = pushed.head.0;
            a.gw.publish(tenant, pushed).await;
            (StatusCode::CREATED, Json(serde_json::json!({ "seq": seq }))).into_response()
        }
        Err(CoreError::Store(e)) => store_fail(&e),
        Err(e) => fail(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

fn fail(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Parses an id given as text (UUID form).
fn parse<T: std::str::FromStr>(what: &str, text: &str) -> Result<T, Response> {
    text.parse().map_err(|_| fail(StatusCode::BAD_REQUEST, format!("{what} is not a valid id")))
}

fn store_fail(e: &StoreError) -> Response {
    let status = match e {
        StoreError::SpaceNotFound => StatusCode::NOT_FOUND,
        StoreError::SpaceExists => StatusCode::CONFLICT,
        StoreError::NotWritable(_) | StoreError::Invalid(_) | StoreError::TooLarge(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    fail(status, e.to_string())
}

impl<S, A, B> Admin<S, A, B> {
    /// Constant-time comparison of the bearer token.
    fn allowed(&self, headers: &HeaderMap) -> bool {
        let given = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        given.len() == self.token.len()
            && given.bytes().zip(self.token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    fn members(&self, tenant: TenantId, list: &[MemberIn]) -> Result<Vec<Member>, Response> {
        let issuer = self.issuers.get(&tenant).ok_or_else(|| fail(StatusCode::NOT_FOUND, "unknown tenant"))?;
        list.iter()
            .map(|m| {
                if !(1..=3).contains(&m.role) {
                    return Err(fail(StatusCode::BAD_REQUEST, "role must be 1 (admin), 2 (writer) or 3 (reader)"));
                }
                let account: AccountId = account_id(tenant, issuer, &m.subject);
                let state = if m.removed { MemberState::Removed } else { MemberState::Active };
                Ok(Member { account, role: m.role, state })
            })
            .collect()
    }
}

async fn create_space<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    headers: HeaderMap,
    Json(body): Json<SpaceIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let mode = match body.mode.as_str() {
        "private" => SpaceMode::Private,
        "readable" => SpaceMode::Readable,
        "server" => SpaceMode::Server,
        _ => return fail(StatusCode::BAD_REQUEST, "mode must be private, readable or server"),
    };
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let id = body.id.as_deref().map(|i| parse("id", i)).transpose()?.unwrap_or_else(|| SpaceId::new_v7(now_ms()));
        let parent = body.parent.as_deref().map(|p| parse("parent", p)).transpose()?;
        Ok::<_, Response>((tenant, id, parent, a.members(tenant, &body.members)?))
    })();
    let (tenant, id, parent, members) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ns = NewSpace { id, kind: body.kind, mode, parent, created_ms: now_ms() as i64, members: members.clone() };
    match a.store.create_space(tenant, ns).await {
        Ok(()) => {
            a.gw.publish_members(tenant, id, &members).await;
            (StatusCode::CREATED, Json(serde_json::json!({ "id": id.to_string() }))).into_response()
        }
        Err(e) => store_fail(&e),
    }
}

async fn set_members<S: SyncStore, A: Authenticator, B: Bus>(
    State(a): State<Arc<Admin<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<MembersIn>,
) -> Response {
    if !a.allowed(&headers) {
        return fail(StatusCode::UNAUTHORIZED, "admin token required");
    }
    let parsed = (|| {
        let tenant: TenantId = parse("tenant", &body.tenant)?;
        let space: SpaceId = parse("space", &space)?;
        Ok::<_, Response>((tenant, space, a.members(tenant, &body.members)?))
    })();
    let (tenant, space, members) = match parsed {
        Ok(p) => p,
        Err(r) => return r,
    };
    let result = async {
        let w = a.store.begin_write(tenant, space).await?;
        w.commit(CommitBatch { members: members.clone(), ..CommitBatch::default() }).await
    }
    .await;
    match result {
        Ok(_) => {
            // Removed members' open connections leave the space at once; added ones join it.
            a.gw.publish_members(tenant, space, &members).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => store_fail(&e),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
