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
use teisync_auth::account_id;
use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_storage::{CommitBatch, Member, MemberState, NewSpace, SpaceMode, SpaceWrite, StoreError, SyncStore};

pub(crate) struct Admin<S> {
    pub store: Arc<S>,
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

pub(crate) fn routes<S: SyncStore>(admin: Arc<Admin<S>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/admin/spaces", post(create_space::<S>))
        .route("/v1/admin/spaces/{space}/members", put(set_members::<S>))
        .with_state(admin)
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

impl<S> Admin<S> {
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

async fn create_space<S: SyncStore>(
    State(a): State<Arc<Admin<S>>>,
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
    let ns = NewSpace { id, kind: body.kind, mode, parent, created_ms: now_ms() as i64, members };
    match a.store.create_space(tenant, ns).await {
        Ok(()) => (StatusCode::CREATED, Json(serde_json::json!({ "id": id.to_string() }))).into_response(),
        Err(e) => store_fail(&e),
    }
}

async fn set_members<S: SyncStore>(
    State(a): State<Arc<Admin<S>>>,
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
        w.commit(CommitBatch { members, ..CommitBatch::default() }).await
    }
    .await;
    match result {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => store_fail(&e),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
