//! A local server for one scenario: the real server core and gateway on a temporary SQLite file, signing in with a
//! development HS256 key.

use std::path::PathBuf;
use std::sync::Arc;

use jsonwebtoken::{EncodingKey, Header, encode};
use teisync_auth::{KeySource, StaticKey, TenantAuthenticator, TenantConfig, account_id};
use teisync_bus::MemoryBus;
use teisync_foundation::{Clock, SpaceId, SystemClock, TenantId};
use teisync_gateway::{Gateway, router};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_ADMIN, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;

use crate::runner::RunError;

/// A development-only secret (the server accepts tokens it signs only because this harness configures it).
const SECRET: &[u8] = b"teisync conformance: a dev-only secret, never used in production";
const ISSUER: &str = "https://conformance.teisync.test";
const AUDIENCE: &str = "teisync";

/// A server listening on 127.0.0.1, stopped and removed on drop.
#[derive(Debug)]
pub struct LocalServer {
    rt: Option<tokio::runtime::Runtime>,
    url: String,
    path: PathBuf,
}

impl LocalServer {
    /// Starts a server with this schema (TOML) and these readable spaces: (id, kind, member users).
    pub fn start(schema: &str, spaces: &[(SpaceId, String, Vec<String>)]) -> Result<Self, RunError> {
        let fail = |e: &dyn std::fmt::Display| RunError::Server(e.to_string());
        let schema = Arc::new(Schema::from_toml(schema).map_err(|e| RunError::Scenario(e.to_string()))?);
        let rt =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| fail(&e))?;
        let path = std::env::temp_dir().join(format!("teisync-conformance-{}.db", uuid::Uuid::new_v4()));
        let url = rt.block_on(async {
            let store = SqliteStore::open(&path).await.map_err(|e| fail(&e))?;
            store.migrate().await.map_err(|e| fail(&e))?;
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            let server = Arc::new(Server::new(Arc::new(store), Some(schema), clock.clone()));
            let tenant = TenantId::from_bytes([7; 16]);
            let keys = KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: SECRET.to_vec() }]);
            let auth = TenantAuthenticator::new(vec![TenantConfig::new(tenant, ISSUER, vec![AUDIENCE.into()], keys)])
                .map_err(|e| fail(&e))?;
            for (id, kind, users) in spaces {
                let members = users
                    .iter()
                    .map(|u| Member {
                        account: account_id(tenant, ISSUER, u),
                        role: ROLE_ADMIN,
                        state: MemberState::Active,
                    })
                    .collect();
                let ns = NewSpace {
                    id: *id,
                    kind: kind.clone(),
                    mode: SpaceMode::Readable,
                    parent: None,
                    created_ms: 1,
                    members,
                    account: None,
                    capped: false,
                };
                server.store().create_space(tenant, ns).await.map_err(|e| fail(&e))?;
            }
            let gw = Arc::new(Gateway::new(server, Arc::new(auth), Arc::new(MemoryBus::new()), clock));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| fail(&e))?;
            let url = format!("ws://{}/v1/sync", listener.local_addr().map_err(|e| fail(&e))?);
            tokio::spawn(async move { axum::serve(listener, router(gw)).await });
            Ok::<_, RunError>(url)
        })?;
        Ok(Self { rt: Some(rt), url, path })
    }

    /// The WebSocket URL devices connect to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// A token for `user`, valid for an hour.
    pub fn token(&self, user: &str) -> String {
        let exp = SystemClock.now_ms() / 1000 + 3600;
        let claims = serde_json::json!({ "iss": ISSUER, "sub": user, "aud": AUDIENCE, "exp": exp, "iat": exp - 3600 });
        EncodingKey::from_secret(SECRET).and_then(|k| encode(&Header::default(), &claims, &k)).unwrap_or_default()
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}
