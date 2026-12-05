//! The server's configuration file (TOML). Secrets may come from the environment instead.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use serde::Deserialize;
use teisync_auth::{KeySource, StaticKey, TenantConfig};
use teisync_foundation::TenantId;

/// Why the configuration can't be used.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error("reading {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("parsing the configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

/// The whole file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// Where to listen, such as `0.0.0.0:8080`.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// The app's schema file (TOML or JSON); enables validation and materialised records.
    pub schema: Option<PathBuf>,
    pub storage: Storage,
    #[serde(default)]
    pub bus: Bus,
    #[serde(default)]
    pub admin: Admin,
    /// File storage; absent turns the files API off.
    pub files: Option<Files>,
    /// Personal spaces; absent means accounts get none and the backend creates every space.
    pub personal_space: Option<PersonalSpace>,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub metrics: Metrics,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub shutdown: Shutdown,
    /// Server-issued sessions (`/v1/auth/*`); absent turns them off.
    pub sessions: Option<SessionsConfig>,
    /// The trusted issuers. A tenant may be listed once per issuer (Sign in with Apple and Google, say).
    #[serde(default, rename = "tenants")]
    pub tenants: Vec<Tenant>,
}

/// Server-issued sessions: devices exchange an ID token from any configured issuer for a short access token and a
/// rotating refresh token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionsConfig {
    /// The `iss` of session tokens, usually this server's public URL. Must differ from every tenant's issuer.
    pub issuer: String,
    /// The Ed25519 signing key's 32-byte seed, base64. `TEISYNC_SESSION_KEY` overrides it; keep it out of files in
    /// production. Changing it ends only the access tokens signed with the old key (they are short); refresh
    /// tokens keep working.
    #[serde(default)]
    pub key: String,
    /// How long an access token lasts (seconds).
    #[serde(default = "default_access_ttl")]
    pub access_ttl_secs: u64,
    /// How long a refresh token lasts unused (seconds); each refresh starts a new one.
    #[serde(default = "default_refresh_ttl")]
    pub refresh_ttl_secs: u64,
}

fn default_access_ttl() -> u64 {
    15 * 60
}

fn default_refresh_ttl() -> u64 {
    60 * 24 * 60 * 60
}

impl SessionsConfig {
    /// The session signer, for `tenants` (the configured tenant ids).
    pub(crate) fn build(&self, tenants: &[Tenant]) -> Result<teisync_auth::Sessions, ConfigError> {
        if tenants.iter().any(|t| t.issuer == self.issuer) {
            return Err(ConfigError::Invalid("sessions.issuer must differ from every tenant's issuer".into()));
        }
        let key = std::env::var("TEISYNC_SESSION_KEY").unwrap_or_else(|_| self.key.clone());
        let seed = base64::engine::general_purpose::STANDARD
            .decode(key.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key.trim()))
            .ok()
            .and_then(|k| <[u8; 32]>::try_from(k.as_slice()).ok())
            .ok_or_else(|| {
                ConfigError::Invalid("sessions.key (or TEISYNC_SESSION_KEY) must be 32 bytes of base64".into())
            })?;
        teisync_auth::Sessions::new(&self.issuer, seed, self.access_ttl_secs, self.refresh_ttl_secs)
            .map_err(|e| ConfigError::Invalid(e.to_string()))
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Storage {
    /// `postgres://…`, `mysql://…` (MySQL 8.0.19+) or `sqlite:<path>`. `TEISYNC_DATABASE_URL` overrides it.
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_pool")]
    pub max_connections: usize,
}

fn default_pool() -> usize {
    16
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bus {
    /// `redis://…` for Valkey; absent for a single node. `TEISYNC_BUS_URL` overrides it.
    pub url: Option<String>,
}

/// Every account gets its personal space at its first handshake.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersonalSpace {
    /// The space kind, `personal` by default.
    #[serde(default = "default_personal_kind")]
    pub kind: String,
    /// `readable` (default) or `private`.
    #[serde(default = "default_personal_mode")]
    pub mode: String,
}

fn default_personal_kind() -> String {
    "personal".into()
}

fn default_personal_mode() -> String {
    "readable".into()
}

impl PersonalSpace {
    /// The core's setting, or why the mode is wrong.
    pub(crate) fn core(&self) -> Result<teisync_server_core::PersonalSpace, String> {
        let mode = match self.mode.as_str() {
            "readable" => teisync_storage::SpaceMode::Readable,
            "private" => teisync_storage::SpaceMode::Private,
            m => return Err(format!("personal_space.mode must be readable or private, not {m:?}")),
        };
        Ok(teisync_server_core::PersonalSpace { kind: self.kind.clone(), mode })
    }
}

/// Logs on standard error.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Log {
    /// `text` (default) or `json` (one object per line, with the span's fields: `conn.id`, `http.request_id`).
    #[serde(default)]
    pub format: LogFormat,
    /// A `tracing` filter such as `info` or `info,teisync_gateway=debug`. `RUST_LOG` overrides it.
    #[serde(default = "default_level")]
    pub level: String,
}

impl Default for Log {
    fn default() -> Self {
        Self { format: LogFormat::Text, level: default_level() }
    }
}

fn default_level() -> String {
    "info".into()
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Rate limits and quotas; anything left out keeps its default (`teisync_server_core::Limits::default`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Limits {
    pub push: Option<ScopeRates>,
    pub pull: Option<ScopeRates>,
    pub subscribe: Option<ScopeRates>,
    pub http: Option<ScopeRates>,
    pub max_frame_bytes: Option<usize>,
    pub max_change_bytes: Option<usize>,
    pub max_spaces_per_account: Option<usize>,
    pub max_private_spaces_per_account: Option<usize>,
    pub max_private_space_bytes: Option<u64>,
    pub max_tenant_file_bytes: Option<u64>,
}

/// One operation's rates; a scope left out keeps its default.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeRates {
    pub connection: Option<Rate>,
    pub account: Option<Rate>,
    pub tenant: Option<Rate>,
}

/// `{ per_sec = 20, burst = 100 }`; `per_sec = 0` turns the limit off.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rate {
    pub per_sec: u32,
    pub burst: u32,
}

/// The largest frame the wire format decodes.
const FRAME_CEILING: usize = teisync_proto::MAX_FRAME_BYTES;

impl Limits {
    /// The limits the server enforces.
    pub(crate) fn core(&self) -> Result<teisync_server_core::Limits, ConfigError> {
        let mut l = teisync_server_core::Limits::default();
        for (name, rates, into) in [
            ("push", &self.push, &mut l.push),
            ("pull", &self.pull, &mut l.pull),
            ("subscribe", &self.subscribe, &mut l.subscribe),
            ("http", &self.http, &mut l.http),
        ] {
            let Some(r) = rates else { continue };
            for (scope, rate, into) in [
                ("connection", r.connection, &mut into.connection),
                ("account", r.account, &mut into.account),
                ("tenant", r.tenant, &mut into.tenant),
            ] {
                let Some(rate) = rate else { continue };
                if rate.per_sec > 0 && rate.burst == 0 {
                    return Err(ConfigError::Invalid(format!("limits.{name}.{scope}: burst must be at least 1")));
                }
                *into = teisync_server_core::Rate::new(rate.per_sec, rate.burst);
            }
        }
        if let Some(n) = self.max_frame_bytes {
            if !(64 << 10..=FRAME_CEILING).contains(&n) {
                return Err(ConfigError::Invalid(format!("limits.max_frame_bytes: 65536 to {FRAME_CEILING}")));
            }
            l.max_frame_bytes = n;
        }
        if let Some(n) = self.max_change_bytes {
            l.max_change_bytes = n;
        }
        if !(1 << 10..l.max_frame_bytes).contains(&l.max_change_bytes) {
            return Err(ConfigError::Invalid("limits.max_change_bytes: at least 1024, below max_frame_bytes".into()));
        }
        if let Some(n) = self.max_spaces_per_account {
            if n == 0 {
                return Err(ConfigError::Invalid("limits.max_spaces_per_account must be at least 1".into()));
            }
            l.max_spaces_per_account = n;
        }
        if self.max_private_spaces_per_account == Some(0) {
            return Err(ConfigError::Invalid("limits.max_private_spaces_per_account must be at least 1".into()));
        }
        l.max_private_spaces_per_account = self.max_private_spaces_per_account;
        if self.max_private_space_bytes.is_some_and(|n| n < l.max_change_bytes as u64) {
            return Err(ConfigError::Invalid(
                "limits.max_private_space_bytes must be at least max_change_bytes".into(),
            ));
        }
        l.max_private_space_bytes = self.max_private_space_bytes;
        l.max_tenant_file_bytes = self.max_tenant_file_bytes;
        Ok(l)
    }
}

/// How long things may take, in seconds.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[allow(clippy::struct_field_names)] // the unit belongs in the config key
pub(crate) struct Timeouts {
    /// From the WebSocket upgrade to `Hello`.
    pub hello_secs: u64,
    /// A sync connection with nothing from the device this long is closed (devices ping every 30 s).
    pub idle_secs: u64,
    /// An HTTP API request, body included (file bytes are exempt).
    pub request_secs: u64,
    /// A TCP connection with no bytes either way this long is closed.
    pub connection_idle_secs: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        let d = teisync_gateway::Timeouts::default();
        Self {
            hello_secs: d.hello.as_secs(),
            idle_secs: d.idle.as_secs(),
            request_secs: d.request.as_secs(),
            connection_idle_secs: d.connection_idle.as_secs(),
        }
    }
}

impl Timeouts {
    fn check(&self) -> Result<(), ConfigError> {
        if self.hello_secs == 0 || self.request_secs == 0 {
            return Err(ConfigError::Invalid("timeouts must be at least 1 second".into()));
        }
        if self.idle_secs < 45 {
            return Err(ConfigError::Invalid(
                "timeouts.idle_secs must be at least 45 (devices ping every 30 s)".into(),
            ));
        }
        if self.connection_idle_secs <= self.idle_secs {
            return Err(ConfigError::Invalid("timeouts.connection_idle_secs must exceed idle_secs".into()));
        }
        Ok(())
    }

    pub(crate) const fn core(&self) -> teisync_gateway::Timeouts {
        teisync_gateway::Timeouts {
            hello: Duration::from_secs(self.hello_secs),
            idle: Duration::from_secs(self.idle_secs),
            request: Duration::from_secs(self.request_secs),
            connection_idle: Duration::from_secs(self.connection_idle_secs),
        }
    }
}

/// Graceful shutdown on SIGTERM or Ctrl-C.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Shutdown {
    /// How long `/readyz` reports 503 before the server stops accepting, so load balancers stop sending first.
    pub delay_secs: u64,
    /// How long open connections and requests get to finish after that.
    pub drain_secs: u64,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self { delay_secs: 0, drain_secs: 25 }
    }
}

impl Shutdown {
    pub(crate) const fn delay(&self) -> Duration {
        Duration::from_secs(self.delay_secs)
    }

    pub(crate) const fn drain(&self) -> Duration {
        Duration::from_secs(self.drain_secs)
    }
}

/// The metrics listener: `/metrics`, `/healthz` and `/readyz` on their own address, away from the public API.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metrics {
    /// Such as `127.0.0.1:9464`; absent turns the listener off. `TEISYNC_METRICS_LISTEN` overrides it.
    pub listen: Option<SocketAddr>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admin {
    /// The bearer token for `/v1/admin`. `TEISYNC_ADMIN_TOKEN` overrides it; no token disables the admin API.
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "store", rename_all = "lowercase")]
pub(crate) enum Files {
    /// A directory served by this server. `secret` (64 hex; `TEISYNC_FILES_SECRET` overrides) signs its URLs.
    Fs {
        dir: PathBuf,
        public_url: String,
        #[serde(default)]
        secret: String,
    },
    /// An S3-compatible bucket; credentials, region and endpoint come from `AWS_*` variables.
    S3 { bucket: String },
}

impl Files {
    pub(crate) fn fs_secret(secret: &str) -> Result<[u8; 32], ConfigError> {
        let s = std::env::var("TEISYNC_FILES_SECRET").unwrap_or_else(|_| secret.to_owned());
        let bad = || ConfigError::Invalid("files.secret must be 64 hex characters".into());
        if s.len() != 64 {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
        }
        Ok(out)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)] // `tenant_claim` matches the auth config and the TOML key.
pub(crate) struct Tenant {
    pub id: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub jwks_url: Option<String>,
    #[serde(default = "default_refresh")]
    pub jwks_refresh_secs: u64,
    /// Base64 (standard or URL-safe) Ed25519 public keys.
    #[serde(default)]
    pub ed25519_public_keys: Vec<String>,
    #[serde(default)]
    pub rs256_pem: Vec<String>,
    #[serde(default)]
    pub es256_pem: Vec<String>,
    /// For local development only; refused unless `TEISYNC_ALLOW_DEV_SECRETS=1`.
    pub hs256_dev_secret: Option<String>,
    pub device_claim: Option<String>,
    pub tenant_claim: Option<String>,
    pub leeway_secs: Option<u64>,
}

fn default_refresh() -> u64 {
    3600
}

impl Config {
    pub(crate) fn load(path: &PathBuf) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.clone(), e))?;
        let mut c: Self = toml::from_str(&text)?;
        if let Ok(url) = std::env::var("TEISYNC_DATABASE_URL") {
            c.storage.url = url;
        }
        if let Ok(url) = std::env::var("TEISYNC_BUS_URL") {
            c.bus.url = Some(url);
        }
        if let Ok(t) = std::env::var("TEISYNC_ADMIN_TOKEN") {
            c.admin.token = Some(t);
        }
        if let Ok(a) = std::env::var("TEISYNC_METRICS_LISTEN") {
            let a = a.parse().map_err(|_| ConfigError::Invalid("TEISYNC_METRICS_LISTEN is not an address".into()))?;
            c.metrics.listen = Some(a);
        }
        if tracing_subscriber::EnvFilter::try_new(&c.log.level).is_err() {
            return Err(ConfigError::Invalid(format!("log.level {:?} is not a valid filter", c.log.level)));
        }
        c.limits.core()?;
        c.timeouts.check()?;
        if c.metrics.listen.is_some_and(|m| m == c.listen) {
            return Err(ConfigError::Invalid("metrics.listen must differ from listen".into()));
        }
        if c.storage.url.is_empty() {
            return Err(ConfigError::Invalid("storage.url (or TEISYNC_DATABASE_URL) is required".into()));
        }
        if c.tenants.is_empty() {
            return Err(ConfigError::Invalid("at least one [[tenants]] entry is required".into()));
        }
        if c.admin.token.as_ref().is_some_and(|t| t.len() < 32) {
            return Err(ConfigError::Invalid("the admin token must be at least 32 characters".into()));
        }
        Ok(c)
    }
}

impl Tenant {
    pub(crate) fn tenant_id(&self) -> Result<TenantId, ConfigError> {
        self.id.parse().map_err(|_| ConfigError::Invalid(format!("tenant id {:?} is not a UUID", self.id)))
    }

    pub(crate) fn auth(&self) -> Result<TenantConfig, ConfigError> {
        let keys = if let Some(url) = &self.jwks_url {
            KeySource::Jwks { url: url.clone(), refresh_secs: self.jwks_refresh_secs }
        } else {
            let mut keys = Vec::new();
            for k in &self.ed25519_public_keys {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(k)
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(k))
                    .map_err(|_| ConfigError::Invalid("an Ed25519 key is not base64".into()))?;
                let public_key = <[u8; 32]>::try_from(raw.as_slice())
                    .map_err(|_| ConfigError::Invalid("an Ed25519 key is not 32 bytes".into()))?;
                keys.push(StaticKey::Ed25519 { kid: None, public_key });
            }
            keys.extend(self.rs256_pem.iter().map(|pem| StaticKey::Rs256Pem { kid: None, pem: pem.clone() }));
            keys.extend(self.es256_pem.iter().map(|pem| StaticKey::Es256Pem { kid: None, pem: pem.clone() }));
            if let Some(secret) = &self.hs256_dev_secret {
                if std::env::var("TEISYNC_ALLOW_DEV_SECRETS").as_deref() != Ok("1") {
                    return Err(ConfigError::Invalid(
                        "hs256_dev_secret is for development; set TEISYNC_ALLOW_DEV_SECRETS=1 to use it".into(),
                    ));
                }
                keys.push(StaticKey::Hs256DevOnly { kid: None, secret: secret.as_bytes().to_vec() });
            }
            if keys.is_empty() {
                return Err(ConfigError::Invalid(format!("tenant {} has no keys and no jwks_url", self.id)));
            }
            KeySource::Static(keys)
        };
        let mut t = TenantConfig::new(self.tenant_id()?, &self.issuer, self.audiences.clone(), keys);
        t.device_claim.clone_from(&self.device_claim);
        t.tenant_claim.clone_from(&self.tenant_claim);
        if let Some(l) = self.leeway_secs {
            t.leeway_secs = l;
        }
        Ok(t)
    }
}
