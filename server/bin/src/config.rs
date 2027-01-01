//! The server's configuration file (TOML). Secrets may come from the environment instead.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use serde::Deserialize;
use teisync_auth::{KeySource, StaticKey, TenantConfig};
use teisync_foundation::TenantId;
use teisync_server_core::limits::Scope as LimitScope;
use teisync_server_core::{Limited, ReadLimits};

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
    /// How files live and go: URL lifetimes and garbage collection.
    #[serde(default)]
    pub file_policy: FilePolicyConfig,
    /// Personal spaces; absent means accounts get none and the backend creates every space.
    pub personal_space: Option<PersonalSpace>,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub metrics: Metrics,
    /// OpenTelemetry trace export (feature `otel`); absent turns it off.
    pub otel: Option<Otel>,
    /// Push notifications (design §14.2 B6); absent: the server sends none.
    pub notify: Option<NotifyConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub connection: Connection,
    #[serde(default)]
    pub sync: SyncSizes,
    #[serde(default)]
    pub shutdown: Shutdown,
    /// Server-issued sessions (`/v1/auth/*`); absent turns them off.
    pub sessions: Option<SessionsConfig>,
    /// Message franking for private spaces (design §7.6); absent turns it off.
    pub franking: Option<FrankingConfig>,
    /// Where the keys of `server_encrypt` fields live (design §5.1); needed when the schema has any.
    pub field_keys: Option<FieldKeysConfig>,
    /// Events for the app's backend: webhooks and pull feeds (design §8.5).
    #[serde(default)]
    pub events: EventsConfig,
    /// The app's backend ranks these streams' windows when a device subscribes (design §6.4); absent: windows come
    /// only from what the backend publishes.
    pub window_provider: Option<WindowProviderConfig>,
    /// TLS on the main listener; leave out behind a proxy that terminates TLS.
    #[serde(default)]
    pub tls: Option<Tls>,
    /// How long logs are kept (design §6.5).
    #[serde(default)]
    pub retention: crate::retention::Retention,
    /// Async intents and kill switches per mutation (design §6.4).
    #[serde(default)]
    pub intents: crate::intents::IntentsConfig,
    /// The trusted issuers. A tenant may be listed once per issuer (Sign in with Apple and Google, say).
    #[serde(default, rename = "tenants")]
    pub tenants: Vec<Tenant>,
    /// The region this server and its storage run in (a label such as `eu`). When set, every tenant labelled with a
    /// `residency` must be labelled with this one, or the server doesn't start.
    pub region: Option<String>,
}

/// Message franking: the server tags franked messages in private spaces of these kinds with a secret it shares with
/// the operator's backend, which checks reports with it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FrankingConfig {
    /// The space kinds whose messages are tagged (at least one).
    pub space_kinds: Vec<String>,
    /// The secret (32 to 256 bytes); better in the environment variable named by `secret_env`.
    pub secret: Option<String>,
    /// The environment variable holding the secret; `TEISYNC_FRANKING_SECRET` when neither is given.
    pub secret_env: Option<String>,
}

impl FrankingConfig {
    /// The core's setting, with the secret read from the environment when named there.
    pub(crate) fn core(&self) -> Result<teisync_server_core::FrankingConfig, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("franking: {why}"));
        let secret = match inline_or_env("secret", self.secret.as_ref(), self.secret_env.as_ref()).map_err(bad)? {
            Some(s) => s,
            None => std::env::var("TEISYNC_FRANKING_SECRET")
                .map_err(|_| bad("TEISYNC_FRANKING_SECRET is not set".into()))?,
        };
        teisync_server_core::FrankingConfig::new(secret.into_bytes(), self.space_kinds.clone()).map_err(bad)
    }
}

/// The window provider (design §6.4): a webhook to the app's backend that ranks the windows of some streams.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowProviderConfig {
    /// Where the server posts (`http` or `https`).
    pub url: String,
    /// The streams it ranks (at least one).
    pub streams: Vec<String>,
    /// The signing secret (16 to 256 bytes; a `whsec_` secret as Standard Webhooks libraries take it); better in the
    /// environment variable named by `secret_env`.
    pub secret: Option<String>,
    /// The environment variable holding the secret; `TEISYNC_WINDOW_PROVIDER_SECRET` when neither is given.
    pub secret_env: Option<String>,
    /// How long the server waits for an answer (100 to 30000 ms; 3000).
    #[serde(default = "default_provider_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_provider_timeout_ms() -> u64 {
    3000
}

impl WindowProviderConfig {
    /// Checks the settings and reads the secret.
    pub(crate) fn secret(&self) -> Result<String, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("window_provider: {why}"));
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) || self.url.len() > 2048 {
            return Err(bad("url must be an http(s) url".into()));
        }
        if self.streams.is_empty() || self.streams.iter().any(|s| s.is_empty() || s.len() > 128 || s.starts_with('@')) {
            return Err(bad("streams names 1 or more streams of 1 to 128 bytes, none starting with @".into()));
        }
        if !(100..=30_000).contains(&self.timeout_ms) {
            return Err(bad("timeout_ms: 100 to 30000".into()));
        }
        let secret = match inline_or_env("secret", self.secret.as_ref(), self.secret_env.as_ref()).map_err(bad)? {
            Some(s) => s,
            None => std::env::var("TEISYNC_WINDOW_PROVIDER_SECRET")
                .map_err(|_| bad("TEISYNC_WINDOW_PROVIDER_SECRET is not set".into()))?,
        };
        if !(16..=256).contains(&secret.len()) {
            return Err(bad("the secret is 16 to 256 bytes".into()));
        }
        Ok(secret)
    }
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
    /// How long a sign-in lasts in all, however often it is refreshed (seconds; 0: no end). Then the device signs
    /// in with its issuer again. Sign-ins from before this setting existed have no end.
    #[serde(default = "default_max_family")]
    pub max_family_secs: u64,
}

fn default_max_family() -> u64 {
    180 * 24 * 60 * 60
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
        let seed = key32(&key).ok_or_else(|| {
            ConfigError::Invalid("sessions.key (or TEISYNC_SESSION_KEY) must be 32 bytes of base64".into())
        })?;
        teisync_auth::Sessions::new(&self.issuer, seed, self.access_ttl_secs, self.refresh_ttl_secs)
            .map(|s| s.with_max_family(self.max_family_secs))
            .map_err(|e| ConfigError::Invalid(e.to_string()))
    }
}

/// 32 bytes from base64 (standard, or URL-safe without padding).
fn key32(text: &str) -> Option<[u8; 32]> {
    let engine = base64::engine::general_purpose::STANDARD;
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine.decode(text.trim()).or_else(|_| url_safe.decode(text.trim())).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Where the keys of `server_encrypt` fields live: never in the sync database, so that destroying one reaches the
/// database's backups.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "store", rename_all = "lowercase")]
pub(crate) enum FieldKeysConfig {
    /// A directory of key files on this machine or a shared volume, one directory per database.
    Local {
        dir: PathBuf,
        /// 32 bytes of base64 that seal the files. `TEISYNC_FIELD_MASTER_KEY` overrides it; keep it out of files in
        /// production. With another key, or without it, nothing encrypted can be read.
        #[serde(default)]
        master_key: String,
    },
    /// An OpenBao (or HashiCorp Vault) transit engine: a transit key per field key.
    OpenBao {
        /// `https://bao.internal:8200`, or `http://` on this machine (an agent's listener).
        address: String,
        #[serde(default = "default_bao_mount")]
        mount: String,
        /// What its key names start with: one per database sharing the engine.
        #[serde(default = "default_bao_prefix")]
        prefix: String,
        namespace: Option<String>,
        /// A file holding the token, kept current by an agent; `TEISYNC_OPENBAO_TOKEN` is used when it is set.
        token_file: Option<PathBuf>,
        #[serde(default = "default_bao_timeout")]
        timeout_secs: u64,
    },
    /// A key directory whose files an AWS KMS key seals, instead of a master key. Credentials come from the `AWS_*`
    /// variables or the machine's role.
    #[serde(rename = "aws_kms")]
    AwsKms {
        dir: PathBuf,
        /// The key's ARN, id or alias (`alias/teisync-fields`): a symmetric encryption key.
        key_id: String,
        region: String,
        /// A VPC endpoint, or another address for KMS; the region's public one when absent.
        endpoint: Option<String>,
        #[serde(default = "default_bao_timeout")]
        timeout_secs: u64,
    },
}

fn default_bao_mount() -> String {
    "transit".into()
}

fn default_bao_prefix() -> String {
    "teisync-".into()
}

const fn default_bao_timeout() -> u64 {
    10
}

impl std::fmt::Debug for FieldKeysConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local { dir, .. } => f.debug_struct("Local").field("dir", dir).finish_non_exhaustive(),
            Self::OpenBao { address, mount, .. } => {
                f.debug_struct("OpenBao").field("address", address).field("mount", mount).finish_non_exhaustive()
            }
            Self::AwsKms { dir, key_id, region, .. } => f
                .debug_struct("AwsKms")
                .field("dir", dir)
                .field("key_id", key_id)
                .field("region", region)
                .finish_non_exhaustive(),
        }
    }
}

impl FieldKeysConfig {
    /// The `store` it names, for the log.
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::OpenBao { .. } => "openbao",
            Self::AwsKms { .. } => "aws_kms",
        }
    }

    /// The key service. `set_up` lets a new key directory be made: only for a database that has no keys yet.
    pub(crate) fn open(&self, set_up: bool) -> Result<std::sync::Arc<dyn teisync_fieldkeys::FieldCipher>, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("field_keys: {why}"));
        match self {
            Self::Local { dir, master_key } => {
                let key = std::env::var("TEISYNC_FIELD_MASTER_KEY").unwrap_or_else(|_| master_key.clone());
                let key = key32(&key)
                    .ok_or_else(|| bad("master_key (or TEISYNC_FIELD_MASTER_KEY) must be 32 bytes of base64".into()))?;
                let key = teisync_crypto::keys::Secret::from_bytes(key);
                let keys = if set_up {
                    teisync_fieldkeys::KeyDir::set_up(dir, key)
                } else {
                    teisync_fieldkeys::KeyDir::open(dir, key)
                };
                let keys = keys.map_err(|e| bad(e.to_string()))?;
                Ok(std::sync::Arc::new(keys))
            }
            Self::OpenBao { address, mount, prefix, namespace, token_file, timeout_secs } => {
                use teisync_fieldkeys::{BaoToken, OpenBao, OpenBaoConfig};
                let token = match (std::env::var("TEISYNC_OPENBAO_TOKEN"), token_file) {
                    (Ok(t), _) => BaoToken::Token(t.into()),
                    (Err(_), Some(file)) => BaoToken::File(file.clone()),
                    (Err(_), None) => return Err(bad("token_file (or TEISYNC_OPENBAO_TOKEN) is required".into())),
                };
                if !(1..=300).contains(timeout_secs) {
                    return Err(bad("timeout_secs: 1 to 300".into()));
                }
                let config = OpenBaoConfig {
                    address: address.clone(),
                    mount: mount.clone(),
                    prefix: prefix.clone(),
                    namespace: namespace.clone(),
                    token,
                    timeout: Duration::from_secs(*timeout_secs),
                };
                Ok(std::sync::Arc::new(OpenBao::new(config).map_err(|e| bad(e.to_string()))?))
            }
            Self::AwsKms { dir, key_id, region, endpoint, timeout_secs } => {
                use teisync_fieldkeys::{AwsKms, AwsKmsConfig, KeyDir};
                if !(1..=300).contains(timeout_secs) {
                    return Err(bad("timeout_secs: 1 to 300".into()));
                }
                let config = AwsKmsConfig {
                    key_id: key_id.clone(),
                    region: region.clone(),
                    endpoint: endpoint.clone(),
                    timeout: Duration::from_secs(*timeout_secs),
                };
                let kms = std::sync::Arc::new(AwsKms::from_env(config).map_err(|e| bad(e.to_string()))?);
                let keys = if set_up { KeyDir::set_up_sealed_by(dir, kms) } else { KeyDir::open_sealed_by(dir, kms) };
                Ok(std::sync::Arc::new(keys.map_err(|e| bad(e.to_string()))?))
            }
        }
    }
}

/// Events for the app's backend (design §8.5). Feeds listed here are written to storage at start; the admin API
/// may add more.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct EventsConfig {
    /// The most undelivered events a feed holds before its `on_full` applies, unless it sets its own.
    pub max_pending: u64,
    /// The most bytes of field values one event carries.
    pub max_values_bytes: usize,
    /// How often each node looks for events to post, in milliseconds.
    pub poll_ms: u64,
    /// Events per webhook post.
    pub batch: u32,
    /// How long a webhook post may take, in seconds.
    pub timeout_secs: u64,
    /// Attempts at an event before it is a dead letter.
    pub max_attempts: u32,
    /// The longest wait between attempts, in seconds.
    pub max_backoff_secs: u64,
    /// How long delivered events are kept, in seconds.
    pub retain_delivered_secs: u64,
    /// How long dead letters are kept, in seconds.
    pub retain_dead_secs: u64,
    /// Warn when a feed's oldest undelivered event is this old, in seconds.
    pub alert_after_secs: u64,
    /// The feeds.
    pub feeds: Vec<FeedConfig>,
}

impl Default for EventsConfig {
    fn default() -> Self {
        let l = teisync_server_core::EventLimits::default();
        Self {
            max_pending: l.max_pending,
            max_values_bytes: l.max_values_bytes,
            poll_ms: 500,
            batch: 100,
            timeout_secs: 10,
            max_attempts: 20,
            max_backoff_secs: 3600,
            retain_delivered_secs: 24 * 3600,
            retain_dead_secs: 7 * 24 * 3600,
            alert_after_secs: 300,
            feeds: Vec::new(),
        }
    }
}

/// One feed in the configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FeedConfig {
    /// Its name: 1 to 64 letters, digits, `-`, `_` or `.`.
    pub name: String,
    #[serde(default)]
    pub kind: teisync_server_core::FeedKind,
    pub url: Option<String>,
    /// The signing key; better in the environment variable named by `secret_env`.
    pub secret: Option<String>,
    pub secret_env: Option<String>,
    pub tenant: Option<String>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub space_kinds: Vec<String>,
    /// Only events about these spaces (ids; needs `tenant`, as space ids are per tenant); empty: all.
    #[serde(default)]
    pub spaces: Vec<String>,
    #[serde(default)]
    pub collections: Vec<String>,
    #[serde(default)]
    pub values: Vec<String>,
    pub max_pending: Option<u64>,
    #[serde(default)]
    pub on_full: teisync_server_core::OnFull,
    /// Webhooks: `teisync` (default, `{"events": [...]}`), `cloudevents` (a CloudEvents 1.0 batch), or one
    /// CloudEvent per post: `cloudevents_structured` or `cloudevents_binary`.
    #[serde(default)]
    pub format: teisync_server_core::Format,
    /// Webhooks: a secret that signs beside `secret` while it is listed, so a receiver can move to the new one (a
    /// rotation); better in the environment variable named by `old_secret_env`.
    pub old_secret: Option<String>,
    pub old_secret_env: Option<String>,
    /// Webhooks: whether posts also carry the deprecated `teisync-signature` header (default true).
    pub teisync_signature: Option<bool>,
}

impl FeedConfig {
    /// Its definition, checked, with the secret read from the environment when named there.
    pub(crate) fn spec(&self) -> Result<teisync_server_core::FeedSpec, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("events.feeds {:?}: {why}", self.name));
        if !teisync_server_core::events::valid_feed_name(&self.name) {
            return Err(bad("the name is 1 to 64 letters, digits, '-', '_' or '.'".into()));
        }
        let secret = inline_or_env("secret", self.secret.as_ref(), self.secret_env.as_ref()).map_err(bad)?;
        let old = inline_or_env("old_secret", self.old_secret.as_ref(), self.old_secret_env.as_ref()).map_err(bad)?;
        let spec = teisync_server_core::FeedSpec {
            kind: self.kind,
            url: self.url.clone(),
            secret,
            tenant: self.tenant.clone(),
            kinds: self.kinds.clone(),
            space_kinds: self.space_kinds.clone(),
            spaces: self.spaces.clone(),
            collections: self.collections.clone(),
            values: self.values.clone(),
            max_pending: self.max_pending,
            on_full: self.on_full,
            format: self.format,
            old_secrets: old
                .into_iter()
                .map(|secret| teisync_server_core::OldSecret { secret, until_ms: None })
                .collect(),
            teisync_signature: self.teisync_signature.unwrap_or(true),
            origin: teisync_server_core::events::Origin::Config,
        };
        spec.validate().map_err(bad)?;
        Ok(spec)
    }
}

impl EventsConfig {
    /// Checks the settings and every feed.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let bad = |s: &str| Err(ConfigError::Invalid(format!("events.{s}")));
        if self.max_pending == 0 {
            return bad("max_pending must be at least 1");
        }
        if self.max_values_bytes > 16 << 20 {
            return bad("max_values_bytes: at most 16777216");
        }
        if !(10..=60_000).contains(&self.poll_ms) {
            return bad("poll_ms: 10 to 60000");
        }
        if !(1..=1000).contains(&self.batch) {
            return bad("batch: 1 to 1000");
        }
        if !(1..=300).contains(&self.timeout_secs) {
            return bad("timeout_secs: 1 to 300");
        }
        if !(1..=1000).contains(&self.max_attempts) {
            return bad("max_attempts: 1 to 1000");
        }
        if !(1..=7 * 24 * 3600).contains(&self.max_backoff_secs) {
            return bad("max_backoff_secs: 1 to 604800");
        }
        if self.alert_after_secs == 0 {
            return bad("alert_after_secs must be at least 1");
        }
        let mut names = std::collections::HashSet::new();
        for f in &self.feeds {
            if !names.insert(f.name.as_str()) {
                return Err(ConfigError::Invalid(format!("events.feeds {:?} is listed twice", f.name)));
            }
            f.spec()?;
        }
        Ok(())
    }

    /// The core's limits.
    pub(crate) fn limits(&self) -> teisync_server_core::EventLimits {
        teisync_server_core::EventLimits { max_pending: self.max_pending, max_values_bytes: self.max_values_bytes }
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bus {
    /// `redis://…` for Valkey; absent for a single node. `TEISYNC_BUS_URL` overrides it.
    pub url: Option<String>,
    /// Events each topic holds on this node for its slowest local subscriber; one further behind loses them and
    /// re-reads from storage.
    #[serde(default = "default_bus_capacity")]
    pub capacity: usize,
}

impl Default for Bus {
    fn default() -> Self {
        Self { url: None, capacity: default_bus_capacity() }
    }
}

const fn default_bus_capacity() -> usize {
    teisync_bus::DEFAULT_CAPACITY
}

/// Page and batch sizes of the sync protocol.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct SyncSizes {
    /// Changes per pull page (and key events per key pull).
    pub pull_rows: u32,
    /// Bytes per pull page; a single larger change still goes, alone.
    pub pull_bytes: u32,
    /// Changes per push; the rest are answered "refused for now" and the device sends them again. Also the most
    /// changes pushes that commit together take.
    pub max_push_changes: usize,
    /// Stored bytes of the records one push writes; the changes past them are answered "refused for now" too.
    pub max_push_stored_bytes: u64,
    /// Stored bytes of the records one change writes; a change to more is refused for good (`too_large`).
    pub max_change_stored_bytes: u64,
    /// How far before a device's account-feed cursor a handshake reads (design §6.3): longer than any write
    /// transaction lasts. Five minutes by default.
    pub feed_margin_ms: i64,
    /// Pushes to one space that wait for its write lock at the same time share one commit (design §4.5).
    pub group_commit: bool,
}

impl Default for SyncSizes {
    fn default() -> Self {
        let d = teisync_server_core::Config::default();
        Self {
            pull_rows: d.pull_rows,
            pull_bytes: d.pull_bytes,
            max_push_changes: d.max_push_changes,
            max_push_stored_bytes: d.max_push_stored_bytes,
            max_change_stored_bytes: d.max_change_stored_bytes,
            feed_margin_ms: d.feed_margin_ms,
            group_commit: d.group_commit,
        }
    }
}

impl SyncSizes {
    /// Checks the sizes.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        if !(1..=10_000).contains(&self.pull_rows) {
            return Err(ConfigError::Invalid("sync.pull_rows: 1 to 10000".into()));
        }
        // A page must stay well inside the largest frame a device decodes (16 MiB).
        if !(16 << 10..=8 << 20).contains(&self.pull_bytes) {
            return Err(ConfigError::Invalid("sync.pull_bytes: 16384 to 8388608".into()));
        }
        // A device's push batch is 100 changes; smaller limits only slow it down.
        if !(100..=100_000).contains(&self.max_push_changes) {
            return Err(ConfigError::Invalid("sync.max_push_changes: 100 to 100000".into()));
        }
        // The changes and the records they leave go into one commit of 16 MiB at most.
        if !(1 << 20..=16 << 20).contains(&self.max_push_stored_bytes) {
            return Err(ConfigError::Invalid("sync.max_push_stored_bytes: 1048576 to 16777216".into()));
        }
        // From what a push may take, to what a server reads under a space's lock in seconds.
        if !(16 << 20..=1 << 30).contains(&self.max_change_stored_bytes) {
            return Err(ConfigError::Invalid("sync.max_change_stored_bytes: 16777216 to 1073741824".into()));
        }
        if !(0..=86_400_000).contains(&self.feed_margin_ms) {
            return Err(ConfigError::Invalid("sync.feed_margin_ms: 0 to 86400000".into()));
        }
        Ok(())
    }
}

/// What one sync connection may hold in memory (`teisync_gateway::Bounds`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Connection {
    /// Frames waiting to go to a device.
    pub send_queue_frames: usize,
    /// Bytes waiting to go to a device.
    pub send_queue_bytes: usize,
    /// A device that leaves the queue full, or a socket write pending, this long is closed as too slow.
    pub slow_send_secs: u64,
    /// Frames read from a device and waiting to be answered.
    pub receive_queue_frames: usize,
    /// Live subscriptions (windows) per connection.
    pub max_subscriptions: usize,
}

impl Default for Connection {
    fn default() -> Self {
        let d = teisync_gateway::Bounds::default();
        Self {
            send_queue_frames: d.send_frames,
            send_queue_bytes: d.send_bytes,
            slow_send_secs: d.slow_send.as_secs(),
            receive_queue_frames: d.receive_frames,
            max_subscriptions: d.max_subscriptions,
        }
    }
}

impl Connection {
    /// The gateway's bounds, or why they can't work. `max_frame` is the largest frame a device may send.
    pub(crate) fn core(&self, max_frame: usize) -> Result<teisync_gateway::Bounds, ConfigError> {
        if !(16..=65_536).contains(&self.send_queue_frames) {
            return Err(ConfigError::Invalid("connection.send_queue_frames: 16 to 65536".into()));
        }
        if !(64 << 10..=1 << 30).contains(&self.send_queue_bytes) {
            return Err(ConfigError::Invalid("connection.send_queue_bytes: 65536 to 1073741824".into()));
        }
        if !(1..=300).contains(&self.slow_send_secs) {
            return Err(ConfigError::Invalid("connection.slow_send_secs: 1 to 300".into()));
        }
        if !(1..=1024).contains(&self.receive_queue_frames) {
            return Err(ConfigError::Invalid("connection.receive_queue_frames: 1 to 1024".into()));
        }
        // Inbound memory per connection is at most this many of the largest frames.
        if self.receive_queue_frames.saturating_mul(max_frame) > 1 << 30 {
            return Err(ConfigError::Invalid(
                "connection.receive_queue_frames times limits.max_frame_bytes must stay within 1 GiB".into(),
            ));
        }
        if !(1..=10_000).contains(&self.max_subscriptions) {
            return Err(ConfigError::Invalid("connection.max_subscriptions: 1 to 10000".into()));
        }
        Ok(teisync_gateway::Bounds {
            send_frames: self.send_queue_frames,
            send_bytes: self.send_queue_bytes,
            slow_send: Duration::from_secs(self.slow_send_secs),
            receive_frames: self.receive_queue_frames,
            max_subscriptions: self.max_subscriptions,
            ..teisync_gateway::Bounds::default()
        })
    }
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
    pub invite: Option<ScopeRates>,
    pub notify: Option<ScopeRates>,
    pub share: Option<ScopeRates>,
    pub connect: Option<ScopeRates>,
    pub admin: Option<ScopeRates>,
    /// Proxies (addresses or CIDR blocks) whose `X-Forwarded-For` names the client, for the IP scope.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// With a Valkey bus, rates hold across the cluster (default); `false` keeps them per node.
    pub cluster: Option<bool>,
    /// How long a cluster-wide check may take before the node's own buckets judge alone (ms).
    pub cluster_timeout_ms: Option<u64>,
    /// A tenant's own rates (`[[limits.tenant]]`), in place of the ones above.
    #[serde(default)]
    pub tenant: Vec<TenantLimits>,
    pub max_frame_bytes: Option<usize>,
    pub max_change_bytes: Option<usize>,
    pub max_change_ops: Option<usize>,
    pub max_spaces_per_account: Option<usize>,
    pub max_private_spaces_per_account: Option<usize>,
    pub max_private_space_bytes: Option<u64>,
    pub max_tenant_file_bytes: Option<u64>,
    pub max_space_file_bytes: Option<u64>,
    pub max_account_file_bytes: Option<u64>,
    /// The largest HTTP request body the API reads (JSON); file bytes have their own limit.
    pub max_body_bytes: Option<usize>,
    /// What the node holds in memory for reads and answers not sent yet; a quarter is the admin API's.
    pub read_memory_bytes: Option<u64>,
    /// What one account's reads hold of it. Below 64 MiB, its windows wait while one of its devices catches up.
    pub account_read_memory_bytes: Option<u64>,
    /// How long a read waits for memory before it is refused (ms).
    pub read_wait_ms: Option<u64>,
}

/// The default for `limits.max_body_bytes`: room for a change of `max_change_bytes` written as JSON.
pub(crate) const DEFAULT_BODY_BYTES: usize = 4 << 20;

impl Limits {
    /// The largest HTTP request body the API reads.
    pub(crate) fn body_bytes(&self) -> Result<usize, ConfigError> {
        let n = self.max_body_bytes.unwrap_or(DEFAULT_BODY_BYTES);
        if !(4 << 10..=64 << 20).contains(&n) {
            return Err(ConfigError::Invalid("limits.max_body_bytes: 4096 to 67108864".into()));
        }
        Ok(n)
    }

    /// What the node holds for reads.
    fn reads(&self) -> Result<ReadLimits, ConfigError> {
        let mut r = ReadLimits::default();
        r.node_bytes = self.read_memory_bytes.unwrap_or(r.node_bytes);
        r.account_bytes = self.account_read_memory_bytes.unwrap_or(r.account_bytes);
        r.wait = self.read_wait_ms.map_or(r.wait, std::time::Duration::from_millis);
        if !r.hold_every_read() {
            return Err(ConfigError::Invalid(
                "limits.read_memory_bytes: at least 100663296 (96 MiB); limits.account_read_memory_bytes: at least \
                 33554432 (32 MiB) and at most three quarters of read_memory_bytes"
                    .into(),
            ));
        }
        // A request ends after 30 s by default, and devices wait for an answer about as long.
        if !(100..=20_000).contains(&r.wait.as_millis()) {
            return Err(ConfigError::Invalid("limits.read_wait_ms: 100 to 20000".into()));
        }
        Ok(r)
    }

    /// The proxies whose `X-Forwarded-For` is believed.
    pub(crate) fn trusted_proxies(&self) -> Result<teisync_gateway::TrustedProxies, ConfigError> {
        teisync_gateway::TrustedProxies::parse(self.trusted_proxies.iter().map(String::as_str))
            .map_err(|e| ConfigError::Invalid(format!("limits.trusted_proxies: {e}")))
    }

    /// How long a cluster-wide check may take, when rates hold across the cluster (`None`: per node).
    pub(crate) fn cluster_timeout(&self) -> Result<Option<std::time::Duration>, ConfigError> {
        let ms = self.cluster_timeout_ms.unwrap_or(DEFAULT_CLUSTER_TIMEOUT_MS);
        if !(1..=5000).contains(&ms) {
            return Err(ConfigError::Invalid("limits.cluster_timeout_ms: 1 to 5000".into()));
        }
        Ok(self.cluster.unwrap_or(true).then(|| std::time::Duration::from_millis(ms)))
    }
}

/// The default for `limits.cluster_timeout_ms`: a round trip within a data centre, with room.
const DEFAULT_CLUSTER_TIMEOUT_MS: u64 = 50;

/// One operation's rates; a scope left out keeps its default.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeRates {
    pub ip: Option<Rate>,
    pub connection: Option<Rate>,
    pub device: Option<Rate>,
    pub account: Option<Rate>,
    pub tenant: Option<Rate>,
}

/// `[[limits.tenant]]`: one tenant's rates; an operation or scope left out keeps the global one.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantLimits {
    pub id: String,
    pub push: Option<ScopeRates>,
    pub pull: Option<ScopeRates>,
    pub subscribe: Option<ScopeRates>,
    pub http: Option<ScopeRates>,
    pub invite: Option<ScopeRates>,
    pub notify: Option<ScopeRates>,
    pub share: Option<ScopeRates>,
    pub connect: Option<ScopeRates>,
    pub admin: Option<ScopeRates>,
}

impl TenantLimits {
    fn ops(&self) -> [(Limited, &Option<ScopeRates>); 9] {
        ops(
            [&self.push, &self.pull, &self.subscribe, &self.http, &self.invite, &self.notify, &self.share],
            [&self.connect, &self.admin],
        )
    }
}

/// Each operation with its rates, in [`Limited`]'s order.
fn ops<'a>(
    first: [&'a Option<ScopeRates>; 7],
    last: [&'a Option<ScopeRates>; 2],
) -> [(Limited, &'a Option<ScopeRates>); 9] {
    let [push, pull, subscribe, http, invite, notify, share] = first;
    let [connect, admin] = last;
    [
        (Limited::Push, push),
        (Limited::Pull, pull),
        (Limited::Subscribe, subscribe),
        (Limited::Http, http),
        (Limited::Invite, invite),
        (Limited::Notify, notify),
        (Limited::Share, share),
        (Limited::Connect, connect),
        (Limited::Admin, admin),
    ]
}

impl ScopeRates {
    /// Sets what is given over `into`; `at` names the table in errors.
    fn apply(&self, at: &str, into: &mut teisync_server_core::ScopeRates) -> Result<(), ConfigError> {
        for scope in LimitScope::ALL {
            let given = match scope {
                LimitScope::Ip => self.ip,
                LimitScope::Connection => self.connection,
                LimitScope::Device => self.device,
                LimitScope::Account => self.account,
                _ => self.tenant,
            };
            let Some(rate) = given else { continue };
            if rate.per_sec > 0 && rate.burst == 0 {
                return Err(ConfigError::Invalid(format!("{at}.{}: burst must be at least 1", scope.name())));
            }
            *into.get_mut(scope) = teisync_server_core::Rate::new(rate.per_sec, rate.burst);
        }
        Ok(())
    }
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
        let global = ops(
            [&self.push, &self.pull, &self.subscribe, &self.http, &self.invite, &self.notify, &self.share],
            [&self.connect, &self.admin],
        );
        for (op, rates) in global {
            if let Some(r) = rates {
                r.apply(&format!("limits.{}", op.name()), l.rates_mut(op))?;
            }
        }
        for t in &self.tenant {
            let id: TenantId =
                t.id.parse()
                    .map_err(|_| ConfigError::Invalid(format!("limits.tenant: {:?} is not a tenant id", t.id)))?;
            let mut own = std::collections::BTreeMap::new();
            for (op, rates) in t.ops() {
                let Some(r) = rates else { continue };
                if r.ip.is_some() {
                    return Err(ConfigError::Invalid(format!(
                        "limits.tenant.{}.ip: the IP scope is the same for every tenant",
                        op.name()
                    )));
                }
                let mut merged = l.rates(op);
                r.apply(&format!("limits.tenant.{}", op.name()), &mut merged)?;
                own.insert(op, merged);
            }
            if l.tenants.insert(id, own).is_some() {
                return Err(ConfigError::Invalid(format!("limits.tenant: {id} is listed twice")));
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
        if let Some(n) = self.max_change_ops {
            if !(1_000..=100_000).contains(&n) {
                return Err(ConfigError::Invalid("limits.max_change_ops: 1000 to 100000".into()));
            }
            l.max_change_ops = n;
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
        l.max_space_file_bytes = self.max_space_file_bytes;
        l.max_account_file_bytes = self.max_account_file_bytes;
        l.reads = self.reads()?;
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

/// How files live and go (design §9).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct FilePolicyConfig {
    /// How long presigned URLs work.
    pub url_ttl_secs: u64,
    /// From a file's release to its deletion.
    pub release_grace_days: u64,
    /// How long uploaded objects may wait for their commit.
    pub upload_expiry_hours: u64,
    /// How often each node looks for files to delete.
    pub gc_interval_secs: u64,
}

impl Default for FilePolicyConfig {
    fn default() -> Self {
        Self { url_ttl_secs: 900, release_grace_days: 30, upload_expiry_hours: 24, gc_interval_secs: 300 }
    }
}

impl FilePolicyConfig {
    /// The policy and the collection interval, checked.
    pub(crate) fn core(&self) -> Result<(teisync_gateway::FilePolicy, Duration), ConfigError> {
        let check = |ok: bool, msg: &str| if ok { Ok(()) } else { Err(ConfigError::Invalid(msg.into())) };
        check((60..=86_400).contains(&self.url_ttl_secs), "file_policy.url_ttl_secs: 60 to 86400")?;
        check(self.release_grace_days <= 365, "file_policy.release_grace_days: 0 to 365")?;
        check((1..=720).contains(&self.upload_expiry_hours), "file_policy.upload_expiry_hours: 1 to 720")?;
        check((10..=86_400).contains(&self.gc_interval_secs), "file_policy.gc_interval_secs: 10 to 86400")?;
        // A commit must come after its URLs work, or its objects could go first.
        check(
            self.upload_expiry_hours * 3600 > self.url_ttl_secs,
            "file_policy.upload_expiry_hours must outlast url_ttl_secs",
        )?;
        let policy = teisync_gateway::FilePolicy {
            url_ttl: Duration::from_secs(self.url_ttl_secs),
            release_grace: Duration::from_secs(self.release_grace_days * 86_400),
            upload_expiry: Duration::from_secs(self.upload_expiry_hours * 3600),
            ..teisync_gateway::FilePolicy::default()
        };
        Ok((policy, Duration::from_secs(self.gc_interval_secs)))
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
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metrics {
    /// Such as `127.0.0.1:9464`; absent turns the listener off. `TEISYNC_METRICS_LISTEN` overrides it.
    pub listen: Option<SocketAddr>,
    /// How often the database's size is sampled for the storage-growth metrics, in seconds (10 to 86400; 0 turns
    /// sampling off). Only while the listener is on.
    #[serde(default = "default_storage_size_secs")]
    pub storage_size_secs: u64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self { listen: None, storage_size_secs: default_storage_size_secs() }
    }
}

const fn default_storage_size_secs() -> u64 {
    300
}

impl Metrics {
    fn check(&self) -> Result<(), ConfigError> {
        if self.storage_size_secs != 0 && !(10..=86_400).contains(&self.storage_size_secs) {
            return Err(ConfigError::Invalid("metrics.storage_size_secs: 0 (off) or 10 to 86400".into()));
        }
        Ok(())
    }
}

/// OpenTelemetry: traces of requests and sync work, exported over OTLP/HTTP to a collector. Span fields are the
/// same ids the logs carry (connection and request ids, operations), never private values.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Otel {
    /// The collector's OTLP/HTTP address, such as `http://otel-collector:4318` (`/v1/traces` is added unless given).
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` overrides it.
    pub endpoint: String,
    /// The `service.name` resource attribute.
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// The share of traces kept, 0 to 1 (a trace started upstream keeps its caller's decision).
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
}

fn default_service_name() -> String {
    "teisync-server".to_owned()
}

const fn default_sample_ratio() -> f64 {
    0.1
}

impl Otel {
    fn check(&self) -> Result<(), ConfigError> {
        if !cfg!(feature = "otel") {
            return Err(ConfigError::Invalid(
                "[otel] is set but this server was built without OpenTelemetry (cargo build --features otel)".into(),
            ));
        }
        if !(self.endpoint.starts_with("http://") || self.endpoint.starts_with("https://")) {
            return Err(ConfigError::Invalid("otel.endpoint must be an http:// or https:// URL".into()));
        }
        if !(0.0..=1.0).contains(&self.sample_ratio) {
            return Err(ConfigError::Invalid("otel.sample_ratio: 0 to 1".into()));
        }
        if self.service_name.is_empty() {
            return Err(ConfigError::Invalid("otel.service_name must not be empty".into()));
        }
        Ok(())
    }

    /// The traces URL: the endpoint with `/v1/traces` added unless it ends with it.
    #[cfg_attr(not(feature = "otel"), allow(dead_code))]
    pub(crate) fn traces_url(&self) -> String {
        let base = self.endpoint.trim_end_matches('/');
        if base.ends_with("/v1/traces") { base.to_owned() } else { format!("{base}/v1/traces") }
    }
}

/// A secret given inline or, better, in the environment variable named by `env` (not both); `None` when neither.
fn inline_or_env(field: &str, inline: Option<&String>, env: Option<&String>) -> Result<Option<String>, String> {
    match (inline, env) {
        (Some(_), Some(_)) => Err(format!("give {field} or {field}_env, not both")),
        (_, Some(var)) => std::env::var(var).map(Some).map_err(|_| format!("{var} is not set")),
        (s, None) => Ok(s.cloned()),
    }
}

/// A credential from a file or from the environment variable named by `env`: exactly one of them.
fn file_or_env(field: &str, file: Option<&PathBuf>, env: Option<&String>) -> Result<String, String> {
    match (file, env) {
        (Some(_), Some(_)) => Err(format!("give {field}_file or {field}_env, not both")),
        (Some(path), None) => std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display())),
        (None, Some(var)) => std::env::var(var).map_err(|_| format!("{var} is not set")),
        (None, None) => Err(format!("give {field}_file or {field}_env")),
    }
}

/// Push notifications: how the notify worker sends them and how hard it tries.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotifyConfig {
    /// Apple Push Notification service, for `apns` and `apns_sandbox` targets.
    pub apns: Option<ApnsConfig>,
    /// Firebase Cloud Messaging (HTTP v1), for `fcm` targets.
    pub fcm: Option<FcmConfig>,
    /// Web Push (RFC 8030, encrypted per RFC 8291, VAPID), for `webpush` targets.
    pub webpush: Option<WebPushConfig>,
    /// The app's backend, which sends pushes with its own credentials: every target no adapter above takes (all
    /// of them when it is the only one).
    pub relay: Option<RelayConfig>,
    /// The alert text of an APNs notification that discloses no `body`, shown if the app's notification service
    /// extension can't open the sealed payload in time.
    #[serde(default = "default_placeholder")]
    pub placeholder: String,
    /// How often each node looks for notifications to send, in milliseconds.
    #[serde(default = "default_notify_poll_ms")]
    pub poll_ms: u64,
    /// How long one send may take, in seconds.
    #[serde(default = "default_notify_timeout_secs")]
    pub timeout_secs: u64,
    /// Attempts at a notification before what is left of it is given up on.
    #[serde(default = "default_notify_attempts")]
    pub max_attempts: u32,
    /// A tenant's own ways to send (`[[notify.tenant]]`), over the ones above.
    #[serde(default)]
    pub tenant: Vec<TenantNotify>,
}

/// `[[notify.tenant]]`: one tenant's own push credentials. Each platform it leaves out, and the relay when it gives
/// none, are the server's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantNotify {
    /// The tenant: one of `[[tenants]]`, listed here once.
    pub id: String,
    /// The tenant's own APNs key and team.
    pub apns: Option<ApnsConfig>,
    /// The tenant's own FCM project.
    pub fcm: Option<FcmConfig>,
    /// The tenant's own VAPID key.
    pub webpush: Option<WebPushConfig>,
    /// The tenant's own backend, for its targets no adapter takes.
    pub relay: Option<RelayConfig>,
    /// The tenant's own APNs alert text when nothing is disclosed, with its APNs key or the server's.
    pub placeholder: Option<String>,
}

/// The ways to send of the server or of one tenant.
#[derive(Clone, Copy)]
struct Ways<'a> {
    apns: Option<&'a ApnsConfig>,
    fcm: Option<&'a FcmConfig>,
    webpush: Option<&'a WebPushConfig>,
    relay: Option<&'a RelayConfig>,
}

impl Ways<'_> {
    const fn is_empty(self) -> bool {
        self.apns.is_none() && self.fcm.is_none() && self.webpush.is_none() && self.relay.is_none()
    }

    /// Checks each way given; `at` names the table in errors (`notify`, or `notify.tenant <id>`).
    fn check(self, at: &str) -> Result<(), ConfigError> {
        let bad = |why: &str| Err(ConfigError::Invalid(format!("{at}: {why}")));
        // The credentials' own errors name `notify.<sender>`; a tenant's say whose they are.
        let whose = |e: ConfigError| match e {
            ConfigError::Invalid(why) if at != "notify" => ConfigError::Invalid(format!("{at}: {why}")),
            e => e,
        };
        let http = |u: &str| u.starts_with("https://") || u.starts_with("http://");
        if let Some(relay) = self.relay {
            relay.secret().map_err(whose)?;
            if !http(&relay.url) {
                return bad("relay.url must be an http(s) URL");
            }
        }
        if let Some(apns) = self.apns {
            apns.key().map_err(whose)?;
            let id = |s: &str| s.len() == 10 && s.bytes().all(|b| b.is_ascii_alphanumeric());
            if !id(&apns.team_id) || !id(&apns.key_id) {
                return bad("apns.team_id and apns.key_id are Apple's 10-character ids");
            }
            if !http(&apns.url) || !http(&apns.sandbox_url) {
                return bad("apns.url and apns.sandbox_url must be http(s) URLs");
            }
        }
        if let Some(w) = self.webpush {
            w.key().map_err(whose)?;
            let subject_ok = w.subject.len() <= 256
                && (w.subject.strip_prefix("mailto:").is_some_and(|m| m.contains('@'))
                    || w.subject.strip_prefix("https://").is_some_and(|h| !h.is_empty()));
            if !subject_ok {
                return bad(
                    "webpush.subject is a mailto: address or an https: URL where the push service can reach you",
                );
            }
        }
        if let Some(fcm) = self.fcm {
            fcm.credentials().map_err(whose)?;
            if !http(&fcm.url) {
                return bad("fcm.url must be an http(s) URL");
            }
        }
        Ok(())
    }
}

/// An APNs alert text is 1 to 256 bytes.
fn placeholder_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 256
}

impl TenantNotify {
    const fn ways(&self) -> Ways<'_> {
        Ways {
            apns: self.apns.as_ref(),
            fcm: self.fcm.as_ref(),
            webpush: self.webpush.as_ref(),
            relay: self.relay.as_ref(),
        }
    }
}

/// The relay: each push posted as JSON to `url`, signed like webhooks (`teisync-signature`) with the secret.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RelayConfig {
    /// Where to post (`https://…`; `http://` only for local development).
    pub url: String,
    /// The signing key (16 to 256 bytes); better in the environment variable named by `secret_env`.
    pub secret: Option<String>,
    pub secret_env: Option<String>,
}

/// APNs, with a token-based (`.p8`) provider key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApnsConfig {
    /// The Apple Developer team id.
    pub team_id: String,
    /// The key's id.
    pub key_id: String,
    /// The `.p8` key (PEM): a file, or the environment variable holding it.
    pub key_file: Option<PathBuf>,
    pub key_env: Option<String>,
    /// Where `apns` targets go; Apple's production service unless set.
    #[serde(default = "default_apns_url")]
    pub url: String,
    /// Where `apns_sandbox` targets go; Apple's development service unless set.
    #[serde(default = "default_apns_sandbox_url")]
    pub sandbox_url: String,
}

/// FCM, with a service account allowed to send messages.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FcmConfig {
    /// The service account's JSON key: a file, or the environment variable holding it.
    pub credentials_file: Option<PathBuf>,
    pub credentials_env: Option<String>,
    /// FCM's address; Google's unless set.
    #[serde(default = "default_fcm_url")]
    pub url: String,
}

/// Web Push, with the server's VAPID key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebPushConfig {
    /// Who runs this server, for push services to reach (RFC 8292): `mailto:` or `https:`.
    pub subject: String,
    /// The VAPID key: a P-256 private key as PEM (PKCS#8 or SEC1), from a file or the environment variable holding
    /// it. Browsers subscribe with its public key (`applicationServerKey`), so keep it for as long as subscriptions
    /// made with it should work.
    pub key_file: Option<PathBuf>,
    pub key_env: Option<String>,
    /// Lets endpoints on this machine or a private network, and plain `http`, through; for tests and closed networks.
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

impl WebPushConfig {
    /// The VAPID key (PEM).
    pub(crate) fn key(&self) -> Result<String, ConfigError> {
        file_or_env("key", self.key_file.as_ref(), self.key_env.as_ref())
            .map_err(|why| ConfigError::Invalid(format!("notify.webpush: {why}")))
    }
}

impl ApnsConfig {
    /// The provider key (PEM).
    pub(crate) fn key(&self) -> Result<String, ConfigError> {
        file_or_env("key", self.key_file.as_ref(), self.key_env.as_ref())
            .map_err(|why| ConfigError::Invalid(format!("notify.apns: {why}")))
    }
}

impl FcmConfig {
    /// The service account's JSON key.
    pub(crate) fn credentials(&self) -> Result<String, ConfigError> {
        file_or_env("credentials", self.credentials_file.as_ref(), self.credentials_env.as_ref())
            .map_err(|why| ConfigError::Invalid(format!("notify.fcm: {why}")))
    }
}

fn default_placeholder() -> String {
    "New notification".to_owned()
}

fn default_apns_url() -> String {
    "https://api.push.apple.com".to_owned()
}

fn default_apns_sandbox_url() -> String {
    "https://api.sandbox.push.apple.com".to_owned()
}

fn default_fcm_url() -> String {
    "https://fcm.googleapis.com".to_owned()
}

const fn default_notify_poll_ms() -> u64 {
    500
}

const fn default_notify_timeout_secs() -> u64 {
    10
}

const fn default_notify_attempts() -> u32 {
    8
}

impl NotifyConfig {
    const fn ways(&self) -> Ways<'_> {
        Ways {
            apns: self.apns.as_ref(),
            fcm: self.fcm.as_ref(),
            webpush: self.webpush.as_ref(),
            relay: self.relay.as_ref(),
        }
    }

    fn check(&self) -> Result<(), ConfigError> {
        let bad = |why: &str| Err(ConfigError::Invalid(format!("notify: {why}")));
        if self.ways().is_empty() && self.tenant.iter().all(|t| t.ways().is_empty()) {
            return bad("give a way to send: [notify.apns], [notify.fcm], [notify.webpush] or [notify.relay]");
        }
        self.ways().check("notify")?;
        if !placeholder_ok(&self.placeholder) {
            return bad("placeholder: 1 to 256 bytes");
        }
        if !(50..=60_000).contains(&self.poll_ms) {
            return bad("poll_ms: 50 to 60000");
        }
        if !(1..=120).contains(&self.timeout_secs) {
            return bad("timeout_secs: 1 to 120");
        }
        if !(1..=100).contains(&self.max_attempts) {
            return bad("max_attempts: 1 to 100");
        }
        for t in &self.tenant {
            let at = format!("notify.tenant {}", t.id);
            if t.ways().is_empty() && t.placeholder.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "{at}: give its own apns, fcm, webpush, relay or placeholder"
                )));
            }
            t.ways().check(&at)?;
            if t.placeholder.as_deref().is_some_and(|p| !placeholder_ok(p)) {
                return Err(ConfigError::Invalid(format!("{at}: placeholder: 1 to 256 bytes")));
            }
        }
        Ok(())
    }

    /// The tenants with their own push credentials, each a configured tenant (`tenants`) listed once. Without a way to
    /// send of the server's, every tenant needs its own.
    pub(crate) fn tenants(&self, tenants: &[TenantId]) -> Result<Vec<(TenantId, &TenantNotify)>, ConfigError> {
        let mut out: Vec<(TenantId, &TenantNotify)> = Vec::with_capacity(self.tenant.len());
        for t in &self.tenant {
            let id: TenantId =
                t.id.parse()
                    .map_err(|_| ConfigError::Invalid(format!("notify.tenant: {:?} is not a tenant id", t.id)))?;
            if !tenants.contains(&id) {
                return Err(ConfigError::Invalid(format!("notify.tenant: {id} is not one of [[tenants]]")));
            }
            if out.iter().any(|(o, _)| *o == id) {
                return Err(ConfigError::Invalid(format!("notify.tenant: {id} is listed twice")));
            }
            out.push((id, t));
        }
        // Without a way of the server's, a tenant with none of its own would have its notifications taken, then lost.
        if self.ways().is_empty() {
            let has_own = |id: &TenantId| out.iter().any(|(o, t)| o == id && !t.ways().is_empty());
            if let Some(id) = tenants.iter().find(|id| !has_own(id)) {
                return Err(ConfigError::Invalid(format!(
                    "notify: tenant {id} has no way to send; give the server's, or a [[notify.tenant]] entry with its \
                     own apns, fcm, webpush or relay"
                )));
            }
        }
        Ok(out)
    }
}

impl RelayConfig {
    /// The signing key, read from the environment when named there.
    pub(crate) fn secret(&self) -> Result<String, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("notify.relay: {why}"));
        let secret = inline_or_env("secret", self.secret.as_ref(), self.secret_env.as_ref())
            .map_err(bad)?
            .ok_or_else(|| bad("a secret is required".into()))?;
        if !(16..=256).contains(&secret.len()) {
            return Err(bad("the secret is 16 to 256 bytes".into()));
        }
        Ok(secret)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admin {
    /// The bearer token for `/v1/admin`, for every tenant. `TEISYNC_ADMIN_TOKEN` overrides it. With neither it nor
    /// a tenant's token the admin API is off.
    pub token: Option<String>,
    /// Tokens that act for one tenant only (`[[admin.tenant]]`): a tenant's own backend.
    #[serde(default)]
    pub tenant: Vec<TenantAdmin>,
}

/// `[[admin.tenant]]`: an admin token scoped to one tenant. Every admin route it calls must name that tenant (or
/// names it for the caller where the tenant may be left out), and it sees and changes nothing of another tenant.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantAdmin {
    /// The tenant.
    pub id: String,
    /// The token (at least 32 characters); better in the environment variable named by `token_env`.
    pub token: Option<String>,
    pub token_env: Option<String>,
}

impl Admin {
    /// The tenants' own admin tokens, checked: each tenant configured and listed once, each token at least 32
    /// characters and unlike every other admin token.
    pub(crate) fn tenant_tokens(&self, tenants: &[TenantId]) -> Result<Vec<(TenantId, String)>, ConfigError> {
        let mut out: Vec<(TenantId, String)> = Vec::with_capacity(self.tenant.len());
        for t in &self.tenant {
            let bad = |why: &str| ConfigError::Invalid(format!("admin.tenant {:?}: {why}", t.id));
            let id: TenantId = t.id.parse().map_err(|_| bad("not a tenant id"))?;
            if !tenants.contains(&id) {
                return Err(bad("no [[tenants]] entry has that id"));
            }
            if out.iter().any(|(o, _)| *o == id) {
                return Err(bad("listed twice"));
            }
            let token = inline_or_env("token", t.token.as_ref(), t.token_env.as_ref())
                .map_err(|e| bad(&e))?
                .ok_or_else(|| bad("give token or token_env"))?;
            if token.len() < 32 {
                return Err(bad("the token must be at least 32 characters"));
            }
            if self.token.as_deref() == Some(token.as_str()) || out.iter().any(|(_, o)| *o == token) {
                return Err(bad("each admin token must differ from the others"));
            }
            out.push((id, token));
        }
        Ok(out)
    }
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
    /// An S3-compatible bucket; credentials, region and endpoint come from `AWS_*` variables. `upload`: `post`
    /// (S3 POST policies: the store enforces each upload's size and type) or `put` (presigned PUTs, for stores
    /// without POST policies: only the commit checks them); by default `put` on a Cloudflare R2 endpoint, else
    /// `post`.
    S3 {
        bucket: String,
        #[serde(default)]
        upload: Option<S3UploadConfig>,
    },
}

/// How devices upload to an S3 bucket (`[files] upload`).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum S3UploadConfig {
    /// S3 POST policies.
    Post,
    /// Presigned PUTs.
    Put,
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
    /// Find the JWKS through `{issuer}/.well-known/openid-configuration` instead of naming `jwks_url`.
    #[serde(default)]
    pub discovery: bool,
    /// A JSON map of key ids to X.509 certificates (Firebase's form), instead of a JWKS.
    pub x509_certs_url: Option<String>,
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
    /// How long past its cache time the last good JWKS serves while the issuer is unreachable.
    #[serde(default = "default_max_stale")]
    pub jwks_max_stale_secs: u64,
    /// Accepted `alg` values (say `["EdDSA"]`); empty: whatever the key allows.
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub require_kid: bool,
    /// Accepted `typ` header values (say `["at+jwt"]`); empty: any.
    #[serde(default)]
    pub token_types: Vec<String>,
    /// Claims that must be present besides `iss`, `sub`, `aud` and `exp`.
    #[serde(default)]
    pub required_claims: Vec<String>,
    /// `sub` is the account id itself (a UUID). Only for an issuer that is the tenant's sole issuer.
    #[serde(default)]
    pub subject_is_account: bool,
    /// Claims that must have an exact string value (or be a list holding it), say `{ token_use = "access" }`.
    #[serde(default)]
    pub claim_values: std::collections::BTreeMap<String, String>,
    /// The claim holding the audience in place of `aud` (Cognito access tokens: `client_id`).
    pub audience_claim: Option<String>,
    /// Where roles are: a claim name or a JSON pointer (`/realm_access/roles`).
    pub roles_claim: Option<String>,
    /// Where the tenant's data is meant to live (a label such as `eu`): shown by `GET /v1/admin/tenants`, carried
    /// in exports and counted in metrics. It moves no data; see `region`. Entries of one tenant must agree.
    pub residency: Option<String>,
}

/// `[tls]`: the main listener speaks TLS 1.3 itself (design §7.5).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tls {
    /// PEM certificate chain, leaf first.
    pub cert: std::path::PathBuf,
    /// PEM private key.
    pub key: std::path::PathBuf,
    /// How often the files are read again (0: never), so a renewed certificate needs no restart.
    #[serde(default = "default_tls_reload")]
    pub reload_secs: u64,
}

fn default_tls_reload() -> u64 {
    3600
}

impl Tls {
    pub(crate) fn files(&self) -> teisync_gateway::TlsFiles {
        teisync_gateway::TlsFiles {
            cert: self.cert.clone(),
            key: self.key.clone(),
            reload: std::time::Duration::from_secs(self.reload_secs),
        }
    }
}

fn default_refresh() -> u64 {
    3600
}

fn default_max_stale() -> u64 {
    teisync_auth::JWKS_DEFAULT_MAX_STALE_SECS
}

impl Config {
    /// The sync core's settings.
    pub(crate) fn core(&self) -> Result<teisync_server_core::Config, ConfigError> {
        let personal_space =
            self.personal_space.as_ref().map(PersonalSpace::core).transpose().map_err(ConfigError::Invalid)?;
        Ok(teisync_server_core::Config {
            personal_space,
            limits: self.limits.core()?,
            pull_rows: self.sync.pull_rows,
            pull_bytes: self.sync.pull_bytes,
            max_push_changes: self.sync.max_push_changes,
            max_push_stored_bytes: self.sync.max_push_stored_bytes,
            max_change_stored_bytes: self.sync.max_change_stored_bytes,
            feed_margin_ms: self.sync.feed_margin_ms,
            group_commit: self.sync.group_commit,
            franking: self.franking.as_ref().map(FrankingConfig::core).transpose()?,
            notify: self.notify.is_some(),
            ..teisync_server_core::Config::default()
        })
    }

    pub(crate) fn load(path: &PathBuf) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.clone(), e))?;
        let mut c: Self = toml::from_str(&text)?;
        if let Ok(url) = std::env::var("TEISYNC_DATABASE_URL") {
            c.storage.url = url;
        }
        if let (Some(o), Ok(endpoint)) = (c.otel.as_mut(), std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")) {
            o.endpoint = endpoint;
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
        let limits = c.limits.core()?;
        c.limits.body_bytes()?;
        c.limits.trusted_proxies()?;
        c.limits.cluster_timeout()?;
        c.connection.core(limits.max_frame_bytes)?;
        c.sync.check()?;
        if !(16..=1 << 20).contains(&c.bus.capacity) {
            return Err(ConfigError::Invalid("bus.capacity: 16 to 1048576".into()));
        }
        c.timeouts.check()?;
        c.retention.check()?;
        c.events.check()?;
        if let Some(f) = &c.franking {
            f.core()?;
        }
        if let Some(p) = &c.window_provider {
            p.secret()?;
        }
        if let Some(o) = &c.otel {
            o.check()?;
        }
        if let Some(n) = &c.notify {
            n.check()?;
        }
        c.metrics.check()?;
        if c.metrics.listen.is_some_and(|m| m == c.listen) {
            return Err(ConfigError::Invalid("metrics.listen must differ from listen".into()));
        }
        if c.storage.url.is_empty() {
            return Err(ConfigError::Invalid("storage.url (or TEISYNC_DATABASE_URL) is required".into()));
        }
        if c.tenants.is_empty() {
            return Err(ConfigError::Invalid("at least one [[tenants]] entry is required".into()));
        }
        check_tenants(&c.tenants)?;
        if let Some(n) = &c.notify {
            n.tenants(&c.tenant_ids()?)?;
        }
        if c.admin.token.as_ref().is_some_and(|t| t.len() < 32) {
            return Err(ConfigError::Invalid("the admin token must be at least 32 characters".into()));
        }
        c.admin.tenant_tokens(&c.tenant_ids()?)?;
        c.residency()?;
        Ok(c)
    }
}

/// Rules across `[[tenants]]` entries; each entry's own rules are checked when its auth config is built.
fn check_tenants(tenants: &[Tenant]) -> Result<(), ConfigError> {
    // An issuer that names accounts directly could name any account of another issuer in the same tenant.
    for t in tenants.iter().filter(|t| t.subject_is_account) {
        if tenants.iter().filter(|o| o.id == t.id).count() > 1 {
            return Err(ConfigError::Invalid(format!(
                "tenant {}: subject_is_account needs the issuer to be the tenant's only issuer",
                t.id
            )));
        }
    }
    Ok(())
}

/// Whether `label` is a residency or region label: 1 to 32 lowercase letters, digits and `-`.
fn region_label(label: &str) -> bool {
    (1..=32).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Config {
    /// The server's region and each labelled tenant's residency, checked: well-formed labels, one per tenant, and
    /// each the server's region when it names one.
    pub(crate) fn residency(&self) -> Result<crate::admin::Residency, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(why);
        if let Some(r) = &self.region
            && !region_label(r)
        {
            return Err(bad(format!("region {r:?}: 1 to 32 lowercase letters, digits and -")));
        }
        let mut tenants = std::collections::HashMap::new();
        for t in &self.tenants {
            let Some(label) = &t.residency else { continue };
            if !region_label(label) {
                return Err(bad(format!(
                    "tenant {}: residency {label:?}: 1 to 32 lowercase letters, digits and -",
                    t.id
                )));
            }
            if let Some(region) = self.region.as_ref().filter(|r| *r != label) {
                return Err(bad(format!(
                    "tenant {}: its data is to live in {label:?}, and this server runs in {region:?}",
                    t.id
                )));
            }
            if let Some(other) = tenants.insert(t.tenant_id()?, label.clone()).filter(|o| o != label) {
                return Err(bad(format!("tenant {}: residency {other:?} and {label:?} on two entries", t.id)));
            }
        }
        Ok(crate::admin::Residency { region: self.region.clone(), tenants })
    }

    /// The configured tenants, each once.
    pub(crate) fn tenant_ids(&self) -> Result<Vec<TenantId>, ConfigError> {
        let mut ids = self.tenants.iter().map(Tenant::tenant_id).collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }
}

impl Tenant {
    pub(crate) fn tenant_id(&self) -> Result<TenantId, ConfigError> {
        self.id.parse().map_err(|_| ConfigError::Invalid(format!("tenant id {:?} is not a UUID", self.id)))
    }

    pub(crate) fn auth(&self) -> Result<TenantConfig, ConfigError> {
        let static_keys = !self.ed25519_public_keys.is_empty()
            || !self.rs256_pem.is_empty()
            || !self.es256_pem.is_empty()
            || self.hs256_dev_secret.is_some();
        let sources = [self.jwks_url.is_some(), self.discovery, self.x509_certs_url.is_some(), static_keys];
        if sources.into_iter().filter(|s| *s).count() > 1 {
            return Err(ConfigError::Invalid(format!(
                "tenant {}: set one key source (jwks_url, discovery, x509_certs_url or static keys)",
                self.id
            )));
        }
        let (refresh_secs, max_stale_secs) = (self.jwks_refresh_secs, self.jwks_max_stale_secs);
        let keys = if let Some(url) = &self.jwks_url {
            KeySource::Jwks { url: url.clone(), refresh_secs, max_stale_secs }
        } else if self.discovery {
            KeySource::OidcDiscovery { refresh_secs, max_stale_secs }
        } else if let Some(url) = &self.x509_certs_url {
            KeySource::X509Certificates { url: url.clone(), refresh_secs, max_stale_secs }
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
        t.algorithms = self
            .algorithms
            .iter()
            .map(|a| {
                a.parse::<teisync_auth::Algorithm>()
                    .map_err(|_| ConfigError::Invalid(format!("tenant {}: unknown algorithm {a:?}", self.id)))
            })
            .collect::<Result<_, _>>()?;
        t.require_kid = self.require_kid;
        t.token_types.clone_from(&self.token_types);
        t.required_claims.clone_from(&self.required_claims);
        t.subject_is_account = self.subject_is_account;
        t.claim_values = self.claim_values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        t.audience_claim.clone_from(&self.audience_claim);
        t.roles_claim.clone_from(&self.roles_claim);
        Ok(t)
    }
}

#[cfg(test)]
mod issuer_examples;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_example_configuration_parses_with_its_bounds() {
        let c: Config = toml::from_str(include_str!("../../../deploy/teisync.example.toml")).unwrap();
        let limits = c.limits.core().unwrap();
        assert_eq!(c.connection.core(limits.max_frame_bytes).unwrap(), teisync_gateway::Bounds::default());
        assert_eq!(c.bus.capacity, teisync_bus::DEFAULT_CAPACITY);
        assert!(c.sync.check().is_ok());
        assert_eq!(c.core().unwrap().max_push_changes, 1000);
        assert_eq!((c.core().unwrap().max_push_stored_bytes, limits.max_change_ops), (8 << 20, 10_000));
        assert_eq!(c.core().unwrap().max_change_stored_bytes, 64 << 20);
        let d = teisync_server_core::Config::default();
        assert_eq!((c.sync.pull_rows, c.sync.pull_bytes, c.sync.max_push_changes), (500, 1 << 20, 1000));
        assert_eq!((d.pull_rows, d.pull_bytes, d.max_push_changes), (500, 1 << 20, 1000));
        assert_eq!(c.limits.body_bytes().unwrap(), DEFAULT_BODY_BYTES);
        assert!(c.events.check().is_ok());
        assert_eq!(c.events.feeds.len(), 0);
        assert!(check_tenants(&c.tenants).is_ok());
        let t = c.tenants[0].auth().unwrap();
        assert_eq!(t.algorithms, vec![teisync_auth::Algorithm::EdDSA]);
        assert!(t.require_kid && t.subject_is_account);
        assert_eq!((t.token_types.as_slice(), t.tenant_claim.as_deref()), (&["at+jwt".to_owned()][..], Some("tid")));
        assert!(matches!(t.keys, KeySource::Jwks { refresh_secs: 300, max_stale_secs: 86_400, .. }));
    }

    /// The keys a section accepts, read from serde's "unknown field" error (every section denies unknown fields).
    fn keys<T: serde::de::DeserializeOwned + std::fmt::Debug>(prefix: &str) -> Vec<String> {
        let err = toml::from_str::<T>(&format!("{prefix}__not_a_key = 1")).unwrap_err().to_string();
        let expected = err.split("expected").nth(1).unwrap_or_else(|| panic!("no field list in: {err}"));
        expected.split('`').skip(1).step_by(2).map(str::to_owned).collect()
    }

    /// Every key of every section is in `deploy/teisync.example.toml`, set or commented out, so the example stays the
    /// one reference for the file. A key is there as `key =` in its section, or as its own `[section.key]` table.
    #[test]
    fn the_example_names_every_key() {
        let example = include_str!("../../../deploy/teisync.example.toml");
        // Section -> keys seen in it, reading commented-out lines as if they were set.
        let mut seen: std::collections::HashMap<String, std::collections::HashSet<String>> =
            std::collections::HashMap::new();
        let mut section = String::new();
        for line in example.lines() {
            let line = line.trim_start_matches(['#', ' ']);
            let head = line.split(" #").next().unwrap_or("").trim();
            if let Some(name) = head.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim_matches(['[', ']']).to_owned();
                seen.entry(section.clone()).or_default();
                continue;
            }
            // Every `key = ` on the line: set, commented out, in an inline table (`{ per_sec = 20, burst = 100 }`) or
            // offered as the alternative in a trailing comment (`# or secret = "..."`).
            let ident = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
            for (at, _) in line.match_indices(" = ") {
                let start = line[..at].bytes().rposition(|b| !ident(b)).map_or(0, |i| i + 1);
                if start < at {
                    seen.entry(section.clone()).or_default().insert(line[start..at].to_owned());
                }
            }
        }
        let rates = keys::<ScopeRates>("");
        let mut sections: Vec<(&str, Vec<String>)> = vec![
            ("", keys::<Config>("")),
            ("storage", keys::<Storage>("")),
            ("bus", keys::<Bus>("")),
            ("admin", keys::<Admin>("")),
            ("admin.tenant", keys::<TenantAdmin>("")),
            ("files", keys::<Files>("store = \"fs\"\n")),
            ("files", keys::<Files>("store = \"s3\"\n")),
            ("file_policy", keys::<FilePolicyConfig>("")),
            ("personal_space", keys::<PersonalSpace>("")),
            ("log", keys::<Log>("")),
            ("metrics", keys::<Metrics>("")),
            ("otel", keys::<Otel>("")),
            ("notify", keys::<NotifyConfig>("")),
            ("notify.relay", keys::<RelayConfig>("")),
            ("notify.tenant", keys::<TenantNotify>("")),
            ("limits", keys::<Limits>("")),
            ("limits.push", rates.clone()),
            ("limits.tenant", keys::<TenantLimits>("")),
            ("timeouts", keys::<Timeouts>("")),
            ("connection", keys::<Connection>("")),
            ("sync", keys::<SyncSizes>("")),
            ("shutdown", keys::<Shutdown>("")),
            ("sessions", keys::<SessionsConfig>("")),
            ("franking", keys::<FrankingConfig>("")),
            ("field_keys", keys::<FieldKeysConfig>("store = \"local\"\n")),
            ("field_keys", keys::<FieldKeysConfig>("store = \"openbao\"\n")),
            ("field_keys", keys::<FieldKeysConfig>("store = \"aws_kms\"\n")),
            ("events", keys::<EventsConfig>("")),
            ("events.feeds", keys::<FeedConfig>("")),
            ("tls", keys::<Tls>("")),
            ("retention", keys::<crate::retention::Retention>("")),
            ("intents", keys::<crate::intents::IntentsConfig>("")),
            ("intents.queued", keys::<crate::intents::QueuedConfig>("")),
            ("intents.off", keys::<crate::intents::SwitchConfig>("")),
            ("tenants", keys::<Tenant>("")),
        ];
        // A rate's own keys, inside the inline tables of [limits.push].
        sections.push(("limits.push", keys::<Rate>("")));
        let mut missing = Vec::new();
        for (section, keys) in &sections {
            assert!(!keys.is_empty(), "no keys read for [{section}]");
            for key in keys {
                let table = if section.is_empty() { key.clone() } else { format!("{section}.{key}") };
                let named = seen.get(*section).is_some_and(|s| s.contains(key)) || seen.contains_key(&table);
                if !named {
                    missing.push(table);
                }
            }
        }
        assert!(missing.is_empty(), "deploy/teisync.example.toml doesn't name: {missing:?}");
    }

    #[test]
    fn web_push_needs_a_subject_and_a_key() {
        let key = std::env::temp_dir().join(format!("teisync-vapid-config-{}.pem", std::process::id()));
        std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n").unwrap();
        let n = |subject: &str, key_line: &str| {
            toml::from_str::<NotifyConfig>(&format!("[webpush]\nsubject = \"{subject}\"\n{key_line}\n"))
                .unwrap()
                .check()
        };
        let file = format!("key_file = \"{}\"", key.display());
        assert!(n("mailto:ops@example.com", &file).is_ok(), "a way to send on its own");
        assert!(n("https://example.com/contact", &file).is_ok());
        for bad in ["", "ops@example.com", "mailto:nobody", "http://example.com", "https://"] {
            assert!(n(bad, &file).is_err(), "{bad:?}");
        }
        assert!(n("mailto:ops@example.com", "").is_err(), "no key");
        assert!(n("mailto:ops@example.com", "key_env = \"TEISYNC_TEST_NO_SUCH_VAR\"").is_err());
        let _ = std::fs::remove_file(key);
    }

    #[test]
    fn tenants_may_have_their_own_push_credentials() {
        let (a, b) = ("0193a1b2-0000-7000-8000-000000000001", "0193a1b2-0000-7000-8000-0000000000b2");
        let ids: Vec<TenantId> = [a, b].iter().map(|t| t.parse().unwrap()).collect();
        let apns = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/push/apns-test.p8");
        let relay = |url: &str| format!("[notify.tenant.relay]\nurl = \"{url}\"\nsecret = \"a-tenant-relay-secret\"\n");
        let n = |extra: &str| {
            toml::from_str::<NotifyConfig>(&format!(
                "[relay]\nurl = \"https://api.example.com/push\"\nsecret = \"the-servers-relay-secret\"\n{}",
                extra.replace("[notify.", "[")
            ))
            .unwrap()
        };
        let own = n(&format!(
            "[[notify.tenant]]\nid = \"{a}\"\n{}[notify.tenant.apns]\nteam_id = \"ABCDE12345\"\n\
             key_id = \"KEY1234567\"\nkey_file = \"{apns}\"\n[[notify.tenant]]\nid = \"{b}\"\nplaceholder = \"Hi\"\n",
            relay("https://a.example.com/push")
        ));
        assert!(own.check().is_ok());
        let tenants = own.tenants(&ids).unwrap();
        assert_eq!(tenants.len(), 2);
        assert_eq!(tenants[0].0, ids[0]);
        assert_eq!(tenants[0].1.relay.as_ref().unwrap().url, "https://a.example.com/push");
        assert!(tenants[0].1.apns.is_some() && tenants[0].1.fcm.is_none(), "FCM stays the server's");
        assert_eq!((tenants[1].1.placeholder.as_deref(), tenants[1].1.relay.is_none()), (Some("Hi"), true));
        assert!(own.tenants(&ids[..1]).is_err(), "not a configured tenant");
        // The server may leave every way to a tenant's own.
        let only_tenant = toml::from_str::<NotifyConfig>(&format!(
            "[[tenant]]\nid = \"{a}\"\n{}",
            relay("https://a.example.com/push").replace("[notify.", "[")
        ))
        .unwrap();
        assert!(only_tenant.check().is_ok());
        assert!(only_tenant.tenants(&ids[..1]).is_ok());
        assert!(only_tenant.tenants(&ids).is_err(), "B would have no way to send");
        for bad in [
            format!("[[notify.tenant]]\nid = \"{a}\""),
            format!("[[notify.tenant]]\nid = \"{a}\"\nplaceholder = \"\""),
            format!("[[notify.tenant]]\nid = \"{a}\"\n{}", relay("ftp://a.example.com")),
            format!(
                "[[notify.tenant]]\nid = \"{a}\"\n[notify.tenant.relay]\nurl = \"https://a.example.com\"\nsecret = \"short\""
            ),
            format!(
                "[[notify.tenant]]\nid = \"{a}\"\n[notify.tenant.fcm]\ncredentials_env = \"TEISYNC_SURELY_UNSET_FOR_TESTS\""
            ),
            format!(
                "[[notify.tenant]]\nid = \"{a}\"\n[notify.tenant.apns]\nteam_id = \"short\"\nkey_id = \"KEY1234567\"\nkey_file = \"{apns}\""
            ),
        ] {
            assert!(n(&bad).check().is_err(), "{bad}");
        }
        let err = n(&format!("[[notify.tenant]]\nid = \"{a}\"\n{}", relay("https://a.example.com"))
            .replace("a-tenant-relay-secret", "short"))
        .check()
        .unwrap_err()
        .to_string();
        assert!(err.contains(a), "names the tenant: {err}");
        let twice = n(&format!(
            "[[notify.tenant]]\nid = \"{a}\"\nplaceholder = \"A\"\n[[notify.tenant]]\nid = \"{a}\"\nplaceholder = \"B\"\n"
        ));
        assert!(twice.check().is_ok() && twice.tenants(&ids).is_err(), "listed twice");
        let not_an_id = n("[[notify.tenant]]\nid = \"nope\"\nplaceholder = \"A\"\n");
        assert!(not_an_id.tenants(&ids).is_err());
        assert!(
            toml::from_str::<NotifyConfig>(&format!("[[tenant]]\nid = \"{a}\"\npoll_ms = 5")).is_err(),
            "server-wide only"
        );
    }

    #[test]
    fn retention_is_checked() {
        let r = |t: &str| toml::from_str::<crate::retention::Retention>(t).unwrap().check();
        assert!(r("").is_ok());
        assert!(r("history_days = 0\ninterval_secs = 1").is_ok(), "off: nothing else matters");
        assert!(r("interval_secs = 10").is_err());
        assert!(r("max_changes_per_space = 1").is_err());
        let c: Config = toml::from_str(include_str!("../../../deploy/teisync.example.toml")).unwrap();
        assert_eq!((c.retention.history_days, c.retention.interval_secs), (90, 3600));
    }

    #[test]
    fn storage_size_sampling_is_checked() {
        let m = |t: &str| toml::from_str::<Metrics>(t).unwrap();
        assert_eq!(m("").storage_size_secs, 300);
        assert_eq!(Metrics::default().storage_size_secs, 300);
        assert!(m("storage_size_secs = 0").check().is_ok(), "off");
        assert!(m("storage_size_secs = 60").check().is_ok());
        assert!(m("storage_size_secs = 1").check().is_err());
        assert!(m("storage_size_secs = 100000").check().is_err());
    }

    #[test]
    fn issuer_rules_are_checked() {
        let tenant = |extra: &str| -> Tenant {
            toml::from_str(&format!(
                "id = \"0193a1b2-0000-7000-8000-000000000001\"\nissuer = \"https://a.example\"\naudiences = [\"x\"]\n\
                 jwks_url = \"https://a.example/jwks\"\n{extra}"
            ))
            .unwrap()
        };
        assert!(tenant("algorithms = [\"EdDSA\", \"ES256\"]").auth().is_ok());
        assert!(tenant("algorithms = [\"none\"]").auth().is_err());
        assert!(tenant("required_claims = [\"\"]").auth().is_ok(), "checked by the authenticator");
        assert!(
            teisync_auth::TenantAuthenticator::new(vec![tenant("required_claims = [\" \"]").auth().unwrap()]).is_err()
        );
        let mut other = tenant("");
        other.issuer = "https://b.example".into();
        assert!(check_tenants(&[tenant("subject_is_account = true")]).is_ok());
        assert!(check_tenants(&[tenant("subject_is_account = true"), other]).is_err());
    }

    #[test]
    fn residency_labels_are_checked() {
        let (a, b) = ("0193a1b2-0000-7000-8000-000000000001", "0193a1b2-0000-7000-8000-000000000002");
        let entry = |id: &str, iss: &str, residency: Option<&str>| {
            let label = residency.map_or_else(String::new, |r| format!("residency = \"{r}\"\n"));
            format!("[[tenants]]\nid = \"{id}\"\nissuer = \"{iss}\"\naudiences = [\"x\"]\n{label}")
        };
        let config = |region: Option<&str>, tenants: &[String]| {
            let region = region.map_or_else(String::new, |r| format!("region = \"{r}\"\n"));
            toml::from_str::<Config>(&format!("{region}[storage]\nurl = \"sqlite::memory:\"\n{}", tenants.concat()))
                .unwrap()
                .residency()
        };
        let both = [entry(a, "https://a", Some("eu")), entry(a, "https://a2", None), entry(b, "https://b", None)];
        let r = config(None, &both).unwrap();
        assert_eq!((r.region, r.tenants.len()), (None, 1));
        assert_eq!(r.tenants[&a.parse::<TenantId>().unwrap()], "eu");
        assert!(config(Some("eu"), &both).is_ok(), "an unlabelled tenant is served anywhere");
        assert!(config(Some("us-east"), &both).is_err(), "an EU tenant on a US server");
        assert!(config(Some("EU"), &[]).is_err());
        let disagree = [entry(a, "https://a", Some("eu")), entry(a, "https://a2", Some("us"))];
        assert!(config(None, &disagree).is_err());
        for bad in ["", "Eu", "eu west", &"x".repeat(33)] {
            assert!(config(None, &[entry(a, "https://a", Some(bad))]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tenant_admin_tokens_are_checked() {
        let (a, b) = ("0193a1b2-0000-7000-8000-000000000001", "0193a1b2-0000-7000-8000-000000000002");
        let tenants: Vec<TenantId> = vec![a.parse().unwrap(), b.parse().unwrap()];
        let admin = |toml: &str| toml::from_str::<Admin>(toml).unwrap();
        let entry = |id: &str, token: &str| format!("[[tenant]]\nid = \"{id}\"\ntoken = \"{token}\"\n");
        let long = |c: char| c.to_string().repeat(32);
        let ok = admin(&format!("token = \"{}\"\n{}{}", long('g'), entry(a, &long('a')), entry(b, &long('b'))));
        let tokens = ok.tenant_tokens(&tenants).unwrap();
        assert_eq!(tokens, vec![(tenants[0], long('a')), (tenants[1], long('b'))]);
        assert_eq!(admin("").tenant_tokens(&tenants).unwrap(), Vec::new());
        for bad in [
            entry("0193a1b2-0000-7000-8000-000000000009", &long('a')),
            entry("not-a-uuid", &long('a')),
            entry(a, "short"),
            entry(a, &long('a')) + &entry(a, &long('b')),
            entry(a, &long('a')) + &entry(b, &long('a')),
            format!("token = \"{}\"\n{}", long('a'), entry(a, &long('a'))),
            format!("[[tenant]]\nid = \"{a}\"\n"),
            format!("[[tenant]]\nid = \"{a}\"\ntoken = \"{}\"\ntoken_env = \"X\"\n", long('a')),
        ] {
            assert!(admin(&bad).tenant_tokens(&tenants).is_err(), "{bad}");
        }
    }

    #[test]
    fn event_feeds_are_checked() {
        let ok = r#"
            poll_ms = 100
            [[feeds]]
            name = "backend"
            url = "https://api.example.com/hooks"
            secret = "sixteen-bytes-or-more"
            kinds = ["record.*"]
            values = ["task"]
            on_full = "block"
            [[feeds]]
            name = "pulled"
            kind = "pull"
        "#;
        let c: EventsConfig = toml::from_str(ok).unwrap();
        assert!(c.check().is_ok());
        let spec = c.feeds[0].spec().unwrap();
        assert_eq!(
            (spec.origin, spec.on_full, spec.kind),
            (
                teisync_server_core::events::Origin::Config,
                teisync_server_core::OnFull::Block,
                teisync_server_core::FeedKind::Webhook
            )
        );
        assert_eq!(c.feeds[1].spec().unwrap().kind, teisync_server_core::FeedKind::Pull);
        assert!(spec.teisync_signature && spec.old_secrets.is_empty());
        // A rotation: the old secret signs beside the new one while it is listed; the older header can go.
        let rotating = r#"
            [[feeds]]
            name = "backend"
            url = "https://api.example.com/hooks"
            secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
            old_secret = "sixteen-bytes-or-more"
            teisync_signature = false
        "#;
        let spec = toml::from_str::<EventsConfig>(rotating).unwrap().feeds[0].spec().unwrap();
        assert_eq!(spec.signing_secrets(i64::MAX), ["whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "sixteen-bytes-or-more"]);
        assert!(!spec.teisync_signature);
        for bad in [
            "poll_ms = 1",
            "batch = 0",
            "max_attempts = 0",
            "[[feeds]]\nname = \"nourl\"\nsecret = \"sixteen-bytes-or-more\"",
            "[[feeds]]\nname = \"x\"\nurl = \"ftp://x\"\nsecret = \"sixteen-bytes-or-more\"",
            "[[feeds]]\nname = \"x\"\nurl = \"https://x\"\nsecret = \"short\"",
            "[[feeds]]\nname = \"x\"\nurl = \"https://x\"\nsecret = \"sixteen-bytes-or-more\"\nsecret_env = \"A\"",
            "[[feeds]]\nname = \"x\"\nurl = \"https://x\"\nsecret_env = \"TEISYNC_SURELY_UNSET_FOR_TESTS\"",
            "[[feeds]]\nname = \"p\"\nkind = \"pull\"\n[[feeds]]\nname = \"p\"\nkind = \"pull\"",
            "[[feeds]]\nname = \"p\"\nkind = \"pull\"\nurl = \"https://x\"",
            "[[feeds]]\nname = \"x\"\nurl = \"https://x\"\nsecret = \"sixteen-bytes-or-more\"\nold_secret = \"short\"",
            "[[feeds]]\nname = \"p\"\nkind = \"pull\"\nteisync_signature = false",
            "[[feeds]]\nname = \"p\"\nkind = \"pull\"\nspaces = [\"not-a-space-id\"]",
        ] {
            let c: EventsConfig = toml::from_str(bad).unwrap();
            assert!(c.check().is_err(), "{bad}");
        }
        assert!(toml::from_str::<EventsConfig>("[[feeds]]\nname = \"x\"\nkind = \"pull\"\nnope = 1").is_err());
    }

    #[test]
    fn franking_is_checked() {
        let f = |t: &str| toml::from_str::<FrankingConfig>(t).unwrap().core();
        let secret = "s".repeat(32);
        let ok = f(&format!("space_kinds = [\"chat\"]\nsecret = \"{secret}\"")).unwrap();
        assert!(ok.franks("chat") && !ok.franks("notes"));
        assert!(!format!("{ok:?}").contains(&secret), "the secret is never printed");
        for bad in [
            format!("space_kinds = []\nsecret = \"{secret}\""),
            format!("space_kinds = [\"chat\"]\nsecret = \"{}\"", "s".repeat(31)),
            format!("space_kinds = [\"chat\"]\nsecret = \"{secret}\"\nsecret_env = \"A\""),
            "space_kinds = [\"chat\"]\nsecret_env = \"TEISYNC_SURELY_UNSET_FOR_TESTS\"".to_owned(),
        ] {
            assert!(f(&bad).is_err(), "{bad}");
        }
        assert!(toml::from_str::<FrankingConfig>("space_kinds = [\"chat\"]\nnope = 1").is_err());
    }

    #[test]
    fn the_window_provider_is_checked() {
        let p = |extra: &str| -> WindowProviderConfig {
            toml::from_str(&format!("url = \"https://api.example/rank\"\nstreams = [\"home\"]\n{extra}")).unwrap()
        };
        let good = p("secret = \"sixteen-bytes-min\"");
        assert_eq!(good.secret().unwrap(), "sixteen-bytes-min");
        assert_eq!(good.timeout_ms, 3000);
        for bad in ["secret = \"short\"", "secret = \"sixteen-bytes-min\"\ntimeout_ms = 10"] {
            assert!(p(bad).secret().is_err(), "{bad}");
        }
        let bad_url: WindowProviderConfig =
            toml::from_str("url = \"ftp://x\"\nstreams = [\"home\"]\nsecret = \"sixteen-bytes-min\"").unwrap();
        assert!(bad_url.secret().is_err());
        let reserved: WindowProviderConfig =
            toml::from_str("url = \"https://x\"\nstreams = [\"@visible/x\"]\nsecret = \"sixteen-bytes-min\"").unwrap();
        assert!(reserved.secret().is_err());
        assert!(toml::from_str::<WindowProviderConfig>("url = \"https://x\"\nstreams = [\"a\"]\nnope = 1").is_err());
    }

    #[test]
    fn sync_sizes_and_the_body_limit_are_checked() {
        for bad in [
            "pull_rows = 0",
            "pull_bytes = 100",
            "pull_bytes = 16777216",
            "max_push_changes = 10",
            "max_push_stored_bytes = 1000",
            "max_push_stored_bytes = 67108864",
            "max_change_stored_bytes = 8388608",
            "max_change_stored_bytes = 2147483648",
        ] {
            let s: SyncSizes = toml::from_str(bad).unwrap();
            assert!(s.check().is_err(), "{bad}");
        }
        let s: SyncSizes = toml::from_str("pull_rows = 100\npull_bytes = 262144\nmax_push_changes = 200").unwrap();
        assert!(s.check().is_ok());
        assert!(s.group_commit, "group commit is on by default");
        let s: SyncSizes = toml::from_str("group_commit = false").unwrap();
        assert!(!s.group_commit);
        for (n, ok) in [(10, false), (1_000, true), (100_001, false)] {
            let l = Limits { max_change_ops: Some(n), ..Limits::default() };
            assert_eq!(l.core().is_ok_and(|l| l.max_change_ops == n), ok, "{n}");
        }
        for (n, ok) in [(1, false), (65_536, true), (1 << 30, false)] {
            let l = Limits { max_body_bytes: Some(n), ..Limits::default() };
            assert_eq!(l.body_bytes().is_ok(), ok, "{n}");
        }
    }

    #[test]
    fn rates_scopes_tenants_and_proxies_are_read_and_checked() {
        let tenant = "0193a1b2-0000-7000-8000-000000000001";
        let l: Limits = toml::from_str(&format!(
            "trusted_proxies = [\"10.0.0.0/8\", \"192.0.2.1\"]\ncluster_timeout_ms = 20\n\
             [push]\nip = {{ per_sec = 5, burst = 10 }}\ndevice = {{ per_sec = 1, burst = 2 }}\n\
             [admin]\nip = {{ per_sec = 3, burst = 3 }}\n\
             [[tenant]]\nid = \"{tenant}\"\n[tenant.push]\naccount = {{ per_sec = 100, burst = 400 }}\n"
        ))
        .unwrap();
        let core = l.core().unwrap();
        let r = teisync_server_core::Rate::new;
        assert_eq!((core.push.ip, core.push.device, core.admin.ip), (r(5, 10), r(1, 2), r(3, 3)));
        let t: TenantId = tenant.parse().unwrap();
        let own = core.rates_for(Some(t), Limited::Push);
        assert_eq!((own.account, own.device, own.ip), (r(100, 400), r(1, 2), r(5, 10)), "the rest from the global");
        assert_eq!(core.rates_for(Some(t), Limited::Pull), core.pull);
        assert!(l.trusted_proxies().unwrap().trusts("10.1.2.3".parse().unwrap()));
        assert_eq!(l.cluster_timeout().unwrap(), Some(std::time::Duration::from_millis(20)));
        assert_eq!(Limits::default().cluster_timeout().unwrap(), Some(std::time::Duration::from_millis(50)));
        let off: Limits = toml::from_str("cluster = false").unwrap();
        assert_eq!(off.cluster_timeout().unwrap(), None);
        for bad in [
            "[push]\ndevice = { per_sec = 1, burst = 0 }".to_owned(),
            format!("[[tenant]]\nid = \"{tenant}\"\n[tenant.push]\nip = {{ per_sec = 1, burst = 1 }}"),
            format!("[[tenant]]\nid = \"{tenant}\"\n[[tenant]]\nid = \"{tenant}\""),
            "[[tenant]]\nid = \"nope\"".to_owned(),
        ] {
            assert!(toml::from_str::<Limits>(&bad).unwrap().core().is_err(), "{bad}");
        }
        assert!(toml::from_str::<Limits>("trusted_proxies = [\"10.0.0.0/40\"]").unwrap().trusted_proxies().is_err());
        assert!(toml::from_str::<Limits>("cluster_timeout_ms = 0").unwrap().cluster_timeout().is_err());
    }

    #[test]
    fn connection_bounds_are_checked() {
        let ok = Connection::default();
        assert!(ok.core(8 << 20).is_ok());
        let bad = [
            Connection { send_queue_frames: 1, ..Connection::default() },
            Connection { send_queue_bytes: 1024, ..Connection::default() },
            Connection { slow_send_secs: 0, ..Connection::default() },
            Connection { receive_queue_frames: 0, ..Connection::default() },
            Connection { max_subscriptions: 0, ..Connection::default() },
        ];
        for c in bad {
            assert!(c.core(8 << 20).is_err(), "{c:?}");
        }
        // 256 frames of 16 MiB could hold 4 GiB of one device's frames.
        let deep = Connection { receive_queue_frames: 256, ..Connection::default() };
        assert!(deep.core(16 << 20).is_err());
        let set: Connection = toml::from_str("send_queue_bytes = 1048576\nslow_send_secs = 5").unwrap();
        let b = set.core(8 << 20).unwrap();
        assert_eq!((b.send_bytes, b.slow_send), (1 << 20, Duration::from_secs(5)));
    }
}

#[cfg(test)]
mod otel_tests {
    use super::Otel;

    #[test]
    fn memory_for_reads_holds_every_read() {
        let core = |text: &str| toml::from_str::<super::Limits>(text).unwrap().core();
        assert_eq!(core("").unwrap().reads, super::ReadLimits::default());
        let least = "read_memory_bytes = 100663296\naccount_read_memory_bytes = 33554432\nread_wait_ms = 100";
        let reads = core(least).unwrap().reads;
        assert_eq!((reads.node_bytes, reads.account_bytes, reads.wait.as_millis()), (96 << 20, 32 << 20, 100));
        for bad in [
            "read_memory_bytes = 1048576",
            "account_read_memory_bytes = 33554431",
            // More than all accounts have together.
            "read_memory_bytes = 100663296\naccount_read_memory_bytes = 100663296",
            "read_wait_ms = 0",
            "read_wait_ms = 30000",
        ] {
            assert!(core(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_traces_url_gets_its_path_once() {
        let o = |e: &str| Otel { endpoint: e.into(), service_name: "s".into(), sample_ratio: 0.1 }.traces_url();
        assert_eq!(o("http://c:4318"), "http://c:4318/v1/traces");
        assert_eq!(o("http://c:4318/"), "http://c:4318/v1/traces");
        assert_eq!(o("https://c/v1/traces"), "https://c/v1/traces");
    }
}
