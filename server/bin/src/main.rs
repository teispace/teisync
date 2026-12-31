//! `teisync-server [config.toml]` (or `TEISYNC_CONFIG`): the sync server.
//! `teisync-server repair-members [--dry-run] [config.toml]`: re-maps memberships added by subject before the
//! admin API named `subject_is_account` accounts the way tokens do (see `repair.rs`), then exits.
//! `teisync-server destroy-field-keys [config.toml]`: destroys again every field key the database marks destroyed, for
//! when the key service (`[field_keys]`) was restored from a copy, then exits.
//! `teisync-server new-epoch [config.toml]`: gives a database restored from a backup or to a point in time a new
//! `backend_epoch` and marks its device sequences, so devices read their spaces again and push again what it lost
//! (design §6.5), then exits. Run it after every restore, with every node stopped.
//! `teisync-server openapi`: writes the OpenAPI description of the HTTP API (`docs/openapi.json`) to standard output.

mod admin;
mod admin_events;
mod admin_feed;
mod admin_inspect;
mod admin_intents;
mod admin_limits;
mod admin_records;
mod admin_shares;
mod admin_subjects;
mod api_keys;
mod cluster_limits;
mod config;
mod events;
mod export;
mod export_zip;
mod intents;
mod ledger;
mod member_expiry;
mod months_backfill;
mod notify;
mod openapi;
#[cfg(feature = "otel")]
mod otel;
mod repair;
mod retention;
mod scheduled;
mod share_sweep;
mod storage_size;
mod support;
mod window_provider;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use axum::serve::{Listener, ListenerExt, TapIo};
use teisync_auth::TenantAuthenticator;
use teisync_blobstore::{FsBlobStore, S3BlobStore, S3Upload, fs_routes};
use teisync_bus::{Bus, MemoryBus, ValkeyBus, ValkeyOptions};
use teisync_foundation::{Clock, SystemClock};
use teisync_gateway::{
    Files, Gateway, IdleListener, IpGate, Peer, SessionApi, TlsListener, contacts_router, devices_router,
    ephemeral_router, files_router, ip_gate, keys_router, links_router, members_router, observe, ops_router,
    push_router, records_router, request_timeout, sessions_router, shares_router,
};
use teisync_schema::Schema;
use teisync_server_core::{DEFAULT_KEY_AGE, FieldKeys, Server, SharedLimits};
use teisync_storage::SyncStore;
use teisync_storage_mysql::MyStore;
use teisync_storage_postgres::PgStore;
use teisync_storage_sqlite::SqliteStore;
use teisync_telemetry::MeteredStore;
use tracing::{error, info, warn};

use crate::config::Config;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("probe") {
        let addr = std::env::args().nth(2).unwrap_or_else(|| "127.0.0.1:9464".to_owned());
        return probe(&addr).await;
    }
    if std::env::args().nth(1).as_deref() == Some("openapi") {
        return openapi::print();
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mode = if args.first().is_some_and(|a| a == "repair-members") {
        args.remove(0);
        let dry_run = args.iter().any(|a| a == "--dry-run");
        args.retain(|a| a != "--dry-run");
        Mode::RepairMembers { dry_run }
    } else if args.first().is_some_and(|a| a == "destroy-field-keys") {
        args.remove(0);
        Mode::DestroyFieldKeys
    } else if args.first().is_some_and(|a| a == "new-epoch") {
        args.remove(0);
        Mode::NewEpoch
    } else {
        Mode::Serve
    };
    let path = args
        .into_iter()
        .next()
        .or_else(|| std::env::var("TEISYNC_CONFIG").ok())
        .map_or_else(|| PathBuf::from("teisync.toml"), PathBuf::from);
    let config = Config::load(&path);
    let telemetry = init_logs(config.as_ref().ok());
    let result = match config {
        Ok(c) => Box::pin(start(c, mode)).await,
        Err(e) => Err(e.into()),
    };
    telemetry.shutdown();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// `teisync-server probe [addr]`: whether the server at `addr` (the metrics listener, by default on 127.0.0.1:9464)
/// is ready, for container health checks in images with no shell or HTTP client. Exits 0 on `200` from `/readyz`
/// within two seconds.
async fn probe(addr: &str) -> ExitCode {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(format!("GET /readyz HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n").as_bytes()).await?;
        let mut head = Vec::with_capacity(16);
        (&mut s).take(12).read_to_end(&mut head).await?;
        Ok::<_, std::io::Error>(head.starts_with(b"HTTP/1.1 200"))
    };
    match tokio::time::timeout(std::time::Duration::from_secs(2), ask).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// Logs on standard error, as text or JSON lines; `RUST_LOG` overrides the configured level. With `[otel]` (feature
/// `otel`), the same spans also go to an OpenTelemetry collector.
fn init_logs(config: Option<&Config>) -> Telemetry {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer};
    let default = config::Log::default();
    let log = config.map_or(&default, |c| &c.log);
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&log.level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let fmt = match log.format {
        config::LogFormat::Json => fmt.json().with_current_span(true).with_span_list(true).boxed(),
        config::LogFormat::Text => fmt.boxed(),
    };
    #[cfg(feature = "otel")]
    let (telemetry, otel) = match config.and_then(|c| c.otel.as_ref()).map(otel::Exporter::start) {
        Some(Ok((exporter, layer))) => (Telemetry(Some(exporter)), Some(layer)),
        Some(Err(e)) => {
            // Logs aren't up yet: say it on standard error and run without traces.
            eprintln!("OpenTelemetry: {e}; running without trace export");
            (Telemetry(None), None)
        }
        None => (Telemetry(None), None),
    };
    #[cfg(not(feature = "otel"))]
    let (telemetry, otel) = (Telemetry, None::<Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>>);
    tracing_subscriber::registry().with(otel).with(fmt).with(filter).init();
    telemetry
}

/// Trace export, if any, to flush at exit.
#[cfg(feature = "otel")]
struct Telemetry(Option<otel::Exporter>);
#[cfg(not(feature = "otel"))]
struct Telemetry;

impl Telemetry {
    #[cfg_attr(not(feature = "otel"), allow(clippy::unused_self))]
    fn shutdown(self) {
        #[cfg(feature = "otel")]
        if let Some(e) = self.0 {
            e.shutdown();
        }
    }
}

/// What the binary was asked to do.
#[derive(Clone, Copy)]
enum Mode {
    Serve,
    RepairMembers { dry_run: bool },
    DestroyFieldKeys,
    NewEpoch,
}

async fn start(config: Config, mode: Mode) -> Result<(), BoxError> {
    let schema = match &config.schema {
        Some(p) => {
            let text = std::fs::read_to_string(p)?;
            let s = if p.extension().is_some_and(|e| e == "json") {
                Schema::from_json(&text)?
            } else {
                Schema::from_toml(&text)?
            };
            Some(Arc::new(s))
        }
        None => None,
    };
    let url = config.storage.url.clone();
    if let Some(file) = url.strip_prefix("sqlite:") {
        let store = SqliteStore::open(file).await?;
        Box::pin(with_bus(config, schema, MeteredStore::new(store), mode)).await
    } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        let store = PgStore::connect(&url, config.storage.max_connections)?;
        Box::pin(with_bus(config, schema, MeteredStore::new(store), mode)).await
    } else if url.starts_with("mysql://") {
        let store = MyStore::connect(&url, config.storage.max_connections)?;
        Box::pin(with_bus(config, schema, MeteredStore::new(store), mode)).await
    } else {
        Err("storage.url must start with postgres://, mysql:// or sqlite:".into())
    }
}

async fn with_bus<S: SyncStore>(
    config: Config,
    schema: Option<Arc<Schema>>,
    store: S,
    mode: Mode,
) -> Result<(), BoxError> {
    store.migrate().await?;
    if let Mode::NewEpoch = mode {
        return new_epoch(&store).await;
    }
    if let Some(url) = config.bus.url.clone() {
        let options = ValkeyOptions { capacity: config.bus.capacity, ..ValkeyOptions::default() };
        let bus = ValkeyBus::connect_with(&url, options).await?;
        // Rate limits across the cluster, through the same Valkey (unless `[limits] cluster = false`).
        let shared = config
            .limits
            .cluster_timeout()?
            .map(|timeout| Arc::new(cluster_limits::ClusterLimits::new(bus.clone(), timeout)) as Arc<dyn SharedLimits>);
        run(config, schema, store, bus, mode, shared).await
    } else {
        let bus = MemoryBus::with_capacity(config.bus.capacity);
        run(config, schema, store, bus, mode, None).await
    }
}

async fn run<S: SyncStore, B: Bus>(
    config: Config,
    schema: Option<Arc<Schema>>,
    store: S,
    bus: B,
    mode: Mode,
    shared: Option<Arc<dyn SharedLimits>>,
) -> Result<(), BoxError> {
    match mode {
        Mode::Serve => {
            count_tenants(&config)?;
            serve(config, schema, store, bus, shared).await
        }
        Mode::RepairMembers { dry_run } => repair_members(config, schema, store, bus, dry_run).await,
        Mode::DestroyFieldKeys => destroy_field_keys(&config, schema, store).await,
        Mode::NewEpoch => new_epoch(&store).await,
    }
}

/// `new-epoch`: prints `{"backend_epoch": "<hex>"}`. Each run makes another one; devices only need it to differ from
/// the one before the restore.
async fn new_epoch<S: SyncStore>(store: &S) -> Result<(), BoxError> {
    use std::io::Write;
    let now = i64::try_from(SystemClock.now_ms()).unwrap_or(i64::MAX);
    let epoch = store.new_epoch(now).await?;
    let hex = api_keys::hex(&epoch.0);
    info!(backend_epoch = %hex, "the database has a new epoch: devices read their spaces again and push what it lost");
    writeln!(std::io::stdout(), "{}", serde_json::json!({ "backend_epoch": hex }))?;
    Ok(())
}

/// Counts the configured tenants by residency label for the metrics, and logs the server's region.
fn count_tenants(config: &Config) -> Result<(), config::ConfigError> {
    let residency = config.residency()?;
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    for t in config.tenant_ids()? {
        *counts.entry(residency.tenants.get(&t).map_or("none", String::as_str)).or_default() += 1;
    }
    for (label, n) in counts {
        teisync_telemetry::metrics().tenants(label, n);
    }
    if let Some(region) = &residency.region {
        info!(region, "serving tenants whose data is to live in this region");
    }
    Ok(())
}

/// The server with the keys of `[field_keys]`, checked before anything is read or sealed with the wrong ones, or stored
/// in clear without any.
async fn with_field_keys<S: SyncStore>(mut server: Server<S>, config: &Config) -> Result<Server<S>, BoxError> {
    if let Some(keys) = &config.field_keys {
        let fresh = !server.has_field_keys().await?;
        server = server.with_field_keys(Arc::new(FieldKeys::new(keys.open(fresh)?, DEFAULT_KEY_AGE)));
        info!(store = keys.name(), "field keys on");
    }
    server.check_field_keys().await.map_err(|e| match std::error::Error::source(&e) {
        Some(cause) => format!("[field_keys]: {cause}"),
        None => e.to_string(),
    })?;
    Ok(server)
}

/// `destroy-field-keys`: prints `{"destroyed": n}`. Doing it again is fine.
async fn destroy_field_keys<S: SyncStore>(
    config: &Config,
    schema: Option<Arc<Schema>>,
    store: S,
) -> Result<(), BoxError> {
    use std::io::Write;
    let server = with_field_keys(Server::new(Arc::new(store), schema, Arc::new(SystemClock)), config).await?;
    let destroyed = server.destroy_keys_again().await?;
    writeln!(std::io::stdout(), "{}", serde_json::json!({ "destroyed": destroyed }))?;
    Ok(())
}

/// The admin API's state, when an admin token is set: the server's, or a tenant's own (`[[admin.tenant]]`).
fn admin_state<S, A, B>(
    config: &Config,
    store: Arc<S>,
    gw: Arc<Gateway<S, A, B>>,
    issuers: HashMap<teisync_foundation::TenantId, Vec<admin::Issuer>>,
    objects: Option<Arc<dyn admin::Objects>>,
) -> Result<Option<admin::Admin<S, A, B>>, config::ConfigError> {
    let (token, tenant_tokens) = (config.admin.token.clone(), config.admin.tenant_tokens(&config.tenant_ids()?)?);
    let residency = config.residency()?;
    Ok((token.is_some() || !tenant_tokens.is_empty()).then(|| admin::Admin {
        store,
        gw,
        token,
        tenant_tokens,
        residency,
        issuers,
        objects,
    }))
}

/// Each tenant's issuers, as the admin API names accounts by them.
fn issuers(tenants: &[teisync_auth::TenantConfig]) -> HashMap<teisync_foundation::TenantId, Vec<admin::Issuer>> {
    let mut issuers: HashMap<_, Vec<admin::Issuer>> = HashMap::new();
    for t in tenants {
        let issuer = admin::Issuer { name: t.issuer.clone(), subject_is_account: t.subject_is_account };
        issuers.entry(t.tenant).or_default().push(issuer);
    }
    issuers
}

/// `repair-members`: see `repair.rs`. Writes through the admin API's own path (events, audit, the bus when shared),
/// prints a JSON line per membership and a summary, and exits.
async fn repair_members<S: SyncStore, B: Bus>(
    config: Config,
    schema: Option<Arc<Schema>>,
    store: S,
    bus: B,
    dry_run: bool,
) -> Result<(), BoxError> {
    use std::io::Write;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let tenants = config.tenants.iter().map(config::Tenant::auth).collect::<Result<Vec<_>, _>>()?;
    let issuers = issuers(&tenants);
    let auth = Arc::new(TenantAuthenticator::new(tenants)?);
    let store = Arc::new(store);
    let events = events::open(&store, &config.events, config.files.is_some(), &clock).await?;
    let server = Server::new(store.clone(), schema, clock.clone()).with_config(config.core()?).with_events(events);
    let gw = Arc::new(Gateway::new(Arc::new(server), auth, Arc::new(bus), clock));
    let admin = admin::Admin {
        store,
        gw,
        token: None,
        tenant_tokens: Vec::new(),
        residency: admin::Residency::default(),
        issuers,
        objects: None,
    };
    let mut out = std::io::stdout();
    let r = admin.repair_members(&config.tenant_ids()?, dry_run, &mut out).await?;
    let summary = serde_json::json!({
        "summary": true, "dry_run": dry_run, "spaces": r.spaces, "members": r.members, "suspect": r.suspect,
        "remapped": r.remapped, "unmatched": r.unmatched,
    });
    writeln!(out, "{summary}")?;
    info!(remapped = r.remapped, unmatched = r.unmatched, dry_run, "repair-members done");
    Ok(())
}

/// Builds the buckets of sync rules added since the last start (design §6.3.1) and logs what it did.
async fn build_rules<S: SyncStore>(server: &Server<S>) -> Result<(), BoxError> {
    let built = server.build_rules().await?;
    if built.streams > 0 {
        info!(streams = built.streams, rows = built.rows, "sync rules built");
    }
    if built.skipped > 0 {
        warn!(records = built.skipped, "sync rules: stored records that don't decode were left out of every bucket");
    }
    Ok(())
}

/// Builds the search index of collections whose searchable fields changed since the last start (design §14.2 B6),
/// in the background, and logs what it did: a big collection takes a while, commits index their own writes
/// meanwhile, and a node must not wait to serve. A build cut short runs again at the next start.
fn build_search<S: SyncStore>(server: Arc<Server<S>>) {
    tokio::spawn(async move {
        match server.build_search().await {
            Ok(built) => {
                if built.collections > 0 || built.dropped > 0 {
                    let (collections, rows, dropped) = (built.collections, built.rows, built.dropped);
                    info!(collections, rows, dropped, "search index built");
                }
                if built.skipped > 0 {
                    warn!(records = built.skipped, "search: stored records that don't decode were left out");
                }
            }
            Err(e) => warn!(error = %e, "search index build failed; it runs again at the next start"),
        }
    });
}

#[allow(clippy::too_many_lines)] // the server's start, step by step in order
async fn serve<S: SyncStore, B: Bus>(
    config: Config,
    schema: Option<Arc<Schema>>,
    store: S,
    bus: B,
    shared: Option<Arc<dyn SharedLimits>>,
) -> Result<(), BoxError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut tenants = config.tenants.iter().map(config::Tenant::auth).collect::<Result<Vec<_>, _>>()?;
    let issuers = issuers(&tenants);
    let sessions = config.sessions.as_ref().map(|s| s.build(&config.tenants)).transpose()?.map(Arc::new);
    if let Some(s) = &sessions {
        let ids: Vec<_> = tenants.iter().map(|t| t.tenant).collect();
        tenants.extend(s.tenant_configs(ids));
    }
    let store = Arc::new(store);
    // API keys besides issuer tokens, except for the session exchange: no session outlives a revoked key.
    let (jwt, auth) = api_keys::authenticators(tenants, &store)?;
    let core = config.core()?;
    let bounds = config.connection.core(core.limits.max_frame_bytes)?;
    let body_bytes = config.limits.body_bytes()?;
    let (feeds, due) = events::start(&store, &config.events, config.files.is_some(), &clock).await?;
    let provider = window_provider::WebhookProvider::from_config(&config, schema.as_ref())?;
    let queued = Arc::new(config.intents.intent_map(schema.as_deref())?);
    let server = Server::new(store.clone(), schema, clock.clone()).with_config(core).with_events(feeds);
    let server = provider.into_iter().fold(server.with_intents(queued), Server::with_window_provider);
    let server = Arc::new(with_field_keys(server, &config).await?);
    intents::start(server.clone(), &config.intents).await?;
    if let Some(n) = &config.notify {
        scheduled::start(server.clone(), clock.clone(), std::time::Duration::from_millis(n.poll_ms));
        if config.metrics.listen.is_some() {
            notify::sample(store.clone(), clock.clone());
        }
        info!("notifications on");
    }
    // Sync rules added since the last start get their buckets from the records already stored (design §6.3).
    build_rules(&server).await?;
    // So do collections whose `fts` fields changed: their search index (design §14.2 B6), in the background.
    build_search(server.clone());
    retention::start(server.clone(), config.tenant_ids()?, clock.clone(), &config.retention);
    // Private spaces' changes a node took without indexing their months (load by recency), in the background.
    months_backfill::start(server.clone(), config.tenant_ids()?);
    if config.metrics.listen.is_some() {
        storage_size::start(store.clone(), std::time::Duration::from_secs(config.metrics.storage_size_secs));
    }
    share_sweep::start(server.clone(), config.tenant_ids()?);
    let timeouts = config.timeouts.core();
    let gw = Arc::new(
        Gateway::new(server, auth.clone(), Arc::new(bus), clock.clone()).with_timeouts(timeouts).with_bounds(bounds),
    );
    gateway_tasks(&gw, &config)?;
    let mut app = sync_routes(&gw);
    if let Some(sessions) = sessions {
        info!(issuer = sessions.issuer(), "sessions on");
        app = app.merge(sessions_router(Arc::new(SessionApi {
            store: store.clone(),
            auth: jwt,
            sessions,
            clock: clock.clone(),
            limiter: gw.server.limiter().clone(),
        })));
    }
    // File bytes go up and down outside the request timeout (a large file takes a while); the idle timeout
    // still applies.
    let mut objects = None;
    // Where a deleted space's files go from.
    let mut blob_store: Option<Arc<dyn admin::Objects>> = None;
    match &config.files {
        Some(config::Files::Fs { dir, public_url, secret }) => {
            let fs = Arc::new(FsBlobStore::new(dir, public_url, config::Files::fs_secret(secret)?));
            app = app.merge(files_api(&store, &auth, &fs, &clock, &gw, &config.file_policy)?);
            objects = Some(fs_routes(fs.clone()));
            blob_store = Some(fs);
            info!(dir = %dir.display(), "files on the local disk");
        }
        Some(config::Files::S3 { bucket, upload }) => {
            let mut s3 = S3BlobStore::from_env(bucket)?;
            match upload {
                Some(config::S3UploadConfig::Post) => s3 = s3.with_upload(S3Upload::Post),
                Some(config::S3UploadConfig::Put) => s3 = s3.with_upload(S3Upload::Put),
                None => {}
            }
            info!(bucket, upload = ?s3.upload(), "files in S3");
            let s3 = Arc::new(s3);
            app = app.merge(files_api(&store, &auth, &s3, &clock, &gw, &config.file_policy)?);
            blob_store = Some(s3);
        }
        None => info!("files API off (no [files])"),
    }
    ledger::at_start(&store, &gw, issuers.clone(), (blob_store.as_ref(), due), &clock).await?;
    if let Some(a) = admin_state(&config, store, gw.clone(), issuers, blob_store)? {
        app = app.merge(admin::routes(Arc::new(a)));
    } else {
        info!("admin API off (no admin token)");
    }
    if let Some(addr) = config.metrics.listen {
        serve_metrics(addr, ops_router(gw.clone())).await?;
    }
    // JSON bodies are read whole, so they are bounded; file bytes stream through their own routes below.
    let mut app = app
        .layer(axum::middleware::from_fn_with_state(rate_limits(&gw.server, &config.limits, shared)?, ip_gate))
        .layer(axum::extract::DefaultBodyLimit::max(body_bytes))
        .layer(axum::middleware::from_fn_with_state(timeouts.request, request_timeout));
    if let Some(objects) = objects {
        app = app.merge(objects);
    }
    let app =
        app.layer(axum::middleware::from_fn(teisync_gateway::send_deadline)).layer(axum::middleware::from_fn(observe));
    let listener = IdleListener::new(bind(config.listen).await?, timeouts.connection_idle);
    if let Some(tls) = &config.tls {
        let listener = TlsListener::new(listener, teisync_gateway::tls_server_config(&tls.files())?);
        info!(addr = %listener.local_addr()?, "teisync-server listening (TLS 1.3, X25519MLKEM768 preferred)");
        return serve_until_stopped(listener, app, &gw, &config.shutdown).await;
    }
    info!(addr = %listener.local_addr()?, "teisync-server listening");
    serve_until_stopped(listener, app, &gw, &config.shutdown).await
}

/// The background tasks that need the gateway: memberships that end, the notify worker, and the bus listeners.
fn gateway_tasks<S: SyncStore, A: teisync_auth::Authenticator, B: Bus>(
    gw: &Arc<Gateway<S, A, B>>,
    config: &Config,
) -> Result<(), BoxError> {
    member_expiry::start(gw.clone());
    if let Some(n) = &config.notify {
        let events = gw.server.events().clone();
        let tenants = config.tenant_ids()?;
        notify::start(gw.server.store().clone(), gw.clock.clone(), events, gw.inspect.clone(), n, &tenants)?;
        // Timers armed with a channel on other nodes: this one counts the account's messages at once.
        teisync_gateway::listen_armed(gw.clone());
    }
    // Other nodes' inspector requests, and this node counted among those up (#194).
    teisync_gateway::listen_inspect(gw.clone());
    Ok(())
}

/// A listener on `addr` whose connections have Nagle's algorithm off (`TCP_NODELAY`), so each WebSocket frame and
/// response leaves when it is written. With it on, a small write that follows one not yet acknowledged waits for
/// that ACK, which the peer delays (40 ms on Linux): a change took ~42 ms to reach another device through a local
/// server.
async fn bind(
    addr: std::net::SocketAddr,
) -> std::io::Result<TapIo<tokio::net::TcpListener, fn(&mut tokio::net::TcpStream)>> {
    fn no_delay(tcp: &mut tokio::net::TcpStream) {
        if let Err(e) = tcp.set_nodelay(true) {
            tracing::debug!("TCP_NODELAY on an accepted connection: {e}");
        }
    }
    Ok(tokio::net::TcpListener::bind(addr).await?.tap_io(no_delay as fn(&mut tokio::net::TcpStream)))
}

/// Rate limits across the cluster through `shared` (Valkey), when given, and the gate that judges each API request
/// per client address before its handler runs (file bytes are exempt: signed URLs).
fn rate_limits<S: SyncStore>(
    server: &Server<S>,
    limits: &config::Limits,
    shared: Option<Arc<dyn SharedLimits>>,
) -> Result<Arc<IpGate>, BoxError> {
    if let Some(shared) = shared {
        server.limiter().share(shared);
        info!("rate limits held across the cluster (Valkey)");
    }
    let trusted = limits.trusted_proxies()?;
    if !trusted.is_empty() {
        info!("the client address comes from X-Forwarded-For behind the trusted proxies");
    }
    Ok(Arc::new(IpGate { limiter: server.limiter().clone(), trusted }))
}

/// `/metrics` and the probes on their own address, away from the public API.
async fn serve_metrics(addr: std::net::SocketAddr, router: axum::Router) -> Result<(), BoxError> {
    let ops = bind(addr).await?;
    info!(addr = %ops.local_addr()?, "metrics listening");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(ops, router).await {
            error!("metrics listener: {e}");
        }
    });
    Ok(())
}

/// The files API over `blobs`, with its garbage collection running in the background.
fn files_api<S: SyncStore, A: teisync_auth::Authenticator, B: Bus, BS: teisync_blobstore::BlobStore>(
    store: &Arc<S>,
    auth: &Arc<A>,
    blobs: &Arc<BS>,
    clock: &Arc<dyn Clock>,
    gw: &Gateway<S, A, B>,
    policy: &config::FilePolicyConfig,
) -> Result<axum::Router, BoxError> {
    let (policy, gc_every) = policy.core()?;
    let files = Arc::new(Files {
        store: store.clone(),
        auth: auth.clone(),
        blobs: blobs.clone(),
        clock: clock.clone(),
        limiter: gw.server.limiter().clone(),
        events: gw.server.events().clone(),
        policy,
        schema: gw.server.schema().cloned(),
    });
    tokio::spawn(files.clone().run_gc(gc_every));
    Ok(files_router(files))
}

/// The sync endpoint, ephemeral messages over HTTP, and the device, key and device-link APIs.
fn sync_routes<S: SyncStore, A: teisync_auth::Authenticator, B: Bus>(gw: &Arc<Gateway<S, A, B>>) -> axum::Router {
    teisync_gateway::router(gw.clone())
        .merge(ephemeral_router(gw.clone()))
        .merge(devices_router(gw.clone()))
        .merge(push_router(gw.clone()))
        .merge(keys_router(gw.clone()))
        .merge(links_router(gw.clone()))
        .merge(shares_router(gw.clone()))
        .merge(records_router(gw.clone()))
        .merge(contacts_router(gw.clone()))
        .merge(members_router(gw.clone()))
        .merge(teisync_gateway::support_router(gw.clone()))
}

/// Serves until SIGTERM or Ctrl-C, then shuts down gracefully: not ready, the configured delay for load balancers
/// to notice, stop accepting, tell sync connections to reconnect elsewhere, and wait for them and in-flight
/// requests up to the drain deadline.
async fn serve_until_stopped<S: SyncStore, A: teisync_auth::Authenticator, B: Bus, L>(
    listener: L,
    app: axum::Router,
    gw: &Gateway<S, A, B>,
    shutdown: &config::Shutdown,
) -> Result<(), BoxError>
where
    L: Listener,
    L::Addr: std::fmt::Debug,
    for<'a> Peer: axum::extract::connect_info::Connected<axum::serve::IncomingStream<'a, L>>,
{
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut http = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<Peer>())
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await
    });
    tokio::select! {
        r = &mut http => return Ok(r??),
        () = stop_signal() => {}
    }
    let (delay, drain) = (shutdown.delay(), shutdown.drain());
    info!(delay_secs = delay.as_secs(), drain_secs = drain.as_secs(), open = gw.drain.open(), "shutting down");
    gw.drain.not_ready();
    tokio::time::sleep(delay).await;
    let deadline = tokio::time::Instant::now() + drain;
    let _ = stop_tx.send(());
    gw.drain.start();
    let closed = gw.drain.closed(drain).await;
    let finished = tokio::time::timeout_at(deadline, &mut http).await.is_ok();
    if closed && finished {
        info!("stopped");
    } else {
        tracing::warn!(open = gw.drain.open(), requests_done = finished, "stopped at the drain deadline");
        http.abort();
    }
    Ok(())
}

/// SIGTERM (Unix) or Ctrl-C.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
                return;
            }
            Err(e) => error!("can't listen for SIGTERM: {e}"),
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
