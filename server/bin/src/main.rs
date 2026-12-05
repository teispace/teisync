//! `teisync-server [config.toml]` (or `TEISYNC_CONFIG`): the sync server.

mod admin;
mod config;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use teisync_auth::TenantAuthenticator;
use teisync_blobstore::{FsBlobStore, S3BlobStore, fs_routes};
use teisync_bus::{Bus, MemoryBus, ValkeyBus};
use teisync_foundation::{Clock, SystemClock};
use teisync_gateway::{Files, Gateway, devices_router, files_router, keys_router, observe, ops_router};
use teisync_schema::Schema;
use teisync_server_core::Server;
use teisync_storage::SyncStore;
use teisync_storage_mysql::MyStore;
use teisync_storage_postgres::PgStore;
use teisync_storage_sqlite::SqliteStore;
use teisync_telemetry::MeteredStore;
use tracing::{error, info};

use crate::config::Config;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("TEISYNC_CONFIG").ok())
        .map_or_else(|| PathBuf::from("teisync.toml"), PathBuf::from);
    let config = Config::load(&path);
    init_logs(config.as_ref().map_or(&config::Log::default(), |c| &c.log));
    let result = match config {
        Ok(c) => start(c).await,
        Err(e) => Err(e.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Logs on standard error, as text or JSON lines; `RUST_LOG` overrides the configured level.
fn init_logs(log: &config::Log) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&log.level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    match log.format {
        config::LogFormat::Json => fmt.json().with_current_span(true).with_span_list(true).init(),
        config::LogFormat::Text => fmt.init(),
    }
}

async fn start(config: Config) -> Result<(), BoxError> {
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
        with_bus(config, schema, MeteredStore::new(store)).await
    } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        let store = PgStore::connect(&url, config.storage.max_connections)?;
        with_bus(config, schema, MeteredStore::new(store)).await
    } else if url.starts_with("mysql://") {
        let store = MyStore::connect(&url, config.storage.max_connections)?;
        with_bus(config, schema, MeteredStore::new(store)).await
    } else {
        Err("storage.url must start with postgres://, mysql:// or sqlite:".into())
    }
}

async fn with_bus<S: SyncStore>(config: Config, schema: Option<Arc<Schema>>, store: S) -> Result<(), BoxError> {
    store.migrate().await?;
    match config.bus.url.clone() {
        Some(url) => {
            let bus = ValkeyBus::connect(&url).await?;
            serve(config, schema, store, bus).await
        }
        None => serve(config, schema, store, MemoryBus::new()).await,
    }
}

async fn serve<S: SyncStore, B: Bus>(
    config: Config,
    schema: Option<Arc<Schema>>,
    store: S,
    bus: B,
) -> Result<(), BoxError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let tenants = config.tenants.iter().map(config::Tenant::auth).collect::<Result<Vec<_>, _>>()?;
    let issuers: HashMap<_, _> = tenants.iter().map(|t| (t.tenant, t.issuer.clone())).collect();
    let auth = Arc::new(TenantAuthenticator::new(tenants)?);
    let store = Arc::new(store);
    let personal_space = config.personal_space.as_ref().map(config::PersonalSpace::core).transpose()?;
    let limits = config.limits.core()?;
    let core = teisync_server_core::Config { personal_space, limits, ..teisync_server_core::Config::default() };
    let server = Arc::new(Server::new(store.clone(), schema, clock.clone()).with_config(core));
    let gw = Arc::new(Gateway { server, auth: auth.clone(), bus: Arc::new(bus), clock: clock.clone() });
    let mut app = teisync_gateway::router(gw.clone()).merge(devices_router(gw.clone())).merge(keys_router(gw.clone()));
    match &config.files {
        Some(config::Files::Fs { dir, public_url, secret }) => {
            let fs = Arc::new(FsBlobStore::new(dir, public_url, config::Files::fs_secret(secret)?));
            let files = Files {
                store: store.clone(),
                auth: auth.clone(),
                blobs: fs.clone(),
                clock: clock.clone(),
                limiter: gw.server.limiter().clone(),
            };
            app = app.merge(files_router(Arc::new(files))).merge(fs_routes(fs));
            info!(dir = %dir.display(), "files on the local disk");
        }
        Some(config::Files::S3 { bucket }) => {
            let s3 = Arc::new(S3BlobStore::from_env(bucket)?);
            let files = Files {
                store: store.clone(),
                auth: auth.clone(),
                blobs: s3,
                clock: clock.clone(),
                limiter: gw.server.limiter().clone(),
            };
            app = app.merge(files_router(Arc::new(files)));
            info!(bucket, "files in S3");
        }
        None => info!("files API off (no [files])"),
    }
    if let Some(token) = config.admin.token.clone() {
        app = app.merge(admin::routes(Arc::new(admin::Admin { store, gw: gw.clone(), token, issuers })));
    } else {
        info!("admin API off (no admin token)");
    }
    if let Some(addr) = config.metrics.listen {
        let ops = tokio::net::TcpListener::bind(addr).await?;
        info!(addr = %ops.local_addr()?, "metrics listening");
        let router = ops_router(gw.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(ops, router).await {
                error!("metrics listener: {e}");
            }
        });
    }
    let app = app.layer(axum::middleware::from_fn(observe));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(addr = %listener.local_addr()?, "teisync-server listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutting down");
        })
        .await?;
    Ok(())
}
