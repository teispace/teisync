//! teisync for Rust apps: a local-first database that syncs.
//!
//! ```no_run
//! # async fn demo(schema: std::sync::Arc<teisync::Schema>) -> Result<(), teisync::Error> {
//! use teisync::{Client, Config, WsTransport};
//! let client = Client::open(
//!     Config::new(schema).path("app.db").token("<jwt>"),
//!     WsTransport::new("wss://sync.example.com/v1/sync"),
//! )?;
//! client.start();
//! let space = teisync::SpaceId::new_v7(1);
//! let (note, _) = client.write(space, |w| w.create("note", [("body", "hi".into())]))?;
//! let row = client.read(|s| s.get(space, "note", note))?;
//! # let _ = row; Ok(()) }
//! ```
//!
//! Writes commit locally at once and wait in the outbox; a background task (on the caller's Tokio runtime)
//! keeps one connection to the server, pushes the outbox, pulls other devices' changes and reconnects with backoff.

mod driver;
#[cfg(feature = "files")]
mod files;
mod transport;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(feature = "files")]
pub use files::{FileMode, FilesConfig};
pub use teisync_client::SyncStatus;
pub use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, ErrorKind, RecordId, Seq, SpaceId, SystemClock, TenantId, Value,
};
pub use teisync_schema::Schema;
pub use teisync_store::{ChangeTags, Row, Store, StoreError, UploadState, Window, Writer};
use tokio::sync::{broadcast, mpsc, watch};
#[cfg(feature = "ws")]
pub use transport::WsTransport;
pub use transport::{BoxFuture, Link, Transport};

/// What went wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The local database.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `Client::open` was called outside a Tokio runtime.
    #[error("teisync needs a Tokio runtime")]
    NoRuntime,
}

impl Error {
    /// What the caller can do about it.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Store(e) => e.kind(),
            Self::NoRuntime => ErrorKind::Internal,
        }
    }
}

/// How to open a client.
#[derive(Clone)]
pub struct Config {
    schema: Arc<Schema>,
    path: Option<PathBuf>,
    token: String,
    build: String,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "files")]
    files: Option<FilesConfig>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config").field("path", &self.path).field("build", &self.build).finish_non_exhaustive()
    }
}

impl Config {
    /// An in-memory database for `schema` (set [`Config::path`] to keep data).
    pub fn new(schema: Arc<Schema>) -> Self {
        Self {
            schema,
            path: None,
            token: String::new(),
            build: concat!("teisync-rust/", env!("CARGO_PKG_VERSION")).into(),
            clock: Arc::new(SystemClock),
            #[cfg(feature = "files")]
            files: None,
        }
    }

    /// The database file.
    #[must_use]
    pub fn path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// The sign-in token sent in the handshake.
    #[must_use]
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    /// The app's build, such as `myapp-ios/2.3.1`, for server logs and upgrade checks.
    #[must_use]
    pub fn build(mut self, build: impl Into<String>) -> Self {
        self.build = build.into();
        self
    }

    /// Turns on files: the server's base URL and a local directory for staged uploads and the cache.
    #[must_use]
    #[cfg(feature = "files")]
    pub fn files(mut self, files: FilesConfig) -> Self {
        self.files = Some(files);
        self
    }

    /// The wall clock (tests use a fake one).
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

/// Commands for the background task.
#[derive(Debug)]
pub(crate) enum Cmd {
    Start,
    Stop,
    Wrote(SpaceId),
    Token(String),
    Subscribed(u64),
    Unsubscribed(u64),
}

/// A local database that syncs. Cheap to clone; the background task ends when the last clone is dropped.
#[derive(Clone, Debug)]
pub struct Client {
    store: Arc<Mutex<Store>>,
    cmds: mpsc::UnboundedSender<Cmd>,
    status: watch::Receiver<SyncStatus>,
    changes: broadcast::Sender<ChangeTags>,
    #[cfg(feature = "files")]
    files: Option<Arc<files::Files>>,
}

impl Client {
    /// Opens the database and starts the background task (stopped until [`Client::start`]).
    pub fn open(config: Config, transport: impl Transport) -> Result<Self, Error> {
        let rt = tokio::runtime::Handle::try_current().map_err(|_| Error::NoRuntime)?;
        let mut store = match &config.path {
            Some(p) => Store::open(p, config.schema.clone(), config.clock.clone())?,
            None => Store::open_in_memory(config.schema.clone(), config.clock.clone())?,
        };
        let (changes, _) = broadcast::channel(256);
        let tx = changes.clone();
        store.on_change(move |tags| {
            let _ = tx.send(tags.clone());
        });
        let seed = u64::from_le_bytes(store.device_id().as_bytes()[..8].try_into().unwrap_or_default());
        let store = Arc::new(Mutex::new(store));
        let (cmds, rx) = mpsc::unbounded_channel();
        let (status_tx, status) = watch::channel(SyncStatus::Stopped);
        let d = driver::Driver::new(
            store.clone(),
            Arc::new(transport),
            config.clock.clone(),
            &config.token,
            &config.build,
            seed,
            status_tx,
        );
        #[cfg(feature = "files")]
        let files = match config.files {
            Some(fc) => {
                let f = Arc::new(files::Files::new(fc, &config.token, store.clone(), config.clock.clone())?);
                rt.spawn(f.clone().run());
                Some(f)
            }
            None => None,
        };
        rt.spawn(d.run(rx));
        Ok(Self {
            store,
            cmds,
            status,
            changes,
            #[cfg(feature = "files")]
            files,
        })
    }

    /// Starts syncing.
    pub fn start(&self) {
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_on(true);
        }
        let _ = self.cmds.send(Cmd::Start);
    }

    /// Stops syncing and closes the connection; local reads and writes keep working.
    pub fn stop(&self) {
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_on(false);
        }
        let _ = self.cmds.send(Cmd::Stop);
    }

    /// Replaces the sign-in token (used from the next handshake).
    pub fn set_token(&self, token: impl Into<String>) {
        let token = token.into();
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.set_token(&token);
        }
        let _ = self.cmds.send(Cmd::Token(token));
    }

    /// Writes in one local transaction; the change syncs in the background.
    pub fn write<R>(
        &self,
        space: SpaceId,
        f: impl FnOnce(&mut Writer<'_>) -> Result<R, StoreError>,
    ) -> Result<(R, Option<ChangeId>), Error> {
        let out = self.store.lock().unwrap_or_else(PoisonError::into_inner).write(space, f)?;
        if out.1.is_some() {
            let _ = self.cmds.send(Cmd::Wrote(space));
        }
        Ok(out)
    }

    /// Reads from the local database.
    pub fn read<R>(&self, f: impl FnOnce(&Store) -> Result<R, StoreError>) -> Result<R, Error> {
        Ok(f(&self.store.lock().unwrap_or_else(PoisonError::into_inner))?)
    }

    /// Subscribes to a server stream, such as a ranked feed or a post's comments (design §6.4). The window is kept
    /// on this device and read with [`Client::window`], offline too; [`Client::changes`] tells when it changes.
    pub fn subscribe(&self, stream: &str, params: &std::collections::BTreeMap<String, Value>) -> Result<u64, Error> {
        let id = self.store.lock().unwrap_or_else(PoisonError::into_inner).subscribe(stream, params)?;
        let _ = self.cmds.send(Cmd::Subscribed(id));
        Ok(id)
    }

    /// Asks the server for the subscription's window again (pull to refresh).
    pub fn refresh(&self, id: u64) {
        let _ = self.cmds.send(Cmd::Subscribed(id));
    }

    /// Ends a subscription.
    pub fn unsubscribe(&self, id: u64) -> Result<(), Error> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).unsubscribe(id)?;
        let _ = self.cmds.send(Cmd::Unsubscribed(id));
        Ok(())
    }

    /// A subscription's window as this device has it: the records in order, when it was loaded, any error.
    pub fn window(&self, id: u64) -> Result<Option<Window>, Error> {
        self.read(|s| s.window(id))
    }

    /// The sync status, live.
    pub fn status(&self) -> watch::Receiver<SyncStatus> {
        self.status.clone()
    }

    /// What changed, after every local write and every applied batch from the server (re-run queries that use
    /// these collections).
    pub fn changes(&self) -> broadcast::Receiver<ChangeTags> {
        self.changes.subscribe()
    }

    /// Attaches a file: returns the value for a `blob` field and uploads the bytes in the background (they are
    /// staged on this device until then). Write the value in the same space.
    #[cfg(feature = "files")]
    pub fn attach(
        &self,
        space: SpaceId,
        bytes: &[u8],
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
    ) -> Result<Value, Error> {
        self.files()?.attach(space, bytes, mode, media_type, name)
    }

    /// A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked.
    #[cfg(feature = "files")]
    pub async fn fetch(&self, value: &Value) -> Result<Vec<u8>, Error> {
        let Value::Blob(b) = value else { return Err(Error::Store(StoreError::Invalid("not a file".into()))) };
        self.files()?.fetch(b).await
    }

    /// Where this device's upload of a file stands (`None`: not uploaded from here).
    #[cfg(feature = "files")]
    pub fn upload_state(&self, value: &Value) -> Result<Option<UploadState>, Error> {
        let Value::Blob(b) = value else { return Ok(None) };
        let blob =
            teisync_blobs::BlobRef::from_bytes(b).map_err(|e| Error::Store(StoreError::Invalid(e.to_string())))?;
        self.read(|s| s.upload_state(*blob.blob_id.as_bytes()))
    }

    #[cfg(feature = "files")]
    fn files(&self) -> Result<&files::Files, Error> {
        self.files.as_deref().ok_or_else(|| Error::Store(StoreError::Invalid("files aren't configured".into())))
    }
}
