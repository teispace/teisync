//! Files (design §9): attach a file to a record now, move its bytes when the network allows.
//!
//! [`Client::attach`] seals or hashes the bytes, stages the objects under the files directory, queues the upload
//! in `_ts_blob` and returns the value to store in a `blob` field. The record syncs at once; a worker uploads the
//! objects through the files API (batch → presigned PUTs → commit) with backoff, and keeps going after restarts.
//! [`Client::fetch`] returns a file's bytes: inline, from this device's staging or cache, or downloaded,
//! checked and cached. [`Client::release_file`] tells the server a space no longer needs a file.
//!
//! **Upload policies.** [`Client::attach_field`] attaches a file for a blob field: stored the way the field's
//! `upload` says, and refused at once past its `max_bytes` or `types` ([`Error::File`]), which the server checks
//! again. A file attached without a field is checked against the loosest of the schema's blob fields, as the
//! server does.
//!
//! **Power.** The worker never polls: it sleeps until the next queued transfer is due or something wakes it (an
//! attach, a release, a new token, the host reporting the network). Background uploads wait while the host says
//! the device is offline, or on a metered network or in low-power mode when the app's [`TransferPolicy`] says
//! so; releases are a few bytes and go whenever online. Bytes stream from and to disk: a transfer holds one
//! chunk (4 MiB) at most.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use teisync_blobs::{Addr, BlobRef, Body, SealOptions};
use teisync_foundation::{BlobRefBytes, Clock, ErrorKind, SpaceId, Value};
use teisync_schema::{FilePolicy, UploadMode, VariantSpec};
use teisync_store::{FileObject, NewUpload, Store, StoreError, Upload, staged_name};
use tokio::sync::Notify;

use crate::Error;
use crate::http::hex;

mod background;
pub use background::{TransferPlan, TransferReport, TransferTask};

/// How a file is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileMode {
    /// Inside the record (16 KiB or less).
    Inline,
    /// As it is, readable by the server (media the server processes or serves through a CDN).
    Direct,
    /// End-to-end encrypted in 4 MiB chunks (the default for private data).
    Sealed,
}

/// What the host knows about the network and power, from its own monitors (iOS `NWPathMonitor` and Low Power
/// Mode, Android `ConnectivityManager` and `PowerManager`). Until the host says otherwise: online, unmetered,
/// normal power.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferConditions {
    /// Any network at all.
    pub online: bool,
    /// The network costs the user per byte (cellular, a hotspot, Data Saver).
    pub metered: bool,
    /// The device asks apps to save power.
    pub low_power: bool,
}

impl Default for TransferConditions {
    fn default() -> Self {
        Self { online: true, metered: false, low_power: false }
    }
}

/// When background uploads may run, as the app (or its user's data-saver setting) decides. Downloads a user asks
/// for with [`Client::fetch`](crate::Client::fetch) always run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferPolicy {
    /// Upload on a metered network.
    pub on_metered: bool,
    /// Upload in low-power mode.
    pub on_low_power: bool,
}

impl Default for TransferPolicy {
    fn default() -> Self {
        Self { on_metered: true, on_low_power: false }
    }
}

impl TransferPolicy {
    /// Whether background uploads may run now.
    pub const fn allows(self, c: TransferConditions) -> bool {
        c.online && (self.on_metered || !c.metered) && (self.on_low_power || !c.low_power)
    }
}

/// File bytes an account and a space hold on the server, and their quotas (`None`: no limit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
pub struct FileUsage {
    /// Bytes of files the account committed that a space still holds.
    pub account_bytes: u64,
    /// The account's quota.
    pub account_quota: Option<u64>,
    /// Bytes of files the space holds, when a space was asked about.
    pub space_bytes: Option<u64>,
    /// The space's quota.
    pub space_quota: Option<u64>,
}

/// What a file reference (a `blob` field's value) says about its file, read on this device without the network.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileInfo {
    /// The file's size in bytes.
    pub size: u64,
    /// Its media type.
    pub media_type: String,
    /// Its name, when it has one.
    pub name: Option<String>,
    /// Its width and height in pixels, when known (an image this device or the attaching one decoded).
    pub dims: Option<(u32, u32)>,
    /// Its length in milliseconds, for audio and video, when known.
    pub duration_ms: Option<u64>,
    /// The names of its variants (`thumb`…), each fetched on its own with [`Client::fetch_variant`].
    pub variants: Vec<String>,
    /// How it is stored; `None` for a file the app manages (`external`).
    pub mode: Option<FileMode>,
}

impl FileInfo {
    pub(crate) fn of(value: &BlobRefBytes) -> Result<Self, Error> {
        let b = BlobRef::from_bytes(value).map_err(invalid)?;
        let mode = match b.body {
            Body::Inline { .. } => Some(FileMode::Inline),
            Body::Direct { .. } => Some(FileMode::Direct),
            Body::Sealed(_) | Body::SealedCdc(_) => Some(FileMode::Sealed),
            _ => None,
        };
        Ok(Self {
            size: b.size,
            media_type: b.media_type,
            name: b.name,
            dims: b.dims.map(|d| (d.width, d.height)),
            duration_ms: b.duration_ms,
            variants: b.variants.into_keys().collect(),
            mode,
        })
    }
}

/// How a blob field stores its files: the mode its `upload` says (`None`: the caller's), its upload policy, and the
/// variants the device makes.
pub(crate) struct FieldFiles {
    pub(crate) mode: Option<FileMode>,
    pub(crate) policy: FilePolicy,
    pub(crate) variants: BTreeMap<String, VariantSpec>,
}

/// Where the files API is and where files are kept on this device.
#[derive(Clone, Debug)]
pub struct FilesConfig {
    /// The server's base URL (`https://sync.example.com`).
    pub url: String,
    /// A directory for staged uploads and the download cache.
    pub dir: PathBuf,
}

/// Uploads and downloads.
pub(crate) struct Files {
    http: reqwest::Client,
    url: String,
    dir: PathBuf,
    token: Mutex<String>,
    store: Arc<Mutex<Store>>,
    clock: Arc<dyn Clock>,
    wake: Arc<Notify>,
    on: std::sync::atomic::AtomicBool,
    conditions: Mutex<(TransferConditions, TransferPolicy)>,
}

impl Drop for Files {
    fn drop(&mut self) {
        // The worker holds only a weak reference: wake it so it sees the client is gone and ends.
        self.wake.notify_one();
    }
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files").field("url", &self.url).field("dir", &self.dir).finish_non_exhaustive()
    }
}

/// A failed transfer: worth retrying, or not.
#[derive(Debug)]
enum Fail {
    Retry(String),
    Never(String),
}

fn invalid(e: impl std::fmt::Display) -> Error {
    Error::Store(teisync_store::StoreError::Invalid(e.to_string()))
}

#[derive(Deserialize)]
struct Presigned {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    /// `POST` (an S3 POST policy): form fields sent before the file.
    #[serde(default)]
    fields: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct ObjectOut {
    action: Option<Presigned>,
}

#[derive(Deserialize)]
struct BatchOut {
    objects: Vec<ObjectOut>,
    /// Downloads: when the server stops keeping the file (its field's retention); absent when it keeps it.
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

impl Files {
    pub(crate) fn new(
        config: FilesConfig,
        token: &str,
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, Error> {
        let http = crate::http::client()?;
        std::fs::create_dir_all(config.dir.join("up")).map_err(invalid)?;
        std::fs::create_dir_all(config.dir.join("cache")).map_err(invalid)?;
        Ok(Self {
            http,
            url: config.url.trim_end_matches('/').to_owned(),
            dir: config.dir,
            token: Mutex::new(token.to_owned()),
            store,
            clock,
            wake: Arc::new(Notify::new()),
            on: std::sync::atomic::AtomicBool::new(false),
            conditions: Mutex::new((TransferConditions::default(), TransferPolicy::default())),
        })
    }

    pub(crate) fn set_token(&self, token: &str) {
        token.clone_into(&mut self.token.lock().unwrap_or_else(PoisonError::into_inner));
        self.wake.notify_one();
    }

    pub(crate) fn set_on(&self, on: bool) {
        self.on.store(on, std::sync::atomic::Ordering::Relaxed);
        self.wake.notify_one();
    }

    /// Removes the staged uploads and cached downloads this device holds (a wipe). Other files in the directory
    /// stay.
    pub(crate) fn wipe(&self) -> std::io::Result<()> {
        for sub in ["up", "cache", "down"] {
            match std::fs::remove_dir_all(self.dir.join(sub)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// Removes the staged uploads and cached downloads this device holds except those of the files `keep` (by id):
    /// a wipe that keeps the local spaces and their files. Other files in the directory stay.
    pub(crate) fn wipe_except(&self, keep: &BTreeSet<[u8; 16]>) -> std::io::Result<()> {
        let kept: BTreeSet<String> = keep.iter().map(|id| hex(id.as_slice())).collect();
        for sub in ["up", "cache", "down"] {
            let entries = match std::fs::read_dir(self.dir.join(sub)) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let entry = entry?;
                if entry.file_name().to_str().is_some_and(|n| kept.contains(n)) {
                    continue;
                }
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    std::fs::remove_dir_all(path)?;
                } else {
                    std::fs::remove_file(path)?;
                }
            }
        }
        Ok(())
    }

    /// Wakes the worker to try what is due now.
    pub(crate) fn nudge(&self) {
        self.wake.notify_one();
    }

    /// The host's latest network and power state.
    pub(crate) fn set_conditions(&self, c: TransferConditions) {
        self.conditions.lock().unwrap_or_else(PoisonError::into_inner).0 = c;
        self.wake.notify_one();
    }

    /// The app's choice of when background uploads run.
    pub(crate) fn set_policy(&self, p: TransferPolicy) {
        self.conditions.lock().unwrap_or_else(PoisonError::into_inner).1 = p;
        self.wake.notify_one();
    }

    /// Queues telling the server that `space` no longer needs the file and its variants (each its own file);
    /// drops this device's copies of them.
    pub(crate) fn release(&self, space: SpaceId, value: &BlobRefBytes) -> Result<(), Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let mut ids = Vec::new();
        stored_ids(&blob, &mut ids);
        if ids.is_empty() {
            return Ok(()); // inline and external files have nothing stored by teisync
        }
        let mut staged = Vec::new();
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if store.is_local_space(space)? {
                // Never uploaded (see `attach_reader`): only this device's copies go, unless something else
                // still needs them.
                return self.forget_local(&store, space, ids);
            }
            for id in &ids {
                staged.extend(store.queue_release(*id, space)?);
            }
        }
        for dir in staged {
            let _ = std::fs::remove_dir_all(dir);
        }
        for id in &ids {
            let _ = std::fs::remove_file(self.cached(id));
            let _ = std::fs::remove_dir_all(self.download_dir(id));
        }
        self.wake.notify_one();
        Ok(())
    }

    /// Drops this device's cached copy of a file to free space, and those of its variants (each a file of its own,
    /// cached when fetched); [`Client::fetch`](crate::Client::fetch) downloads it again when it is opened. Returns the
    /// bytes freed. A file still waiting to upload is refused: its staged copy is the only one. A variant this device
    /// must keep so stays, and the rest go.
    pub(crate) fn offload(&self, value: &BlobRefBytes) -> Result<u64, Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let mut freed = self.offload_one(&blob)?.map_err(invalid)?;
        let mut variants: Vec<&BlobRef> = blob.variants.values().collect();
        while let Some(v) = variants.pop() {
            freed += self.offload_one(v)?.unwrap_or(0);
            variants.extend(v.variants.values());
        }
        Ok(freed)
    }

    /// Drops the cached copy of `blob` alone: the bytes freed, or why this device must keep it (its only copy).
    fn offload_one(&self, blob: &BlobRef) -> Result<Result<u64, &'static str>, Error> {
        if !matches!(blob.body, Body::Direct { .. } | Body::Sealed(_) | Body::SealedCdc(_)) {
            return Ok(Ok(0)); // inline files live in the record; external ones were never kept here
        }
        let id = *blob.blob_id.as_bytes();
        let unsent = "the file hasn't uploaded yet, so this device holds its only copy";
        if self.staging(&id).exists() {
            return Ok(Err(unsent));
        }
        {
            // A local space's file (copied in from a synced space, so cached rather than staged) has no other copy
            // once that space lets go of it.
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if store.upload_state(id)?.is_some() {
                return Ok(Err(unsent));
            }
            for l in store.local_spaces()? {
                if blob_ids(&store, l.space)?.contains(&id) {
                    return Ok(Err("a local space holds the file: this device keeps its only copy"));
                }
            }
        }
        let cached = self.cached(&id);
        match std::fs::metadata(&cached) {
            Ok(m) => {
                std::fs::remove_file(&cached).map_err(invalid)?;
                Ok(Ok(m.len()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ok(0)),
            Err(e) => Err(invalid(e)),
        }
    }

    /// Drops this device's copies (staged and cached) of files local space `space` no longer holds, except those
    /// still needed: an upload waiting for them (a synced space's file copied here), or another local space
    /// holding them.
    pub(crate) fn forget_local(
        &self,
        store: &Store,
        space: SpaceId,
        ids: impl IntoIterator<Item = [u8; 16]>,
    ) -> Result<(), Error> {
        let mut others: Option<BTreeSet<[u8; 16]>> = None;
        for id in ids {
            if store.upload_state(id)?.is_some() {
                continue;
            }
            if others.is_none() {
                let mut held = BTreeSet::new();
                for l in store.local_spaces()?.into_iter().filter(|l| l.space != space) {
                    held.extend(blob_ids(store, l.space)?);
                }
                others = Some(held);
            }
            if others.as_ref().is_some_and(|o| o.contains(&id)) {
                continue;
            }
            let _ = std::fs::remove_dir_all(self.staging(&id));
            let _ = std::fs::remove_file(self.cached(&id));
            let _ = std::fs::remove_dir_all(self.download_dir(&id));
        }
        Ok(())
    }

    /// The file bytes the account (and `space`, when given) hold on the server, and their quotas.
    pub(crate) async fn usage(&self, space: Option<SpaceId>) -> Result<FileUsage, Error> {
        #[derive(Deserialize)]
        struct Held {
            bytes: u64,
            quota: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Out {
            account: Held,
            space: Option<Held>,
        }
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        // A space id is hex and dashes: nothing to escape.
        let query = space.map(|s| format!("?space={s}")).unwrap_or_default();
        let req = self.http.get(format!("{}/v1/files/usage{query}", self.url)).bearer_auth(token);
        let net = |e: Fail| match e {
            Fail::Retry(why) | Fail::Never(why) => invalid(format!("couldn't read file usage: {why}")),
        };
        let r = check(req.send().await.map_err(invalid)?).await.map_err(net)?;
        let out: Out = r.json().await.map_err(invalid)?;
        Ok(FileUsage {
            account_bytes: out.account.bytes,
            account_quota: out.account.quota,
            space_bytes: out.space.as_ref().map(|s| s.bytes),
            space_quota: out.space.and_then(|s| s.quota),
        })
    }

    fn staging(&self, blob: &[u8; 16]) -> PathBuf {
        self.dir.join("up").join(hex(blob))
    }

    fn cached(&self, blob: &[u8; 16]) -> PathBuf {
        self.dir.join("cache").join(hex(blob))
    }

    /// Where the host's background download of a sealed file puts its manifest and chunks.
    fn download_dir(&self, blob: &[u8; 16]) -> PathBuf {
        self.dir.join("down").join(hex(blob))
    }

    /// An object of a file this device holds: staged for its upload, or downloaded by the host.
    async fn local_object(&self, blob: &[u8; 16], o: &FileObject) -> Option<Vec<u8>> {
        for dir in [self.staging(blob), self.download_dir(blob)] {
            if let Ok(b) = tokio::fs::read(dir.join(staged_name(o))).await {
                return Some(b);
            }
        }
        None
    }

    /// How a file for `field` is stored and what it may be: the field's `upload` (`None` when it names a mode the
    /// caller gives) and policy; for no field, the loosest policy of the schema's blob fields.
    pub(crate) fn field_policy(&self, field: Option<(&str, &str)>) -> Result<FieldFiles, Error> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let schema = store.schema();
        let Some((collection, name)) = field else {
            return Ok(FieldFiles { mode: None, policy: schema.loosest_file_policy(), variants: BTreeMap::new() });
        };
        let f = schema.blob_field(collection, name).ok_or_else(|| {
            Error::Store(StoreError::Unknown { what: "blob field", name: format!("{collection}.{name}") })
        })?;
        let mode = match f.upload.unwrap_or_default() {
            UploadMode::Inline => FileMode::Inline,
            UploadMode::Direct => FileMode::Direct,
            // This device seals in fixed chunks; content-defined ones are for files edited in place.
            UploadMode::Sealed | UploadMode::SealedCdc => FileMode::Sealed,
            UploadMode::External => {
                return Err(invalid("an external field's files are the app's: write the reference"));
            }
        };
        Ok(FieldFiles { mode: Some(mode), policy: f.file_policy(), variants: f.variant_specs.clone() })
    }

    /// Stages `bytes` and queues the upload; returns the field value. With `field` (`collection`, `field`) the
    /// file is stored as the field says (`mode` is not used) and checked against its policy.
    pub(crate) fn attach(
        &self,
        space: SpaceId,
        bytes: &[u8],
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
        field: Option<(&str, &str)>,
    ) -> Result<Value, Error> {
        let ff = self.field_policy(field)?;
        let mode = ff.mode.unwrap_or(mode);
        ff.policy.check(bytes.len() as u64, media_type).map_err(Error::File)?;
        if mode == FileMode::Inline {
            let blob = teisync_blobs::inline(bytes.to_vec(), media_type, name).map_err(invalid)?;
            return Ok(Value::Blob(blob.to_bytes().map_err(invalid)?));
        }
        let up = Policy::for_upload(field, &ff.policy);
        let mut blob = self.stage(space, bytes, mode, media_type, name, &up)?;
        self.add_variants(&mut blob, space, mode, bytes, media_type, &ff.variants, &up);
        Ok(Value::Blob(blob.to_bytes().map_err(invalid)?))
    }

    /// Stages the file at `path` without holding it in memory (chunk by chunk) and queues the upload; `field` as
    /// for [`Files::attach`].
    pub(crate) fn attach_path(
        &self,
        space: SpaceId,
        path: &Path,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
        field: Option<(&str, &str)>,
    ) -> Result<Value, Error> {
        let ff = self.field_policy(field)?;
        let mode = ff.mode.unwrap_or(mode);
        let size = std::fs::metadata(path).map_err(invalid)?.len();
        ff.policy.check(size, media_type).map_err(Error::File)?;
        if mode == FileMode::Inline {
            return self.attach(space, &std::fs::read(path).map_err(invalid)?, mode, media_type, name, field);
        }
        let file = std::io::BufReader::new(std::fs::File::open(path).map_err(invalid)?);
        let up = Policy::for_upload(field, &ff.policy);
        let mut blob = self.stage(space, file, mode, media_type, name, &up)?;
        // Variants need the image in memory: only for images small enough to decode.
        if crate::variants::wanted(&ff.variants, media_type, size)
            && let Ok(bytes) = std::fs::read(path)
        {
            self.add_variants(&mut blob, space, mode, &bytes, media_type, &ff.variants, &up);
        }
        Ok(Value::Blob(blob.to_bytes().map_err(invalid)?))
    }

    /// Makes the variants `specs` asks for of the image in `bytes` (with the `variants` feature; nothing without
    /// it, or for a file that isn't an image this device decodes), stages each as its own file in the original's
    /// mode, and records them and the images' sizes in `blob`. Best effort: a variant that can't be made, or that
    /// the field's policy refuses, is left out; the original is attached either way.
    #[allow(clippy::too_many_arguments)]
    fn add_variants(
        &self,
        blob: &mut BlobRef,
        space: SpaceId,
        mode: FileMode,
        bytes: &[u8],
        media_type: &str,
        specs: &BTreeMap<String, VariantSpec>,
        up: &Policy,
    ) {
        if !crate::variants::wanted(specs, media_type, bytes.len() as u64) {
            return;
        }
        let Some((dims, variants)) = crate::variants::make(bytes, specs) else { return };
        blob.dims = Some(teisync_blobs::Dims { width: dims.0, height: dims.1 });
        for v in variants {
            if up.policy.check(v.bytes.len() as u64, v.media_type).is_err() {
                continue;
            }
            if let Ok(mut vb) = self.stage(space, &v.bytes[..], mode, v.media_type, None, up) {
                vb.dims = Some(teisync_blobs::Dims { width: v.width, height: v.height });
                blob.variants.insert(v.name, vb);
            }
        }
    }

    /// Stages what `reader` yields, object by object, and queues the upload (none for a local space). The file is
    /// checked against `policy` once its size is known (a reader's isn't before); the field and media type go
    /// with the upload as `policy` says.
    #[cfg(feature = "export")]
    pub(crate) fn attach_reader<R: Read>(
        &self,
        space: SpaceId,
        reader: R,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
        policy: &Policy,
    ) -> Result<Value, Error> {
        let blob = self.stage(space, reader, mode, media_type, name, policy)?;
        Ok(Value::Blob(blob.to_bytes().map_err(invalid)?))
    }

    /// `Files::attach_reader`, returning the reference before it is encoded.
    fn stage<R: Read>(
        &self,
        space: SpaceId,
        reader: R,
        mode: FileMode,
        media_type: &str,
        name: Option<String>,
        policy: &Policy,
    ) -> Result<BlobRef, Error> {
        let (blob, objects, dir) = match mode {
            FileMode::Inline => return Err(invalid("inline files are attached from bytes")),
            FileMode::Direct => {
                // Hash while copying into a staging file; its blob id is known only at the end.
                let tmp = self.dir.join("up").join(format!("tmp-{}", hex(&rand_id())));
                std::fs::create_dir_all(&tmp).map_err(invalid)?;
                let staged = tmp.join("d");
                let out = std::fs::File::create(&staged).map_err(invalid)?;
                let tee = Tee { reader, out: std::io::BufWriter::new(out) };
                let blob = teisync_blobs::direct(tee, media_type, name, None);
                let blob = match blob {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&tmp);
                        return Err(invalid(e));
                    }
                };
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                let dir = self.staging(blob.blob_id.as_bytes());
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::rename(&staged, tmp.join(staged_name(&o))).map_err(invalid)?;
                std::fs::rename(&tmp, &dir).map_err(invalid)?;
                (blob, vec![o], dir)
            }
            FileMode::Sealed => {
                let mut opts = SealOptions::new(media_type);
                opts.name = name;
                let mut sealer = teisync_blobs::Sealer::new(reader, opts).map_err(invalid)?;
                let dir = self.staging(sealer.blob_id().as_bytes());
                std::fs::create_dir_all(&dir).map_err(invalid)?;
                let mut objects = Vec::new();
                let staged = (|| -> Result<_, Error> {
                    while let Some(c) = sealer.next_chunk().map_err(invalid)? {
                        let o = FileObject { kind: "c".into(), name: c.addr.to_hex(), size: c.bytes.len() as u64 };
                        std::fs::write(dir.join(staged_name(&o)), &c.bytes).map_err(invalid)?;
                        objects.push(o);
                    }
                    let (blob, manifest) = sealer.finish().map_err(invalid)?;
                    let o = FileObject {
                        kind: "m".into(),
                        name: manifest.addr.to_hex(),
                        size: manifest.bytes.len() as u64,
                    };
                    std::fs::write(dir.join(staged_name(&o)), &manifest.bytes).map_err(invalid)?;
                    objects.push(o);
                    Ok(blob)
                })();
                match staged {
                    Ok(blob) => (blob, objects, dir),
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&dir);
                        return Err(e);
                    }
                }
            }
        };
        if let Err(e) = policy.policy.check(blob.size, media_type) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(Error::File(e));
        }
        // The server learns a sealed file's media type only when a policy needs it, and never one it can't read
        // (which would fail the upload for good).
        let send_type = mode == FileMode::Direct || !policy.policy.types.is_empty();
        let up = NewUpload {
            blob: *blob.blob_id.as_bytes(),
            space,
            size: blob.size,
            objects,
            staged: dir.to_string_lossy().into_owned(),
            field: policy.field.clone(),
            media_type: (send_type && teisync_schema::files::valid_media_type(media_type))
                .then(|| media_type.to_owned()),
        };
        {
            // A local space's file stays staged on this device: no server knows the space.
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if !store.is_local_space(space)? {
                store.queue_upload(&up)?;
            }
        }
        self.wake.notify_one();
        Ok(blob)
    }

    /// The bytes of `value`'s variant `name`, fetched like any file (from this device, or downloaded and checked)
    /// without the original; `None` when the file has no such variant.
    /// A variant whose own upload never reached the server (refused, or a quota) reads as absent too.
    pub(crate) async fn fetch_variant(&self, value: &BlobRefBytes, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let Some(v) = variant_of(value, name)? else { return Ok(None) };
        match self.fetch(&v).await {
            Err(e) if e.kind() == teisync_foundation::ErrorKind::NotFound => Ok(None),
            r => r.map(Some),
        }
    }

    /// Writes `value`'s variant `name` to `dest` like [`Files::fetch_to_path`]; `false` when the file has no such
    /// variant.
    pub(crate) async fn fetch_variant_to_path(
        &self,
        value: &BlobRefBytes,
        name: &str,
        dest: &Path,
    ) -> Result<bool, Error> {
        let Some(v) = variant_of(value, name)? else { return Ok(false) };
        match self.fetch_to_path(&v, dest).await {
            Err(e) if e.kind() == teisync_foundation::ErrorKind::NotFound => Ok(false),
            r => r.map(|()| true),
        }
    }

    /// Starts the worker for `files` on the current runtime. It holds the files only weakly and ends when the
    /// client drops them.
    pub(crate) fn spawn_worker(files: &Arc<Self>, rt: &tokio::runtime::Handle) {
        rt.spawn(Self::run(Arc::downgrade(files), files.wake.clone()));
    }

    /// The worker: does what is due, then sleeps until the next transfer is due or something wakes it. No timer
    /// runs while nothing waits, so an idle device isn't woken.
    async fn run(files: std::sync::Weak<Self>, wake: Arc<Notify>) {
        loop {
            let next = {
                let Some(f) = files.upgrade() else { return };
                f.work().await
            };
            match next {
                Some(wait) => {
                    let _ = tokio::time::timeout(wait, wake.notified()).await;
                }
                None => wake.notified().await,
            }
        }
    }

    /// Does every transfer due now that the conditions allow; returns how long until the next one, if any.
    async fn work(&self) -> Option<Duration> {
        // Copies of files the server no longer keeps go whatever the network does.
        let expiry = self.drop_expired();
        let wait = |at: u64| Duration::from_millis(at.saturating_sub(self.clock.now_ms()));
        if !self.on.load(std::sync::atomic::Ordering::Relaxed) {
            return expiry.map(wait);
        }
        let (conditions, policy) = *self.conditions.lock().unwrap_or_else(PoisonError::into_inner);
        if !conditions.online {
            return expiry.map(wait);
        }
        let uploads = policy.allows(conditions);
        loop {
            let (releases, due) = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let releases = store.due_releases(WORK_BATCH).unwrap_or_default();
                let due = if uploads { store.due_uploads(WORK_BATCH).unwrap_or_default() } else { Vec::new() };
                (releases, due)
            };
            if releases.is_empty() && due.is_empty() {
                break;
            }
            for r in releases {
                let body = serde_json::json!({ "space": r.space.to_string(), "blob": hex(&r.blob) });
                let result = self.post("/v1/files/release", &body).await;
                let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = match result {
                    // A refusal (no write access any more, say) won't change: the server collects what nobody
                    // holds either way.
                    Ok(_) | Err(Fail::Never(_)) => store.release_done(r.blob, r.space),
                    Err(Fail::Retry(_)) => store.release_failed(r.blob, r.space, self.retry_at(r.attempts)),
                };
            }
            for u in due {
                let result = self.upload(&u).await;
                // Handed to the host meanwhile (a background session): its report decides.
                let handed = matches!(&result, Err(Fail::Retry(why)) if why == HANDED);
                if handed || (result.is_err() && self.leased(u.new.blob)) {
                    continue;
                }
                self.finish_upload(&u, result);
            }
        }
        let next = self.store.lock().unwrap_or_else(PoisonError::into_inner).next_transfer_at(uploads).ok().flatten();
        [next, expiry].into_iter().flatten().min().map(wait)
    }

    /// Drops this device's cached copies of files whose retention ended (design §9): the server no longer keeps
    /// them, so neither does the device. Returns the next expiry ahead, for the worker to wake then.
    pub(crate) fn drop_expired(&self) -> Option<u64> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let gone = store.take_expired_files(WORK_BATCH * 8).unwrap_or_default();
            for id in &gone {
                let _ = std::fs::remove_file(self.cached(id));
                let _ = std::fs::remove_dir_all(self.download_dir(id));
            }
            if gone.len() < WORK_BATCH * 8 {
                break;
            }
        }
        store.next_file_expiry().ok().flatten()
    }

    /// When to try again after `attempts` failures: 5 s doubling to an hour.
    fn retry_at(&self, attempts: u32) -> u64 {
        self.clock.now_ms() + 5_000u64.saturating_mul(1 << attempts.min(10)).min(3_600_000)
    }

    async fn post(&self, path: &str, body: &serde_json::Value) -> Result<reqwest::Response, Fail> {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let r = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(|e| Fail::Retry(e.to_string()))?;
        check(r).await
    }

    /// Records how an upload ended: done (its staging goes), back in the queue with backoff, or refused for good.
    fn finish_upload(&self, u: &Upload, result: Result<(), Fail>) -> TransferReport {
        let id = u.new.blob;
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(&u.new.staged);
                let _ = store.upload_done(id);
                TransferReport::Done
            }
            Err(Fail::Retry(why)) => {
                let at = self.retry_at(u.attempts);
                let _ = store.upload_failed(id, &why, Some(at));
                TransferReport::Retry { at_ms: at }
            }
            Err(Fail::Never(why)) => {
                let _ = store.upload_failed(id, &why, None);
                TransferReport::Failed(why)
            }
        }
    }

    /// Whether the upload of `blob` is with the host (a background session) now: this worker leaves it.
    fn leased(&self, blob: [u8; 16]) -> bool {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).upload_leased(blob).unwrap_or(false)
    }

    /// The URLs for `group` of an upload's objects (none for those the server holds): S3 POST policy forms when
    /// `forms`, working for `ttl_secs` when given (the server caps it).
    async fn upload_urls(
        &self,
        u: &Upload,
        group: &[FileObject],
        forms: bool,
        ttl_secs: Option<u64>,
    ) -> Result<BatchOut, Fail> {
        let objects = serde_json::to_value(group).map_err(|e| Fail::Never(e.to_string()))?;
        let mut batch = serde_json::json!({
            "operation": "upload", "space": u.new.space.to_string(), "blob": hex(&u.new.blob), "objects": objects,
            "forms": forms,
        });
        if let Some(t) = ttl_secs {
            batch["ttl_secs"] = t.into();
        }
        self.post("/v1/files/batch", &with_policy(u, batch)).await?.json().await.map_err(|e| Fail::Retry(e.to_string()))
    }

    /// Commits an upload whose objects are stored.
    async fn commit(&self, u: &Upload) -> Result<(), Fail> {
        let objects = serde_json::to_value(&u.new.objects).map_err(|e| Fail::Never(e.to_string()))?;
        let commit = serde_json::json!({
            "space": u.new.space.to_string(), "blob": hex(&u.new.blob), "size": u.new.size, "objects": objects,
        });
        match self.post("/v1/files/commit", &with_policy(u, commit)).await {
            // An object went missing since (collected after a long wait): the next attempt uploads it again.
            Err(Fail::Never(why)) if why.starts_with("409") => Err(Fail::Retry(why)),
            r => r.map(|_| ()),
        }
    }

    /// Uploads a file's objects and commits it. URLs are asked for a group at a time, so none expires before its
    /// turn on a slow link; the server answers only objects it doesn't hold yet, so an upload that stopped
    /// anywhere (a lost network, the app killed) resumes with what is missing. It stops at the next object once
    /// the file is handed to the host.
    async fn upload(&self, u: &Upload) -> Result<(), Fail> {
        for group in u.new.objects.chunks(TRANSFER_BATCH) {
            // `forms`: this device sends S3 POST policy forms.
            let out = self.upload_urls(u, group, true, None).await?;
            for (o, out) in group.iter().zip(out.objects) {
                let Some(a) = out.action else { continue };
                if self.leased(u.new.blob) {
                    return Err(Fail::Retry(HANDED.into()));
                }
                // Streamed from the staged file with its length (object stores refuse chunked uploads), so a
                // large direct file never sits in memory.
                let file = tokio::fs::File::open(Path::new(&u.new.staged).join(staged_name(o)))
                    .await
                    .map_err(|e| Fail::Never(format!("staged file: {e}")))?;
                let bytes = tokio_util::io::ReaderStream::new(file);
                let method =
                    reqwest::Method::from_bytes(a.method.as_bytes()).map_err(|e| Fail::Never(e.to_string()))?;
                let mut req = if method == reqwest::Method::POST {
                    // An S3 POST policy: the form's fields, then the bytes as its last part.
                    let form = Form::new(&a.fields, o.size);
                    self.http
                        .post(&a.url)
                        .header(reqwest::header::CONTENT_TYPE, form.content_type())
                        .header(reqwest::header::CONTENT_LENGTH, form.len())
                        .body(reqwest::Body::wrap_stream(form.body(bytes)))
                } else {
                    let req = self.http.request(method, &a.url).header(reqwest::header::CONTENT_LENGTH, o.size);
                    req.body(reqwest::Body::wrap_stream(bytes))
                };
                for (k, v) in &a.headers {
                    req = req.header(k, v);
                }
                check(req.send().await.map_err(|e| Fail::Retry(e.to_string()))?).await?;
            }
        }
        self.commit(u).await
    }

    /// Downloads objects (in order) through one batch.
    async fn download(&self, blob: &BlobRef, objects: &[FileObject]) -> Result<Vec<Vec<u8>>, Fail> {
        let mut bytes = Vec::with_capacity(objects.len());
        for a in self.download_urls(blob, objects).await? {
            bytes.push(capped(self.get(&a).await?, MAX_OBJECT_BYTES).await?);
        }
        Ok(bytes)
    }

    /// Presigned download actions for `objects`, in order.
    async fn download_urls(&self, blob: &BlobRef, objects: &[FileObject]) -> Result<Vec<Presigned>, Fail> {
        let batch = serde_json::json!({
            "operation": "download",
            "blob": blob.blob_id.to_hex(),
            "objects": serde_json::to_value(objects).map_err(|e| Fail::Never(e.to_string()))?,
        });
        let out: BatchOut =
            self.post("/v1/files/batch", &batch).await?.json().await.map_err(|e| Fail::Retry(e.to_string()))?;
        // When the server stops keeping it, so a copy this device caches goes then too.
        let id = *blob.blob_id.as_bytes();
        let _ = self.store.lock().unwrap_or_else(PoisonError::into_inner).set_file_expiry(id, out.expires_at_ms);
        if out.expires_at_ms.is_some() {
            self.wake.notify_one();
        }
        out.objects
            .into_iter()
            .map(|o| o.action.ok_or_else(|| Fail::Retry("the file isn't stored yet".into())))
            .collect()
    }

    /// One presigned GET, its response checked.
    async fn get(&self, a: &Presigned) -> Result<reqwest::Response, Fail> {
        self.get_from(a, 0).await
    }

    /// Writes a file's bytes to `dest` without holding the file in memory: chunk by chunk, each checked against
    /// its address and the whole against the file's hash. `dest` appears only once complete and checked.
    ///
    /// Resumable: the bytes go to a partial file beside `dest` named after the file, kept when the download
    /// stops. The next call for the same file and `dest` keeps its whole chunks (re-hashed from disk, which costs
    /// far less than the network) and downloads only the rest; a direct file resumes at its last byte through a
    /// `Range` request.
    pub(crate) async fn fetch_to_path(&self, value: &BlobRefBytes, dest: &Path) -> Result<(), Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        if matches!(blob.body, Body::Inline { .. }) {
            let b = teisync_blobs::open_inline(&blob).map_err(invalid)?;
            return tokio::fs::write(dest, b).await.map_err(invalid);
        }
        // Never from a copy whose retention ended.
        self.drop_expired();
        let part = part_path(dest, &blob);
        match self.download_to(&blob, &part).await {
            Ok(()) => tokio::fs::rename(&part, dest).await.map_err(invalid),
            Err((e, keep)) => {
                if !keep {
                    let _ = tokio::fs::remove_file(&part).await;
                }
                Err(e)
            }
        }
    }

    /// Downloads (or resumes) `blob` into `part`, checked. On failure, whether `part` holds good bytes to resume
    /// from (a network failure) or must go (bad bytes).
    async fn download_to(&self, blob: &BlobRef, part: &Path) -> Result<(), (Error, bool)> {
        use sha2::Digest;
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(part)
            .await
            .map_err(|e| bad(invalid(e)))?;
        let have = file.metadata().await.map_err(|e| bad(invalid(e)))?.len();
        let mut hash = sha2::Sha256::new();
        match &blob.body {
            Body::Direct { .. } => self.resume_direct(blob, &mut file, have, &mut hash).await?,
            Body::Sealed(s) | Body::SealedCdc(s) => {
                self.resume_sealed(blob, s.manifest_addr, &mut file, have, &mut hash).await?;
            }
            _ => return Err(bad(invalid("this file is stored outside teisync"))),
        }
        file.sync_all().await.map_err(kept)?;
        let size = file.metadata().await.map_err(kept)?.len();
        if size != blob.size || <[u8; 32]>::from(hash.finalize()) != blob.plain_hash {
            return Err(bad(invalid("the downloaded file doesn't match its hash")));
        }
        Ok(())
    }

    /// A direct file: copied from this device when staged or cached, else the bytes `file` lacks (`Range` from
    /// its length), hashing everything.
    async fn resume_direct(
        &self,
        blob: &BlobRef,
        file: &mut tokio::fs::File,
        have: u64,
        hash: &mut sha2::Sha256,
    ) -> Result<(), (Error, bool)> {
        use sha2::Digest;
        use tokio::io::{AsyncSeekExt, AsyncWriteExt};
        let id = *blob.blob_id.as_bytes();
        let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
        let local = [self.cached(&id), self.staging(&id).join(staged_name(&o))];
        if let Some(p) = local.iter().find(|p| p.exists()) {
            file.set_len(0).await.map_err(|e| bad(invalid(e)))?;
            let mut src = tokio::fs::File::open(p).await.map_err(|e| bad(invalid(e)))?;
            copy_hashing(&mut src, file, hash, u64::MAX).await.map_err(bad)?;
            return Ok(());
        }
        // Keep what is already here, if it fits the file, and ask for the rest.
        let from = if have <= blob.size { have } else { 0 };
        file.set_len(from).await.map_err(|e| bad(invalid(e)))?;
        hash_prefix(file, from, hash).await.map_err(bad)?;
        if from == blob.size && from > 0 {
            return Ok(());
        }
        let a = self.download_urls(blob, &[o]).await.map_err(retry)?;
        let a = a.first().ok_or_else(|| bad(invalid("no download")))?;
        let mut r = self.get_from(a, from).await.map_err(retry)?;
        let mut size = from;
        if from > 0 && r.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            // The store sent the whole object: start again.
            size = 0;
            *hash = sha2::Sha256::new();
            file.set_len(0).await.map_err(|e| bad(invalid(e)))?;
            file.seek(std::io::SeekFrom::Start(0)).await.map_err(|e| bad(invalid(e)))?;
        }
        let mut out = tokio::io::BufWriter::new(file);
        while let Some(piece) = r.chunk().await.map_err(kept)? {
            size += piece.len() as u64;
            if size > blob.size {
                return Err(bad(invalid("the download is larger than the file")));
            }
            hash.update(&piece);
            out.write_all(&piece).await.map_err(kept)?;
        }
        out.flush().await.map_err(kept)
    }

    /// A sealed file: whole chunks already in `file` are kept (a torn last one is cut off) and re-hashed from disk;
    /// the rest come from staging or the network, each opened and checked before it is written.
    async fn resume_sealed(
        &self,
        blob: &BlobRef,
        manifest_addr: Addr,
        file: &mut tokio::fs::File,
        have: u64,
        hash: &mut sha2::Sha256,
    ) -> Result<(), (Error, bool)> {
        use sha2::Digest;
        use tokio::io::AsyncWriteExt;
        let id = *blob.blob_id.as_bytes();
        let m = FileObject { kind: "m".into(), name: manifest_addr.to_hex(), size: 0 };
        let manifest = match self.local_object(&id, &m).await {
            Some(b) => b,
            None => self.download(blob, &[m]).await.map_err(retry)?.pop().unwrap_or_default(),
        };
        let opened = teisync_blobs::open_manifest(blob, &manifest).map_err(|e| bad(invalid(e)))?;
        let (mut done, mut keep) = (0usize, 0u64);
        for c in opened.chunks() {
            let end = keep + u64::from(c.plain_len);
            if end > have {
                break;
            }
            (done, keep) = (done + 1, end);
        }
        file.set_len(keep).await.map_err(|e| bad(invalid(e)))?;
        hash_prefix(file, keep, hash).await.map_err(bad)?;
        let wanted: Vec<FileObject> = opened.chunks()[done..]
            .iter()
            .map(|c| FileObject { kind: "c".into(), name: c.addr.to_hex(), size: 0 })
            .collect();
        let mut out = tokio::io::BufWriter::new(file);
        for (b, group) in wanted.chunks(TRANSFER_BATCH).enumerate() {
            let mut urls: Option<Vec<Presigned>> = None;
            for (j, o) in group.iter().enumerate() {
                let i = done + b * TRANSFER_BATCH + j;
                let bytes = if let Some(local) = self.local_object(&id, o).await {
                    local
                } else {
                    if urls.is_none() {
                        urls = Some(self.download_urls(blob, group).await.map_err(retry)?);
                    }
                    let a = urls.as_ref().and_then(|u| u.get(j)).ok_or_else(|| bad(invalid("no download")))?;
                    capped(self.get(a).await.map_err(retry)?, MAX_OBJECT_BYTES).await.map_err(retry)?
                };
                // A chunk that fails its check is never written, so the partial file stays good.
                let plain = teisync_blobs::open_chunk(blob, &opened, i as u64, &bytes).map_err(|e| bad(invalid(e)))?;
                hash.update(&plain);
                out.write_all(&plain).await.map_err(kept)?;
            }
            // Each group reaches the disk, so a stop loses at most one group.
            out.flush().await.map_err(kept)?;
        }
        Ok(())
    }

    /// One presigned GET from byte `from` on (`Range`, when not 0), its response checked.
    async fn get_from(&self, a: &Presigned, from: u64) -> Result<reqwest::Response, Fail> {
        let mut req = self.http.get(&a.url);
        for (k, v) in &a.headers {
            req = req.header(k, v);
        }
        if from > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={from}-"));
        }
        check(req.send().await.map_err(|e| Fail::Retry(e.to_string()))?).await
    }

    /// A file's bytes.
    pub(crate) async fn fetch(&self, value: &BlobRefBytes) -> Result<Vec<u8>, Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let id = *blob.blob_id.as_bytes();
        if matches!(blob.body, Body::Inline { .. }) {
            return Ok(teisync_blobs::open_inline(&blob).map_err(invalid)?.to_vec());
        }
        // A copy whose retention ended goes first (the worker may not have woken yet).
        self.drop_expired();
        if let Ok(b) = tokio::fs::read(self.cached(&id)).await {
            return Ok(b);
        }
        let net = download_error;
        let staged = self.staging(&id);
        let plain = match &blob.body {
            Body::Direct { .. } => {
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                let b = match tokio::fs::read(staged.join(staged_name(&o))).await {
                    Ok(b) => b,
                    Err(_) => self.download(&blob, &[o]).await.map_err(net)?.pop().unwrap_or_default(),
                };
                teisync_blobs::verify_plain(&blob, &b[..]).map_err(invalid)?;
                b
            }
            Body::Sealed(s) | Body::SealedCdc(s) => {
                let m = FileObject { kind: "m".into(), name: s.manifest_addr.to_hex(), size: 0 };
                let manifest = match tokio::fs::read(staged.join(staged_name(&m))).await {
                    Ok(b) => b,
                    Err(_) => self.download(&blob, &[m]).await.map_err(net)?.pop().unwrap_or_default(),
                };
                let opened = teisync_blobs::open_manifest(&blob, &manifest).map_err(invalid)?;
                let wanted: Vec<FileObject> = opened
                    .chunks()
                    .iter()
                    .map(|c| FileObject { kind: "c".into(), name: c.addr.to_hex(), size: 0 })
                    .collect();
                let mut chunks = Vec::with_capacity(wanted.len());
                let mut missing = Vec::new();
                for (i, o) in wanted.iter().enumerate() {
                    if let Ok(b) = tokio::fs::read(staged.join(staged_name(o))).await {
                        chunks.push(b);
                    } else {
                        chunks.push(Vec::new());
                        missing.push(i);
                    }
                }
                if !missing.is_empty() {
                    let fetch: Vec<FileObject> = missing.iter().map(|i| wanted[*i].clone()).collect();
                    for (i, b) in missing.into_iter().zip(self.download(&blob, &fetch).await.map_err(net)?) {
                        if Addr::of(&b).to_hex() != wanted[i].name {
                            return Err(invalid("a downloaded chunk doesn't match its address"));
                        }
                        chunks[i] = b;
                    }
                }
                teisync_blobs::open_file(&blob, &manifest, &chunks).map_err(invalid)?
            }
            _ => return Err(invalid("this file is stored outside teisync")),
        };
        let _ = tokio::fs::write(self.cached(&id), &plain).await;
        Ok(plain)
    }
}

/// An upload or commit request with the field and media type the server checks its upload policy against.
fn with_policy(u: &Upload, mut v: serde_json::Value) -> serde_json::Value {
    if let Some(f) = &u.new.field {
        v["field"] = f.as_str().into();
    }
    if let Some(t) = &u.new.media_type {
        v["media_type"] = t.as_str().into();
    }
    v
}

/// The partial file a download to `dest` grows in, beside it.
fn part_path(dest: &Path, blob: &BlobRef) -> PathBuf {
    dest.with_file_name(format!(
        ".{}.teisync-{}.part",
        dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        blob.blob_id.to_hex()
    ))
}

/// The ids of the files that the records, kv entries and append chunks of `space` hold on this device.
pub(crate) fn blob_ids(store: &Store, space: SpaceId) -> Result<BTreeSet<[u8; 16]>, StoreError> {
    let mut ids = BTreeSet::new();
    store.file_refs(space, &mut |b| {
        if let Ok(r) = BlobRef::from_bytes(b) {
            let mut all = Vec::new();
            stored_ids(&r, &mut all);
            ids.insert(*r.blob_id.as_bytes());
            ids.extend(all);
        }
    })?;
    Ok(ids)
}

/// The ids of the files teisync stores for the file reference `value` (none when it doesn't decode).
pub(crate) fn stored_ids_of(value: &BlobRefBytes) -> Vec<[u8; 16]> {
    let mut ids = Vec::new();
    if let Ok(r) = BlobRef::from_bytes(value) {
        ids.push(*r.blob_id.as_bytes());
        stored_ids(&r, &mut ids);
    }
    ids
}

/// The ids of the files teisync stores for `blob`: its own (unless inline or external) and its variants', at any
/// depth.
fn stored_ids(blob: &BlobRef, out: &mut Vec<[u8; 16]>) {
    if matches!(blob.body, Body::Direct { .. } | Body::Sealed(_) | Body::SealedCdc(_)) {
        out.push(*blob.blob_id.as_bytes());
    }
    for v in blob.variants.values() {
        stored_ids(v, out);
    }
}

/// The encoded reference of `value`'s variant `name`, when it has one.
fn variant_of(value: &BlobRefBytes, name: &str) -> Result<Option<BlobRefBytes>, Error> {
    let blob = BlobRef::from_bytes(value).map_err(invalid)?;
    blob.variants.get(name).map(|v| v.to_bytes().map_err(invalid)).transpose()
}

/// A response's status as a transfer result: 4xx other than 401, 408 and 429 won't get better by retrying.
async fn check(r: reqwest::Response) -> Result<reqwest::Response, Fail> {
    let s = r.status();
    if s.is_success() {
        return Ok(r);
    }
    let why = format!("{s}: {}", r.text().await.unwrap_or_default());
    if s.is_client_error() && !matches!(s.as_u16(), 401 | 408 | 429) {
        Err(Fail::Never(why))
    } else {
        Err(Fail::Retry(why))
    }
}

/// Objects whose URLs are asked for at once: 256 MiB of sealed chunks, sent well within the URLs' lifetime.
const TRANSFER_BATCH: usize = 64;

/// Why this device's worker stopped an upload: the file was handed to the host, whose reports decide.
const HANDED: &str = "handed to the host";

/// Queued uploads or releases the worker takes from the store at a time.
const WORK_BATCH: usize = 8;

/// The largest chunk or manifest a download reads into memory. The server stores none larger (its
/// `MAX_CHUNK_BYTES`), so a larger answer is wrong and is refused as it arrives rather than buffered.
const MAX_OBJECT_BYTES: usize = 8 << 20;

/// A response body read into memory, refused once it passes `max` bytes.
async fn capped(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, Fail> {
    let too_large = || Fail::Never(format!("the server sent an object over {max} bytes"));
    if r.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_large());
    }
    let mut out = Vec::with_capacity(r.content_length().map_or(0, |n| n as usize));
    while let Some(part) = r.chunk().await.map_err(|e| Fail::Retry(e.to_string()))? {
        if out.len() + part.len() > max {
            return Err(too_large());
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// A failed download as the caller sees it: a file whose retention ended (`410`, or `404` once the server has
/// forgotten it) or that no space of the account holds is gone for good (kind `not_found`); anything else says why.
fn download_failed(why: String) -> Error {
    for status in [410, 404] {
        if why.starts_with(&status.to_string()) {
            return Error::Server { status, message: why, kind: Some(ErrorKind::NotFound), retry_after_ms: None };
        }
    }
    invalid(format!("couldn't download the file: {why}"))
}

/// A failure that leaves the partial file unusable: it goes.
const fn bad(e: Error) -> (Error, bool) {
    (e, false)
}

/// A local write or read that failed on the way: what is on disk so far stays for the next attempt.
fn kept(e: impl std::fmt::Display) -> (Error, bool) {
    (invalid(e), true)
}

/// A network failure: the partial file stays for the next attempt.
fn retry(f: Fail) -> (Error, bool) {
    (download_error(f), true)
}

/// A download that failed, as [`download_failed`] says.
fn download_error(f: Fail) -> Error {
    match f {
        Fail::Retry(why) | Fail::Never(why) => download_failed(why),
    }
}

/// Feeds the first `len` bytes of `file` to `hash` and leaves the file positioned at `len`, 64 KiB at a time.
async fn hash_prefix(file: &mut tokio::fs::File, len: u64, hash: &mut sha2::Sha256) -> Result<(), Error> {
    use tokio::io::AsyncSeekExt;
    file.seek(std::io::SeekFrom::Start(0)).await.map_err(invalid)?;
    let mut sink = tokio::io::sink();
    copy_hashing(&mut tokio::io::AsyncReadExt::take(&mut *file, len), &mut sink, hash, len).await?;
    file.seek(std::io::SeekFrom::Start(len)).await.map_err(invalid)?;
    Ok(())
}

/// Copies up to `max` bytes from `src` to `dst`, 64 KiB at a time, hashing them on the way.
async fn copy_hashing<R, W>(src: &mut R, dst: &mut W, hash: &mut sha2::Sha256, max: u64) -> Result<u64, Error>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use sha2::Digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0u64;
    while n < max {
        let want = usize::try_from(max - n).unwrap_or(buf.len()).min(buf.len());
        let got = src.read(&mut buf[..want]).await.map_err(invalid)?;
        if got == 0 {
            break;
        }
        hash.update(&buf[..got]);
        dst.write_all(&buf[..got]).await.map_err(invalid)?;
        n += got as u64;
    }
    dst.flush().await.map_err(invalid)?;
    Ok(n)
}

/// A reader that copies what it reads into `out`.
struct Tee<R, W> {
    reader: R,
    out: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(buf)?;
        if n == 0 {
            self.out.flush()?;
        } else {
            self.out.write_all(&buf[..n])?;
        }
        Ok(n)
    }
}

/// The upload policy a staged file is checked against, and the field its upload names.
#[derive(Debug, Default)]
pub(crate) struct Policy {
    /// What the file may be.
    pub(crate) policy: FilePolicy,
    /// `collection.field`, named to the server only when the field has a policy of its own: a field without one
    /// gets nothing more by name than the loosest policy, and the name stays off the server.
    pub(crate) field: Option<String>,
}

impl Policy {
    fn for_upload(field: Option<(&str, &str)>, policy: &FilePolicy) -> Self {
        let field = field.filter(|_| !policy.is_open()).map(|(c, f)| format!("{c}.{f}"));
        Self { policy: policy.clone(), field }
    }
}

/// A `multipart/form-data` body for an S3 POST policy upload: the policy's fields in order, then the file as the
/// part named `file`, streamed with a length known up front (stores refuse chunked uploads).
struct Form {
    boundary: String,
    head: Vec<u8>,
    tail: Vec<u8>,
    size: u64,
}

impl Form {
    fn new(fields: &[(String, String)], size: u64) -> Self {
        // Random enough never to occur in the fields; the file's bytes are delimited by length for the store, but
        // the boundary must not appear in them either, which 32 random hex digits make vanishingly unlikely.
        let boundary = format!("teisync-{}", hex(&rand_id()));
        let mut head = Vec::new();
        for (k, v) in fields {
            head.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
            );
        }
        head.extend_from_slice(
            // No type of its own: the object's is the policy's `Content-Type` field.
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\n\r\n")
                .as_bytes(),
        );
        let tail = format!("\r\n--{boundary}--\r\n").into_bytes();
        Self { boundary, head, tail, size }
    }

    fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    /// The body's length.
    fn len(&self) -> u64 {
        self.head.len() as u64 + self.size + self.tail.len() as u64
    }

    /// The body: the fields, the file's bytes as `bytes` yields them, and the closing boundary.
    fn body<S>(self, bytes: S) -> impl futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static
    where
        S: futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static,
    {
        use futures_util::StreamExt;
        let head = futures_util::stream::once(std::future::ready(Ok(bytes::Bytes::from(self.head))));
        let tail = futures_util::stream::once(std::future::ready(Ok(bytes::Bytes::from(self.tail))));
        head.chain(bytes).chain(tail)
    }
}

/// A name no other attach in this process uses at the same time, for a temporary staging directory.
fn rand_id() -> [u8; 16] {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let mut out = [0; 16];
    out[..8].copy_from_slice(&t.to_le_bytes());
    out[8..].copy_from_slice(&(n ^ u64::from(std::process::id()) << 40).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_post_form_carries_the_fields_then_the_file_with_its_length() {
        use futures_util::StreamExt;
        let fields = vec![("key".to_owned(), "t/b/1/d".to_owned()), ("policy".to_owned(), "eyJ9".to_owned())];
        let form = Form::new(&fields, 5);
        let ct = form.content_type();
        let boundary = ct.strip_prefix("multipart/form-data; boundary=").unwrap().to_owned();
        let len = form.len();
        let file =
            futures_util::stream::iter([Ok(bytes::Bytes::from_static(b"hel")), Ok(bytes::Bytes::from_static(b"lo"))]);
        let body: Vec<u8> = form.body(file).map(|b| b.unwrap().to_vec()).concat().await;
        assert_eq!(body.len() as u64, len, "the length is known before the bytes");
        let text = String::from_utf8(body).unwrap();
        let expect = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nt/b/1/d\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"policy\"\r\n\r\neyJ9\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\n\r\n\
             hello\r\n--{boundary}--\r\n"
        );
        assert_eq!(text, expect);
    }
}
