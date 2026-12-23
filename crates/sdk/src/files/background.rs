//! Transfers the host runs (design §9, background transfers): an iOS background `URLSession` or Android
//! WorkManager moves the bytes while the app is suspended or killed; the engine stays the source of truth.
//!
//! [`Files::plan_uploads`] takes the uploads that are due, asks for their URLs (valid for a day, as the server
//! allows) and hands them to the host as one task per object still missing on the server: the request to make and
//! the staged file to send. The files leave this device's own worker for [`BACKGROUND_LEASE_MS`]. The host reports
//! each task ([`Files::report`]); after the last one the engine commits as its own worker does, and a failure puts
//! the file back in the queue with the usual backoff. [`Files::plan_download`] does the same for a download to a
//! path: the host writes each object to the path a task names, and after the last one the engine checks the file
//! and puts it in place as [`Files::fetch_to_path`] does.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use teisync_blobs::{BlobRef, Body};
use teisync_foundation::BlobRefBytes;
use teisync_store::{FileObject, Upload, staged_name};

#[cfg(doc)]
use teisync_store::BACKGROUND_LEASE_MS;

use super::{Fail, Files, Form, TRANSFER_BATCH, TransferPolicy, download_failed, invalid, part_path};
use crate::Error;

/// How long the upload URLs handed to the host should work (the server caps it at its upload expiry).
const BACKGROUND_URL_TTL_SECS: u64 = 24 * 60 * 60;

/// One request of a transfer the host runs: send the file at `path` as the body (an upload), or write the response
/// body to `path` (a download); then report it with its `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferTask {
    /// The task, for [`Client::report_transfer`](crate::Client::report_transfer).
    pub id: u64,
    /// An upload (send `path`); else a download (write `path`, replacing what is there).
    pub upload: bool,
    /// The HTTP method.
    pub method: String,
    /// The presigned URL.
    pub url: String,
    /// Headers to send.
    pub headers: Vec<(String, String)>,
    /// The file to send, or to write.
    pub path: PathBuf,
    /// The bytes to send (uploads); for a download, the file's size when the task is the whole file, else 0.
    pub size: u64,
}

/// Transfers for the host to run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferPlan {
    /// The requests; empty when nothing needs the network (a download already on this device is in place).
    pub tasks: Vec<TransferTask>,
    /// The app's transfer policy, for the host to apply to the requests (iOS `allowsExpensiveNetworkAccess`,
    /// Android's network and battery constraints).
    pub policy: TransferPolicy,
    /// When the next upload is due (Unix ms): a retry, or the end of a lease. Plan again then; `None` when no
    /// upload waits.
    pub next_at_ms: Option<u64>,
}

/// What a reported task meant for its file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferReport {
    /// Other tasks of the file are still running.
    Pending,
    /// The file is done: an upload committed, a download checked and at its path.
    Done,
    /// The upload is back in the queue, due again at `at_ms`: plan again then.
    Retry {
        /// When (Unix ms).
        at_ms: u64,
    },
    /// The upload was refused for good, or the download failed (plan it again to retry).
    Failed(String),
    /// Not a task waiting for a report (reported before, or its file finished, was planned again or released):
    /// nothing to do.
    Unknown,
}

impl Files {
    /// Hands up to `max_files` due uploads to the host. A file whose objects the server already holds is committed
    /// here and then; one whose URLs can't be had goes back to the queue with backoff.
    pub(crate) async fn plan_uploads(&self, max_files: usize) -> Result<TransferPlan, Error> {
        let policy = self.conditions.lock().unwrap_or_else(PoisonError::into_inner).1;
        let due = self.lock().due_uploads(max_files.clamp(1, TRANSFER_BATCH))?;
        let mut tasks = Vec::new();
        for u in due {
            // From here on nothing fails the plan: a file leased to the host must reach it.
            let planned = match self.plan_upload(&u).await {
                Ok(planned) if planned.is_empty() => self.commit(&u).await.map(|()| planned),
                r => r,
            };
            let paths: Vec<String> = match &planned {
                Ok(p) if !p.is_empty() => p.iter().map(|t| t.path.to_string_lossy().into_owned()).collect(),
                _ => Vec::new(),
            };
            match planned {
                Ok(planned) if !planned.is_empty() => match self.lock().lease_upload(u.new.blob, &paths) {
                    Ok(ids) => tasks.extend(planned.into_iter().zip(ids).map(|(t, id)| TransferTask { id, ..t })),
                    Err(e) => {
                        self.finish_upload(&u, Err(Fail::Retry(e.to_string())));
                    }
                },
                r => {
                    self.finish_upload(&u, r.map(|_| ()));
                }
            }
        }
        // Files that went back to the queue may be due before the worker's next wake-up.
        self.wake.notify_one();
        let next_at_ms = self.lock().next_upload_at().ok().flatten();
        Ok(TransferPlan { tasks, policy, next_at_ms })
    }

    /// The requests that send an upload's objects the server doesn't hold yet: plain `PUT`s of the staged files.
    async fn plan_upload(&self, u: &Upload) -> Result<Vec<TransferTask>, Fail> {
        let mut tasks = Vec::new();
        for group in u.new.objects.chunks(TRANSFER_BATCH) {
            // `PUT` URLs, so the host sends each staged file as it is; the commit checks the stored bytes.
            let out = self.upload_urls(u, group, false, Some(BACKGROUND_URL_TTL_SECS)).await?;
            for (o, out) in group.iter().zip(out.objects) {
                let Some(a) = out.action else { continue };
                let staged = Path::new(&u.new.staged).join(staged_name(o));
                let mut task = TransferTask {
                    id: 0,
                    upload: true,
                    method: a.method,
                    url: a.url,
                    headers: a.headers,
                    path: staged,
                    size: o.size,
                };
                if task.method.eq_ignore_ascii_case("POST") {
                    // A store that takes only forms: the whole body as one file beside the object.
                    let form = Form::new(&a.fields, o.size);
                    let path = Path::new(&u.new.staged).join(format!("form-{}", staged_name(o)));
                    write_form(&form, &task.path, &path).map_err(|e| Fail::Never(format!("staged file: {e}")))?;
                    task.headers.push(("Content-Type".into(), form.content_type()));
                    (task.path, task.size) = (path, form.len());
                }
                tasks.push(task);
            }
        }
        Ok(tasks)
    }

    /// Plans a download of `value` to `dest` for the host to run. A file this device holds (inline, staged,
    /// cached, or already downloaded) is written to `dest` now, and the plan is empty.
    pub(crate) async fn plan_download(&self, value: &BlobRefBytes, dest: &Path) -> Result<TransferPlan, Error> {
        let blob = BlobRef::from_bytes(value).map_err(invalid)?;
        let id = *blob.blob_id.as_bytes();
        let policy = self.conditions.lock().unwrap_or_else(PoisonError::into_inner).1;
        let done = TransferPlan { tasks: Vec::new(), policy, next_at_ms: None };
        self.drop_expired();
        if self.cached(&id).exists() {
            // Checked when it was cached.
            let part = part_path(dest, &blob);
            tokio::fs::copy(self.cached(&id), &part).await.map_err(invalid)?;
            tokio::fs::rename(&part, dest).await.map_err(invalid)?;
            return Ok(done);
        }
        let net = |f: Fail| match f {
            Fail::Retry(why) | Fail::Never(why) => download_failed(why),
        };
        let (objects, paths): (Vec<FileObject>, Vec<PathBuf>) = match &blob.body {
            Body::Inline { .. } => (Vec::new(), Vec::new()),
            Body::Direct { .. } => {
                let o = FileObject { kind: "d".into(), name: String::new(), size: blob.size };
                if self.local_object(&id, &o).await.is_some() {
                    (Vec::new(), Vec::new())
                } else {
                    (vec![o], vec![part_path(dest, &blob)])
                }
            }
            Body::Sealed(s) | Body::SealedCdc(s) => {
                let dir = self.download_dir(&id);
                tokio::fs::create_dir_all(&dir).await.map_err(invalid)?;
                let m = FileObject { kind: "m".into(), name: s.manifest_addr.to_hex(), size: 0 };
                let (manifest, fetched) = if let Some(b) = self.local_object(&id, &m).await {
                    (b, false)
                } else {
                    let b = self.download(&blob, std::slice::from_ref(&m)).await.map_err(net)?.pop();
                    (b.unwrap_or_default(), true)
                };
                let opened = teisync_blobs::open_manifest(&blob, &manifest).map_err(invalid)?;
                if fetched {
                    // Kept only once it opened: a bad one is never read again.
                    tokio::fs::write(dir.join(staged_name(&m)), &manifest).await.map_err(invalid)?;
                }
                let mut wanted = Vec::new();
                for c in opened.chunks() {
                    let o = FileObject { kind: "c".into(), name: c.addr.to_hex(), size: 0 };
                    if !self.staging(&id).join(staged_name(&o)).exists() && !dir.join(staged_name(&o)).exists() {
                        wanted.push(o);
                    }
                }
                let paths = wanted.iter().map(|o| dir.join(staged_name(o))).collect();
                (wanted, paths)
            }
            _ => return Err(invalid("this file is stored outside teisync")),
        };
        if objects.is_empty() {
            self.fetch_to_path(value, dest).await?;
            let _ = tokio::fs::remove_dir_all(self.download_dir(&id)).await;
            return Ok(done);
        }
        let mut urls = Vec::with_capacity(objects.len());
        for group in objects.chunks(TRANSFER_BATCH) {
            urls.extend(self.download_urls(&blob, group).await.map_err(net)?);
        }
        let names: Vec<String> = paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let ids = self.lock().plan_download(id, &value.0, &dest.to_string_lossy(), &names)?;
        let tasks = urls
            .into_iter()
            .zip(paths)
            .zip(objects.iter().zip(ids))
            .map(|((a, path), (o, id))| TransferTask {
                id,
                upload: false,
                method: "GET".into(),
                url: a.url,
                headers: a.headers,
                path,
                size: o.size,
            })
            .collect();
        Ok(TransferPlan { tasks, ..done })
    }

    /// The host finished task `id`: `error` is `None` when it succeeded (a 2xx answer), else what went wrong.
    pub(crate) async fn report(&self, id: u64, error: Option<&str>) -> Result<TransferReport, Error> {
        let Some(task) = self.lock().finish_task(id, error.is_none())? else { return Ok(TransferReport::Unknown) };
        if let Some((value, dest)) = task.download {
            if let Some(why) = error {
                return Ok(TransferReport::Failed(why.to_owned()));
            }
            if task.remaining > 0 {
                return Ok(TransferReport::Pending);
            }
            let r = self.assemble(&value, Path::new(&dest)).await;
            let _ = self.lock().drop_download_tasks(task.blob, &dest);
            // The downloaded objects go once the file is in place, or when one was bad; a failure on the way (the
            // network, for a chunk the host didn't bring) keeps them for the next plan.
            let other = self.lock().downloading(task.blob).unwrap_or(true);
            if matches!(r, Err((_, false))) || (r.is_ok() && !other) {
                let _ = tokio::fs::remove_dir_all(self.download_dir(&task.blob)).await;
            }
            return Ok(r.map_or_else(|(e, _)| TransferReport::Failed(e.to_string()), |()| TransferReport::Done));
        }
        let Some(u) = self.lock().upload(task.blob)? else { return Ok(TransferReport::Unknown) };
        if let Some(why) = error {
            // Any failure is worth another try (an expired URL is a 403): the commit decides what is refused. The
            // worker may take it before the host plans again.
            let r = self.finish_upload(&u, Err(Fail::Retry(why.to_owned())));
            self.wake.notify_one();
            return Ok(r);
        }
        if task.remaining > 0 {
            return Ok(TransferReport::Pending);
        }
        let r = self.commit(&u).await;
        let r = self.finish_upload(&u, r);
        self.wake.notify_one();
        Ok(r)
    }

    /// Puts a download the host ran at `dest`, as `fetch_to_path` does: every chunk and the whole file checked. The
    /// flag on an error says whether what is on disk is worth keeping.
    async fn assemble(&self, value: &[u8], dest: &Path) -> Result<(), (Error, bool)> {
        let blob = BlobRef::from_bytes(&BlobRefBytes(value.to_vec())).map_err(|e| (invalid(e), false))?;
        let part = part_path(dest, &blob);
        match self.download_to(&blob, &part).await {
            Ok(()) => tokio::fs::rename(&part, dest).await.map_err(|e| (invalid(e), true)),
            Err((e, keep)) => {
                if !keep {
                    let _ = tokio::fs::remove_file(&part).await;
                }
                Err((e, keep))
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, teisync_store::Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Writes an S3 POST policy form with the file at `src` as its last part to `dest`.
fn write_form(form: &Form, src: &Path, dest: &Path) -> std::io::Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create(dest)?);
    out.write_all(&form.head)?;
    std::io::copy(&mut std::fs::File::open(src)?, &mut out)?;
    out.write_all(&form.tail)?;
    out.into_inner().map_err(std::io::IntoInnerError::into_error)?.sync_all()
}
