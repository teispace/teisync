//! Files in a share link (#173): copies the device seals for the link, which a browser opens with WebCrypto alone.
//!
//! A file's own key never leaves the device: the copy is sealed under the link's file key (derived from the
//! secret in the link's fragment, [`teisync_crypto::share::FileKey`]) in 64 KiB chunks, AES-256-GCM, each bound to
//! the link, the copy and its place. The device makes every copy first, seals the list of them into the link's body
//! (`files`: `[{"blob", "type", "name", "size", "variants": {name: {"blob", "type", "size"}}}]`, where `size` is the
//! plaintext's), makes the link, then uploads each copy and commits it for the link (`POST /v1/files/commit` with
//! `share`). If an upload fails, the link is revoked. The server holds each copy for the link alone and serves it
//! only to someone who opened the link ([`read_share_files`] does as the browser reader does).

use std::collections::BTreeMap;

use serde_json::json;
#[cfg(feature = "files")]
use teisync_crypto::share::{FILE_CHUNK, FileKey, ShareSecret};

use crate::Error;
use crate::http::{hex, unhex};
use crate::share::ShareContent;
#[cfg(feature = "files")]
use crate::share::ShareFile;

fn malformed(what: &'static str) -> Error {
    Error::Keys(teisync_client::KeysError::Crypto(teisync_crypto::CryptoError::Malformed(what)))
}

/// One copy made for a link, sealed on disk, to upload once the link exists.
#[cfg(feature = "files")]
struct Copy {
    blob: [u8; 16],
    path: std::path::PathBuf,
    sealed: u64,
    media_type: String,
    field: Option<String>,
}

/// The copies made for a link and the list the link's body names them in. Their directory goes when this drops.
#[cfg(feature = "files")]
pub(crate) struct Prepared {
    dir: std::path::PathBuf,
    copies: Vec<Copy>,
    /// The list for the link's sealed payload.
    pub(crate) list: Vec<serde_json::Value>,
}

#[cfg(feature = "files")]
impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Makes the copies of `files` (and the variants they name) for the link `secret` opens: each file is written out
/// whole on this device (fetched first if only the server has it), sealed chunk by chunk into a copy, and the
/// plaintext removed.
#[cfg(feature = "files")]
pub(crate) async fn prepare(
    store: &crate::files::Files,
    secret: &ShareSecret,
    files: &[ShareFile],
) -> Result<Prepared, Error> {
    let key = secret.file_key().map_err(|e| Error::Keys(e.into()))?;
    let mut p = Prepared { dir: store.link_dir()?, copies: Vec::new(), list: Vec::new() };
    for f in files {
        let blob = teisync_blobs::BlobRef::from_bytes(&f.file).map_err(|e| Error::NotConfigured(not_a_ref(e)))?;
        let mut entry = copy(store, &key, &mut p, &f.file, &blob, f.field.as_deref()).await?;
        entry["name"] = f.name.clone().or_else(|| blob.name.clone()).into();
        let mut variants = serde_json::Map::new();
        for name in &f.variants {
            let Some(v) = blob.variants.get(name) else { continue };
            let bytes = v.to_bytes().map_err(|e| Error::NotConfigured(not_a_ref(e)))?;
            // A variant's type is often not one the field takes (a PDF's thumbnail): it goes under no field.
            variants.insert(name.clone(), copy(store, &key, &mut p, &bytes, v, None).await?);
        }
        if !variants.is_empty() {
            entry["variants"] = variants.into();
        }
        p.list.push(entry);
    }
    Ok(p)
}

/// The SDK's errors carry static text; a file reference that doesn't decode is the app's mistake.
#[cfg(feature = "files")]
fn not_a_ref(_: teisync_blobs::BlobError) -> &'static str {
    "a share link's file isn't a file reference"
}

/// Seals one file into a copy under `key`; its entry in the list.
#[cfg(feature = "files")]
async fn copy(
    store: &crate::files::Files,
    key: &FileKey,
    p: &mut Prepared,
    value: &teisync_foundation::BlobRefBytes,
    blob: &teisync_blobs::BlobRef,
    field: Option<&str>,
) -> Result<serde_json::Value, Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = |e: std::io::Error| Error::Network(format!("couldn't copy a file for a share link: {e}"));
    let id = *teisync_blobs::BlobId::random().map_err(|e| Error::NotConfigured(not_a_ref(e)))?.as_bytes();
    let plain = p.dir.join(format!("{}.plain", hex(&id)));
    let path = p.dir.join(hex(&id));
    store.fetch_to_path(value, &plain).await?;
    let size = blob.size;
    {
        let mut r = tokio::fs::File::open(&plain).await.map_err(io)?;
        let mut w = tokio::io::BufWriter::new(tokio::fs::File::create(&path).await.map_err(io)?);
        w.write_all(&[FileKey::VERSION]).await.map_err(io)?;
        let n = FileKey::chunks(size);
        let mut buf = vec![0u8; FILE_CHUNK];
        for i in 0..n {
            let len = usize::try_from(size - i * FILE_CHUNK as u64).map_or(FILE_CHUNK, |left| left.min(FILE_CHUNK));
            r.read_exact(&mut buf[..len]).await.map_err(io)?;
            let index = u32::try_from(i).map_err(|_| malformed("file size"))?;
            let sealed = key.seal_chunk(&id, index, i + 1 == n, &buf[..len]).map_err(|e| Error::Keys(e.into()))?;
            w.write_all(&sealed).await.map_err(io)?;
        }
        w.flush().await.map_err(io)?;
    }
    let _ = tokio::fs::remove_file(&plain).await;
    p.copies.push(Copy {
        blob: id,
        path,
        sealed: FileKey::sealed_len(size),
        media_type: blob.media_type.clone(),
        field: field.map(str::to_owned),
    });
    Ok(json!({ "blob": hex(&id), "type": blob.media_type, "size": size }))
}

/// Uploads the copies and commits each for link `link` of `space`.
#[cfg(feature = "files")]
pub(crate) async fn upload(
    store: &crate::files::Files,
    space: teisync_foundation::SpaceId,
    link: [u8; 16],
    p: &Prepared,
) -> Result<(), Error> {
    for c in &p.copies {
        store.upload_link_copy(space, link, c.blob, &c.path, c.sealed, c.field.as_deref(), &c.media_type).await?;
    }
    Ok(())
}

/// A file a link shows, opened ([`read_share_files`]). Printed without its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SharedFile {
    /// The name the link offers it under, if any.
    pub name: Option<String>,
    /// Its media type.
    pub media_type: String,
    /// The bytes.
    pub body: Vec<u8>,
    /// The variants copied with it (`thumb`), by name.
    pub variants: BTreeMap<String, SharedFile>,
}

impl std::fmt::Debug for SharedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFile")
            .field("media_type", &self.media_type)
            .field("bytes", &self.body.len())
            .field("variants", &self.variants)
            .finish_non_exhaustive()
    }
}

/// Opens a share link from its URL, with its PIN when it has one, counts one open, and downloads and opens every
/// file it shows, as the browser reader does. Needs no account. Errors as [`crate::read_share`]; a file the server
/// no longer serves (the link was revoked meanwhile) fails it with `NotFound`.
pub async fn read_share_files(link: &str, pin: Option<&str>) -> Result<(ShareContent, Vec<SharedFile>), Error> {
    let p = crate::share_live::parse(link)?;
    let sealed = crate::share::open_sealed(&p, pin).await?;
    let plain = p.secret.open(&sealed).map_err(|e| Error::Keys(e.into()))?;
    let (content, _) = crate::share::content(&plain)?;
    let v: serde_json::Value = serde_json::from_slice(&plain).map_err(|_| malformed("share payload"))?;
    let proof = hex(&teisync_crypto::share_proof::live_proof(&p.id, &sealed));
    let key = p.secret.file_key().map_err(|e| Error::Keys(e.into()))?;
    let http = crate::http::client()?;
    let fetch = |entry: serde_json::Value| {
        let (http, key, proof, p) = (&http, &key, &proof, &p);
        async move {
            let blob: [u8; 16] = entry
                .get("blob")
                .and_then(|b| unhex(b.as_str()?))
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| malformed("share file"))?;
            let size = entry.get("size").and_then(serde_json::Value::as_u64).ok_or_else(|| malformed("share file"))?;
            let url = format!("{}/v1/shares/{}/{}/files/{}", p.server, p.tenant, hex(&p.id), hex(&blob));
            let mut tries = 0;
            let r = loop {
                let r = http.post(&url).body(json!({ "proof": proof }).to_string()).send().await;
                let r = r.map_err(|e| Error::Network(e.to_string()))?;
                // The link's rate: wait as told (a second at least, ten at most) and try again, a few times.
                if r.status() != reqwest::StatusCode::TOO_MANY_REQUESTS || tries >= 5 {
                    break r;
                }
                tries += 1;
                let wait = r.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()?.parse().ok());
                tokio::time::sleep(std::time::Duration::from_secs(wait.unwrap_or(1u64).clamp(1, 10))).await;
            };
            if !r.status().is_success() {
                return Err(crate::http::json(Ok(r)).await.err().unwrap_or(Error::Network("unexpected answer".into())));
            }
            let copy = r.bytes().await.map_err(|e| Error::Network(e.to_string()))?;
            let body = key.open(&blob, size, &copy).map_err(|e| Error::Keys(e.into()))?;
            let media_type = entry.get("type").and_then(|t| t.as_str()).unwrap_or("application/octet-stream");
            let name = entry.get("name").and_then(|n| n.as_str()).map(str::to_owned);
            Ok::<_, Error>(SharedFile { name, media_type: media_type.to_owned(), body, variants: BTreeMap::new() })
        }
    };
    let mut out = Vec::new();
    for entry in v.get("files").and_then(|f| f.as_array()).cloned().unwrap_or_default() {
        let mut file = fetch(entry.clone()).await?;
        for (name, variant) in entry.get("variants").and_then(|v| v.as_object()).cloned().unwrap_or_default() {
            file.variants.insert(name, fetch(variant).await?);
        }
        out.push(file);
    }
    Ok((content, out))
}
