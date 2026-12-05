//! `sealed` and `sealed_cdc`: chunk and manifest objects, the streaming [`Sealer`], and opening (design §9).
//!
//! **Chunk object** (stored at `SHA-256(object)`):
//! `"TSC1" ‖ suite u16 BE (1) ‖ STREAM ciphertext`. The plaintext is split into 64 KiB segments, each sealed with
//! XChaCha20-Poly1305 in the STREAM construction (`aead_stream::EncryptorBE32`: 19-byte nonce prefix, 32-bit
//! big-endian counter, last-segment flag), so truncation and reordering inside a chunk fail. The nonce prefix is
//! zero because every chunk key is used for one chunk only: `sealed` derives it from the random file key and the
//! chunk index, `sealed_cdc` from the space chunk secret and the chunk's plaintext hash (identical chunks in one
//! space encrypt identically, which is what dedupes them). Associated data: `"teisync/v1/chunk" ‖ header`.
//!
//! **Manifest object** (stored at `SHA-256(object)`; the reference holds that address):
//! `"TSM1" ‖ nonce 24 B ‖ XChaCha20-Poly1305(HKDF(file key, "teisync/v1/manifest"), postcard(manifest))`,
//! associated data `"teisync/v1/manifest" ‖ "TSM1" ‖ blob_id`. It lists chunk addresses and plaintext sizes in
//! order (and, for `sealed_cdc`, each chunk's content key), the total size and the plaintext SHA-256. The signed
//! change, the manifest, the chunk addresses and the segment tags form one authenticated chain.

use std::fmt;
use std::io::Read;

use aead_stream::{DecryptorBE32, EncryptorBE32, StreamBE32};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::blob_ref::{Addr, BlobId, BlobRef, Body, Chunking, Sealed};
use crate::chunker::{CdcParams, Chunker, DEFAULT_CHUNK_SIZE};
use crate::error::{BlobError, Result};
use crate::keys::{ChunkKey, FileKey, SpaceChunkKey, fill_random};

/// Plaintext bytes per STREAM segment.
pub const SEGMENT_SIZE: usize = 64 * 1024;
/// Poly1305 tag length.
const TAG: usize = 16;
/// Chunk object header: magic and suite 1 (XChaCha20-Poly1305 STREAM-BE32, 64 KiB segments).
const CHUNK_HEADER: [u8; 6] = *b"TSC1\x00\x01";
const CHUNK_AAD_PREFIX: &[u8] = b"teisync/v1/chunk";
const MANIFEST_MAGIC: [u8; 4] = *b"TSM1";
const MANIFEST_AAD_PREFIX: &[u8] = b"teisync/v1/manifest";
const MANIFEST_VERSION: u8 = 1;

type StreamNonce = aead_stream::Nonce<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>;

/// How to chunk a sealed file.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ChunkingChoice {
    /// `sealed`: fixed-size chunks.
    Fixed {
        /// Plaintext bytes per chunk (default 4 MiB; smaller in tests).
        chunk_size: u32,
    },
    /// `sealed_cdc`: content-defined chunks, keyed and deduplicated per space.
    Cdc {
        /// FastCDC bounds.
        params: CdcParams,
        /// The space's chunk secret.
        space_key: SpaceChunkKey,
    },
}

/// What to seal and how.
#[derive(Clone, Debug)]
pub struct SealOptions {
    /// The media type.
    pub media_type: String,
    /// The file's name, if any.
    pub name: Option<String>,
    /// How to chunk.
    pub chunking: ChunkingChoice,
}

impl SealOptions {
    /// `sealed` mode with 4 MiB chunks.
    pub fn new(media_type: impl Into<String>) -> Self {
        Self {
            media_type: media_type.into(),
            name: None,
            chunking: ChunkingChoice::Fixed { chunk_size: DEFAULT_CHUNK_SIZE },
        }
    }

    /// Sets the file name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// `sealed` mode with `chunk_size`-byte chunks.
    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: u32) -> Self {
        self.chunking = ChunkingChoice::Fixed { chunk_size };
        self
    }

    /// `sealed_cdc` mode in the space whose chunk secret is `space_key`, with the default bounds.
    #[must_use]
    pub fn with_cdc(self, space_key: SpaceChunkKey) -> Self {
        self.with_cdc_params(space_key, CdcParams::default())
    }

    /// `sealed_cdc` mode with explicit bounds.
    #[must_use]
    pub fn with_cdc_params(mut self, space_key: SpaceChunkKey, params: CdcParams) -> Self {
        self.chunking = ChunkingChoice::Cdc { params, space_key };
        self
    }
}

/// One encrypted chunk, ready to upload to `{tenant}/b/{blob_id}/c/{addr}`.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedChunk {
    /// Position in the file.
    pub index: u64,
    /// SHA-256 of `bytes`.
    pub addr: Addr,
    /// Plaintext length.
    pub plain_len: u32,
    /// The chunk object.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for SealedChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedChunk")
            .field("index", &self.index)
            .field("addr", &self.addr)
            .field("plain_len", &self.plain_len)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// The encrypted manifest, ready to upload to `{tenant}/b/{blob_id}/m/{addr}`.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedManifest {
    /// SHA-256 of `bytes`; the reference's `manifest_addr`.
    pub addr: Addr,
    /// The manifest object.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for SealedManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedManifest").field("addr", &self.addr).field("len", &self.bytes.len()).finish()
    }
}

/// One chunk as the manifest lists it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ManifestChunk {
    /// Where the chunk object is stored.
    pub addr: Addr,
    /// Its plaintext length.
    pub plain_len: u32,
    /// `sealed_cdc` only: the content-derived chunk key (redacted in `Debug`, zeroised on drop).
    key: Option<ChunkKey>,
}

/// An opened manifest: the file's chunks in order.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Manifest {
    v: u8,
    chunking: Chunking,
    size: u64,
    plain_hash: [u8; 32],
    chunks: Vec<ManifestChunk>,
}

impl Manifest {
    /// How the file was chunked.
    pub fn chunking(&self) -> Chunking {
        self.chunking
    }

    /// Plaintext size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// SHA-256 of the plaintext.
    pub fn plain_hash(&self) -> &[u8; 32] {
        &self.plain_hash
    }

    /// The chunks in file order.
    pub fn chunks(&self) -> &[ManifestChunk] {
        &self.chunks
    }
}

/// Seals a file chunk by chunk, holding one chunk at a time, so a 2 GB video never sits in memory.
///
/// Call [`Sealer::next_chunk`] (or iterate) until it yields `None`, upload each chunk, then [`Sealer::finish`] for
/// the reference and the manifest.
pub struct Sealer<R> {
    chunker: Chunker<R>,
    blob_id: BlobId,
    file_key: FileKey,
    space_key: Option<SpaceChunkKey>,
    media_type: String,
    name: Option<String>,
    hasher: Sha256,
    size: u64,
    chunks: Vec<ManifestChunk>,
    done: bool,
}

impl<R> fmt::Debug for Sealer<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("blob_id", &self.blob_id)
            .field("size", &self.size)
            .field("chunks", &self.chunks.len())
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: Read> Sealer<R> {
    /// Starts sealing `reader` with a new random blob id and file key.
    pub fn new(reader: R, opts: SealOptions) -> Result<Self> {
        let (chunker, space_key) = match opts.chunking {
            ChunkingChoice::Fixed { chunk_size } => (Chunker::fixed(reader, chunk_size)?, None),
            ChunkingChoice::Cdc { params, space_key } => (Chunker::cdc(reader, params, &space_key)?, Some(space_key)),
        };
        Ok(Self {
            chunker,
            blob_id: BlobId::random()?,
            file_key: FileKey::random()?,
            space_key,
            media_type: opts.media_type,
            name: opts.name,
            hasher: Sha256::new(),
            size: 0,
            chunks: Vec::new(),
            done: false,
        })
    }

    /// The new blob's id (known before any chunk, so uploads can start at once).
    pub fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Reads, encrypts and returns the next chunk; `None` once the file is done.
    pub fn next_chunk(&mut self) -> Result<Option<SealedChunk>> {
        if self.done {
            return Ok(None);
        }
        let Some(mut plain) = self.chunker.next_chunk()? else {
            self.done = true;
            return Ok(None);
        };
        let index = self.chunks.len() as u64;
        let plain_len = u32::try_from(plain.len()).map_err(|_| BlobError::Internal("chunk over 4 GiB"))?;
        self.hasher.update(&plain);
        self.size += u64::from(plain_len);
        let (key, manifest_key) = match &self.space_key {
            None => (self.file_key.chunk_key(index)?, None),
            Some(space) => {
                let k = space.content_key(&Sha256::digest(&plain).into())?;
                (k.clone(), Some(k))
            }
        };
        let bytes = encrypt_chunk(&key, &plain)?;
        plain.zeroize();
        let addr = Addr::of(&bytes);
        self.chunks.push(ManifestChunk { addr, plain_len, key: manifest_key });
        Ok(Some(SealedChunk { index, addr, plain_len, bytes }))
    }

    /// The reference and the encrypted manifest. Fails unless every chunk was taken.
    pub fn finish(mut self) -> Result<(BlobRef, SealedManifest)> {
        if !self.done {
            return Err(BlobError::Invalid("finish called before the last chunk".into()));
        }
        let chunking = self.chunker.chunking();
        let plain_hash: [u8; 32] = std::mem::take(&mut self.hasher).finalize().into();
        let manifest = Manifest {
            v: MANIFEST_VERSION,
            chunking,
            size: self.size,
            plain_hash,
            chunks: std::mem::take(&mut self.chunks),
        };
        let sealed_manifest = encrypt_manifest(&self.file_key, self.blob_id, &manifest)?;
        let sealed = Sealed { file_key: self.file_key.clone(), manifest_addr: sealed_manifest.addr, chunking };
        let body = if self.space_key.is_some() { Body::SealedCdc(sealed) } else { Body::Sealed(sealed) };
        let blob = BlobRef {
            blob_id: self.blob_id,
            size: self.size,
            media_type: std::mem::take(&mut self.media_type),
            name: self.name.take(),
            plain_hash,
            thumbhash: None,
            dims: None,
            duration_ms: None,
            variants: std::collections::BTreeMap::new(),
            body,
        };
        Ok((blob, sealed_manifest))
    }
}

impl<R: Read> Iterator for Sealer<R> {
    type Item = Result<SealedChunk>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_chunk().transpose()
    }
}

/// Seals a whole file at once: the reference, every chunk and the manifest. For large files use [`Sealer`].
pub fn seal<R: Read>(reader: R, opts: SealOptions) -> Result<(BlobRef, Vec<SealedChunk>, SealedManifest)> {
    let mut sealer = Sealer::new(reader, opts)?;
    let chunks = sealer.by_ref().collect::<Result<Vec<_>>>()?;
    let (blob, manifest) = sealer.finish()?;
    Ok((blob, chunks, manifest))
}

/// Checks a manifest object against the reference (address, key, size, hash, chunking) and opens it.
pub fn open_manifest(blob: &BlobRef, bytes: &[u8]) -> Result<Manifest> {
    let sealed = sealed_part(blob)?;
    if Addr::of(bytes) != sealed.manifest_addr {
        return Err(BlobError::Corrupt("manifest address does not match"));
    }
    let manifest = decrypt_manifest(&sealed.file_key, blob.blob_id, bytes)?;
    if manifest.v != MANIFEST_VERSION {
        return Err(BlobError::UnknownVersion(manifest.v));
    }
    if manifest.chunking != sealed.chunking || manifest.size != blob.size || manifest.plain_hash != blob.plain_hash {
        return Err(BlobError::Corrupt("manifest does not match the reference"));
    }
    let cdc = matches!(blob.body, Body::SealedCdc(_));
    let total: u64 = manifest.chunks.iter().map(|c| u64::from(c.plain_len)).sum();
    let last = manifest.chunks.len().saturating_sub(1);
    let shape_ok = manifest.chunks.iter().enumerate().all(|(i, c)| {
        c.plain_len > 0
            && c.key.is_some() == cdc
            && match manifest.chunking {
                Chunking::Fixed { chunk_size } => c.plain_len == chunk_size || (i == last && c.plain_len < chunk_size),
                Chunking::Cdc { max, .. } => c.plain_len <= max,
            }
    });
    if total != manifest.size || !shape_ok {
        return Err(BlobError::Corrupt("manifest chunk list is inconsistent"));
    }
    Ok(manifest)
}

/// Checks chunk `index`'s object against the manifest's address and decrypts it.
pub fn open_chunk(blob: &BlobRef, manifest: &Manifest, index: u64, bytes: &[u8]) -> Result<Vec<u8>> {
    let sealed = sealed_part(blob)?;
    let entry = usize::try_from(index)
        .ok()
        .and_then(|i| manifest.chunks.get(i))
        .ok_or_else(|| BlobError::Invalid(format!("no chunk {index}")))?;
    if Addr::of(bytes) != entry.addr {
        return Err(BlobError::Corrupt("chunk address does not match"));
    }
    let derived;
    let key = if let Some(k) = &entry.key {
        k
    } else {
        derived = sealed.file_key.chunk_key(index)?;
        &derived
    };
    let plain = decrypt_chunk(key, bytes)?;
    if plain.len() != entry.plain_len as usize {
        return Err(BlobError::Corrupt("chunk length does not match"));
    }
    Ok(plain)
}

/// Opens a whole sealed file from its manifest and chunk objects (in order), checking the plaintext hash.
pub fn open_file<C: AsRef<[u8]>>(blob: &BlobRef, manifest_bytes: &[u8], chunks: &[C]) -> Result<Vec<u8>> {
    let manifest = open_manifest(blob, manifest_bytes)?;
    if chunks.len() != manifest.chunks.len() {
        return Err(BlobError::Invalid("wrong number of chunks".into()));
    }
    let mut out = Vec::with_capacity(usize::try_from(manifest.size).unwrap_or(0));
    for (i, c) in chunks.iter().enumerate() {
        out.extend_from_slice(&open_chunk(blob, &manifest, i as u64, c.as_ref())?);
    }
    let hash: [u8; 32] = Sha256::digest(&out).into();
    if hash != blob.plain_hash {
        return Err(BlobError::Corrupt("plaintext hash does not match"));
    }
    Ok(out)
}

fn sealed_part(blob: &BlobRef) -> Result<&Sealed> {
    blob.sealed().ok_or_else(|| BlobError::Invalid("not a sealed blob".into()))
}

fn cipher(key: &ChunkKey) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| BlobError::Internal("key length"))
}

fn chunk_aad() -> Vec<u8> {
    [CHUNK_AAD_PREFIX, &CHUNK_HEADER].concat()
}

/// Seals one non-empty chunk as a chunk object.
fn encrypt_chunk(key: &ChunkKey, plain: &[u8]) -> Result<Vec<u8>> {
    let aad = chunk_aad();
    let segments: Vec<&[u8]> = plain.chunks(SEGMENT_SIZE).collect();
    let (last, rest) = segments.split_last().ok_or(BlobError::Internal("empty chunk"))?;
    let mut enc = EncryptorBE32::from_aead(cipher(key)?, &StreamNonce::default());
    let mut out = Vec::with_capacity(CHUNK_HEADER.len() + plain.len() + segments.len() * TAG);
    out.extend_from_slice(&CHUNK_HEADER);
    for seg in rest {
        let ct = enc.encrypt_next(Payload { msg: seg, aad: &aad }).map_err(|_| BlobError::Internal("encrypt"))?;
        out.extend_from_slice(&ct);
    }
    let ct = enc.encrypt_last(Payload { msg: last, aad: &aad }).map_err(|_| BlobError::Internal("encrypt"))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a chunk object.
fn decrypt_chunk(key: &ChunkKey, bytes: &[u8]) -> Result<Vec<u8>> {
    const BAD: BlobError = BlobError::Corrupt("chunk does not open (tampered or wrong key)");
    let body = bytes.strip_prefix(&CHUNK_HEADER[..]).ok_or(BlobError::Corrupt("not a chunk object"))?;
    let aad = chunk_aad();
    let segments: Vec<&[u8]> = body.chunks(SEGMENT_SIZE + TAG).collect();
    let (last, rest) = segments.split_last().ok_or(BAD)?;
    let mut dec = DecryptorBE32::from_aead(cipher(key)?, &StreamNonce::default());
    let mut out = Vec::with_capacity(body.len());
    for seg in rest {
        out.extend_from_slice(&dec.decrypt_next(Payload { msg: seg, aad: &aad }).map_err(|_| BAD)?);
    }
    out.extend_from_slice(&dec.decrypt_last(Payload { msg: last, aad: &aad }).map_err(|_| BAD)?);
    Ok(out)
}

fn manifest_aad(blob_id: BlobId) -> Vec<u8> {
    [MANIFEST_AAD_PREFIX, &MANIFEST_MAGIC, blob_id.as_bytes()].concat()
}

fn encrypt_manifest(file_key: &FileKey, blob_id: BlobId, manifest: &Manifest) -> Result<SealedManifest> {
    let mut plain = postcard::to_stdvec(manifest).map_err(|_| BlobError::Internal("manifest encoding"))?;
    let mut nonce = [0u8; 24];
    fill_random(&mut nonce)?;
    let ct = cipher(&file_key.manifest_key()?)?
        .encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &manifest_aad(blob_id) })
        .map_err(|_| BlobError::Internal("encrypt"));
    plain.zeroize();
    let bytes = [&MANIFEST_MAGIC[..], &nonce, &ct?].concat();
    Ok(SealedManifest { addr: Addr::of(&bytes), bytes })
}

fn decrypt_manifest(file_key: &FileKey, blob_id: BlobId, bytes: &[u8]) -> Result<Manifest> {
    let body = bytes.strip_prefix(&MANIFEST_MAGIC[..]).ok_or(BlobError::Corrupt("not a manifest object"))?;
    if body.len() < 24 + TAG {
        return Err(BlobError::Corrupt("manifest too short"));
    }
    let (nonce, ct) = body.split_at(24);
    let mut n = [0u8; 24];
    n.copy_from_slice(nonce);
    let mut plain = cipher(&file_key.manifest_key()?)?
        .decrypt(&XNonce::from(n), Payload { msg: ct, aad: &manifest_aad(blob_id) })
        .map_err(|_| BlobError::Corrupt("manifest does not open (tampered or wrong key)"))?;
    let decoded = postcard::from_bytes(&plain).map_err(|_| BlobError::Corrupt("manifest does not decode"));
    plain.zeroize();
    decoded
}
