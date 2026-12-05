//! The unencrypted modes: `inline` (bytes in the record), `direct` (server-readable upload) and `external`.

use std::collections::BTreeMap;
use std::io::{ErrorKind as IoErrorKind, Read};

use sha2::{Digest, Sha256};

use crate::blob_ref::{BlobId, BlobRef, Body, INLINE_MAX};
use crate::error::{BlobError, Result};

fn base(size: u64, media_type: String, name: Option<String>, plain_hash: [u8; 32], body: Body) -> Result<BlobRef> {
    Ok(BlobRef {
        blob_id: BlobId::random()?,
        size,
        media_type,
        name,
        plain_hash,
        thumbhash: None,
        dims: None,
        duration_ms: None,
        variants: BTreeMap::new(),
        body,
    })
}

/// An `inline` reference carrying `bytes` (at most 16 KiB) inside the record.
pub fn inline(bytes: Vec<u8>, media_type: impl Into<String>, name: Option<String>) -> Result<BlobRef> {
    if bytes.len() > INLINE_MAX {
        return Err(BlobError::TooLarge("inline blobs hold at most 16 KiB"));
    }
    let hash = Sha256::digest(&bytes).into();
    base(bytes.len() as u64, media_type.into(), name, hash, Body::Inline { bytes })
}

/// The bytes of an `inline` reference, checked against its size and hash.
pub fn open_inline(blob: &BlobRef) -> Result<&[u8]> {
    let Body::Inline { bytes } = &blob.body else {
        return Err(BlobError::Invalid("not an inline blob".into()));
    };
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    if bytes.len() as u64 != blob.size || hash != blob.plain_hash {
        return Err(BlobError::Corrupt("inline bytes do not match the reference"));
    }
    Ok(bytes)
}

/// A `direct` reference for the file `reader` yields: its size and SHA-256, streamed. The caller uploads the
/// same bytes as they are.
pub fn direct<R: Read>(
    reader: R,
    media_type: impl Into<String>,
    name: Option<String>,
    url_hint: Option<String>,
) -> Result<BlobRef> {
    let (size, hash) = hash_stream(reader)?;
    base(size, media_type.into(), name, hash, Body::Direct { url_hint })
}

/// Checks downloaded bytes of a `direct` (or any plaintext) reference against its size and SHA-256.
pub fn verify_plain<R: Read>(blob: &BlobRef, reader: R) -> Result<()> {
    let (size, hash) = hash_stream(reader)?;
    if size != blob.size || hash != blob.plain_hash {
        return Err(BlobError::Corrupt("bytes do not match the reference"));
    }
    Ok(())
}

/// An `external` reference: the app manages the URL and the bytes; teisync only syncs the reference.
pub fn external(
    url: impl Into<String>,
    media_type: impl Into<String>,
    size: u64,
    plain_hash: [u8; 32],
) -> Result<BlobRef> {
    base(size, media_type.into(), None, plain_hash, Body::External { url: url.into() })
}

/// Size and SHA-256 of a stream, read 64 KiB at a time.
fn hash_stream<R: Read>(mut reader: R) -> Result<(u64, [u8; 32])> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == IoErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok((size, hasher.finalize().into()))
}
