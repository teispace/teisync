//! `BlobRef`, the value of a `blob` field (design §9) **[frozen]**, and its stable binary encoding.
//!
//! Encoding: one version byte ([`BLOB_REF_VERSION`]) and then the postcard encoding of the reference. Variants are
//! nested as their own complete encodings (version byte included), so decoding walks them with an explicit depth
//! limit instead of recursing without bound on untrusted input.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use teisync_foundation::BlobRefBytes;

use crate::error::{BlobError, Result};
use crate::keys::{FileKey, fill_random};

/// The current encoding version of a [`BlobRef`].
pub const BLOB_REF_VERSION: u8 = 1;

/// How deep variants may nest (an original's thumbnail may have its own tiny preview, and so on).
pub const MAX_VARIANT_DEPTH: usize = 4;

/// The largest file an `inline` blob carries inside its record.
pub const INLINE_MAX: usize = 16 * 1024;

/// A blob's id: 16 random bytes. Object keys lead with it (`{tenant}/b/{blob_id}/…`), so moving or copying a
/// record between spaces never re-uploads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct BlobId([u8; 16]);

impl BlobId {
    /// A new random id.
    pub fn random() -> Result<Self> {
        let mut b = [0u8; 16];
        fill_random(&mut b)?;
        Ok(Self(b))
    }

    /// The id from its 16 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hex, as used in object keys.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobId({self})")
    }
}

/// A content address: SHA-256 of a stored object's bytes (a sealed chunk or manifest). Stores can check it at
/// upload time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Addr(pub [u8; 32]);

impl Addr {
    /// SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::digest(bytes).into())
    }

    /// Lowercase hex, as used in object keys.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Addr({self})")
    }
}

/// The upload mode, as chosen per field (design §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Mode {
    /// Bytes inside the record (16 KiB or less).
    Inline,
    /// Server-readable bytes uploaded as they are.
    Direct,
    /// End-to-end encrypted, fixed-size chunks.
    Sealed,
    /// End-to-end encrypted, content-defined chunks deduplicated within a space.
    SealedCdc,
    /// A URL the app manages; teisync only syncs the reference.
    External,
}

/// How a sealed file was cut into chunks. Recorded in the reference and in the manifest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Chunking {
    /// Fixed-size chunks of `chunk_size` bytes (the last may be shorter).
    Fixed {
        /// Plaintext bytes per chunk (4 MiB by default).
        chunk_size: u32,
    },
    /// FastCDC (2020, normalisation level 1) with a gear table keyed per space.
    Cdc {
        /// Smallest chunk, except the last.
        min: u32,
        /// Target average chunk.
        avg: u32,
        /// Largest chunk.
        max: u32,
    },
}

/// Pixel size of an image or video.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct Dims {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// What a sealed reference needs to open its file. Lives only inside encrypted changes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Sealed {
    /// The file's random key (zeroised on drop, redacted in `Debug`).
    pub file_key: FileKey,
    /// SHA-256 of the encrypted manifest object.
    pub manifest_addr: Addr,
    /// How the file was chunked.
    pub chunking: Chunking,
}

/// The mode-specific part of a reference.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Body {
    /// The file's bytes.
    Inline {
        /// The bytes (at most [`INLINE_MAX`]).
        bytes: Vec<u8>,
    },
    /// Uploaded as is; the server may know a URL for it.
    Direct {
        /// Where the bytes can be fetched, if known (a CDN path); the object key is the authority.
        url_hint: Option<String>,
    },
    /// Fixed-size sealed chunks.
    Sealed(Sealed),
    /// Content-defined sealed chunks.
    SealedCdc(Sealed),
    /// Managed by the app.
    External {
        /// The app's URL.
        url: String,
    },
}

/// A file reference: the value of a `blob` field (design §9) **[frozen]**.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlobRef {
    /// Random id; leads the object keys.
    pub blob_id: BlobId,
    /// Plaintext size in bytes.
    pub size: u64,
    /// The media type (`image/jpeg`, `application/pdf`…).
    pub media_type: String,
    /// The file's name, if it has one.
    pub name: Option<String>,
    /// SHA-256 of the plaintext.
    pub plain_hash: [u8; 32],
    /// A ThumbHash placeholder for images and videos.
    pub thumbhash: Option<Vec<u8>>,
    /// Pixel size of an image or video.
    pub dims: Option<Dims>,
    /// Length of audio or video in milliseconds.
    pub duration_ms: Option<u64>,
    /// Other renditions (thumbnail, preview, transcodes) by name; each is its own blob with its own key.
    pub variants: BTreeMap<String, BlobRef>,
    /// The mode and what it needs.
    pub body: Body,
}

/// The encoded shape: variants travel as nested encodings so decoding can bound depth.
#[derive(Serialize, Deserialize)]
struct Wire {
    blob_id: BlobId,
    size: u64,
    media_type: String,
    name: Option<String>,
    plain_hash: [u8; 32],
    thumbhash: Option<Vec<u8>>,
    dims: Option<Dims>,
    duration_ms: Option<u64>,
    variants: Vec<(String, Vec<u8>)>,
    body: Body,
}

impl BlobRef {
    /// The upload mode.
    pub fn mode(&self) -> Mode {
        match self.body {
            Body::Inline { .. } => Mode::Inline,
            Body::Direct { .. } => Mode::Direct,
            Body::Sealed(_) => Mode::Sealed,
            Body::SealedCdc(_) => Mode::SealedCdc,
            Body::External { .. } => Mode::External,
        }
    }

    /// The sealed part, for `sealed` and `sealed_cdc` references.
    pub fn sealed(&self) -> Option<&Sealed> {
        match &self.body {
            Body::Sealed(s) | Body::SealedCdc(s) => Some(s),
            _ => None,
        }
    }

    /// The stable binary encoding: version byte, then postcard.
    pub fn to_bytes(&self) -> Result<BlobRefBytes> {
        self.encode(0).map(BlobRefBytes)
    }

    /// Decodes [`BlobRef::to_bytes`] output.
    pub fn from_bytes(bytes: &BlobRefBytes) -> Result<Self> {
        Self::decode(&bytes.0, 0)
    }

    fn encode(&self, depth: usize) -> Result<Vec<u8>> {
        if depth > MAX_VARIANT_DEPTH {
            return Err(BlobError::Invalid(format!("variants nest deeper than {MAX_VARIANT_DEPTH}")));
        }
        let variants = self
            .variants
            .iter()
            .map(|(name, v)| v.encode(depth + 1).map(|b| (name.clone(), b)))
            .collect::<Result<Vec<_>>>()?;
        let wire = Wire {
            blob_id: self.blob_id,
            size: self.size,
            media_type: self.media_type.clone(),
            name: self.name.clone(),
            plain_hash: self.plain_hash,
            thumbhash: self.thumbhash.clone(),
            dims: self.dims,
            duration_ms: self.duration_ms,
            variants,
            body: self.body.clone(),
        };
        postcard::to_extend(&wire, vec![BLOB_REF_VERSION]).map_err(|_| BlobError::Internal("blob ref encoding"))
    }

    fn decode(bytes: &[u8], depth: usize) -> Result<Self> {
        if depth > MAX_VARIANT_DEPTH {
            return Err(BlobError::Corrupt("variants nest too deep"));
        }
        let (&version, rest) = bytes.split_first().ok_or(BlobError::Corrupt("empty blob ref"))?;
        if version != BLOB_REF_VERSION {
            return Err(BlobError::UnknownVersion(version));
        }
        let (wire, trailing): (Wire, _) =
            postcard::take_from_bytes(rest).map_err(|_| BlobError::Corrupt("blob ref does not decode"))?;
        if !trailing.is_empty() {
            return Err(BlobError::Corrupt("trailing bytes after blob ref"));
        }
        let mut variants = BTreeMap::new();
        for (name, enc) in wire.variants {
            let v = Self::decode(&enc, depth + 1)?;
            if variants.insert(name, v).is_some() {
                return Err(BlobError::Corrupt("duplicate variant name"));
            }
        }
        Ok(Self {
            blob_id: wire.blob_id,
            size: wire.size,
            media_type: wire.media_type,
            name: wire.name,
            plain_hash: wire.plain_hash,
            thumbhash: wire.thumbhash,
            dims: wire.dims,
            duration_ms: wire.duration_ms,
            variants,
            body: wire.body,
        })
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}
