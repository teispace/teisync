//! Secret keys (zeroised on drop, never shown by `Debug`), key derivation and randomness.
//!
//! Every HKDF `info` starts with `teisync/v1/<purpose>` (design §7.1).

use std::fmt;

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{BlobError, Result};

/// HKDF purpose for a fixed-size chunk key; followed by the chunk index as a big-endian `u64`.
pub(crate) const INFO_CHUNK: &[u8] = b"teisync/v1/chunk";
/// HKDF purpose for the manifest key.
pub(crate) const INFO_MANIFEST: &[u8] = b"teisync/v1/manifest";
/// HKDF purpose for the per-space CDC gear table.
pub(crate) const INFO_CDC: &[u8] = b"teisync/v1/cdc";
/// HKDF purpose for a content-derived CDC chunk key; followed by the chunk plaintext's SHA-256.
pub(crate) const INFO_CDC_CHUNK: &[u8] = b"teisync/v1/cdc-chunk";

macro_rules! secret32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name([u8; 32]);

        impl $name {
            /// The key from its 32 bytes.
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// The key's bytes. Handle with care: never log or send them.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl Zeroize for $name {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret32!(
    /// The random 32-byte key of one sealed file. It lives in the [`BlobRef`](crate::BlobRef), inside the
    /// encrypted change, and every chunk and manifest key is derived from it.
    FileKey
);
secret32!(
    /// A space's chunk secret for `sealed_cdc`: it keys the chunker's gear table (so chunk boundaries don't
    /// fingerprint content across spaces) and the content-derived chunk keys (so identical chunks dedupe within the
    /// space only). Created with the space and wrapped like its epoch keys.
    SpaceChunkKey
);
secret32!(
    /// One chunk's (or the manifest's) encryption key.
    ChunkKey
);

impl FileKey {
    /// A new random file key.
    pub fn random() -> Result<Self> {
        let mut k = [0u8; 32];
        fill_random(&mut k)?;
        let key = Self(k);
        k.zeroize();
        Ok(key)
    }

    /// The key of chunk `index` in `sealed` mode: HKDF-SHA256(file key, "teisync/v1/chunk" ‖ index u64 BE).
    pub(crate) fn chunk_key(&self, index: u64) -> Result<ChunkKey> {
        hkdf32(&self.0, &[INFO_CHUNK, &index.to_be_bytes()])
    }

    /// The manifest key: HKDF-SHA256(file key, "teisync/v1/manifest").
    pub(crate) fn manifest_key(&self) -> Result<ChunkKey> {
        hkdf32(&self.0, &[INFO_MANIFEST])
    }
}

impl SpaceChunkKey {
    /// A new random space chunk secret.
    pub fn random() -> Result<Self> {
        let mut k = [0u8; 32];
        fill_random(&mut k)?;
        let key = Self(k);
        k.zeroize();
        Ok(key)
    }

    /// The content-derived key of a chunk whose plaintext hashes to `plain_sha256`:
    /// HKDF-SHA256(space key, "teisync/v1/cdc-chunk" ‖ SHA-256(plaintext)).
    pub(crate) fn content_key(&self, plain_sha256: &[u8; 32]) -> Result<ChunkKey> {
        hkdf32(&self.0, &[INFO_CDC_CHUNK, plain_sha256])
    }

    /// The 256-entry gear table for this space: HKDF-SHA256(space key, "teisync/v1/cdc"), 2048 bytes read as
    /// little-endian `u64`s.
    pub(crate) fn gear_table(&self) -> Result<Box<[u64; 256]>> {
        let mut okm = vec![0u8; 256 * 8];
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(INFO_CDC, &mut okm)
            .map_err(|_| BlobError::Internal("hkdf output length"))?;
        let mut table = Box::new([0u64; 256]);
        let (words, _) = okm.as_chunks::<8>();
        for (slot, bytes) in table.iter_mut().zip(words) {
            *slot = u64::from_le_bytes(*bytes);
        }
        okm.zeroize();
        Ok(table)
    }
}

/// HKDF-SHA256 with no salt, `info` the concatenation of `info_parts`, 32 bytes out.
fn hkdf32(ikm: &[u8], info_parts: &[&[u8]]) -> Result<ChunkKey> {
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(None, ikm)
        .expand_multi_info(info_parts, &mut okm)
        .map_err(|_| BlobError::Internal("hkdf output length"))?;
    let key = ChunkKey(okm);
    okm.zeroize();
    Ok(key)
}

/// Fills `buf` from the operating system's random source.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| BlobError::Random)
}
