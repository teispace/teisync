//! Files for teisync (design §9): the frozen [`BlobRef`] a `blob` field holds, the sealed chunk and manifest
//! formats, content-defined chunking keyed per space, and object-store keys.
//!
//! Pure: no network or disk I/O beyond reading a [`std::io::Read`] input. Uploads, downloads and the transfer
//! state machine live elsewhere; this crate says what the bytes are and where they go.
//!
//! | Mode | Here |
//! |---|---|
//! | `inline` | [`inline`], [`open_inline`] |
//! | `direct` | [`direct`], [`verify_plain`] |
//! | `sealed` | [`Sealer`] / [`seal`] with [`SealOptions::new`], then [`open_manifest`] and [`open_chunk`] |
//! | `sealed_cdc` | the same with [`SealOptions::with_cdc`] |
//! | `external` | [`external`] |

mod blob_ref;
mod chunker;
mod error;
mod keys;
mod object_key;
mod plain;
mod sealed;

pub use blob_ref::{
    Addr, BLOB_REF_VERSION, BlobId, BlobRef, Body, Chunking, Dims, INLINE_MAX, MAX_VARIANT_DEPTH, Mode, Sealed,
};
pub use chunker::{CdcParams, DEFAULT_CHUNK_SIZE};
pub use error::{BlobError, Result};
pub use keys::{ChunkKey, FileKey, SpaceChunkKey};
pub use object_key::{ObjectKind, blob_prefix, object_key};
pub use plain::{direct, external, inline, open_inline, verify_plain};
pub use sealed::{
    ChunkingChoice, Manifest, ManifestChunk, SEGMENT_SIZE, SealOptions, SealedChunk, SealedManifest, Sealer,
    open_chunk, open_file, open_manifest, seal,
};
