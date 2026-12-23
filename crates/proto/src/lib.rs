//! teisync's sync protocol (design §6): the `teisync.sync.v1` protobuf messages, lossless conversions between them
//! and the engine's types (`teisync-foundation`, `teisync-merge`, and `teisync-crypto`'s sealed change), and the
//! frame codec that compresses frames with zstd and bounds what a peer can make us decode.
//!
//! The `.proto` files under `proto/` are the source of truth; field numbers are frozen. `pb` holds the generated
//! types.

mod codec;
mod convert;
mod error;
mod sealed;

pub use codec::{COMPRESS_ABOVE, MAX_FRAME_BYTES, ZSTD_LEVEL, decode_frame, encode_frame};
pub use convert::{
    EXT_FRANKING, EXT_KV, EXT_SERIES, STAMP_FRANKING_TAG, kv_ext, kv_from_ext, series_ext, series_from_ext,
};
pub use error::ProtoError;

/// The generated `teisync.sync.v1` types.
#[allow(
    missing_docs,
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    clippy::doc_markdown,
    rustdoc::all
)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/teisync.sync.v1.rs"));
}

/// The protocol version this crate speaks (`Hello.proto_version`).
pub const PROTO_VERSION: u32 = 1;
