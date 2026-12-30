//! teisync's sync protocol (design §6): the `teisync.sync.v1` protobuf messages, lossless conversions between them
//! and the engine's types (`teisync-foundation`, `teisync-merge`, and `teisync-crypto`'s sealed change), and the
//! frame codec that compresses frames with zstd and bounds what a peer can make us decode.
//!
//! The `.proto` files under `proto/` are the source of truth; field numbers are frozen. `pb` holds the generated
//! types, except `OpMsg` and `FieldStateMsg`: those are hand-written so an op or field state newer than this build
//! is kept, as its bytes, and passed on unchanged (design §14.1 G2/G3).

mod codec;
mod convert;
mod error;
mod passthrough;
mod reread;
mod sealed;

pub use codec::{COMPRESS_ABOVE, MAX_FRAME_BYTES, ZSTD_LEVEL, decode_frame, encode_frame};
pub use convert::{
    EXT_FRANKING, EXT_KV, EXT_MONTHS, EXT_SERIES, MAX_MONTHS, STAMP_FRANKING_TAG, change_bytes, kv_ext, kv_from_ext,
    months_ext, months_from_ext, series_ext, series_from_ext,
};
pub use error::ProtoError;
pub use reread::{known_members, reread_change, reread_op, reread_record, reread_state};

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
    include!(concat!(env!("OUT_DIR"), "/main/teisync.sync.v1.rs"));

    pub use self::known::{field_state_msg, op_msg};
    pub use crate::passthrough::{FieldStateMsg, OpMsg};

    /// `OpMsg` and `FieldStateMsg` as prost generates them: only their nested types (the oneofs) are used.
    #[allow(dead_code)]
    mod known {
        include!(concat!(env!("OUT_DIR"), "/known/teisync.sync.v1.rs"));
    }
}

/// The protocol version this crate speaks (`Hello.proto_version`).
pub const PROTO_VERSION: u32 = 1;
