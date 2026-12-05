//! The frame codec (design §6.1): one header byte, then the protobuf `Frame`, compressed with zstd when that pays.
//!
//! # Byte layout
//!
//! | Header | Then | Meaning |
//! |---|---|---|
//! | `0` | the encoded `Frame` | plain |
//! | `1` | one zstd frame holding the encoded `Frame` | compressed, no dictionary |
//! | `2` | *planned:* a LEB128 `dict_id`, then one zstd frame | compressed with trained dictionary `dict_id` (per message type, versioned by id) |
//! | `3..=255` | | reserved; refused as [`ProtoError::Encoding`] |
//!
//! Dictionaries come later: a decoder that meets header `2` before it ships refuses the frame, and the
//! handshake will only allow header `2` once both sides advertise the dictionary ids they hold.
//!
//! Every decoded frame is bounded by [`MAX_FRAME_BYTES`], before and after decompression, so a small compressed
//! frame can't expand into a huge allocation (a "zip bomb").

use std::io::Read;

use prost::Message;

use crate::error::ProtoError;
use crate::pb::Frame;

/// The largest frame we decode, in bytes (16 MiB), compressed or not.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Bodies larger than this many bytes are compressed.
pub const COMPRESS_ABOVE: usize = 512;

/// The zstd level frames are compressed at.
pub const ZSTD_LEVEL: i32 = 3;

/// log2 of [`MAX_FRAME_BYTES`].
const MAX_WINDOW_LOG: u32 = 24;

const PLAIN: u8 = 0;
const ZSTD: u8 = 1;

/// Encodes a frame: plain when small, zstd-compressed when the body is over [`COMPRESS_ABOVE`] bytes and
/// compression makes it smaller.
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    let body = frame.encode_to_vec();
    if body.len() > COMPRESS_ABOVE
        && let Ok(packed) = zstd::bulk::compress(&body, ZSTD_LEVEL)
        && packed.len() < body.len()
    {
        let mut out = Vec::with_capacity(1 + packed.len());
        out.push(ZSTD);
        out.extend_from_slice(&packed);
        return out;
    }
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(PLAIN);
    out.extend_from_slice(&body);
    out
}

/// Decodes a frame made by [`encode_frame`], refusing anything over [`MAX_FRAME_BYTES`].
///
/// A frame whose body kind is newer than this build decodes with `body: None`; the caller decides what to do.
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, ProtoError> {
    let (&header, rest) = bytes.split_first().ok_or(ProtoError::Empty)?;
    if rest.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::TooLarge { limit: MAX_FRAME_BYTES });
    }
    match header {
        PLAIN => Ok(Frame::decode(rest)?),
        ZSTD => {
            let bad = |e: std::io::Error| ProtoError::Decompress(e.to_string());
            let mut decoder = zstd::stream::read::Decoder::with_buffer(rest).map_err(bad)?;
            // A frame may not ask for a window larger than the biggest body we accept.
            decoder.window_log_max(MAX_WINDOW_LOG).map_err(bad)?;
            let mut body = Vec::new();
            // One byte past the limit tells "exactly at the limit" from "over it" without reading further.
            decoder.take(MAX_FRAME_BYTES as u64 + 1).read_to_end(&mut body).map_err(bad)?;
            if body.len() > MAX_FRAME_BYTES {
                return Err(ProtoError::TooLarge { limit: MAX_FRAME_BYTES });
            }
            Ok(Frame::decode(body.as_slice())?)
        }
        other => Err(ProtoError::Encoding(other)),
    }
}
