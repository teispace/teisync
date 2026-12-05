//! Cutting a stream into chunks: fixed size, or FastCDC with a gear table keyed per space.
//!
//! The CDC cut point comes from `fastcdc::v2020::cut_gear` (FastCDC 2020, normalisation level 1), fed with our own
//! 256-entry gear table derived from the space chunk secret. The crate's built-in seed only XORs one `u64` into its
//! public table, which is too weak to stop boundary fingerprinting; a full HKDF-derived table is what restic and
//! Borg do in spirit.

use std::io::{ErrorKind as IoErrorKind, Read};

use fastcdc::v2020::{Normalization, cut_gear, select_masks};

use crate::blob_ref::Chunking;
use crate::error::{BlobError, Result};
use crate::keys::SpaceChunkKey;

/// Default fixed chunk size: 4 MiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// FastCDC size bounds for `sealed_cdc`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CdcParams {
    /// Smallest chunk, except the last (default 256 KiB).
    pub min: u32,
    /// Target average (default 1 MiB).
    pub avg: u32,
    /// Largest chunk (default 4 MiB).
    pub max: u32,
}

impl Default for CdcParams {
    fn default() -> Self {
        Self { min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 }
    }
}

impl CdcParams {
    /// Checks the bounds: even, `64 <= min < avg < max`, and `avg` between 256 B and 16 MiB (the FastCDC mask
    /// table's range).
    pub fn validate(&self) -> Result<()> {
        let Self { min, avg, max } = *self;
        let even = min % 2 == 0 && avg % 2 == 0 && max % 2 == 0;
        if !even || min < 64 || min >= avg || avg >= max || !(256..=(1 << 24)).contains(&avg) {
            return Err(BlobError::Invalid(format!("bad CDC bounds min {min}, avg {avg}, max {max}")));
        }
        Ok(())
    }
}

/// Where cut points fall.
enum Cutter {
    Fixed(usize),
    Cdc {
        min: usize,
        avg: usize,
        max: usize,
        mask_s: u64,
        mask_l: u64,
        gear: Box<[u64; 256]>,
        gear_ls: Box<[u64; 256]>,
    },
}

/// Reads a stream and hands out one plaintext chunk at a time; holds at most one chunk's worth of bytes.
pub(crate) struct Chunker<R> {
    reader: R,
    buf: Vec<u8>,
    eof: bool,
    cutter: Cutter,
}

impl<R: Read> Chunker<R> {
    /// Fixed-size chunks.
    pub(crate) fn fixed(reader: R, chunk_size: u32) -> Result<Self> {
        if chunk_size == 0 {
            return Err(BlobError::Invalid("chunk size must be positive".into()));
        }
        Ok(Self { reader, buf: Vec::new(), eof: false, cutter: Cutter::Fixed(chunk_size as usize) })
    }

    /// Content-defined chunks with the space's keyed gear table.
    pub(crate) fn cdc(reader: R, params: CdcParams, space_key: &SpaceChunkKey) -> Result<Self> {
        params.validate()?;
        let gear = space_key.gear_table()?;
        let mut gear_ls = Box::new([0u64; 256]);
        for (ls, g) in gear_ls.iter_mut().zip(gear.iter()) {
            *ls = g << 1;
        }
        let (mask_s, mask_l) = select_masks(params.avg as usize, Normalization::Level1);
        Ok(Self {
            reader,
            buf: Vec::new(),
            eof: false,
            cutter: Cutter::Cdc {
                min: params.min as usize,
                avg: params.avg as usize,
                max: params.max as usize,
                mask_s,
                mask_l,
                gear,
                gear_ls,
            },
        })
    }

    /// How the chunks are cut, for the reference and manifest.
    pub(crate) fn chunking(&self) -> Chunking {
        match &self.cutter {
            Cutter::Fixed(n) => Chunking::Fixed { chunk_size: *n as u32 },
            Cutter::Cdc { min, avg, max, .. } => Chunking::Cdc { min: *min as u32, avg: *avg as u32, max: *max as u32 },
        }
    }

    /// The next plaintext chunk, or `None` at the end of the stream.
    pub(crate) fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let want = match &self.cutter {
            Cutter::Fixed(n) => *n,
            Cutter::Cdc { max, .. } => *max,
        };
        self.fill(want)?;
        if self.buf.is_empty() {
            return Ok(None);
        }
        let cut = match &self.cutter {
            Cutter::Fixed(n) => (*n).min(self.buf.len()),
            Cutter::Cdc { min, avg, max, mask_s, mask_l, gear, gear_ls } => {
                let (_, cut) = cut_gear(
                    &self.buf,
                    *min,
                    *avg,
                    *max,
                    *mask_s,
                    *mask_l,
                    mask_s << 1,
                    mask_l << 1,
                    &gear[..],
                    &gear_ls[..],
                );
                cut.clamp(1, self.buf.len())
            }
        };
        let rest = self.buf.split_off(cut);
        Ok(Some(std::mem::replace(&mut self.buf, rest)))
    }

    /// Reads until the buffer holds `want` bytes or the stream ends.
    fn fill(&mut self, want: usize) -> Result<()> {
        while self.buf.len() < want && !self.eof {
            let old = self.buf.len();
            self.buf.resize(want, 0);
            match self.reader.read(&mut self.buf[old..]) {
                Ok(0) => {
                    self.buf.truncate(old);
                    self.eof = true;
                }
                Ok(n) => self.buf.truncate(old + n),
                Err(e) if e.kind() == IoErrorKind::Interrupted => self.buf.truncate(old),
                Err(e) => {
                    self.buf.truncate(old);
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
}
