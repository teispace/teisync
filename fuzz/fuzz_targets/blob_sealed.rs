//! Sealed files: a fuzzed manifest or chunk for a real sealed blob is refused cleanly (never a panic, never
//! accepted when changed), and sealing then opening any content with any chunk size gives the content back.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_blobs::{BlobRef, SealOptions, SealedChunk, SealedManifest, open_chunk, open_file, open_manifest, seal};

struct Fixture {
    blob: BlobRef,
    chunks: Vec<SealedChunk>,
    manifest: SealedManifest,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (blob, chunks, manifest) =
        seal(content.as_slice(), SealOptions::new("application/octet-stream").with_chunk_size(64 * 1024)).expect("seals");
    Fixture { blob, chunks, manifest }
});

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    let f = &*FIXTURE;
    match which % 3 {
        0 => {
            // A manifest in place of the real one.
            if let Ok(m) = open_manifest(&f.blob, rest) {
                assert_eq!(rest, f.manifest.bytes.as_slice(), "only the real manifest opens");
                let _ = m.chunks();
            }
        }
        1 => {
            // A chunk in place of a real one.
            let m = open_manifest(&f.blob, &f.manifest.bytes).expect("the real manifest opens");
            let index = u64::from(rest.first().copied().unwrap_or(0)) % (f.chunks.len() as u64 + 1);
            if open_chunk(&f.blob, &m, index, rest).is_ok() {
                assert_eq!(Some(rest), f.chunks.get(index as usize).map(|c| c.bytes.as_slice()));
            }
        }
        _ => {
            // Any content and chunk size round-trips.
            let size = 1024 * (1 + u32::from(rest.first().copied().unwrap_or(0)) % 64);
            let Ok((blob, chunks, manifest)) =
                seal(rest, SealOptions::new("application/octet-stream").with_chunk_size(size))
            else {
                return;
            };
            let bytes: Vec<&[u8]> = chunks.iter().map(|c| c.bytes.as_slice()).collect();
            assert_eq!(open_file(&blob, &manifest.bytes, &bytes).expect("opens"), rest);
        }
    }
});
