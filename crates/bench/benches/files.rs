//! Files on the device (design §9): what sealing a photo or a video costs per MiB, chunk by chunk as
//! `Client::attach_path` does it (4 MiB chunks, XChaCha20-Poly1305 STREAM, SHA-256 addresses and the whole-file
//! hash), and opening it again as a download does. Memory stays at about one chunk whatever the file's size.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use teisync_blobs::{SealOptions, Sealer, SpaceChunkKey, open_chunk, open_manifest};

/// Bytes that don't compress or repeat, like a JPEG or an H.264 stream.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn files(c: &mut Criterion) {
    let mut g = c.benchmark_group("files");
    g.sample_size(10);
    let size = 16 << 20;
    let data = noise(size);
    g.throughput(Throughput::Bytes(size as u64));
    let seal_all = |opts: SealOptions| {
        let mut s = Sealer::new(&data[..], opts).unwrap();
        let mut n = 0usize;
        while let Some(chunk) = s.next_chunk().unwrap() {
            n += chunk.bytes.len();
            black_box(&chunk);
        }
        black_box((s.finish().unwrap(), n))
    };
    g.bench_function("seal 16 MiB (sealed, 4 MiB chunks)", |b| b.iter(|| seal_all(SealOptions::new("image/jpeg"))));
    let space = SpaceChunkKey::random().unwrap();
    g.bench_function("seal 16 MiB (sealed_cdc, deduped per space)", |b| {
        b.iter(|| seal_all(SealOptions::new("video/mp4").with_cdc(space.clone())));
    });

    let mut s = Sealer::new(&data[..], SealOptions::new("image/jpeg")).unwrap();
    let mut chunks = Vec::new();
    while let Some(chunk) = s.next_chunk().unwrap() {
        chunks.push(chunk.bytes);
    }
    let (blob, manifest) = s.finish().unwrap();
    g.bench_function("open 16 MiB (manifest, then chunk by chunk)", |b| {
        b.iter(|| {
            let opened = open_manifest(&blob, &manifest.bytes).unwrap();
            for (i, chunk) in chunks.iter().enumerate() {
                black_box(open_chunk(&blob, &opened, i as u64, chunk).unwrap());
            }
        });
    });
    g.finish();
}

criterion_group!(benches, files);
criterion_main!(benches);
