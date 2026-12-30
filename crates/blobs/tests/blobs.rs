//! B5 quick tests: sealed, sealed_cdc, inline and direct round trips, tampering, dedupe, encoding, object keys.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use teisync_blobs::{
    Addr, BlobError, BlobRef, Body, CdcParams, Dims, FileKey, Mode, ObjectKind, SealOptions, Sealer, SpaceChunkKey,
    direct, inline, object_key, open_chunk, open_file, open_inline, open_manifest, seal, verify_plain,
};
use teisync_foundation::{ErrorKind, TenantId};

/// Deterministic pseudo-random bytes (xorshift), so CDC finds real boundaries.
fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

const SMALL_CHUNK: u32 = 200 * 1024; // spans several 64 KiB segments, not a multiple of them

fn round_trip(plain: &[u8], opts: SealOptions) -> (BlobRef, usize) {
    let (blob, chunks, manifest) = seal(plain, opts).unwrap();
    assert_eq!(blob.size, plain.len() as u64);
    let objects: Vec<_> = chunks.iter().map(|c| c.bytes.clone()).collect();
    assert_eq!(open_file(&blob, &manifest.bytes, &objects).unwrap(), plain);
    // Random access to each chunk, and every address is SHA-256 of the object.
    let m = open_manifest(&blob, &manifest.bytes).unwrap();
    for c in &chunks {
        assert_eq!(c.addr, Addr::of(&c.bytes));
        assert_eq!(open_chunk(&blob, &m, c.index, &c.bytes).unwrap().len(), c.plain_len as usize);
    }
    (blob, chunks.len())
}

#[test]
fn sealed_round_trips_small_empty_exact_and_multi_chunk() {
    let opts = || SealOptions::new("application/octet-stream").with_chunk_size(SMALL_CHUNK);
    assert_eq!(round_trip(b"hello", opts()).1, 1);
    let (empty, n) = round_trip(b"", opts());
    assert_eq!((n, empty.size), (0, 0));
    assert_eq!(round_trip(&data(SMALL_CHUNK as usize, 1), opts()).1, 1);
    assert_eq!(round_trip(&data(SMALL_CHUNK as usize * 3 + 17, 2), opts()).1, 4);
    // A chunk that is an exact multiple of the segment size.
    assert_eq!(round_trip(&data(128 * 1024, 3), SealOptions::new("x/y").with_chunk_size(64 * 1024)).1, 2);
}

#[test]
fn default_chunk_is_four_mib() {
    let (blob, n) = round_trip(&data(4 * 1024 * 1024 + 1, 4), SealOptions::new("video/mp4"));
    assert_eq!(n, 2);
    assert_eq!(blob.mode(), Mode::Sealed);
}

#[test]
fn sealer_yields_chunks_one_at_a_time() {
    let plain = data(SMALL_CHUNK as usize * 2 + 5, 5);
    let mut sealer = Sealer::new(&plain[..], SealOptions::new("a/b").with_chunk_size(SMALL_CHUNK)).unwrap();
    let id = sealer.blob_id();
    let first = sealer.next_chunk().unwrap().unwrap();
    assert_eq!((first.index, first.plain_len), (0, SMALL_CHUNK));
    let rest: Vec<_> = sealer.by_ref().map(Result::unwrap).collect();
    assert_eq!(rest.len(), 2);
    let (blob, manifest) = sealer.finish().unwrap();
    assert_eq!(blob.blob_id, id);
    let mut objects = vec![first.bytes];
    objects.extend(rest.into_iter().map(|c| c.bytes));
    assert_eq!(open_file(&blob, &manifest.bytes, &objects).unwrap(), plain);
}

#[test]
fn finish_before_the_end_is_refused() {
    let plain = data(1000, 6);
    let sealer = Sealer::new(&plain[..], SealOptions::new("a/b")).unwrap();
    assert!(matches!(sealer.finish(), Err(BlobError::Invalid(_))));
}

#[test]
fn tampered_chunk_and_manifest_fail_as_corrupt() {
    let plain = data(SMALL_CHUNK as usize * 2, 7);
    let (blob, chunks, manifest) = seal(&plain[..], SealOptions::new("a/b").with_chunk_size(SMALL_CHUNK)).unwrap();
    let m = open_manifest(&blob, &manifest.bytes).unwrap();

    let mut bad = chunks[0].bytes.clone();
    bad[100] ^= 1;
    let err = open_chunk(&blob, &m, 0, &bad).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    // The right object under the wrong index: address mismatch.
    assert_eq!(open_chunk(&blob, &m, 1, &chunks[0].bytes).unwrap_err().kind(), ErrorKind::Corrupt);

    let mut bad_manifest = manifest.bytes.clone();
    let last = bad_manifest.len() - 1;
    bad_manifest[last] ^= 1;
    assert_eq!(open_manifest(&blob, &bad_manifest).unwrap_err().kind(), ErrorKind::Corrupt);
}

#[test]
fn wrong_key_fails_as_corrupt() {
    let plain = data(SMALL_CHUNK as usize + 9, 8);
    let (blob, chunks, manifest) = seal(&plain[..], SealOptions::new("a/b").with_chunk_size(SMALL_CHUNK)).unwrap();
    let m = open_manifest(&blob, &manifest.bytes).unwrap();
    let mut wrong = blob.clone();
    let Body::Sealed(s) = &mut wrong.body else { panic!("sealed") };
    s.file_key = FileKey::from_bytes([7; 32]);
    assert_eq!(open_manifest(&wrong, &manifest.bytes).unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(open_chunk(&wrong, &m, 0, &chunks[0].bytes).unwrap_err().kind(), ErrorKind::Corrupt);
}

fn small_cdc() -> CdcParams {
    CdcParams { min: 2 * 1024, avg: 8 * 1024, max: 32 * 1024 }
}

fn cdc_addrs(plain: &[u8], key: &SpaceChunkKey) -> (BlobRef, Vec<Addr>) {
    let (blob, chunks, manifest) =
        seal(plain, SealOptions::new("a/b").with_cdc_params(key.clone(), small_cdc())).unwrap();
    let objects: Vec<_> = chunks.iter().map(|c| c.bytes.clone()).collect();
    assert_eq!(open_file(&blob, &manifest.bytes, &objects).unwrap(), plain);
    (blob, chunks.iter().map(|c| c.addr).collect())
}

#[test]
fn cdc_dedupes_within_a_space_only() {
    let plain = data(400 * 1024, 9);
    let space_a = SpaceChunkKey::from_bytes([1; 32]);
    let space_b = SpaceChunkKey::from_bytes([2; 32]);

    let (blob1, a1) = cdc_addrs(&plain, &space_a);
    let (blob2, a2) = cdc_addrs(&plain, &space_a);
    assert_eq!(blob1.mode(), Mode::SealedCdc);
    assert!(a1.len() > 5, "CDC should cut several chunks, got {}", a1.len());
    assert_eq!(a1, a2, "same file twice in one space shares every chunk");
    assert_ne!(blob1.sealed().unwrap().file_key, blob2.sealed().unwrap().file_key);

    let (_, b1) = cdc_addrs(&plain, &space_b);
    let shared: BTreeSet<_> = a1.iter().filter(|a| b1.contains(a)).collect();
    assert!(shared.is_empty(), "no chunk is shared across spaces");

    // An edit near the start leaves most later chunks unchanged within the space.
    let mut edited = plain.clone();
    edited.splice(1000..1000, data(300, 10));
    let (_, e) = cdc_addrs(&edited, &space_a);
    let kept = e.iter().filter(|a| a1.contains(a)).count();
    assert!(kept * 2 > a1.len(), "kept {kept} of {}", a1.len());
}

#[test]
fn cdc_with_default_bounds_round_trips() {
    let key = SpaceChunkKey::random().unwrap();
    let (blob, n) = round_trip(&data(3 * 1024 * 1024, 11), SealOptions::new("a/b").with_cdc(key));
    assert_eq!(blob.mode(), Mode::SealedCdc);
    assert!(n >= 1);
}

#[test]
fn bad_cdc_bounds_are_invalid() {
    let key = SpaceChunkKey::from_bytes([3; 32]);
    let bad = CdcParams { min: 10, avg: 8, max: 4 };
    let err = Sealer::new(&b"x"[..], SealOptions::new("a/b").with_cdc_params(key, bad)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Invalid);
}

#[test]
fn blob_ref_encoding_round_trips() {
    let (mut blob, _, _) = seal(&data(1000, 12)[..], SealOptions::new("image/jpeg").with_name("photo.jpg")).unwrap();
    blob.thumbhash = Some(vec![1, 2, 3]);
    blob.dims = Some(Dims { width: 4032, height: 3024 });
    let thumb = inline(data(500, 13), "image/webp", None).unwrap();
    blob.variants = BTreeMap::from([("thumb".to_owned(), thumb)]);
    let bytes = blob.to_bytes().unwrap();
    assert_eq!(bytes.0[0], 1, "leading version byte");
    assert_eq!(BlobRef::from_bytes(&bytes).unwrap(), blob);

    let d = direct(&b"public reel"[..], "video/mp4", None, Some("https://cdn.example/x".into())).unwrap();
    assert_eq!(BlobRef::from_bytes(&d.to_bytes().unwrap()).unwrap(), d);

    let mut wrong_version = bytes.clone();
    wrong_version.0[0] = 9;
    assert_eq!(BlobRef::from_bytes(&wrong_version).unwrap_err().kind(), ErrorKind::UpgradeRequired);
    let mut trailing = bytes;
    trailing.0.push(0);
    assert_eq!(BlobRef::from_bytes(&trailing).unwrap_err().kind(), ErrorKind::Corrupt);
}

#[test]
fn deep_variants_are_refused() {
    let mut b = inline(vec![1], "a/b", None).unwrap();
    for _ in 0..6 {
        let mut outer = inline(vec![2], "a/b", None).unwrap();
        outer.variants.insert("v".into(), b);
        b = outer;
    }
    assert_eq!(b.to_bytes().unwrap_err().kind(), ErrorKind::Invalid);
}

#[test]
fn debug_hides_the_file_key() {
    let key_bytes = [0xAB; 32];
    let (mut blob, _, _) = seal(&b"secret"[..], SealOptions::new("a/b")).unwrap();
    let Body::Sealed(s) = &mut blob.body else { panic!("sealed") };
    s.file_key = FileKey::from_bytes(key_bytes);
    let shown = format!("{blob:?} {:?}", SpaceChunkKey::from_bytes(key_bytes));
    assert!(shown.contains("FileKey(<redacted>)"), "{shown}");
    // 0xAB is 171: no four bytes of the key may appear, as a byte list or as hex. The blob's random ids contain
    // one or two such bytes now and then, so a shorter run fails on its own.
    assert!(!shown.contains("171, 171, 171, 171") && !shown.to_lowercase().contains("abababab"), "{shown}");
}

#[test]
fn inline_and_direct_helpers() {
    let small = data(16 * 1024, 14);
    let blob = inline(small.clone(), "image/png", Some("icon.png".into())).unwrap();
    assert_eq!(blob.mode(), Mode::Inline);
    assert_eq!(open_inline(&blob).unwrap(), &small[..]);
    assert_eq!(inline(data(16 * 1024 + 1, 15), "image/png", None).unwrap_err().kind(), ErrorKind::TooLarge);

    let file = data(300 * 1024, 16);
    let d = direct(&file[..], "video/mp4", None, None).unwrap();
    assert_eq!((d.mode(), d.size), (Mode::Direct, file.len() as u64));
    verify_plain(&d, &file[..]).unwrap();
    assert_eq!(verify_plain(&d, &file[1..]).unwrap_err().kind(), ErrorKind::Corrupt);
}

#[test]
fn object_keys_lead_with_tenant_and_blob_id() {
    let tenant = TenantId::from_bytes([0xA0; 16]);
    let (blob, chunks, manifest) = seal(&b"abc"[..], SealOptions::new("a/b")).unwrap();
    let id = blob.blob_id.to_hex();
    let t = "a0".repeat(16);
    assert_eq!(
        object_key(tenant, blob.blob_id, ObjectKind::Chunk(chunks[0].addr)).unwrap(),
        format!("{t}/b/{id}/c/{}", chunks[0].addr.to_hex())
    );
    assert_eq!(
        object_key(tenant, blob.blob_id, ObjectKind::Manifest(manifest.addr)).unwrap(),
        format!("{t}/b/{id}/m/{}", manifest.addr.to_hex())
    );
    assert_eq!(object_key(tenant, blob.blob_id, ObjectKind::Variant("thumb")).unwrap(), format!("{t}/b/{id}/v/thumb"));
    assert!(object_key(tenant, blob.blob_id, ObjectKind::Variant("../x")).is_err());
    assert_eq!(manifest.addr.to_hex(), manifest.addr.to_hex().to_lowercase());
}
