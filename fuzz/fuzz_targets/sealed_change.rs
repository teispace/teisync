//! Sealed changes (design §7.2) as a server or member checks and opens them: a fuzzed sealed change, or a real one
//! with a bit flipped on the way, is refused (never a panic, never accepted unless it is the real one), and sealing
//! any body opens to the same body, padded to its size class.
#![no_main]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use prost::Message;
use teisync_crypto::keys::{DeviceKeys, EpochKey, Secret, SignPublic};
use teisync_crypto::sealed::{SealInput, SealedChange};
use teisync_foundation::{ChangeId, DeviceId, Hlc, SpaceId};
use teisync_proto::pb;

const SPACE: SpaceId = SpaceId::from_bytes([1; 16]);
const BODY: &[u8] = b"a change set body, encoded and compressed";

struct Fixture {
    key: EpochKey,
    device: DeviceKeys,
    other: SignPublic,
    sealed: SealedChange,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let key = EpochKey::from_bytes(SPACE, 3, Secret::from_bytes([9; 32]));
    let device = DeviceKeys::from_seeds(Secret::from_bytes([10; 32]), Secret::from_bytes([11; 32]));
    let other = DeviceKeys::from_seeds(Secret::from_bytes([12; 32]), Secret::from_bytes([13; 32])).sign_public();
    let sealed = SealedChange::seal(&key, &device, &input(BODY, BTreeMap::from([(1, vec![1, 2, 3])]))).expect("seals");
    Fixture { key, device, other, sealed }
});

fn input(body: &[u8], ext: BTreeMap<u32, Vec<u8>>) -> SealInput<'_> {
    SealInput {
        change_id: ChangeId::from_bytes([4; 16]),
        device: DeviceId::from_bytes([5; 16]),
        device_seq: 7,
        hlc: Hlc::new(1_700_000_000_000, 2),
        collection: "post",
        prev_hash: [6; 32],
        exposed: BTreeMap::from([(2, b"exposed".to_vec())]),
        ext,
        body,
    }
}

/// What the device signed: everything but the server's stamps.
fn signed(s: &SealedChange) -> (&teisync_crypto::sealed::SealedHeader, &[u8; 24], &[u8], &[u8; 64]) {
    (&s.header, &s.nonce, &s.ciphertext, &s.sig)
}

/// A sealed change from the wire is accepted only if it is the one the device sealed.
fn check(s: &SealedChange) {
    let f = &*FIXTURE;
    let real = signed(s) == signed(&f.sealed);
    let device = f.device.sign_public();
    assert_eq!(s.verify(&device).is_ok(), real, "verify took a changed sealed change");
    match s.open(&f.key, &device) {
        Ok(body) => {
            assert!(real, "open took a changed sealed change");
            assert_eq!(body, BODY);
        }
        Err(_) => assert!(!real, "the real sealed change didn't open"),
    }
    assert!(s.verify(&f.other).is_err(), "another device's key checked it");
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    let f = &*FIXTURE;
    match which % 3 {
        0 => {
            // Any sealed change a peer sends.
            if let Ok(m) = pb::SealedChange::decode(rest)
                && let Ok(s) = SealedChange::try_from(m)
            {
                check(&s);
            }
        }
        1 => {
            // The real one with one bit flipped on the way.
            let mut b = pb::SealedChange::from(f.sealed.clone()).encode_to_vec();
            let at = rest.iter().fold(0usize, |a, x| a.wrapping_mul(31).wrapping_add(usize::from(*x)));
            let len = b.len();
            if let Some(byte) = b.get_mut(at % len) {
                *byte ^= 1 << (which / 3 % 8);
            }
            if let Ok(m) = pb::SealedChange::decode(b.as_slice())
                && let Ok(s) = SealedChange::try_from(m)
            {
                check(&s);
            }
        }
        _ => {
            // Any body seals and opens back, padded to its size class.
            let ext = BTreeMap::from([(u32::from(which), rest.iter().take(8).copied().collect())]);
            let s = SealedChange::seal(&f.key, &f.device, &input(rest, ext)).expect("seals");
            assert_eq!(s.open(&f.key, &f.device.sign_public()).expect("opens"), rest);
            let class = u32::from(s.header.size_class);
            let padded = s.ciphertext.len() - 16;
            assert!(
                (8..=16).contains(&class) && padded == 1 << class || class == 17 && padded.is_multiple_of(64 * 1024),
                "size class {class} for {padded} padded bytes"
            );
            let wrong = EpochKey::from_bytes(SPACE, 3, Secret::from_bytes([8; 32]));
            assert!(s.open(&wrong, &f.device.sign_public()).is_err(), "opened with another key");
            // It travels as protobuf and arrives the same.
            let back = SealedChange::try_from(pb::SealedChange::from(s.clone())).expect("reads");
            assert_eq!(back, s);
        }
    }
});
