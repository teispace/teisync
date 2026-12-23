//! Share link bodies and their live copies (#173): what the server hands a link's reader. A fuzzed body or copy,
//! or a real one with a bit flipped, is refused (never a panic, never opened unless it is the real one), and any
//! payload or message seals and opens back, only with its own link, channel, device and sequence number.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_crypto::share::{LiveKey, ShareSecret};
use teisync_foundation::DeviceId;

const PAYLOAD: &[u8] = br#"{"v":1,"type":"text/plain","title":"t","created_ms":1,"body":"aGk="}"#;
const MESSAGE: &[u8] = br#"{"v":1,"at_ms":1,"value":{"lat":1.5}}"#;
const DEVICE: DeviceId = DeviceId::from_bytes([5; 16]);

struct Fixture {
    secret: ShareSecret,
    other: ShareSecret,
    live: LiveKey,
    body: Vec<u8>,
    copy: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let secret = ShareSecret::from_bytes([7; 32]);
    let live = secret.live_key().expect("a live key");
    let body = secret.seal(PAYLOAD).expect("seals");
    let copy = live.seal("ride", DEVICE, 9, MESSAGE).expect("seals");
    Fixture { other: ShareSecret::from_bytes([8; 32]), secret, live, body, copy }
});

/// Only the real body opens, to the real payload.
fn check_body(b: &[u8]) {
    let f = &*FIXTURE;
    match f.secret.open(b) {
        Ok(p) => {
            assert_eq!(b, f.body.as_slice(), "a changed body opened");
            assert_eq!(p, PAYLOAD);
        }
        Err(_) => assert_ne!(b, f.body.as_slice(), "the real body didn't open"),
    }
    assert!(f.other.open(b).is_err(), "another link's secret opened it");
}

/// Only the real copy opens, to the real message, and only where it was sealed.
fn check_copy(c: &[u8]) {
    let f = &*FIXTURE;
    match f.live.open("ride", DEVICE, 9, c) {
        Ok(m) => {
            assert_eq!(c, f.copy.as_slice(), "a changed copy opened");
            assert_eq!(m, MESSAGE);
        }
        Err(_) => assert_ne!(c, f.copy.as_slice(), "the real copy didn't open"),
    }
    assert!(f.live.open("ride", DEVICE, 10, c).is_err(), "opened at another seq");
    assert!(f.live.open("rid", DEVICE, 9, c).is_err(), "opened on another channel");
    // The body's key isn't the live key.
    assert!(f.secret.open(c).is_err(), "a live copy opened as a body");
}

fn flipped(real: &[u8], at: &[u8], bit: u8) -> Vec<u8> {
    let mut b = real.to_vec();
    let i = at.iter().fold(0usize, |a, x| a.wrapping_mul(31).wrapping_add(usize::from(*x))) % b.len();
    b[i] ^= 1 << (bit % 8);
    b
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    let f = &*FIXTURE;
    match which % 5 {
        0 => check_body(rest),
        1 => check_copy(rest),
        2 => check_body(&flipped(&f.body, rest, which / 5)),
        3 => check_copy(&flipped(&f.copy, rest, which / 5)),
        _ => {
            // Any payload and message seal and open back.
            let body = f.secret.seal(rest).expect("seals");
            assert_eq!(f.secret.open(&body).expect("opens"), rest);
            let channel = String::from_utf8_lossy(rest.get(..8).unwrap_or(rest));
            let seq = u64::from(which);
            let copy = f.live.seal(&channel, DEVICE, seq, rest).expect("seals");
            assert_eq!(f.live.open(&channel, DEVICE, seq, &copy).expect("opens"), rest);
            assert!(f.live.open(&channel, DeviceId::from_bytes([6; 16]), seq, &copy).is_err(), "another device");
            assert_eq!(f.live.id(), f.secret.id());
        }
    }
});
