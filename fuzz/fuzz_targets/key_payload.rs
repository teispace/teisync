//! Key events, account cards, account boxes and device-link answers as devices post them: any bytes read or fail
//! cleanly, and what reads writes back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_crypto::delivery::{AccountBox, AccountCard, KeyPayload};
use teisync_crypto::link::{LinkAnswer, parse_payload};

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = KeyPayload::from_bytes(data) {
        let b = p.to_bytes().expect("writes");
        assert_eq!(KeyPayload::from_bytes(&b).expect("reads"), p);
        let _ = p.epoch();
    }
    if let Ok(c) = AccountCard::from_bytes(data) {
        let _ = c.verify();
    }
    if let Ok(b) = AccountBox::from_bytes(data) {
        let _ = (b.generation(), b.boxk(), b.devices().count());
    }
    if let Ok(a) = LinkAnswer::from_bytes(data) {
        let b = a.to_bytes().expect("writes");
        assert_eq!(LinkAnswer::from_bytes(&b).expect("reads"), a);
        let _ = a.verify(&[0; 32]);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_payload(s);
    }
});
