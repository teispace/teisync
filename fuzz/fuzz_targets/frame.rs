//! The frame codec: any bytes decode or fail cleanly (bounded, no zip bomb), and a decoded frame survives
//! encode then decode unchanged.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_proto::{decode_frame, encode_frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = decode_frame(data) {
        let again = decode_frame(&encode_frame(&frame)).expect("an encoded frame decodes");
        assert_eq!(again, frame);
    }
});
