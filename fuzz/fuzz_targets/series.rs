//! Packed series points (design §9b): any bytes read or fail cleanly, and what reads packs back to points that
//! read the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_foundation::Points;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = Points::decode(data) {
        let again = Points::decode(&p.encode()).expect("packed points read");
        assert_eq!(again, p);
    }
});
