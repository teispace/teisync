//! The frozen `BlobRef` encoding: any bytes read or fail cleanly, and what reads writes back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_blobs::BlobRef;
use teisync_foundation::BlobRefBytes;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = BlobRef::from_bytes(&BlobRefBytes(data.to_vec())) {
        let bytes = b.to_bytes().expect("a read ref writes");
        assert_eq!(BlobRef::from_bytes(&bytes).expect("and reads again"), b);
    }
});
