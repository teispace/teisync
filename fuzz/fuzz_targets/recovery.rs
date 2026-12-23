//! What a server stores or relays for recovery and invitations, and the codes people type: any input reads or
//! fails cleanly, and what reads writes back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_crypto::invite::{InviteClaim, InviteCode};
use teisync_crypto::notice::notice_header;
use teisync_crypto::recovery::{Envelope, PasskeyWrap, RecoveryCode};

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = Envelope::from_bytes(data) {
        let b = e.to_bytes().expect("writes");
        assert_eq!(Envelope::from_bytes(&b).expect("reads"), e);
    }
    if let Ok(w) = PasskeyWrap::from_bytes(data) {
        let b = w.to_bytes().expect("writes");
        assert_eq!(PasskeyWrap::from_bytes(&b).expect("reads"), w);
    }
    if let Some(c) = InviteClaim::from_bytes(data) {
        let b = c.to_bytes().expect("writes");
        assert_eq!(InviteClaim::from_bytes(&b).expect("reads"), c);
    }
    let _ = notice_header(data);
    if let Ok(s) = std::str::from_utf8(data) {
        // A typed code reads to the same code once shown and typed again.
        if let Ok(c) = RecoveryCode::parse(s) {
            let shown = c.display();
            assert_eq!(RecoveryCode::parse(&shown).expect("reads").display(), shown);
        }
        if let Ok(c) = InviteCode::parse(s) {
            let shown = c.display();
            assert_eq!(InviteCode::parse(&shown).expect("reads").display(), shown);
        }
    }
});
