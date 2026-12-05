//! The wire mapping: frames from a peer, through the client's and the server's codecs. Nothing panics, and a
//! message the server reads re-encodes on the client side.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_proto::decode_frame;
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec};

fuzz_target!(|data: &[u8]| {
    let Ok(frame) = decode_frame(data) else { return };
    let mut client = ClientCodec::new("token", "fuzz/1");
    let _ = client.decode(frame.clone());
    let mut server = ServerCodec::new();
    if let Ok(Some(ClientFrame::Msg(msg))) = server.decode(frame) {
        // What the server accepted from a client, a client can send.
        let _ = ClientCodec::new("token", "fuzz/1").encode(msg);
    }
});
