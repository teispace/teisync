//! Client and server codecs agree, through real frame bytes.
#![allow(clippy::unwrap_used, clippy::panic)]

use teisync_client::{Incoming, Outgoing, PushOutcome};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, Hlc, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op};
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec, decode_frame, encode_frame};

fn change(space: SpaceId) -> ChangeSet {
    ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: DeviceId::new_random(),
        device_seq: DeviceSeq(1),
        base_seq: Seq(0),
        hlc: Hlc::new(5, 1),
        schema: 1,
        mutation: None,
        ops: vec![Op::Delete { coll: CollectionId(1), rec: RecordId::new_v7(1) }],
    }
}

fn to_server(c: &mut ClientCodec, s: &mut ServerCodec, m: Outgoing) -> ClientFrame {
    let bytes = encode_frame(&c.encode(m).unwrap());
    s.decode(decode_frame(&bytes).unwrap()).unwrap().unwrap()
}

fn to_client(c: &mut ClientCodec, s: &mut ServerCodec, m: Incoming) -> Incoming {
    let bytes = encode_frame(&s.encode(m, [9; 16]).unwrap());
    c.decode(decode_frame(&bytes).unwrap()).unwrap().unwrap()
}

#[test]
fn every_message_survives_the_wire() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    let device = DeviceId::new_random();

    let hello = Outgoing::Hello { device, schema: 3, cursors: vec![(space, Seq(4))] };
    match to_server(&mut c, &mut s, hello.clone()) {
        ClientFrame::Hello { msg, auth_token, .. } => assert_eq!((msg, auth_token.as_str()), (hello, "token")),
        other @ ClientFrame::Msg(_) => panic!("{other:?}"),
    }
    let welcome = Incoming::Welcome { server_ms: 77, spaces: vec![space] };
    assert_eq!(to_client(&mut c, &mut s, welcome.clone()), welcome);
    assert_eq!(c.backend_epoch(), [9; 16]);

    let cs = change(space);
    let push = Outgoing::Push { space, changes: vec![cs.clone()] };
    assert_eq!(to_server(&mut c, &mut s, push.clone()), ClientFrame::Msg(push));
    let result = Incoming::PushResult {
        space,
        results: vec![(
            cs.change_id,
            PushOutcome::Rejected { kind: ErrorKind::Forbidden, message: "no".into(), retryable: false },
        )],
    };
    assert_eq!(to_client(&mut c, &mut s, result.clone()), result);

    let pull = Outgoing::Pull { space, after: Seq(7) };
    assert_eq!(to_server(&mut c, &mut s, pull.clone()), ClientFrame::Msg(pull));
    for m in [
        Incoming::Changes { space, after: Seq(7), changes: vec![(Seq(8), cs)] },
        Incoming::Changes { space, after: Seq(8), changes: vec![] },
        Incoming::Poke { space, seq: Seq(9) },
        Incoming::Pong { server_ms: 5 },
        Incoming::Error { kind: ErrorKind::Unauthorized, message: "expired".into() },
    ] {
        assert_eq!(to_client(&mut c, &mut s, m.clone()), m);
    }
    assert_eq!(to_server(&mut c, &mut s, Outgoing::Ping), ClientFrame::Msg(Outgoing::Ping));
}
