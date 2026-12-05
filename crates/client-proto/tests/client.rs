//! The client API's error codes agree with the sync protocol's, and messages round-trip.
#![allow(clippy::unwrap_used)]

use prost::Message;
use teisync_client_proto::pb::{self, ErrorCode, Method, WriteOp, WriteRequest, write_op};
use teisync_foundation::{ErrorKind, Value};

#[test]
fn error_codes_match_the_sync_protocol() {
    for kind in ErrorKind::ALL {
        let client = ErrorCode::from(kind);
        let sync = teisync_proto::pb::ErrorCode::from(kind);
        assert_eq!(client as i32, sync as i32, "{kind:?}");
        assert_eq!(client.as_str_name().trim_start_matches("ERROR_CODE_").to_lowercase(), kind.code());
    }
}

#[test]
fn method_ids_are_frozen() {
    let ids = [
        (Method::Open, 1),
        (Method::Start, 2),
        (Method::Stop, 3),
        (Method::SetToken, 4),
        (Method::Write, 5),
        (Method::Get, 6),
        (Method::List, 7),
        (Method::KvGet, 8),
        (Method::Query, 9),
        (Method::Status, 10),
        (Method::Changes, 11),
        (Method::Close, 12),
    ];
    for (m, id) in ids {
        assert_eq!(m as i32, id, "{m:?}");
    }
}

#[test]
fn a_write_round_trips() {
    let req = WriteRequest {
        space: vec![1; 16],
        ops: vec![WriteOp {
            op: Some(write_op::Op::Create(write_op::Create {
                collection: "note".into(),
                id: vec![],
                fields: [("body".to_owned(), Value::from("hi").into())].into(),
            })),
        }],
        mutation: None,
    };
    let back = WriteRequest::decode(req.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back, req);
    let err = pb::Error::new(ErrorKind::NotFound, "no such note");
    assert_eq!(err.code(), ErrorCode::NotFound);
}
