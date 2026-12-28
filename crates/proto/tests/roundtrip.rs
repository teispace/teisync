//! Quick tests: engine types survive the trip through protobuf, and the frame codec bounds what it decodes.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;
use teisync_foundation::{
    BlobRefBytes, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq, SeriesKey,
    SpaceId, Stamp, Value,
};
use teisync_merge::{ChangeSet, FieldState, MutationCall, Op, Record, SeriesChunk, SeriesIndex, SetElement, Tally};
use teisync_proto::pb::{self, ChangeSetMsg, ErrorCode, Frame, OpMsg, RecordMsg, frame::Body};
use teisync_proto::{
    COMPRESS_ABOVE, EXT_KV, EXT_SERIES, MAX_FRAME_BYTES, ProtoError, decode_frame, encode_frame, kv_ext, kv_from_ext,
    series_ext, series_from_ext,
};

fn every_value() -> Value {
    let mut map = BTreeMap::new();
    map.insert("a".to_owned(), Value::I64(-7));
    map.insert("b".to_owned(), Value::List(vec![Value::Null, Value::Bool(true)]));
    Value::List(vec![
        Value::Null,
        Value::Bool(false),
        Value::I64(i64::MIN),
        Value::F64(-1.5),
        Value::Text("héllo".into()),
        Value::Bytes(vec![0, 1, 2]),
        Value::Uuid([9; 16]),
        Value::Map(map),
        Value::Blob(BlobRefBytes(vec![4, 5])),
    ])
}

fn every_op() -> Vec<Op> {
    let coll = CollectionId(12);
    let rec = RecordId::from_bytes([1; 16]);
    let tag = FieldTag(3);
    vec![
        Op::Create { coll, rec, fields: vec![(FieldTag(1), "title".into()), (FieldTag(2), every_value())] },
        Op::Set { coll, rec, tag, value: Value::F64(42.5) },
        Op::Resolve { coll, rec, tag, value: Value::Null },
        Op::Add { coll, rec, tag, delta: -3 },
        Op::SetAdd { coll, rec, tag, elem: "x".into() },
        Op::SetRemove {
            coll,
            rec,
            tag,
            elem: "x".into(),
            observed: vec![ChangeId::from_bytes([2; 16]), ChangeId::from_bytes([3; 16])],
        },
        Op::Put { coll, rec, tag, key: "k".into(), value: Value::Uuid([5; 16]) },
        Op::Del { coll, rec, tag, key: "k".into() },
        Op::Append { coll, rec, items: vec![Value::I64(1), Value::I64(2)], series: None },
        Op::Append {
            coll,
            rec,
            items: Vec::new(),
            series: Some(SeriesChunk { parent: RecordId::from_bytes([8; 16]), seq: 3, points: vec![1, 1, 1, 0, 4] }),
        },
        Op::Text { coll, rec, tag, update: vec![7, 7, 7] },
        Op::Delete { coll, rec },
        Op::Restore { coll, rec },
        Op::Move { coll, rec, to_space: SpaceId::from_bytes([6; 16]) },
        Op::KvPut { coll, key: b"theme".to_vec(), value: "dark".into(), expires_at: Some(1_700_000_000_000) },
        Op::KvPut { coll, key: b"flag".to_vec(), value: Value::Bool(true), expires_at: None },
        Op::KvDel { coll, key: b"theme".to_vec() },
        Op::DeleteSeries { coll, parent: RecordId::from_bytes([8; 16]) },
        Op::Reset { coll, rec, tag, generation: 3, value: Value::I64(-7) },
        Op::MapAdd { coll, rec, tag, key: "yes".into(), delta: -2 },
        Op::MapSetAdd { coll, rec, tag, key: "👍".into(), elem: Value::Uuid([4; 16]) },
        Op::MapSetRemove {
            coll,
            rec,
            tag,
            key: "👍".into(),
            elem: Value::Uuid([4; 16]),
            observed: vec![ChangeId::from_bytes([2; 16])],
        },
        Op::Redirect { coll, rec, to: RecordId::from_bytes([1; 16]) },
    ]
}

fn change_set() -> ChangeSet {
    ChangeSet {
        change_id: ChangeId::from_bytes([10; 16]),
        space_id: SpaceId::from_bytes([11; 16]),
        device_id: DeviceId::from_bytes([12; 16]),
        device_seq: DeviceSeq(5),
        base_seq: Seq(99),
        hlc: Hlc::new(1_700_000_000_123, 4),
        schema: 3,
        mutation: Some(MutationCall { name: "task.finish".into(), version: 2, args: every_value() }),
        ops: every_op(),
    }
}

#[test]
fn every_op_round_trips() {
    for op in every_op() {
        let msg = OpMsg::try_from(op.clone()).unwrap();
        let bytes = msg.encode_to_vec();
        let back = Op::try_from(OpMsg::decode(bytes.as_slice()).unwrap()).unwrap();
        assert_eq!(back, op);
    }
}

#[test]
fn series_index_round_trips_through_ext() {
    let (coll, parent) = (CollectionId(4), RecordId::from_bytes([8; 16]));
    let chunk = |seq| Op::Append {
        coll,
        rec: RecordId::from_bytes([9; 16]),
        items: Vec::new(),
        series: Some(SeriesChunk { parent, seq, points: vec![1] }),
    };
    let key = SeriesKey { coll, parent };
    // Only chunks of one series: indexed by its first chunk.
    let index = teisync_merge::series_index(&[chunk(5), chunk(4)]);
    assert_eq!(index, SeriesIndex { chunk: Some((key, 4)), deleted: Vec::new() });
    // A chunk beside another op isn't indexed (the change must stay in the log); a delete always is.
    let del = Op::DeleteSeries { coll, parent };
    let index = teisync_merge::series_index(&[chunk(1), del.clone(), del]);
    assert_eq!(index, SeriesIndex { chunk: None, deleted: vec![key] });
    let mut ext = BTreeMap::new();
    ext.insert(EXT_SERIES, series_ext(&index).unwrap());
    assert_eq!(series_from_ext(&ext).unwrap(), index);
    // Nothing to say: no entry; an entry that says nothing is refused.
    assert_eq!(series_ext(&SeriesIndex::default()), None);
    assert_eq!(series_from_ext(&BTreeMap::new()).unwrap(), SeriesIndex::default());
    // The kv index: a collection and a 16-byte blinded key.
    let mut kv = BTreeMap::new();
    assert_eq!(kv_from_ext(&kv).unwrap(), None);
    kv.insert(EXT_KV, kv_ext(CollectionId(5), [7; 16]));
    assert_eq!(kv_from_ext(&kv).unwrap(), Some((CollectionId(5), [7; 16])));
    kv.insert(EXT_KV, teisync_proto::pb::KvIndexMsg { coll: 5, key: vec![1; 3] }.encode_to_vec());
    assert!(kv_from_ext(&kv).is_err());
    ext.insert(EXT_SERIES, Vec::new());
    assert!(series_from_ext(&ext).is_err());
}

#[test]
fn change_set_round_trips() {
    let cs = change_set();
    let bytes = ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec();
    let back = ChangeSet::try_from(ChangeSetMsg::decode(bytes.as_slice()).unwrap()).unwrap();
    assert_eq!(back, cs);

    let mut plain = change_set();
    plain.mutation = None;
    let back = ChangeSet::try_from(ChangeSetMsg::try_from(plain.clone()).unwrap()).unwrap();
    assert_eq!(back, plain);
}

#[test]
fn record_state_round_trips() {
    let st = |ms, d| Stamp::new(Hlc::new(ms, 0), DeviceId::from_bytes([d; 16]));
    let c1 = ChangeId::from_bytes([1; 16]);
    let c2 = ChangeId::from_bytes([2; 16]);
    let x = Value::from("x");
    let mut fields = BTreeMap::new();
    fields.insert(FieldTag(1), FieldState::Register { value: "t".into(), stamp: st(1, 1) });
    fields.insert(
        FieldTag(2),
        FieldState::Review {
            value: Value::I64(1),
            stamp: st(2, 1),
            conflicts: BTreeMap::from([(st(2, 2), 2.into())]),
            resolved: st(1, 3),
        },
    );
    fields.insert(FieldTag(3), FieldState::Counter(Tally { total: 7, recent: BTreeMap::from([(c1, 4), (c2, -1)]) }));
    let mut el = SetElement::new(&x);
    el.adds = BTreeSet::from([c1, c2]);
    el.removed = BTreeSet::from([ChangeId::from_bytes([3; 16])]);
    fields.insert(FieldTag(4), FieldState::Set(BTreeMap::from([(x.canonical(), el)])));
    fields.insert(
        FieldTag(5),
        FieldState::Map(BTreeMap::from([("a".into(), (st(3, 1), Some(Value::Null))), ("b".into(), (st(4, 1), None))])),
    );
    fields.insert(FieldTag(6), FieldState::Ranked { value: Value::I64(4), stamp: st(4, 2), generation: 2 });
    fields
        .insert(FieldTag(7), FieldState::Claim { value: "bob".into(), stamp: st(5, 1), seq: Some(Seq(9)), change: c1 });
    fields.insert(FieldTag(8), FieldState::Claim { value: "ana".into(), stamp: st(6, 1), seq: None, change: c2 });
    fields.insert(
        FieldTag(9),
        FieldState::MapCounter(BTreeMap::from([
            ("yes".into(), Tally { total: 3, recent: BTreeMap::from([(c1, 2)]) }),
            ("no".into(), Tally { total: 0, recent: BTreeMap::from([(c2, -1)]) }),
        ])),
    );
    let mut el = SetElement::new(&x);
    el.adds = BTreeSet::from([c2]);
    el.removed = BTreeSet::from([c1]);
    fields.insert(
        FieldTag(10),
        FieldState::MapSet(BTreeMap::from([
            ("👍".into(), BTreeMap::from([(x.canonical(), el)])),
            ("❤️".into(), BTreeMap::new()),
        ])),
    );
    let rec = Record {
        coll: CollectionId(7),
        id: RecordId::from_bytes([8; 16]),
        created: Some(st(1, 1)),
        updated: st(4, 1),
        deleted: (true, st(5, 2)),
        moved_to: Some(SpaceId::from_bytes([3; 16])),
        fields,
        redirect: Some(RecordId::from_bytes([2; 16])),
    };
    let bytes = RecordMsg::from(rec.clone()).encode_to_vec();
    assert_eq!(Record::try_from(RecordMsg::decode(bytes.as_slice()).unwrap()).unwrap(), rec);

    let fresh = Record::new(CollectionId(1), RecordId::from_bytes([1; 16]));
    assert_eq!(Record::try_from(RecordMsg::from(fresh.clone())).unwrap(), fresh);
}

#[test]
fn bad_ids_and_missing_fields_are_rejected() {
    let mut msg = ChangeSetMsg::try_from(change_set()).unwrap();
    msg.space_id = vec![1, 2, 3];
    let err = ChangeSet::try_from(msg).unwrap_err();
    assert_eq!(err, ProtoError::IdLength { field: "ChangeSetMsg.space_id", len: 3 });
    assert_eq!(err.kind(), ErrorKind::Invalid);

    let mut op = OpMsg::try_from(every_op().remove(5)).unwrap();
    if let Some(pb::op_msg::Op::SetRemove(o)) = &mut op.op {
        o.observed.push(vec![0; 17]);
    }
    assert!(matches!(Op::try_from(op), Err(ProtoError::IdLength { len: 17, .. })));

    assert_eq!(Op::try_from(OpMsg { op: None, unknown: Vec::new() }), Err(ProtoError::Missing("OpMsg.op")));
    let uuid = pb::ValueMsg { kind: Some(pb::value_msg::Kind::UuidValue(vec![1; 15])) };
    assert!(matches!(Value::try_from(uuid), Err(ProtoError::IdLength { len: 15, .. })));
}

#[test]
fn error_codes_match_error_kinds() {
    use ErrorKind as K;
    for k in [
        K::Retry,
        K::Conflict,
        K::NotFound,
        K::Unauthorized,
        K::Forbidden,
        K::Quota,
        K::Invalid,
        K::TooLarge,
        K::ClockAhead,
        K::MustResync,
        K::UpgradeRequired,
        K::Corrupt,
        K::Io,
        K::Unsupported,
        K::Internal,
    ] {
        let code = ErrorCode::from(k);
        assert_eq!(code.as_str_name().strip_prefix("ERROR_CODE_").unwrap().to_lowercase(), k.code());
        assert_eq!(ErrorCode::kind_of(code as i32), Ok(k));
    }
    assert!(ErrorCode::kind_of(0).is_err());
    assert!(ErrorCode::kind_of(999).is_err());
}

fn push_frame() -> Frame {
    let change = pb::ChangeEnvelope {
        body: Some(pb::change_envelope::Body::Plain(ChangeSetMsg::try_from(change_set()).unwrap())),
    };
    Frame { body: Some(Body::Push(pb::Push { request_id: 1, changes: vec![change; 8], again: 0 })) }
}

#[test]
fn small_frames_stay_plain() {
    let frame = Frame { body: Some(Body::Ping(pb::Ping { nonce: 3, time_ms: 4 })) };
    let bytes = encode_frame(&frame);
    assert_eq!(bytes[0], 0);
    assert_eq!(decode_frame(&bytes).unwrap(), frame);
}

#[test]
fn large_frames_are_compressed() {
    let frame = push_frame();
    assert!(frame.encoded_len() > COMPRESS_ABOVE);
    let bytes = encode_frame(&frame);
    assert_eq!(bytes[0], 1);
    assert!(bytes.len() < frame.encoded_len());
    assert_eq!(decode_frame(&bytes).unwrap(), frame);
}

#[test]
fn bad_and_oversized_frames_are_rejected() {
    assert_eq!(decode_frame(&[]), Err(ProtoError::Empty));
    assert_eq!(decode_frame(&[2, 0]), Err(ProtoError::Encoding(2)));
    assert!(matches!(decode_frame(&[1, 1, 2, 3]), Err(ProtoError::Decompress(_))));
    assert!(matches!(decode_frame(&[0, 0xff, 0xff]), Err(ProtoError::Decode(_))));

    // A plain frame over the limit.
    let mut big = vec![0u8; MAX_FRAME_BYTES + 2];
    big[0] = 0;
    assert_eq!(decode_frame(&big), Err(ProtoError::TooLarge { limit: MAX_FRAME_BYTES }));

    // A zip bomb: a few KiB that would expand past the limit.
    let bomb = zstd::bulk::compress(&vec![0u8; MAX_FRAME_BYTES + 1], 19).unwrap();
    assert!(bomb.len() < 64 * 1024);
    let mut framed = vec![1u8];
    framed.extend_from_slice(&bomb);
    assert_eq!(decode_frame(&framed), Err(ProtoError::TooLarge { limit: MAX_FRAME_BYTES }));
}

/// An op from a newer build: `OpMsg` field 99, which this build doesn't declare.
#[derive(Clone, PartialEq, prost::Message)]
struct FutureOpMsg {
    #[prost(message, optional, tag = "99")]
    reset: Option<FutureReset>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct FutureReset {
    #[prost(uint32, tag = "1")]
    coll: u32,
    #[prost(bytes = "vec", tag = "2")]
    rec: Vec<u8>,
    #[prost(uint64, tag = "3")]
    generation: u64,
    #[prost(sint64, tag = "4")]
    value: i64,
}

fn future_op() -> Vec<u8> {
    FutureOpMsg { reset: Some(FutureReset { coll: 12, rec: vec![1; 16], generation: 300, value: -5 }) }.encode_to_vec()
}

#[test]
fn an_unknown_op_is_kept_and_written_back_unchanged() {
    // A newer device's change: known ops around one this build doesn't know.
    let mut msg = ChangeSetMsg::try_from(change_set()).unwrap();
    msg.ops.insert(1, OpMsg::decode(future_op().as_slice()).unwrap());
    let wire = msg.encode_to_vec();

    let cs = ChangeSet::try_from(ChangeSetMsg::decode(wire.as_slice()).unwrap()).unwrap();
    assert_eq!(cs.ops.len(), every_op().len() + 1);
    assert_eq!(cs.ops[1], Op::Unknown { bytes: future_op() });
    assert_eq!(cs.ops[0], every_op()[0], "the known ops are read as before");
    assert_eq!(ChangeSetMsg::try_from(cs).unwrap().encode_to_vec(), wire, "passed on byte for byte");

    // Bytes that don't read back as an unknown op aren't sent.
    let known = OpMsg::try_from(every_op().remove(1)).unwrap().encode_to_vec();
    for bytes in [Vec::new(), known, vec![0xff]] {
        assert!(OpMsg::try_from(Op::Unknown { bytes }).is_err());
    }
}

#[test]
fn an_unknown_field_state_is_kept_and_written_back_unchanged() {
    // FieldStateMsg field 99: a state from a newer build.
    #[derive(Clone, PartialEq, prost::Message)]
    struct FutureState {
        #[prost(message, optional, tag = "99")]
        ranked: Option<FutureReset>,
    }
    let state = FutureState { ranked: Some(FutureReset { coll: 0, rec: vec![2; 16], generation: 4, value: 9 }) };
    let mut rec = Record::new(CollectionId(7), RecordId::from_bytes([8; 16]));
    rec.fields.insert(FieldTag(1), FieldState::Register { value: "t".into(), stamp: Stamp::default() });
    let mut msg = RecordMsg::from(rec);
    msg.fields.insert(2, pb::FieldStateMsg::decode(state.encode_to_vec().as_slice()).unwrap());
    let wire = msg.encode_to_vec();

    let back = Record::try_from(RecordMsg::decode(wire.as_slice()).unwrap()).unwrap();
    assert_eq!(back.fields.get(&FieldTag(2)), Some(&FieldState::Unknown(state.encode_to_vec())));
    assert_eq!(back.get(FieldTag(2)), Some(Value::Null));
    assert_eq!(back.get(FieldTag(1)), Some("t".into()));
    assert_eq!(RecordMsg::from(back).encode_to_vec(), wire, "passed on byte for byte");
}
