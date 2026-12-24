//! What a host app hands the engine through the C ABI (`tsync_v1_*`, design §11.1): `teisync.client.v1` request
//! messages, decoded and converted as `teisync-capi` does before anything runs (its conversions are crate-private,
//! so this runs the same steps: values through `Value::try_from`, series points through `Points::new`). Any bytes
//! decode or fail cleanly, and what converts converts back to the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use teisync_client_proto::ValueMsg;
use teisync_client_proto::pb::{self, write_op};
use teisync_foundation::{Points, Value};

/// A value from the host: converts or is refused, and what converts goes back to the same value.
fn value(m: Option<ValueMsg>) {
    let Some(m) = m else { return };
    if let Ok(v) = Value::try_from(m) {
        let back = Value::try_from(ValueMsg::from(v.clone())).expect("a value's own message converts");
        assert_eq!(back.canonical(), v.canonical());
    }
}

/// A request decodes or fails cleanly, and what decodes encodes to bytes that decode to the same bytes again.
fn decode<M: Message + Default>(b: &[u8]) -> Option<M> {
    let m = M::decode(b).ok()?;
    let bytes = m.encode_to_vec();
    assert_eq!(M::decode(bytes.as_slice()).expect("re-decodes").encode_to_vec(), bytes);
    Some(m)
}

fn write_op(op: pb::WriteOp) {
    use write_op::Op as W;
    match op.op {
        Some(W::Create(c)) => c.fields.into_values().for_each(|v| value(Some(v))),
        Some(W::Set(s) | W::Resolve(s)) => value(s.value),
        Some(W::SetAdd(e) | W::SetRemove(e)) => value(e.elem),
        Some(W::MapSetAdd(e) | W::MapSetRemove(e)) => value(e.elem),
        Some(W::Put(p)) => value(p.value),
        Some(W::KvPut(k)) => value(k.value),
        Some(W::Append(a)) => a.items.into_iter().for_each(|v| value(Some(v))),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, b)) = data.split_first() else { return };
    match which % 7 {
        0 => {
            if let Some(r) = decode::<pb::WriteRequest>(b) {
                r.ops.into_iter().for_each(write_op);
                value(r.mutation.and_then(|m| m.args));
            }
        }
        1 => {
            if let Some(r) = decode::<pb::QueryRequest>(b) {
                r.args.into_iter().for_each(|v| value(Some(v)));
            }
        }
        2 => {
            if let Some(r) = decode::<pb::SubscribeRequest>(b) {
                r.params.into_values().for_each(|v| value(Some(v)));
            }
        }
        3 => {
            if let Some(r) = decode::<pb::SendRequest>(b) {
                value(r.value);
            }
        }
        4 => {
            if let Some(r) = decode::<pb::FetchRequest>(b) {
                value(r.value);
            }
        }
        5 => {
            // Series points from the host: whatever `Points::new` takes packs and reads back the same.
            if let Some(r) = decode::<pb::AppendSeriesRequest>(b)
                && let Some(p) = r.points
                && let Ok(points) = Points::new(p.columns as usize, p.values)
            {
                assert_eq!(Points::decode(&points.encode()).expect("packed points read"), points);
                assert_eq!(Points::new(points.columns(), points.values().to_vec()).expect("takes its own"), points);
            }
        }
        _ => {
            let _ = decode::<pb::OpenRequest>(b);
        }
    }
});
