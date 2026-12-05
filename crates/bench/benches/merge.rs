//! Merge: applying ops to a record, in order and out of order, for each kind.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Stamp, Value};
use teisync_merge::{DeletePolicy, MergeKind, Op, Record};

const C: CollectionId = CollectionId(1);

#[allow(clippy::unnecessary_wraps)] // the signature `Record::apply` takes
fn kind_of(t: FieldTag) -> Option<MergeKind> {
    Some(match t.0 {
        3 => MergeKind::Counter,
        4 => MergeKind::Set,
        5 => MergeKind::Map,
        6 => MergeKind::Max,
        _ => MergeKind::Lww,
    })
}

/// `n` ops of one kind on one record, from 4 devices, with their stamps.
fn ops(rec: RecordId, kind: u32, n: usize) -> Vec<(Op, Stamp, ChangeId)> {
    let devices: Vec<DeviceId> = (0..4).map(|_| DeviceId::new_random()).collect();
    (0..n)
        .map(|i| {
            let tag = FieldTag(kind);
            let op = match kind {
                1 => Op::Set { coll: C, rec, tag, value: Value::Text(format!("title {i}")) },
                3 => Op::Add { coll: C, rec, tag, delta: 1 },
                4 => Op::SetAdd { coll: C, rec, tag, elem: Value::Text(format!("tag{}", i % 32)) },
                5 => Op::Put { coll: C, rec, tag, key: format!("k{}", i % 32), value: Value::I64(i as i64) },
                _ => Op::Set { coll: C, rec, tag, value: Value::F64(i as f64) },
            };
            let stamp = Stamp::new(Hlc::new(1_000_000 + i as u64, 0), devices[i % 4]);
            (op, stamp, ChangeId::new_random())
        })
        .collect()
}

fn apply(c: &mut Criterion) {
    let mut g = c.benchmark_group("merge/apply");
    let n = 1000;
    g.throughput(Throughput::Elements(n as u64));
    for (kind, name) in [(1, "lww"), (3, "counter"), (4, "set"), (5, "map"), (6, "max")] {
        let rec = RecordId::new_v7(1_000_000);
        let in_order = ops(rec, kind, n);
        let mut shuffled = in_order.clone();
        // A fixed shuffle: reversed halves interleaved.
        shuffled.reverse();
        shuffled.rotate_left(n / 3);
        for (order, list) in [("in order", &in_order), ("out of order", &shuffled)] {
            g.bench_function(format!("{name}, {n} ops {order}"), |b| {
                b.iter_batched(
                    || Record::new(C, rec),
                    |mut r| {
                        for (op, stamp, change) in list {
                            r.apply(op, *stamp, *change, &kind_of, DeletePolicy::default()).unwrap();
                        }
                        black_box(r)
                    },
                    BatchSize::SmallInput,
                );
            });
        }
    }
    g.finish();
}

criterion_group!(benches, apply);
criterion_main!(benches);
