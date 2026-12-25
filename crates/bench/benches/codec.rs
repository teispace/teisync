//! The frame codec: a page of changes as the server sends it (wire mapping, protobuf, zstd) and back.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use teisync_bench::Changes;
use teisync_client::{Envelope, Incoming, Outgoing};
use teisync_foundation::{Seq, SpaceId};
use teisync_proto::{decode_frame, encode_frame};
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec};

fn page(n: usize, body: usize) -> Incoming {
    let space = SpaceId::new_v7(1);
    let changes = Changes::new(space, body)
        .take(n)
        .into_iter()
        .enumerate()
        .map(|(i, cs)| (Seq(i as u64 + 1), Envelope::Plain(cs)));
    Incoming::Changes { space, after: Seq::ZERO, changes: changes.collect() }
}

fn codec(c: &mut Criterion) {
    let mut g = c.benchmark_group("codec");
    let epoch = [7u8; 16];
    for (n, body) in [(1usize, 100usize), (100, 200), (500, 1000)] {
        let msg = page(n, body);
        let bytes = encode_frame(&ServerCodec::new().encode(msg.clone(), epoch).unwrap());
        g.throughput(Throughput::Elements(n as u64));
        let label = format!("{n} changes, {body} B bodies ({} B on the wire)", bytes.len());
        g.bench_function(format!("encode page: {label}"), |b| {
            let mut sc = ServerCodec::new();
            b.iter(|| black_box(encode_frame(&sc.encode(msg.clone(), epoch).unwrap())));
        });
        g.bench_function(format!("decode page: {label}"), |b| {
            let mut cc = ClientCodec::new("token", "bench/1");
            b.iter(|| black_box(cc.decode(decode_frame(&bytes).unwrap()).unwrap()));
        });
    }
    // A push the other way.
    let space = SpaceId::new_v7(1);
    let push = Outgoing::Push {
        space,
        changes: Changes::new(space, 200).take(100).into_iter().map(Envelope::Plain).collect(),
        again: 0,
    };
    let bytes = encode_frame(&ClientCodec::new("token", "bench/1").encode(push.clone()).unwrap());
    g.throughput(Throughput::Elements(100));
    let label = format!("100 changes, 200 B bodies ({} B on the wire)", bytes.len());
    g.bench_function(format!("encode push: {label}"), |b| {
        let mut cc = ClientCodec::new("token", "bench/1");
        b.iter(|| black_box(encode_frame(&cc.encode(push.clone()).unwrap())));
    });
    g.bench_function(format!("decode push: {label}"), |b| {
        let mut sc = ServerCodec::new();
        b.iter(|| {
            let f = sc.decode(decode_frame(&bytes).unwrap()).unwrap();
            assert!(matches!(f, Some(ClientFrame::Msg(_))));
            black_box(f)
        });
    });
    g.finish();
}

criterion_group!(benches, codec);
criterion_main!(benches);
