//! Series (ride tracks): packing points, writing a chunk to the device store, and reading a range back. Each
//! benchmark handles 1,000 points of five columns (time, latitude, longitude, altitude, speed), the shape of a GPS
//! track at 1 Hz.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::hint::black_box;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use teisync_bench::{Wall, schema, track};
use teisync_foundation::{Points, SpaceId};
use teisync_store::{SeriesRange, Store};

const POINTS: i64 = 1000;

fn packing(c: &mut Criterion) {
    let points = track(0, POINTS);
    let packed = points.encode();
    println!(
        "series: {POINTS} points, {} values, {} bytes packed ({:.2} bytes a value, {:.1} bytes a point; {} bytes raw)",
        points.values().len(),
        packed.len(),
        packed.len() as f64 / points.values().len() as f64,
        packed.len() as f64 / POINTS as f64,
        points.values().len() * 8,
    );
    let mut g = c.benchmark_group("series/points");
    g.throughput(Throughput::Elements(POINTS as u64));
    g.bench_function("encode 1000 points", |b| b.iter(|| black_box(&points).encode()));
    g.bench_function("decode 1000 points", |b| b.iter(|| Points::decode(black_box(&packed)).unwrap()));
    g.finish();
}

fn store(c: &mut Criterion) {
    let dir = std::env::temp_dir().join(format!("teisync-bench-series-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let space = SpaceId::new_v7(1);
    let mut g = c.benchmark_group("series/store");
    g.throughput(Throughput::Elements(POINTS as u64));

    // A chunk of 1,000 points written as one transaction to a store on a file, packing included.
    let path = dir.join("write.db");
    let mut s = Store::open(&path, schema(), Arc::new(Wall)).unwrap();
    let (ride, _) = s.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    let mut t0 = 0;
    g.bench_function("append_series 1000 points (file)", |b| {
        b.iter_batched(
            || {
                t0 += POINTS;
                track(t0, POINTS)
            },
            |points| s.write(space, |w| w.append_series("track", ride, &points)).unwrap(),
            BatchSize::SmallInput,
        );
    });
    drop(s);

    // A two-hour ride (7,200 points in 24 chunks of 300); read 1,000 points from its middle, unpacking included.
    let mut s = Store::open_in_memory(schema(), Arc::new(Wall)).unwrap();
    let (ride, _) = s.write(space, |w| w.create("ride", [("name", "Coast".into())])).unwrap();
    for chunk in 0..24 {
        s.write(space, |w| w.append_series("track", ride, &track(chunk * 300, 300))).unwrap();
    }
    let range = SeriesRange { from: Some(3_000_000), to: Some(4_000_000), limit: 0 };
    assert_eq!(s.read_series(space, "track", ride, range).unwrap().len(), 1000);
    g.bench_function("read_series 1000 points of 7200", |b| {
        b.iter(|| s.read_series(space, "track", ride, black_box(range)).unwrap());
    });
    g.bench_function("read_series whole 7200-point ride", |b| {
        b.iter(|| s.read_series(space, "track", ride, SeriesRange::default()).unwrap());
    });
    g.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

criterion_group!(benches, packing, store);
criterion_main!(benches);
