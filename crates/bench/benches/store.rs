//! The device store: local writes (one per transaction and batched), reads, the outbox, and applying remote
//! changes.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use teisync_bench::{Changes, Wall, prose, schema};
use teisync_foundation::{Seq, SpaceId, Value};
use teisync_store::Store;

fn store_on_disk(dir: &std::path::Path, name: &str) -> Store {
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    Store::open(&path, schema(), Arc::new(Wall)).unwrap()
}

fn writes(c: &mut Criterion) {
    let dir = std::env::temp_dir().join(format!("teisync-bench-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let space = SpaceId::new_v7(1);
    let body = prose(200, 1);
    let mut g = c.benchmark_group("store/write");

    g.throughput(Throughput::Elements(1));
    let mut s = store_on_disk(&dir, "one.db");
    g.bench_function("create, one per transaction (file)", |b| {
        b.iter(|| {
            s.write(space, |w| w.create("note", [("title", "Note".into()), ("body", Value::Text(body.clone()))]))
                .unwrap()
        });
    });
    let (id, _) = s.write(space, |w| w.create("note", [("title", "Note".into())])).unwrap();
    g.bench_function("set one field (file)", |b| {
        b.iter(|| s.write(space, |w| w.set("note", id, "title", "Edited")).unwrap());
    });
    // A counter keeps one entry per change (so a re-applied change counts once), and every write re-encodes the
    // record: the cost grows with the adds a record has seen. Each record here takes 1,000 adds, then a new one
    // starts (untimed), so this is the average over records holding 0 to 999 earlier adds.
    g.bench_function("counter add, record with 0-999 earlier adds (file)", |b| {
        b.iter_custom(|iters| {
            let mut spent = std::time::Duration::ZERO;
            let mut rec = id;
            for i in 0..iters {
                if i % 1000 == 0 {
                    rec = s.write(space, |w| w.create("note", [("title", "Counted".into())])).unwrap().0;
                }
                let t = std::time::Instant::now();
                s.write(space, |w| w.add("note", rec, "stars", 1)).unwrap();
                spent += t.elapsed();
            }
            spent
        });
    });
    drop(s);

    g.throughput(Throughput::Elements(100));
    let mut s = store_on_disk(&dir, "batch.db");
    g.bench_function("create x100 in one transaction (file)", |b| {
        b.iter(|| {
            s.write(space, |w| {
                for _ in 0..100 {
                    w.create("note", [("title", "Note".into()), ("body", Value::Text(body.clone()))])?;
                }
                Ok(())
            })
            .unwrap()
        });
    });
    drop(s);
    g.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

fn reads(c: &mut Criterion) {
    let space = SpaceId::new_v7(1);
    let mut s = Store::open_in_memory(schema(), Arc::new(Wall)).unwrap();
    let body = prose(200, 2);
    let (ids, _) = s
        .write(space, |w| {
            (0..1000)
                .map(|i| w.create("note", [("title", Value::Text(format!("Note {i}"))), ("body", body.clone().into())]))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap();
    let mut g = c.benchmark_group("store/read");
    g.throughput(Throughput::Elements(1));
    let mut i = 0;
    g.bench_function("get by id (1k rows)", |b| {
        b.iter(|| {
            i = (i + 1) % ids.len();
            black_box(s.get(space, "note", ids[i]).unwrap())
        });
    });
    g.throughput(Throughput::Elements(1000));
    g.bench_function("list 1k rows", |b| b.iter(|| black_box(s.list(space, "note", false).unwrap())));
    g.finish();
}

fn outbox(c: &mut Criterion) {
    let space = SpaceId::new_v7(1);
    let mut s = Store::open_in_memory(schema(), Arc::new(Wall)).unwrap();
    let body = prose(200, 3);
    for i in 0..1000 {
        s.write(space, |w| {
            w.create("note", [("title", Value::Text(format!("Note {i}"))), ("body", body.clone().into())])
        })
        .unwrap();
    }
    let mut g = c.benchmark_group("store/outbox");
    g.throughput(Throughput::Elements(100));
    // What the engine reads for one push: 100 changes, within the 1 MiB budget.
    g.bench_function("next push: 100 of 1k waiting, byte budget", |b| {
        b.iter(|| black_box(s.pending_within(space, 100, 1 << 20).unwrap()));
    });
    g.bench_function("next push: 100 of 1k waiting, no budget", |b| {
        b.iter(|| black_box(s.pending(space, 100).unwrap()));
    });
    g.finish();
}

fn remote(c: &mut Criterion) {
    let space = SpaceId::new_v7(1);
    let mut g = c.benchmark_group("store/apply_remote");
    for pending in [0usize, 50] {
        g.throughput(Throughput::Elements(100));
        let name = format!("100 change sets, {pending} local pending");
        g.bench_function(name, |b| {
            let mut from = Changes::new(space, 200);
            let mut seq = 0u64;
            b.iter_batched(
                || {
                    let mut s = Store::open_in_memory(schema(), Arc::new(Wall)).unwrap();
                    for _ in 0..pending {
                        s.write(space, |w| w.create("note", [("title", "Mine".into())])).unwrap();
                    }
                    let batch: Vec<_> = from
                        .take(100)
                        .into_iter()
                        .map(|cs| {
                            seq += 1;
                            (Seq(seq), cs)
                        })
                        .collect();
                    (s, batch)
                },
                |(mut s, batch)| {
                    s.apply_remote(space, &batch).unwrap();
                    s
                },
                BatchSize::PerIteration,
            );
        });
    }
    g.finish();
}

criterion_group!(benches, writes, reads, outbox, remote);
criterion_main!(benches);
