//! The server core over SQLite (a file, WAL): push throughput and pull throughput.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use teisync_bench::{Changes, Wall, schema};
use teisync_client::{Envelope, Outgoing};
use teisync_foundation::{AccountId, DeviceId, Seq, SpaceId, TenantId};
use teisync_server_core::{ROLE_ADMIN, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use tokio::runtime::Runtime;

struct Fixture {
    rt: Runtime,
    server: Server<SqliteStore>,
    session: Session,
    space: SpaceId,
    device: DeviceId,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(name: &str) -> Fixture {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let dir = std::env::temp_dir().join(format!("teisync-bench-server-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = rt.block_on(SqliteStore::open(dir.join("server.db"))).unwrap();
    rt.block_on(store.migrate()).unwrap();
    let server = Server::new(Arc::new(store), Some(schema()), Arc::new(Wall));
    let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "shared".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
    };
    rt.block_on(server.store().create_space(tenant, ns)).unwrap();
    let device = DeviceId::new_random();
    let hello = Outgoing::Hello { device, schema: 1, cursors: vec![], account: None };
    let (session, _) = rt.block_on(server.hello(tenant, account, &hello)).unwrap();
    Fixture { rt, server, session, space, device, dir }
}

fn push(c: &mut Criterion) {
    let mut g = c.benchmark_group("server/push");
    g.sample_size(30);
    for n in [1usize, 100] {
        let f = fixture(&format!("push{n}"));
        let mut from = Changes::for_device(f.space, f.device, 200);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_function(format!("{n} change sets per push, 200 B bodies"), |b| {
            b.iter_batched(
                || from.take(n).into_iter().map(Envelope::Plain).collect::<Vec<_>>(),
                |changes| {
                    let p = f.rt.block_on(f.server.push(&f.session, f.space, changes)).unwrap();
                    assert_eq!(p.accepted.len(), n);
                    p
                },
                BatchSize::SmallInput,
            );
        });
    }
    g.finish();
}

fn pull(c: &mut Criterion) {
    let mut g = c.benchmark_group("server/pull");
    let f = fixture("pull");
    let mut from = Changes::for_device(f.space, f.device, 200);
    for _ in 0..20 {
        let changes = from.take(500).into_iter().map(Envelope::Plain).collect();
        f.rt.block_on(f.server.push(&f.session, f.space, changes)).unwrap();
    }
    // A page is 500 changes (the default `pull_rows`).
    g.throughput(Throughput::Elements(500));
    let mut after = 0u64;
    g.bench_function("a 500-change page of a 10k-change log, 200 B bodies", |b| {
        b.iter(|| {
            after = (after + 500) % 9_500;
            black_box(f.rt.block_on(f.server.pull(&f.session, f.space, Seq(after))).unwrap())
        });
    });
    g.finish();
}

criterion_group!(benches, push, pull);
criterion_main!(benches);
