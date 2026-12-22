//! Runs the simulation over many seeds (design §13, phase H).
//!
//! - `TEISYNC_SIM_SEEDS`: how many seeds (default 24, for CI); seeds are `TEISYNC_SIM_FIRST` (default 1) onwards.
//! - `TEISYNC_SIM_SEED`: run just this seed (to reproduce a failure).
//! - Seeds run on all cores; a failure prints the seed, what broke and the last events before it.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

fn env(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

#[test]
fn seeds_converge_without_losing_writes() {
    let seeds: Vec<u64> = if let Some(s) = env("TEISYNC_SIM_SEED") {
        vec![s]
    } else {
        let first = env("TEISYNC_SIM_FIRST").unwrap_or(1);
        (first..first + env("TEISYNC_SIM_SEEDS").unwrap_or(24)).collect()
    };
    let next = AtomicU64::new(0);
    let failures = Mutex::new(Vec::new());
    let totals = Mutex::new(teisync_sim::Report::default());
    let workers = std::thread::available_parallelism().map_or(2, std::num::NonZero::get).min(seeds.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed) as usize;
                    let Some(seed) = seeds.get(n) else { return };
                    match teisync_sim::run_seed(*seed) {
                        Ok(r) => {
                            let mut t = totals.lock().unwrap();
                            t.writes += r.writes;
                            t.private_writes += r.private_writes;
                            t.board_writes += r.board_writes;
                            t.board_held += r.board_held;
                            t.orders_held += r.orders_held;
                            t.logged += r.logged;
                            t.frames += r.frames;
                            t.cuts += r.cuts;
                            t.device_restarts += r.device_restarts;
                            t.server_restarts += r.server_restarts;
                            t.duplicates += r.duplicates;
                            t.settle_ms = t.settle_ms.max(r.settle_ms);
                            t.revoked += r.revoked;
                            t.partitions += r.partitions;
                            t.stalls += r.stalls;
                            t.clock_jumps += r.clock_jumps;
                            t.crashes_after_commit += r.crashes_after_commit;
                            t.reads += r.reads;
                        }
                        Err(f) => failures.lock().unwrap().push(f.to_string()),
                    }
                }
            });
        }
    });
    let t = totals.into_inner().unwrap();
    eprintln!(
        "{} seeds: {} writes ({} private, {} to a space synced by rules; {} tasks and {} visible orders held at the end), {} changes logged, {} frames, {} cuts, {} device and {} server restarts, {} duplicate pushes, {} devices revoked, {} partitions, {} stalls, {} clock jumps, {} crashes after a commit, {} reads checked, slowest settle {} ms",
        seeds.len(),
        t.writes,
        t.private_writes,
        t.board_writes,
        t.board_held,
        t.orders_held,
        t.logged,
        t.frames,
        t.cuts,
        t.device_restarts,
        t.server_restarts,
        t.duplicates,
        t.revoked,
        t.partitions,
        t.stalls,
        t.clock_jumps,
        t.crashes_after_commit,
        t.reads,
        t.settle_ms
    );
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{} of {} seeds failed:\n{}", failures.len(), seeds.len(), failures.join("\n"));
}

/// A seed replays: the same schedule gives the same counts (writes, frames, cuts, restarts, settle time).
#[test]
fn a_seed_replays() {
    for seed in [3, 17, 42, 99, 123] {
        let a = teisync_sim::run_seed(seed).unwrap_or_else(|f| panic!("{f}"));
        let b = teisync_sim::run_seed(seed).unwrap_or_else(|f| panic!("{f}"));
        assert_eq!(a, b, "seed {seed}");
    }
}
