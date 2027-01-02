//! Runs the simulation over many seeds (design §13, phase H).
//!
//! - `TEISYNC_SIM_SEEDS`: how many seeds (default 24, for CI); seeds are `TEISYNC_SIM_FIRST` (default 1) onwards.
//! - `TEISYNC_SIM_SEED`: run just these seeds (one, or several separated by commas or spaces: to reproduce failures).
//! - `TEISYNC_SIM_ALSO`: more seeds to run after the range, in the same form (seeds that failed before).
//! - `TEISYNC_SIM_PROGRESS`: a file to append `start <seed>` and `end <seed>` to, so a run that hangs names the seeds
//!   it was on.
//! - Seeds run on all cores; a failure prints the seed, what broke and the last events before it. A seed that panics
//!   fails as `seed <n>: panicked: …`.
//!
//! CI runs the default 24 seeds on every pull request; `.github/workflows/nightly.yml` runs seeds 1-1000 and 10,000
//! new ones every night, sharded, and opens an issue with the failing seeds.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use std::io::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

fn env(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// Seeds separated by commas or whitespace; anything else is an error, so a typo doesn't run nothing.
fn seed_list(name: &str) -> Vec<u64> {
    std::env::var(name).map_or_else(
        |_| Vec::new(),
        |v| {
            v.split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().unwrap_or_else(|_| panic!("{name}: {s:?} is not a seed")))
                .collect()
        },
    )
}

#[test]
#[allow(clippy::too_many_lines)] // one line per count of the summary
fn seeds_converge_without_losing_writes() {
    let only = seed_list("TEISYNC_SIM_SEED");
    let seeds: Vec<u64> = if only.is_empty() {
        let first = env("TEISYNC_SIM_FIRST").unwrap_or(1);
        let mut seeds: Vec<u64> = (first..first + env("TEISYNC_SIM_SEEDS").unwrap_or(24)).collect();
        seeds.extend(seed_list("TEISYNC_SIM_ALSO").into_iter().filter(|s| !seeds.contains(s)).collect::<Vec<_>>());
        seeds
    } else {
        only
    };
    let progress = std::env::var("TEISYNC_SIM_PROGRESS")
        .ok()
        .map(|p| Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap()));
    let note = |what: &str, seed: u64| {
        if let Some(f) = &progress {
            let _ = writeln!(f.lock().unwrap(), "{what} {seed}");
        }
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
                    note("start", *seed);
                    let run = std::panic::catch_unwind(|| teisync_sim::run_seed(*seed));
                    note("end", *seed);
                    let run = run.unwrap_or_else(|p| {
                        let why = p
                            .downcast_ref::<String>()
                            .map(String::as_str)
                            .or_else(|| p.downcast_ref::<&str>().copied())
                            .unwrap_or("a panic without a message");
                        Err(teisync_sim::Failure { seed: *seed, what: format!("panicked: {why}"), trace: Vec::new() })
                    });
                    match run {
                        Ok(r) => {
                            let mut t = totals.lock().unwrap();
                            t.writes += r.writes;
                            t.private_writes += r.private_writes;
                            t.undos += r.undos;
                            t.board_writes += r.board_writes;
                            t.board_held += r.board_held;
                            t.orders_held += r.orders_held;
                            t.logged += r.logged;
                            t.frames += r.frames;
                            t.cuts += r.cuts;
                            t.device_restarts += r.device_restarts;
                            t.server_restarts += r.server_restarts;
                            t.lost_key_answers += r.lost_key_answers;
                            t.mls_restarts += r.mls_restarts;
                            t.mls_joins += r.mls_joins;
                            t.duplicates += r.duplicates;
                            t.settle_ms = t.settle_ms.max(r.settle_ms);
                            t.revoked += r.revoked;
                            t.partitions += r.partitions;
                            t.stalls += r.stalls;
                            t.clock_jumps += r.clock_jumps;
                            t.crashes_after_commit += r.crashes_after_commit;
                            t.restores += r.restores;
                            t.reads += r.reads;
                            t.missing_refs += r.missing_refs;
                        }
                        Err(f) => failures.lock().unwrap().push(f.to_string()),
                    }
                }
            });
        }
    });
    let t = totals.into_inner().unwrap();
    eprintln!(
        "{} seeds: {} writes ({} private, {} undos, {} to a space synced by rules; {} tasks and {} visible orders held at the end), {} changes logged, {} frames, {} cuts, {} device and {} server restarts ({} devices with key events of the MLS space on their way), {} external joins of it, {} lost answers to key events, {} duplicate pushes, {} devices revoked, {} partitions, {} stalls, {} clock jumps, {} crashes after a commit, {} restores, {} reads checked, {} strict refs refused (missing_ref), slowest settle {} ms",
        seeds.len(),
        t.writes,
        t.private_writes,
        t.undos,
        t.board_writes,
        t.board_held,
        t.orders_held,
        t.logged,
        t.frames,
        t.cuts,
        t.device_restarts,
        t.server_restarts,
        t.mls_restarts,
        t.mls_joins,
        t.lost_key_answers,
        t.duplicates,
        t.revoked,
        t.partitions,
        t.stalls,
        t.clock_jumps,
        t.crashes_after_commit,
        t.restores,
        t.reads,
        t.missing_refs,
        t.settle_ms
    );
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{} of {} seeds failed:\n{}", failures.len(), seeds.len(), failures.join("\n"));
}

/// Seeds that failed on main after server restores came to the simulation (#423), one or two of each way:
/// - 939, 1402301: a device revoked before the restored server had again a change of its that other devices read,
///   once from its outbox, once from a frame still on its way when it was revoked;
/// - 370, 1402096: a change held in quarantine from the old log, opened after the restore at its old seq, moved the
///   applied seq past changes of the log read again (a missing create; a stale `first_wins` claim);
/// - 229, 1400510: devices that posted their certificate on every pass while it couldn't come back to them yet, so
///   the key log grew faster than they read it;
/// - 369, 765, 2504422: restores that lost the second account's addition to the private space, whose device came back
///   before the first account's posted it again;
/// - 2500745: the same, but the first device had posted the addition before its first handshake (skipped: it can't tell
///   the server was restored);
/// - 2607067: the same, with a key log shorter than the old one once the addition was back: the second account's device
///   asked for the rest over and over.
#[test]
fn restore_seeds_of_423() {
    let seeds = [939, 1_402_301, 370, 1_402_096, 229, 1_400_510, 369, 765, 2_500_745, 2_504_422, 2_607_067];
    let failures: Vec<String> = std::thread::scope(|s| {
        let runs: Vec<_> = seeds.iter().map(|&seed| s.spawn(move || teisync_sim::run_seed(seed))).collect();
        runs.into_iter().filter_map(|r| r.join().unwrap().err()).map(|f| f.to_string()).collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Seeds that failed in the nightly run (#443): the answer to a push was lost, the server's row came with an order's
/// margin cut out (writers don't see it), and the change confirmed after it (`duplicate`) put the margin back.
#[test]
fn cut_field_seeds_of_443() {
    let failures: Vec<String> = std::thread::scope(|s| {
        let runs = [2_004_601, 2_202_298].map(|seed| s.spawn(move || teisync_sim::run_seed(seed)));
        runs.into_iter().filter_map(|r| r.join().unwrap().err()).map(|f| f.to_string()).collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Seeds where a space switched to MLS ended with no device holding its newest epoch's key (#443): while the rekey
/// after a revocation came back to the device that posted it, that device built another commit, which replaced the one
/// the log had.
#[test]
fn lost_commit_seeds_of_443() {
    let failures: Vec<String> = std::thread::scope(|s| {
        let runs = [488, 993].map(|seed| s.spawn(move || teisync_sim::run_seed(seed)));
        runs.into_iter().filter_map(|r| r.join().unwrap().err()).map(|f| f.to_string()).collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Seeds where a device added to the MLS space's group waited for good for its epoch's tree (#186): the one that made
/// the commit was revoked before it uploaded the tree. Another device of its account does that now.
#[test]
fn missing_tree_seeds_of_186() {
    let failures: Vec<String> = std::thread::scope(|s| {
        let runs = [50_178, 50_535, 2_508_061].map(|seed| s.spawn(move || teisync_sim::run_seed(seed)));
        runs.into_iter().filter_map(|r| r.join().unwrap().err()).map(|f| f.to_string()).collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Devices out of step with the MLS space's group join it again by external commits (#186). In each of these seeds one
/// took an older group info for the newest epoch's before, which put the other devices out of step.
#[test]
fn devices_out_of_step_join_the_mls_group_again() {
    for seed in [14, 25, 36, 54, 73, 90, 93, 126] {
        let r = teisync_sim::run_config(teisync_sim::Config::out_of_step(seed)).unwrap_or_else(|f| panic!("{f}"));
        assert!(r.mls_joins > 0, "seed {seed}: no device joined by an external commit");
    }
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
