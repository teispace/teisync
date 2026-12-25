//! The MLS library spike's benchmark (#186, `docs/research/mls-spike.md`): mls-rs on aws-lc-rs. Ignored by default:
//! it builds groups of 12,500 leaves. Run it in release mode:
//!
//! ```sh
//! cargo test -p teisync-crypto --release --features mls-spike-pq --test mls_spike -- --ignored --nocapture
//! MLS_SPIKE_LEAVES=1250 MLS_SPIKE_SUITES=classic MLS_SPIKE_TREES=warm \
//!   cargo test -p teisync-crypto --release --features mls-spike --test mls_spike -- --ignored --nocapture
//! ```
//!
//! `MLS_SPIKE_LEAVES` (default 12,500), `MLS_SPIKE_SUITES` (`classic`, `pq`; default `classic`, plus `pq` with the
//! `mls-spike-pq` feature) and `MLS_SPIKE_TREES` (`cold`, `warm`; default both) narrow the run. `RAYON_NUM_THREADS=1`
//! gives the single-thread column. Each row is printed as a Markdown table row as soon as it is measured.
#![cfg(feature = "mls-spike")]

use teisync_crypto::mls_spike::{Measurement, Params, Suite, Tree, mlsrs};

fn env_list(name: &str) -> Option<Vec<String>> {
    std::env::var(name).ok().map(|v| v.split(',').map(|s| s.trim().to_owned()).collect())
}

#[test]
#[ignore = "builds 12,500-leaf groups; run in release with --ignored"]
fn remove_commit_at_12500_leaves() {
    let leaves = std::env::var("MLS_SPIKE_LEAVES").ok().and_then(|v| v.parse().ok()).unwrap_or(12_500);
    let default_suites =
        if cfg!(feature = "mls-spike-pq") { vec!["classic".into(), "pq".into()] } else { vec!["classic".into()] };
    let suites = env_list("MLS_SPIKE_SUITES").unwrap_or(default_suites);
    let trees = env_list("MLS_SPIKE_TREES").unwrap_or_else(|| vec!["cold".into(), "warm".into()]);
    println!("{}", Measurement::HEADER);
    for suite in &suites {
        let suite = if suite == "pq" { Suite::PostQuantum } else { Suite::Classic };
        for tree in &trees {
            let tree = if tree == "warm" { Tree::Warm } else { Tree::Cold };
            match mlsrs::measure(Params { leaves, ..Params::target(suite, tree) }) {
                Ok(m) => println!("{m}"),
                Err(e) => println!("| mls-rs | {suite:?} | {leaves} | {tree:?} | failed: {e} |"),
            }
        }
    }
}
