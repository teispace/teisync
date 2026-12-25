//! The MLS library spike's benchmark (#186, `docs/research/mls-spike.md`). Ignored by default: it builds groups
//! of up to 12,500 leaves. Run it in release mode with the candidates' features, for example:
//!
//! ```sh
//! cargo test -p teisync-crypto --release --features mls --test mls_spike -- --ignored --nocapture
//! MLS_SPIKE_LEAVES=1250 MLS_SPIKE_ONLY=openmls-rustcrypto,mlsrs-awslc MLS_SPIKE_SUITES=pq MLS_SPIKE_TREES=warm \
//!   cargo test -p teisync-crypto --release --features mls --test mls_spike -- --ignored --nocapture
//! ```
//!
//! `MLS_SPIKE_LEAVES` (default 12,500), `MLS_SPIKE_ONLY` (candidates, default all enabled), `MLS_SPIKE_SUITES`
//! (`classic`, `pq`; default both) and `MLS_SPIKE_TREES` (`cold`, `warm`; default both) narrow the run. Each row is
//! printed as a Markdown table row as soon as it is measured.
#![cfg(any(
    feature = "mls-spike-openmls",
    feature = "mls-spike-openmls-libcrux",
    feature = "mls-spike-mlsrs-awslc",
    feature = "mls-spike-mlsrs-rustcrypto"
))]

use teisync_crypto::mls_spike::{Measurement, Params, SpikeError, Suite, Tree};

type Candidate = (&'static str, fn(Params) -> Result<Measurement, SpikeError>);

fn candidates() -> Vec<Candidate> {
    #[allow(unused_mut)]
    let mut out: Vec<Candidate> = Vec::new();
    #[cfg(feature = "mls-spike-openmls")]
    out.push(("openmls-rustcrypto", |p| {
        teisync_crypto::mls_spike::openmls::measure(teisync_crypto::mls_spike::openmls::Provider::RustCrypto, p)
    }));
    #[cfg(feature = "mls-spike-openmls-libcrux")]
    out.push(("openmls-libcrux", |p| {
        teisync_crypto::mls_spike::openmls::measure(teisync_crypto::mls_spike::openmls::Provider::Libcrux, p)
    }));
    #[cfg(feature = "mls-spike-mlsrs-awslc")]
    out.push(("mlsrs-awslc", |p| {
        teisync_crypto::mls_spike::mlsrs::measure(teisync_crypto::mls_spike::mlsrs::Provider::AwsLc, p)
    }));
    #[cfg(feature = "mls-spike-mlsrs-rustcrypto")]
    out.push(("mlsrs-rustcrypto", |p| {
        teisync_crypto::mls_spike::mlsrs::measure(teisync_crypto::mls_spike::mlsrs::Provider::RustCrypto, p)
    }));
    out
}

fn env_list(name: &str) -> Option<Vec<String>> {
    std::env::var(name).ok().map(|v| v.split(',').map(|s| s.trim().to_owned()).collect())
}

#[test]
#[ignore = "builds 12,500-leaf groups; run in release with --ignored"]
fn remove_commit_at_12500_leaves() {
    let leaves = std::env::var("MLS_SPIKE_LEAVES").ok().and_then(|v| v.parse().ok()).unwrap_or(12_500);
    let only = env_list("MLS_SPIKE_ONLY");
    let suites = env_list("MLS_SPIKE_SUITES").unwrap_or_else(|| vec!["classic".into(), "pq".into()]);
    let trees = env_list("MLS_SPIKE_TREES").unwrap_or_else(|| vec!["cold".into(), "warm".into()]);
    println!("{}", Measurement::HEADER);
    for (name, run) in candidates() {
        if only.as_ref().is_some_and(|o| !o.iter().any(|x| x == name)) {
            continue;
        }
        for suite in &suites {
            let suite = if suite == "pq" { Suite::PostQuantum } else { Suite::Classic };
            for tree in &trees {
                let tree = if tree == "warm" { Tree::Warm } else { Tree::Cold };
                let params = Params { leaves, ..Params::target(suite, tree) };
                match run(params) {
                    Ok(m) => println!("{m}"),
                    Err(e) => println!("| {name} | {suite:?} | {leaves} | {tree:?} | failed: {e} |"),
                }
            }
        }
    }
}
