//! Every scenario through the Rust SDK.
#![allow(clippy::panic)]

use teisync_conformance::{SdkDriver, run_all};

#[test]
fn the_rust_sdk_passes_every_scenario() {
    let failed = run_all(&SdkDriver).unwrap_or_else(|e| panic!("{e}"));
    assert!(failed.is_empty(), "{failed:#?}");
}
