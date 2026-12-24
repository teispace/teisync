//! The SDK conformance suite (design §11.5): YAML scenarios, under `scenarios/`, that every SDK runs against a
//! local server. A scenario names a schema, the spaces and their members, the devices (each signed in as a user),
//! and steps: devices go online and offline, write ops, undo changes, and expect what they read (records, Trash,
//! history, lost claims), waiting until they converge.
//!
//! An SDK takes part through a [`Driver`] that opens [`Device`]s; the runner does the rest. This crate drives the
//! Rust SDK ([`SdkDriver`]); `crates/capi/tests/conformance.rs` drives the C ABI that Swift, Kotlin and the other
//! SDKs sit on.
//!
//! ```yaml
//! name: A record reaches the other device
//! schema: |
//!   version = 1
//!   [collections.note]
//!   id = 1
//!   fields = { body = { tag = 1, type = "text" } }
//! spaces:
//!   home: { members: [alice] }
//! devices: { phone: alice, laptop: alice }
//! steps:
//!   - online: [phone, laptop]
//!   - write: { device: phone, space: home, ops: [{ create: { collection: note, id: n1, fields: { body: hi } } }] }
//!   - expect: { device: laptop, space: home, collection: note, id: n1, fields: { body: hi } }
//! ```

mod model;
mod runner;
mod sdk;
mod server;

use std::path::{Path, PathBuf};

pub use model::{ClaimSpec, ExpectStep, HistorySpec, OpSpec, Scenario, SkipSpec, SpaceSpec, Step, UndoStep, WriteStep};
pub use runner::{
    Device, Driver, EXPECT_WAIT, Failure, HistoryEntry, LostClaim, Op, Record, RunError, TrashItem, Undone, run, value,
};
pub use sdk::SdkDriver;
pub use server::LocalServer;

/// The directory of the scenarios every SDK runs.
pub fn scenarios_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios")
}

/// Reads every scenario (`*.yaml`) in a directory, by file name.
pub fn load_dir(dir: &Path) -> Result<Vec<(String, Scenario)>, RunError> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| RunError::Scenario(format!("{}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let text = std::fs::read_to_string(&p).map_err(|e| RunError::Scenario(format!("{name}: {e}")))?;
            let scenario = serde_yaml_ng::from_str(&text).map_err(|e| RunError::Scenario(format!("{name}: {e}")))?;
            Ok((name, scenario))
        })
        .collect()
}

/// Runs every scenario in [`scenarios_dir`] through a driver; returns the failures, by file name.
pub fn run_all(driver: &dyn Driver) -> Result<Vec<(String, RunError)>, RunError> {
    let scenarios = load_dir(&scenarios_dir())?;
    if scenarios.is_empty() {
        return Err(RunError::Scenario("no scenarios found".into()));
    }
    let mut failed = Vec::new();
    for (name, scenario) in scenarios {
        if let Err(e) = run(&scenario, driver) {
            failed.push((name, e));
        }
    }
    Ok(failed)
}
