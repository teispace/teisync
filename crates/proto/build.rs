//! Generates the Rust types for the protocol's `.proto` files with prost, using a vendored `protoc` so no system
//! install is needed.

#![allow(clippy::print_stdout)] // cargo reads build script instructions from stdout

use std::error::Error;

const PROTOS: &[&str] =
    &["proto/teisync/sync/v1/value.proto", "proto/teisync/sync/v1/change.proto", "proto/teisync/sync/v1/sync.proto"];

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc);
    // Sorted maps, so equal messages encode to equal bytes.
    config.btree_map(["."]);
    config.compile_protos(PROTOS, &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    // For crates whose protos import these (DEP_TEISYNC_PROTO_INCLUDE in their build scripts).
    let dir = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("proto");
    println!("cargo::metadata=include={}", dir.display());
    Ok(())
}
