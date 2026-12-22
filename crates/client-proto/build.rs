//! Generates the Rust types for `teisync.client.v1` with prost and a vendored `protoc`. The shared value types
//! (`teisync.sync.v1.ValueMsg`) come from `teisync-proto`, not a second copy.

#![allow(clippy::print_stdout)] // cargo reads build script instructions from stdout

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc);
    // Sorted maps, so equal messages encode to equal bytes.
    config.btree_map(["."]);
    config.extern_path(".teisync.sync.v1", "::teisync_proto::pb");
    // teisync-proto's .proto files, wherever that crate is: the workspace or a published package.
    let sync = std::env::var("DEP_TEISYNC_PROTO_INCLUDE")?;
    config.compile_protos(&["proto/teisync/client/v1/client.proto"], &["proto", sync.as_str()])?;
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed={sync}");
    Ok(())
}
