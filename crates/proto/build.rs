//! Generates the Rust types for the protocol's `.proto` files with prost, using a vendored `protoc` so no system
//! install is needed.
//!
//! Two passes over the same descriptors. prost drops fields it doesn't know, so an `OpMsg` or `FieldStateMsg` whose
//! oneof member is newer than this build would decode as empty. Those two are hand-written instead
//! (`src/passthrough.rs`), keeping such a member's bytes (design §14.1 G2/G3), and every message that holds them
//! uses the hand-written type:
//!
//! 1. `main`: every message but `OpMsg` and `FieldStateMsg`, which resolve to `crate::pb::{OpMsg, FieldStateMsg}`.
//! 2. `known`: only `OpMsg` and `FieldStateMsg` and their nested types (the oneofs and the messages they carry),
//!    which the hand-written types decode with; every other type resolves to the one in `main`.

#![allow(clippy::print_stdout)] // cargo reads build script instructions from stdout

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const PROTOS: &[&str] =
    &["proto/teisync/sync/v1/value.proto", "proto/teisync/sync/v1/change.proto", "proto/teisync/sync/v1/sync.proto"];

const PACKAGE: &str = "teisync.sync.v1";

/// The messages whose oneof keeps members this build doesn't know.
const PASSTHROUGH: &[&str] = &["OpMsg", "FieldStateMsg"];

fn config(protoc: &Path, out: PathBuf) -> Result<prost_build::Config, Box<dyn Error>> {
    std::fs::create_dir_all(&out)?;
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc);
    // Sorted maps, so equal messages encode to equal bytes.
    config.btree_map(["."]);
    config.out_dir(out);
    Ok(config)
}

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    let fds = config(&protoc, out.join("main"))?.load_fds(PROTOS, &["proto"])?;

    let mut main = config(&protoc, out.join("main"))?;
    for name in PASSTHROUGH {
        main.extern_path(format!(".{PACKAGE}.{name}"), format!("crate::pb::{name}"));
    }
    main.compile_fds(fds.clone())?;

    // The field numbers each hand-written type decodes (any other is kept as bytes), and every other type of the
    // package, which the second pass takes from the first.
    let mut tags = String::new();
    let mut known = config(&protoc, out.join("known"))?;
    for file in fds.file.iter().filter(|f| f.package() == PACKAGE) {
        for m in &file.message_type {
            let name = m.name();
            if PASSTHROUGH.contains(&name) {
                let numbers: Vec<String> = m.field.iter().map(|f| f.number().to_string()).collect();
                writeln!(tags, "/// The field numbers `{name}` declares.")?;
                writeln!(tags, "pub(crate) const {}: &[u32] = &[{}];", name.to_uppercase(), numbers.join(", "))?;
            } else {
                known.extern_path(format!(".{PACKAGE}.{name}"), format!("crate::pb::{name}"));
            }
        }
        for e in &file.enum_type {
            let name = e.name();
            known.extern_path(format!(".{PACKAGE}.{name}"), format!("crate::pb::{name}"));
        }
    }
    // A digest of the protocol files: a build that changes what it reads anywhere in them (a new value kind, a new
    // field of an op) reads stored unknowns again, not only one that adds an `OpMsg` or `FieldStateMsg` member.
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    for path in PROTOS {
        for b in std::fs::read(path)? {
            digest = (digest ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    writeln!(tags, "/// A digest (FNV-1a) of the `.proto` files this build was made from.")?;
    let hex = format!("{digest:016x}");
    writeln!(
        tags,
        "pub(crate) const PROTO_DIGEST: u64 = 0x{}_{}_{}_{};",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )?;
    std::fs::write(out.join("known").join("tags.rs"), tags)?;
    known.compile_fds(fds)?;

    println!("cargo:rerun-if-changed=proto");
    // For crates whose protos import these (DEP_TEISYNC_PROTO_INCLUDE in their build scripts).
    let dir = Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("proto");
    println!("cargo::metadata=include={}", dir.display());
    Ok(())
}
