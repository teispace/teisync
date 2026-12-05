//! The committed `include/teisync.h` matches what cbindgen generates from `src/lib.rs`.
//!
//! cbindgen is a build tool (`cargo install cbindgen --version 0.29.4 --locked`), not a dependency. Without it on
//! `PATH` this test passes with a note, unless `TEISYNC_REQUIRE_CBINDGEN` is set (CI sets it).
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stderr)]

use std::path::Path;
use std::process::Command;

#[test]
fn committed_header_is_current() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = std::env::temp_dir().join(format!("teisync-{}.h", std::process::id()));
    let run = Command::new("cbindgen")
        .current_dir(dir)
        .args(["--config", "cbindgen.toml", "--quiet", "--output"])
        .arg(&out)
        .status();
    let status = match run {
        Ok(s) => s,
        Err(e) if std::env::var_os("TEISYNC_REQUIRE_CBINDGEN").is_none() => {
            eprintln!("skipped: cbindgen not found ({e}); install it to check include/teisync.h");
            return;
        }
        Err(e) => panic!("cbindgen not found: {e}"),
    };
    assert!(status.success(), "cbindgen failed");
    let fresh = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_file(&out);
    let committed = std::fs::read_to_string(dir.join("include/teisync.h")).unwrap();
    assert!(
        fresh == committed,
        "include/teisync.h is out of date; run `cbindgen --config cbindgen.toml --output include/teisync.h` in crates/capi"
    );
}
