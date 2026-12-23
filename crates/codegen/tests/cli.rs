//! `teisync schema check` as CI runs it: its exit code and report.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// Writes `text` to a file of this test's own in the temp directory.
fn file(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("teisync-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Runs `teisync` with `args`: its exit code and standard output.
fn teisync(args: &[&std::ffi::OsStr]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_teisync")).args(args).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8(out.stdout).unwrap())
}

fn check(old: &Path, new: &Path, strict: bool) -> (i32, String) {
    let mut args = vec!["schema".as_ref(), "check".as_ref(), old.as_os_str(), new.as_os_str()];
    if strict {
        args.push("--strict".as_ref());
    }
    teisync(&args)
}

const V1: &str = "version = 1\n[collections.note]\nid = 1\nfields = { body = { tag = 1, type = \"text\" } }\n";

#[test]
fn schema_check_fails_on_breaking_changes_only() {
    let v1 = file("v1.toml", V1);
    let added = file(
        "v2.json",
        r#"{"version": 2, "collections": {"note": {"id": 1, "fields": {
            "body": {"tag": 1, "type": "text"}, "pinned": {"tag": 2, "type": "bool"}}}}}"#,
    );
    let (code, out) = check(&v1, &added, false);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("compatible [field_added] note.pinned"), "{out}");
    assert!(out.contains("rollout:"), "{out}");

    let removed = file("v2-removed.toml", "version = 2\n[collections.note]\nid = 1\n");
    let (code, out) = check(&v1, &removed, false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("breaking [field_removed] note.body"), "{out}");
    assert!(out.contains("schema check failed: breaking changes"), "{out}");

    let latest = file("kv1.toml", "version = 1\n[collections.position]\nid = 1\nkind = \"kv\"\n");
    let switched = file("kv2.toml", "version = 2\n[collections.position]\nid = 1\nkind = \"kv\"\nlog = \"latest\"\n");
    assert_eq!(check(&latest, &switched, false).0, 0, "needs care passes");
    let (code, out) = check(&latest, &switched, true);
    assert_eq!(code, 1, "and fails with --strict: {out}");
    assert!(out.contains("(--strict)"), "{out}");
}

#[test]
fn schema_check_reports_files_it_cant_load() {
    let v1 = file("ok.toml", V1);
    let broken = file("broken.toml", "version = 2\n[collections.note]\nid = 0\n");
    assert_eq!(check(&v1, &broken, false).0, 2);
    assert_eq!(check(&v1, Path::new("/nonexistent/schema.toml"), false).0, 2);
    assert_eq!(teisync(&["schema".as_ref(), "check".as_ref(), v1.as_os_str()]).0, 2, "one file");
    assert_eq!(teisync(&[]).0, 2);
}
