//! Golden tests of the compatibility checker (`teisync_schema::evolution`): each file in `tests/evolution/` holds an
//! old schema, a new one and the report the checker gives, in sections that start with `=== old`, `=== new` and
//! `=== report`. `TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-schema --test evolution` rewrites the reports.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use teisync_schema::Schema;
use teisync_schema::evolution::{self, Verdict};

/// The text of each section (`old`, `new`, `report`), and what comes before the first.
fn sections(text: &str) -> (String, Vec<(String, String)>) {
    let mut head = String::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split_inclusive('\n') {
        if let Some(name) = line.strip_prefix("=== ") {
            out.push((name.trim().to_owned(), String::new()));
        } else if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
        } else {
            head.push_str(line);
        }
    }
    (head, out)
}

fn section<'a>(file: &Path, all: &'a [(String, String)], name: &str) -> &'a str {
    all.iter().find(|(n, _)| n == name).map_or_else(|| panic!("{}: no `=== {name}`", file.display()), |(_, b)| b)
}

fn load(file: &Path, which: &str, text: &str) -> Schema {
    Schema::from_toml(text).unwrap_or_else(|e| panic!("{}: the {which} schema: {e}", file.display()))
}

#[test]
fn golden_reports() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/evolution");
    let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    assert!(files.len() >= 20, "the golden cases are missing");
    let update = std::env::var_os("TEISYNC_UPDATE_GENERATED").is_some();
    let mut stale = Vec::new();
    for file in files.iter().filter(|f| f.extension().is_some_and(|e| e == "txt")) {
        let text = std::fs::read_to_string(file).unwrap();
        let (head, all) = sections(&text);
        let old = section(file, &all, "old");
        let new = section(file, &all, "new");
        let report = evolution::check(&load(file, "old", old), &load(file, "new", new)).to_string();
        if update {
            // Whole or not at all: the other tests read these files meanwhile.
            let tmp = file.with_extension("tmp");
            std::fs::write(&tmp, format!("{head}=== old\n{old}=== new\n{new}=== report\n{report}")).unwrap();
            std::fs::rename(&tmp, file).unwrap();
        } else if all.iter().find(|(n, _)| n == "report").map(|(_, b)| b.as_str()) != Some(report.as_str()) {
            stale.push(format!("{}:\n{report}", file.display()));
        }
    }
    assert!(
        stale.is_empty(),
        "reports differ; run TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-schema --test evolution and review \
         the diff:\n{}",
        stale.join("\n")
    );
}

/// A schema checked against itself has no changes, and every golden case's new schema too.
#[test]
fn a_schema_is_compatible_with_itself() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/evolution");
    for entry in std::fs::read_dir(&dir).unwrap() {
        let file = entry.unwrap().path();
        if file.extension().is_none_or(|e| e != "txt") {
            continue;
        }
        let (_, all) = sections(&std::fs::read_to_string(&file).unwrap());
        for which in ["old", "new"] {
            let s = load(&file, which, section(&file, &all, which));
            let report = evolution::check(&s, &s);
            assert!(report.changes.is_empty() && report.rollout.is_empty(), "{}: {report}", file.display());
        }
    }
}

#[test]
fn the_worst_verdict_decides() {
    let old =
        Schema::from_toml("version = 1\n[collections.note]\nid = 1\nfields = { a = { tag = 1, type = \"text\" } }")
            .unwrap();
    let added = Schema::from_toml(
        "version = 2\n[collections.note]\nid = 1\nfields = { a = { tag = 1, type = \"text\" }, b = { tag = 2, type = \
         \"i64\" } }",
    )
    .unwrap();
    let report = evolution::check(&old, &added);
    assert_eq!(report.worst(), Some(Verdict::Compatible));
    assert!(!report.breaking());
    let report = evolution::check(&added, &old);
    assert_eq!(report.worst(), Some(Verdict::Breaking), "removing b, and lowering the version");
    assert_eq!(report.count(Verdict::Breaking), 2);
    assert_eq!(report.changes[0].code, "version_lowered", "the version goes first");
    assert_eq!(evolution::check(&old, &old).worst(), None);
}
