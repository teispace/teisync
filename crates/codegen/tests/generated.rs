//! The records committed in the SDKs' tests are what the generator makes from `tests/records.toml`; the SDK test
//! suites then compile and run them. `TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-codegen` rewrites them.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use teisync_codegen::CodegenError;
use teisync_schema::Schema;

fn schema(text: &str) -> Schema {
    Schema::from_toml(text).unwrap()
}

fn check(generated: &str, committed: &Path) {
    if std::env::var_os("TEISYNC_UPDATE_GENERATED").is_some() {
        std::fs::write(committed, generated).unwrap();
        return;
    }
    let old = std::fs::read_to_string(committed).unwrap_or_default();
    assert!(
        old == generated,
        "{} is out of date; run TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-codegen",
        committed.display()
    );
}

#[test]
fn committed_sdk_records_are_current() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let schema = schema(&std::fs::read_to_string(dir.join("tests/records.toml")).unwrap());
    let sdk = dir.join("../../sdk");
    check(&teisync_codegen::swift(&schema).unwrap(), &sdk.join("swift/Tests/TeisyncTests/Records.swift"));
    check(
        &teisync_codegen::kotlin(&schema, "com.teispace.teisync.records").unwrap(),
        &sdk.join("kotlin/src/test/kotlin/com/teispace/teisync/records/Records.kt"),
    );
}

#[test]
fn records_are_shaped_by_merge_kinds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let schema = schema(&std::fs::read_to_string(dir.join("tests/records.toml")).unwrap());
    let swift = teisync_codegen::swift(&schema).unwrap();
    for want in [
        "public struct Todo: Sendable, Equatable {",
        "public var estimateHours: Double?",
        "public var grid: [[Int64]]?",
        "public var `func`: String?",
        "public static func resolveTitle(_ id: Foundation.Data, _ value: String?) -> Teisync.WriteOp {",
        "public static func addVotes(_ id: Foundation.Data, _ delta: Int64) -> Teisync.WriteOp {",
        "public static func removeTags(_ id: Foundation.Data, _ element: String) -> Teisync.WriteOp {",
        "public static func delNotes(_ id: Foundation.Data, key: String) -> Teisync.WriteOp {",
        "Teisync.Value.uuid(e0)",
    ] {
        assert!(swift.contains(want), "swift lacks {want:?}");
    }
    assert!(!swift.contains("struct Prefs"), "kv collections have no record type");
    assert!(!swift.contains("setVotes"), "a counter is added to, not set");

    let kotlin = teisync_codegen::kotlin(&schema, "com.example").unwrap();
    for want in [
        "package com.example",
        "public data class UserProfile(",
        "public val `val`: Long?,",
        "public val notes: Map<String, String>?,",
        "public fun putNotes(id: ByteString, key: String, value: String): TeisyncWriteOp =",
        "public fun setProjectId(id: ByteString, value: ByteString?): TeisyncWriteOp =",
    ] {
        assert!(kotlin.contains(want), "kotlin lacks {want:?}");
    }
}

#[test]
fn names_that_cannot_become_code_are_refused() {
    let clash = schema(
        r#"
version = 1
[collections.note]
id = 1
fields = { started_at = { tag = 1, type = "i64" }, started__at = { tag = 2, type = "i64" } }
"#,
    );
    assert!(matches!(teisync_codegen::swift(&clash), Err(CodegenError::Clash(_))));
    let own = schema(
        r#"
version = 1
[collections.note]
id = 1
fields = { space = { tag = 1, type = "text" } }
"#,
    );
    assert!(matches!(teisync_codegen::kotlin(&own, "a.b"), Err(CodegenError::Clash(_))));
    let ok = schema("version = 1\n[collections.note]\nid = 1\nfields = { a = { tag = 1, type = \"text\" } }\n");
    assert_eq!(teisync_codegen::kotlin(&ok, "a..b"), Err(CodegenError::Package("a..b".into())));
    assert_eq!(teisync_codegen::kotlin(&ok, ""), Err(CodegenError::Package(String::new())));
}
