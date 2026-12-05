//! Typed records from the app schema (design §11.2), for the Swift and Kotlin SDKs.
//!
//! For each table collection the generator writes one record type: its fields with their schema types, a
//! constructor from a `Row` that checks those types, a `create` op, one op per field shaped by its merge kind
//! (`set`, `add` for counters, `add`/`remove` for sets, `put`/`del` for maps, `resolve` for review fields), and
//! `get`/`list` through the client. kv and append collections have no fixed fields and get nothing.
//!
//! The generated code leans on a small runtime in each SDK (`RecordValue`: typed reads with clear errors), so it
//! stays short and readable. It names SDK and platform types in full (`Teisync.Value`, `Foundation.Data`), so a
//! collection may be called `value` or `data` without clashing.
//!
//! ```
//! let schema = teisync_schema::Schema::from_toml(r#"
//! version = 1
//! [collections.note]
//! id = 1
//! fields = { body = { tag = 1, type = "text" } }
//! "#).unwrap();
//! let swift = teisync_codegen::swift(&schema).unwrap();
//! assert!(swift.contains("public struct Note"));
//! let kotlin = teisync_codegen::kotlin(&schema, "com.example.app").unwrap();
//! assert!(kotlin.contains("public data class Note("));
//! ```

/// Appends formatted text to the generated code (writing to a `String` can't fail).
macro_rules! emit {
    ($out:expr, $($fmt:tt)*) => {{
        use std::fmt::Write as _;
        let _ = write!($out, $($fmt)*);
    }};
}

mod kotlin;
mod model;
mod swift;

use teisync_schema::Schema;

pub use model::CodegenError;

/// The Swift source for `schema`'s records (one file; imports `Foundation` and `Teisync`).
pub fn swift(schema: &Schema) -> Result<String, CodegenError> {
    Ok(swift::file(schema.version, &model::records(schema, &swift::RESERVED)?))
}

/// The Kotlin source for `schema`'s records, in `package` (one file).
pub fn kotlin(schema: &Schema, package: &str) -> Result<String, CodegenError> {
    if package.is_empty() || !package.split('.').all(model::is_identifier) {
        return Err(CodegenError::Package(package.into()));
    }
    Ok(kotlin::file(schema.version, package, &model::records(schema, &kotlin::RESERVED)?))
}
