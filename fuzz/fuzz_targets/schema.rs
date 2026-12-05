//! The schema loader: any TOML or JSON text is loaded or refused cleanly, and a loaded schema yields its SQLite
//! DDL without a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use teisync_schema::{Schema, sqlite};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    for s in [Schema::from_toml(text), Schema::from_json(text)].into_iter().flatten() {
        let _ = sqlite::schema_ddl(&s);
        for c in s.collections.values() {
            let _ = sqlite::collection_ddl(c);
            let _ = sqlite::added_columns(c, c);
        }
    }
});
