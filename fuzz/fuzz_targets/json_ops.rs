//! Ops as JSON (the backend API): any JSON is turned into ops or refused cleanly.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_schema::Schema;
use teisync_server_core::{ops_from_json, value_from_json};

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    Schema::from_toml(
        r#"
version = 1
[collections.post]
id = 1
[collections.post.fields]
body  = { tag = 1, type = "text" }
likes = { tag = 2, type = "i64", merge = "counter" }
tags  = { tag = 3, type = "set<text>" }
meta  = { tag = 4, type = "map<i64>" }
when  = { tag = 5, type = "f64", merge = "max" }
by    = { tag = 6, type = "ref<post>" }
raw   = { tag = 7, type = "bytes" }
seen  = { tag = 8, type = "list<uuid>" }
ok    = { tag = 9, type = "bool" }
pick  = { tag = 10, type = "text", merge = "review" }
"#,
    )
    .expect("schema")
});

fuzz_target!(|data: &[u8]| {
    let Ok(j) = serde_json::from_slice::<serde_json::Value>(data) else { return };
    let _ = ops_from_json(&SCHEMA, &j);
    if let Some(c) = SCHEMA.collection("post") {
        for f in c.fields.values() {
            let _ = value_from_json(&f.ty, &j);
        }
    }
});
