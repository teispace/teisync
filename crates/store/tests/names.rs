//! Field and index names that are SQL keywords work like any other (#68).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_foundation::{SpaceId, SystemClock, Value};
use teisync_schema::Schema;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.order]
id = 1
fields = { default = { tag = 1, type = "text" }, in = { tag = 2, type = "i64" }, select = { tag = 3, type = "bool" } }
indexes = { by = ["in", "default"] }
"#;

#[test]
fn keyword_names_open_write_and_read() {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut store = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let space = SpaceId::new_v7(1);
    let (id, _) = store
        .write(space, |w| {
            w.create("order", [("default", Value::from("ride")), ("in", Value::I64(3)), ("select", Value::Bool(true))])
        })
        .unwrap();
    let row = store.get(space, "order", id).unwrap().unwrap();
    assert_eq!(row.get("default"), Value::from("ride"));
    assert_eq!(row.get("in"), Value::I64(3));
    assert_eq!(row.get("select"), Value::Bool(true));
}
