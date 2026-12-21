//! A field renamed with an alias (design §5.2): a device opened with the new schema keeps its values and its column,
//! and writes by the old name still land on the field.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_foundation::{SpaceId, SystemClock, Value};
use teisync_schema::Schema;
use teisync_store::Store;

const V1: &str = r#"
version = 1
[collections.ride]
id = 1
fields = { distance = { tag = 1, type = "i64" }, title = { tag = 2, type = "text" } }
indexes = { by_distance = ["distance"] }
"#;

const V2: &str = r#"
version = 2
[collections.ride]
id = 1
fields = { distance_m = { tag = 1, type = "i64", aliases = ["distance"] }, title = { tag = 2, type = "text" } }
indexes = { by_distance = ["distance_m"] }
"#;

#[test]
fn a_renamed_field_keeps_its_values_and_answers_to_its_old_name() {
    let dir = std::env::temp_dir().join(format!("teisync-rename-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let _ = std::fs::remove_file(&path);
    let space = SpaceId::new_v7(1);
    let id = {
        let mut store = Store::open(&path, Arc::new(Schema::from_toml(V1).unwrap()), Arc::new(SystemClock)).unwrap();
        let (id, _) = store
            .write(space, |w| w.create("ride", [("distance", Value::I64(42)), ("title", Value::from("Hills"))]))
            .unwrap();
        id
    };
    let mut store = Store::open(&path, Arc::new(Schema::from_toml(V2).unwrap()), Arc::new(SystemClock)).unwrap();
    let row = store.get(space, "ride", id).unwrap().unwrap();
    assert_eq!(row.get("distance_m"), Value::I64(42), "read by the new name");
    assert!(!row.fields.contains_key("distance"), "reads use the new name only");
    let col = store.query("SELECT distance_m FROM c_ride", &[]).unwrap();
    assert_eq!(col, vec![vec![Value::I64(42)]], "the column moved with the rename");

    store.write(space, |w| w.set("ride", id, "distance", Value::I64(50))).unwrap();
    assert_eq!(store.get(space, "ride", id).unwrap().unwrap().get("distance_m"), Value::I64(50), "written by an alias");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
