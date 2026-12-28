//! Open conflicts of `review` fields: listed per record and per collection until someone picks.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_foundation::{Seq, SpaceId, SystemClock, Value};
use teisync_schema::Schema;
use teisync_store::{Conflict, Store};

const SCHEMA: &str = r#"
version = 1
[collections.doc]
id = 1
fields = { title = { tag = 1, type = "text", merge = "review" }, body = { tag = 2, type = "text" } }
[collections.plain]
id = 2
fields = { body = { tag = 1, type = "text" } }
"#;

fn device() -> Store {
    Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), Arc::new(SystemClock)).unwrap()
}

#[test]
fn concurrent_review_writes_wait_until_someone_picks() {
    let (mut a, mut b) = (device(), device());
    let space = SpaceId::new_v7(1);
    let (doc, _) = a.write(space, |w| w.create("doc", [("title", "draft".into()), ("body", "x".into())])).unwrap();
    let cs = a.pending(space, 1).unwrap().remove(0);
    // Both devices have it at seq 1 (the writer through its own pull).
    a.apply_remote(space, &[(Seq(1), cs.clone())]).unwrap();
    b.apply_remote(space, &[(Seq(1), cs)]).unwrap();
    assert_eq!(a.conflicted(space, "doc").unwrap(), vec![]);

    // Both rename it without seeing the other.
    a.write(space, |w| w.set("doc", doc, "title", "mine")).unwrap();
    b.write(space, |w| w.set("doc", doc, "title", "theirs")).unwrap();
    let mine = a.pending(space, 1).unwrap().remove(0);
    let theirs = b.pending(space, 1).unwrap().remove(0);
    a.apply_remote(space, &[(Seq(2), theirs)]).unwrap();
    b.apply_remote(space, &[(Seq(3), mine)]).unwrap();

    for s in [&a, &b] {
        assert_eq!(s.conflicted(space, "doc").unwrap(), vec![doc]);
        let c = s.conflicts(space, "doc", doc).unwrap();
        assert_eq!(c.len(), 1);
        let Conflict { field, shown, others } = &c[0];
        assert_eq!(field, "title");
        // Every value written since the last pick waits (design §4.2), the newest shown.
        let mut all: Vec<Value> = others.iter().chain([shown]).cloned().collect();
        all.sort_by_key(|v| format!("{v:?}"));
        assert_eq!(all, vec![Value::from("draft"), Value::from("mine"), Value::from("theirs")]);
    }
    assert_eq!(a.conflicts(space, "doc", doc).unwrap(), b.conflicts(space, "doc", doc).unwrap());

    // Picking settles it.
    a.write(space, |w| w.resolve("doc", doc, "title", "ours")).unwrap();
    assert_eq!(a.conflicted(space, "doc").unwrap(), vec![]);
    assert_eq!(a.conflicts(space, "doc", doc).unwrap(), vec![]);
    assert_eq!(a.get(space, "doc", doc).unwrap().unwrap().get("title"), Value::from("ours"));

    // Collections without review fields never have any; unknown ones are refused.
    assert_eq!(a.conflicted(space, "plain").unwrap(), vec![]);
    assert!(a.conflicted(space, "nope").is_err());
}
