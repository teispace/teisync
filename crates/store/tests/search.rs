//! Device full-text search (#185): the FTS5 index of a collection's `fts` fields follows every path that changes
//! what the device holds, and is rebuilt when the schema changes it.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, FieldTag, Hlc, RecordId, Seq, SpaceGrant, SpaceId, SpaceMode,
    SpaceStatus, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{Snippet, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text" }, body = { tag = 2, type = "text" }, tags = { tag = 3, type = "set<text>" }, memo = { tag = 4, type = "text", local = true }, pages = { tag = 5, type = "i64" } }
fts = ["title", "tags", "memo"]
[collections.plain]
id = 2
fields = { title = { tag = 1, type = "text" } }
"#;

/// No hits.
const NONE: Vec<RecordId> = Vec::new();

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn clock() -> Arc<TestClock> {
    Arc::new(TestClock(AtomicU64::new(1_000)))
}

fn schema(toml: &str) -> Arc<Schema> {
    Arc::new(Schema::from_toml(toml).unwrap())
}

fn device() -> Store {
    Store::open_in_memory(schema(SCHEMA), clock()).unwrap()
}

/// The ids `text` finds in `note`, best first.
fn find(s: &Store, space: Option<SpaceId>, text: &str) -> Vec<RecordId> {
    s.search(space, "note", text, 0, None).unwrap().into_iter().map(|h| h.id).collect()
}

fn note(s: &mut Store, space: SpaceId, title: &str) -> RecordId {
    s.write(space, |w| w.create("note", [("title", title.into())])).unwrap().0
}

/// A note as a snapshot or window sends it.
fn record(id: RecordId, title: &str) -> Record {
    let coll = CollectionId(1);
    let mut r = Record::new(coll, id);
    let op = Op::Create { coll, rec: id, fields: vec![(FieldTag(1), Value::from(title))] };
    r.apply(
        &op,
        Stamp::new(Hlc::new(1, 0), DeviceId::new_random()),
        ChangeId::new_random(),
        &|_| None,
        DeletePolicy::DeleteWins,
    )
    .unwrap();
    r
}

#[test]
fn local_writes_edits_trash_and_restores_follow_the_index() {
    let mut s = device();
    let space = s.create_local_space("notes").unwrap();
    let trip = note(&mut s, space, "Trip to Kathmandu");
    let shop = note(&mut s, space, "Shopping list");
    assert_eq!(find(&s, None, "kathmandu"), vec![trip], "case doesn't matter");
    assert_eq!(find(&s, None, "kath"), vec![trip], "the last word is a prefix while typing");
    assert_eq!(find(&s, None, "kath "), NONE, "a finished word isn't");
    assert_eq!(find(&s, None, "trip kathmandu "), vec![trip], "every word must match");
    assert_eq!(find(&s, None, "trip shopping"), NONE);

    s.write(space, |w| w.set("note", shop, "title", "Shopping in Pokhara")).unwrap();
    assert_eq!(find(&s, None, "pokhara"), vec![shop], "an edit is indexed");
    assert_eq!(find(&s, None, "list"), NONE, "and the old text is gone");
    s.write(space, |w| w.set("note", shop, "tags", Value::List(vec!["market".into(), "food".into()]))).unwrap();
    assert_eq!(find(&s, None, "market"), vec![shop], "a set of text is searched");
    s.write(space, |w| w.set("note", shop, "tags", Value::List(vec!["line1\nline2".into(), "\"quoted\"".into()])))
        .unwrap();
    assert_eq!(find(&s, None, "line2 "), vec![shop], "its items are indexed, not their JSON");
    assert_eq!(find(&s, None, "quoted "), vec![shop]);
    let marks = Snippet { open: "<".into(), close: ">".into(), ellipsis: String::new(), tokens: 0 };
    let hit = s.search(None, "note", "quoted ", 0, Some(&marks)).unwrap();
    assert_eq!(hit[0].snippet.as_deref(), Some("food market \"<quoted>\" line1\nline2"), "no JSON in the excerpt");
    s.write(space, |w| w.set("note", shop, "memo", "remember the umbrella")).unwrap();
    assert_eq!(find(&s, None, "umbrella"), vec![shop], "a local field stays on the device, and is searched there");
    s.write(space, |w| w.set("note", shop, "body", "secret recipe")).unwrap();
    assert_eq!(find(&s, None, "recipe"), NONE, "fields outside `fts` aren't");

    s.write(space, |w| w.delete("note", trip)).unwrap();
    assert_eq!(find(&s, None, "kathmandu"), NONE, "a record in Trash isn't found");
    s.write(space, |w| w.restore("note", trip)).unwrap();
    assert_eq!(find(&s, None, "kathmandu"), vec![trip], "a restored one is again");
    assert_eq!(s.search_indexed("note").unwrap(), 2);

    s.delete_local_space(space).unwrap();
    assert_eq!(find(&s, None, "kathmandu"), NONE, "a deleted space's records go from the index");
    assert_eq!(s.search_indexed("note").unwrap(), 0);
}

#[test]
fn remote_applies_and_space_filters() {
    let (home, work) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let mut other = device();
    let a = note(&mut other, home, "Namaste from home");
    let b = note(&mut other, work, "Namaste from work");
    let log = |s: &Store, space| -> Vec<(Seq, ChangeSet)> {
        s.pending(space, 100).unwrap().into_iter().enumerate().map(|(i, cs)| (Seq(i as u64 + 1), cs)).collect()
    };
    let mut d = device();
    d.apply_remote(home, &log(&other, home)).unwrap();
    d.apply_remote(work, &log(&other, work)).unwrap();
    let mut both = find(&d, None, "namaste");
    both.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(both, want);
    assert_eq!(find(&d, Some(home), "namaste"), vec![a]);
    assert_eq!(find(&d, Some(work), "namaste"), vec![b]);
    assert_eq!(find(&d, Some(SpaceId::new_v7(3)), "namaste"), NONE);
}

#[test]
fn snapshots_and_lost_spaces_follow_the_index() {
    let mut d = device();
    let account = AccountId::from_bytes([1; 16]);
    let (home, club) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    let grant = |space| SpaceGrant {
        space,
        kind: "team".into(),
        mode: SpaceMode::Readable,
        status: SpaceStatus::Active,
        role: 2,
        parent: None,
    };
    d.set_grants(account, &[grant(home), grant(club)]).unwrap();
    let (old, kept) = (RecordId::new_v7(10), RecordId::new_v7(11));
    d.apply_snapshot(home, Seq(3), true, b"", b"p1", &[record(old, "old hotel"), record(kept, "kept hotel")], false)
        .unwrap();
    assert_eq!(find(&d, None, "hotel").len(), 2);
    // A later snapshot without `old`: it goes.
    d.apply_snapshot(home, Seq(9), true, b"", b"p1", &[record(kept, "kept hotel")], false).unwrap();
    assert_eq!(find(&d, None, "hotel"), vec![kept]);
    let ride = RecordId::new_v7(12);
    d.apply_snapshot(club, Seq(2), true, b"", b"p1", &[record(ride, "club hotel")], false).unwrap();
    assert_eq!(find(&d, None, "hotel").len(), 2);

    // The account loses `home`: its records leave the index with it.
    d.set_grants(account, &[grant(club)]).unwrap();
    assert_eq!(find(&d, None, "hotel"), vec![ride]);
}

#[test]
fn ranking_snippets_limits_and_odd_text() {
    let mut s = device();
    let space = s.create_local_space("notes").unwrap();
    let once = note(&mut s, space, "a long walk by the river in the evening, then dinner and a short rest at home");
    let twice = note(&mut s, space, "river river");
    let hits = s.search(Some(space), "note", "river", 0, None).unwrap();
    assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), vec![twice, once], "best first");
    assert!(hits[0].score >= hits[1].score && hits[0].snippet.is_none());

    let marks = Snippet { open: "<b>".into(), close: "</b>".into(), ellipsis: "...".into(), tokens: 4 };
    let hit = s.search(Some(space), "note", "dinner ", 1, Some(&marks)).unwrap();
    assert_eq!(hit.len(), 1);
    let excerpt = hit[0].snippet.clone().unwrap();
    assert!(excerpt.contains("<b>dinner</b>") && excerpt.contains("..."), "{excerpt}");

    assert_eq!(s.search(Some(space), "note", "river", 1, None).unwrap().len(), 1, "the limit holds");
    for odd in ["\"river", "river\"", "river*", "^river", "(river)", "-river", "river:"] {
        assert!(!s.search(None, "note", odd, 0, None).unwrap().is_empty(), "FTS5 syntax is taken as words: {odd}");
    }
    assert_eq!(s.search(None, "note", " * - ", 0, None).unwrap(), vec![], "no word, nothing found");
    // Diacritics and Devanagari words (vowel signs and virama are marks: the word stays whole).
    let cafe = note(&mut s, space, "Café Nepalī");
    assert_eq!(find(&s, None, "cafe nepali"), vec![cafe]);
    let hello = note(&mut s, space, "नमस्ते संसार");
    assert_eq!(find(&s, None, "नमस्ते"), vec![hello]);
    assert_eq!(find(&s, None, "संसा"), vec![hello], "a Devanagari prefix");
    assert_eq!(find(&s, None, "नम "), NONE, "part of a word isn't the word");

    assert!(matches!(s.search(None, "plain", "x", 0, None), Err(StoreError::Invalid(_))), "no fts fields");
    assert!(matches!(s.search(None, "nothing", "x", 0, None), Err(StoreError::Unknown { .. })));
}

#[test]
fn a_schema_change_rebuilds_the_index_and_a_wipe_clears_it() {
    let dir = std::env::temp_dir().join(format!("teisync-search-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let space;
    let rec;
    {
        let mut s = Store::open(&path, schema(SCHEMA), clock()).unwrap();
        space = s.create_local_space("notes").unwrap();
        rec = note(&mut s, space, "Everest base camp");
        s.write(space, |w| w.set("note", rec, "body", "bring warm socks")).unwrap();
        assert_eq!(find(&s, None, "socks"), NONE);
    }
    // v2 searches `body` as well: the index is built again from the table.
    let v2 = SCHEMA
        .replace("version = 1", "version = 2")
        .replace(r#"fts = ["title", "tags", "memo"]"#, r#"fts = ["body", "title"]"#);
    {
        let s = Store::open(&path, schema(&v2), clock()).unwrap();
        assert_eq!(find(&s, None, "socks"), vec![rec]);
        assert_eq!(find(&s, None, "everest"), vec![rec]);
    }
    {
        // Opening again with the same schema keeps the index as it is.
        let s = Store::open(&path, schema(&v2), clock()).unwrap();
        assert_eq!(s.search_indexed("note").unwrap(), 1);
    }
    // v3 drops `fts`: the index goes, and writes go on without it.
    let v3 = v2.replace("version = 2", "version = 3").replace(r#"fts = ["body", "title"]"#, "");
    {
        let mut s = Store::open(&path, schema(&v3), clock()).unwrap();
        assert!(matches!(s.search(None, "note", "socks", 0, None), Err(StoreError::Invalid(_))));
        note(&mut s, space, "after");
        let left =
            s.query("SELECT count(*) FROM sqlite_schema WHERE name LIKE '\\_ts\\_fts\\_%' ESCAPE '\\'", &[]).unwrap();
        assert_eq!(left, vec![vec![Value::I64(0)]], "no table or trigger of the index is left");
    }
    {
        let mut s = Store::open(&path, schema(&v2), clock()).unwrap();
        assert_eq!(s.search_indexed("note").unwrap(), 2, "back again, built from every record");
        s.wipe().unwrap();
        assert_eq!(find(&s, None, "socks"), NONE);
        let mut fresh = s;
        let space = fresh.create_local_space("notes").unwrap();
        let again = fresh.write(space, |w| w.create("note", [("body", "socks".into())])).unwrap().0;
        assert_eq!(find(&fresh, None, "socks"), vec![again], "the wiped store searches its new records");
    }
    assert!(!path.exists(), "the wipe removed the file");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn renamed_columns_keep_their_index() {
    let s1 =
        "version = 1\n[collections.note]\nid = 1\nfields = { name = { tag = 1, type = \"text\" } }\nfts = [\"name\"]";
    let s2 = "version = 2\n[collections.note]\nid = 1\nfields = { title = { tag = 1, type = \"text\", aliases = [\"name\"] } }\nfts = [\"title\"]";
    let dir = std::env::temp_dir().join(format!("teisync-search-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let (rec, space);
    {
        let mut s = Store::open(&path, schema(s1), clock()).unwrap();
        space = s.create_local_space("notes").unwrap();
        rec = s.write(space, |w| w.create("note", [("name", "Annapurna circuit".into())])).unwrap().0;
    }
    let mut s = Store::open(&path, schema(s2), clock()).unwrap();
    assert_eq!(find(&s, None, "annapurna"), vec![rec]);
    s.write(space, |w| w.set("note", rec, "title", "Langtang trek")).unwrap();
    assert_eq!(find(&s, None, "langtang"), vec![rec]);
    drop(s);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn nepali_and_hindi_find_devanagari_and_romanised_forms() {
    let mut s = device();
    let space = s.create_local_space("notes").unwrap();
    let valley = note(&mut s, space, "काठमाडौं उपत्यका");
    let trip = note(&mut s, space, "Trip to Kathmandu");
    let greet = note(&mut s, space, "नमस्ते दुनिया");
    let hello = note(&mut s, space, "Namaste from Pokhara");
    let lang = note(&mut s, space, "हिन्दी भाषा");
    let film = note(&mut s, space, "ज़िन्दगी ना मिलेगी दोबारा");
    let set = |v: Vec<RecordId>| {
        let mut v = v;
        v.sort();
        v
    };

    // Either script finds both; the one written as typed ranks first.
    assert_eq!(find(&s, None, "kathmandu "), vec![trip, valley]);
    assert_eq!(find(&s, None, "काठमाडौं "), vec![valley, trip]);
    assert_eq!(set(find(&s, None, "namaste ")), set(vec![greet, hello]));
    assert_eq!(find(&s, None, "नमस्ते ")[0], greet);
    assert_eq!(find(&s, None, "namaste ")[0], hello);
    assert_eq!(find(&s, None, "hindi "), vec![lang]);
    assert_eq!(find(&s, None, "हिंदी "), vec![lang], "anusvara or a half n");
    assert_eq!(find(&s, None, "pokhara "), vec![hello]);
    assert_eq!(find(&s, None, "पोखरा "), vec![hello]);
    // Typing: the last word is a prefix in either script.
    assert_eq!(set(find(&s, None, "kath")), set(vec![trip, valley]));
    assert_eq!(set(find(&s, None, "काठ")), set(vec![trip, valley]));
    // Nukta and vowel length don't matter; neither do the spellings a word is typed with.
    assert_eq!(find(&s, None, "जिंदगी "), vec![film], "no nukta");
    assert_eq!(find(&s, None, "zindagi "), vec![film]);
    assert_eq!(find(&s, None, "zindagee "), vec![film]);
    assert_eq!(find(&s, None, "zindagi milegi "), vec![film], "every word");
    assert_eq!(find(&s, None, "zindagi kathmandu "), NONE);
    assert_eq!(find(&s, None, "Kāṭhmāḍauṃ "), vec![valley], "IAST");
    // Keys bridge scripts; they don't loosen Latin text: "cat" and "act" share a key.
    let act = note(&mut s, space, "act now");
    assert_eq!(find(&s, None, "cat "), NONE);
    assert_eq!(find(&s, None, "act "), vec![act]);
    // Other scripts are matched as written, whole words (a virama or tone mark stays inside).
    let tamil = note(&mut s, space, "தமிழ் நாடு");
    assert_eq!(find(&s, None, "தமிழ் "), vec![tamil]);
    assert_eq!(find(&s, None, "தமி"), vec![tamil]);

    // A field matched by its key alone still gives an excerpt, unmarked.
    let marks = Snippet { open: "<".into(), close: ">".into(), ellipsis: String::new(), tokens: 0 };
    let hits = s.search(None, "note", "kathmandu ", 0, Some(&marks)).unwrap();
    assert_eq!(hits[0].snippet.as_deref(), Some("Trip to <Kathmandu>"));
    assert_eq!(hits[1].snippet.as_deref(), Some("काठमाडौं उपत्यका"));
}
