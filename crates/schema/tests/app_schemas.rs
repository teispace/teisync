//! The apps' own schemas as fixtures (#215, D-040): Teiride's and Tithipatra's schema files, copied as they are
//! from the apps (`tests/fixtures/<app>/`, see the README there), so a teisync change that breaks either app fails
//! here. Each app's schema must load and validate; its device tables (`device.sql`) and the compatibility report
//! from the copy before it (`released.*` to `schema.*`, `evolution.txt`) must not change without a reviewed diff;
//! and that report may hold no breaking change other than the app's known ones (`fixtures/apps.rs`).
//! `TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-schema --test app_schemas` rewrites the golden files;
//! `scripts/app-schemas.sh refresh` copies newer schemas from the apps.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "fixtures/apps.rs"]
mod apps;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use apps::{APPS, App, TEIRIDE};
use teisync_schema::evolution::{self, Verdict};
use teisync_schema::{CollectionKind, sqlite};

fn dir(app: &App) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(app.name)
}

/// Compares `text` with the golden file, or rewrites it with `TEISYNC_UPDATE_GENERATED`; the difference, if any.
fn golden(path: &Path, text: &str) -> Option<String> {
    if std::env::var_os("TEISYNC_UPDATE_GENERATED").is_some() {
        std::fs::write(path, text).unwrap();
        return None;
    }
    let held = std::fs::read_to_string(path).unwrap_or_default();
    (held != text).then(|| format!("{} differs; it would now be:\n{text}", path.display()))
}

#[test]
fn every_app_schema_loads_and_validates() {
    for app in APPS {
        for s in [app.current(), app.before()] {
            assert!(!s.collections.is_empty(), "{}: no collections", app.name);
            for c in s.collections.values() {
                let found = s.by_id(c.id).is_some_and(|b| b.name == c.name);
                assert!(found, "{}: {} isn't found by its id", app.name, c.name);
            }
        }
        let source = std::fs::read_to_string(dir(app).join("source.toml")).unwrap();
        for key in ["repository", "path", "commit", "released_commit"] {
            let has = source.lines().any(|l| l.starts_with(&format!("{key} = ")));
            assert!(has, "{}: source.toml has no {key}", app.name);
        }
    }
}

/// A fixup stays only while the app's own file still needs it.
#[test]
fn fixups_are_still_needed() {
    for app in APPS.iter().filter(|a| !a.fixups.is_empty()) {
        for (from, _) in app.fixups {
            assert!(app.schema.contains(from), "{}: the app no longer has {from}; drop the fixup", app.name);
        }
        assert!(app.parse(app.schema).is_err(), "{}: the app's file loads as it is now; drop its fixups", app.name);
    }
}

/// What Teiride relies on by name and id (#213), so a fixture refresh that drops one is seen in review.
#[test]
fn teiride_keeps_what_its_r1_uses() {
    let s = TEIRIDE.current();
    for (name, id) in [
        ("vehicle", 1),
        ("ride", 10),
        ("family_space", 25),
        ("space_member", 26),
        ("sos", 27),
        ("medical_id", 29),
        ("sos_contact", 30),
        ("setting", 31),
        ("saved_place", 32),
        ("place_list", 33),
        ("ride_series", 34),
        ("live_grant", 35),
    ] {
        let c = s.collection(name).unwrap_or_else(|| panic!("teiride: no {name}"));
        assert_eq!(c.id.0, id, "teiride: {name}'s id");
    }
    for append in ["ride_track", "ride_series"] {
        assert_eq!(s.collection(append).unwrap().kind, CollectionKind::Append, "{append}");
    }
    assert!(s.channels.contains_key("live"), "teiride: the live location channel");
}

#[test]
fn device_tables_and_compatibility_are_unchanged() {
    let mut stale = Vec::new();
    for app in APPS {
        let (released, current) = (app.before(), app.current());
        let mut ddl = sqlite::schema_ddl(&current).join(";\n");
        ddl.push_str(";\n");
        stale.extend(golden(&dir(app).join("device.sql"), &ddl));
        let report = evolution::check(&released, &current);
        let breaking: BTreeSet<&str> =
            report.changes.iter().filter(|c| c.verdict == Verdict::Breaking).map(|c| c.code).collect();
        let known: BTreeSet<&str> = app.known_breaking.iter().copied().collect();
        assert_eq!(breaking, known, "{}: the breaking changes since the copy before:\n{report}", app.name);
        stale.extend(golden(&dir(app).join("evolution.txt"), &report.to_string()));
        let same = evolution::check(&current, &current);
        assert!(same.changes.is_empty() && same.rollout.is_empty(), "{}: against itself:\n{same}", app.name);
    }
    assert!(
        stale.is_empty(),
        "an app's device tables or compatibility report changed. If that is intended, run \
         TEISYNC_UPDATE_GENERATED=1 cargo test -p teisync-schema --test app_schemas, review the diff and say in the \
         pull request what it does to the app:\n{}",
        stale.join("\n")
    );
}
