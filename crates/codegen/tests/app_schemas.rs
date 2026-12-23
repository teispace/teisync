//! Typed Swift and Kotlin records for the apps' own schemas (#215): the generator handles every collection, field
//! type and merge kind Teiride and Tithipatra declare (`crates/schema/tests/fixtures`), and refuses only what the
//! fixtures list as open findings.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../schema/tests/fixtures/apps.rs"]
mod apps;

#[test]
fn the_apps_schemas_generate_swift_and_kotlin() {
    for app in apps::APPS {
        let generate = |text: &str| {
            let schema = app.parse(text).unwrap();
            teisync_codegen::swift(&schema).and_then(|s| {
                let k = teisync_codegen::kotlin(&schema, &format!("com.example.{}", app.name))?;
                Ok((s, k))
            })
        };
        let fixed = app.fixed(app.schema);
        let ready = app.codegen_fixups.iter().fold(fixed.clone(), |t, (from, to)| {
            assert!(t.contains(from), "{}: the app no longer has {from:?}; drop the codegen fixup", app.name);
            t.replace(from, to)
        });
        let (swift, kotlin) = generate(&ready).unwrap_or_else(|e| panic!("{}: {e}", app.name));
        assert!(!swift.is_empty() && !kotlin.is_empty(), "{}: nothing generated", app.name);
        if !app.codegen_fixups.is_empty() {
            assert!(
                generate(&fixed).is_err(),
                "{}: the generator takes the app's schema now; drop its fixups",
                app.name
            );
        }
    }
}
