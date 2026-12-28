//! The apps' schema fixtures (#215, D-040), shared by the tests that use them (`#[path]` from `teisync-schema`'s
//! `app_schemas`, `teisync-codegen`'s and the server's): each app's schema file as the app has it, the copy before
//! it, and what teisync still refuses in it. The README beside this file says where they come from.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use teisync_schema::{Schema, SchemaError};

/// One app's fixture.
pub(crate) struct App {
    /// Its directory beside this file.
    pub(crate) name: &'static str,
    /// The schema files' extension; the format follows it, as in the app.
    pub(crate) ext: &'static str,
    /// `schema.<ext>`: the app's schema now.
    pub(crate) schema: &'static str,
    /// `released.<ext>`: the copy before it, which the checker compares it with.
    pub(crate) released: &'static str,
    /// Text replacements made before loading, for what the app's file has that teisync refuses. Each one is a
    /// finding for the app (noted on #215) and goes once the app's own file loads.
    pub(crate) fixups: &'static [(&'static str, &'static str)],
    /// The breaking changes (`evolution` codes) from `released` to `schema`, each a finding for the app (noted on
    /// #215). Any other breaking change fails.
    pub(crate) known_breaking: &'static [&'static str],
    /// Replacements the typed code generator (`teisync-codegen`) needs on top of `fixups`, for what it refuses;
    /// each a finding (noted on #215). The apps don't generate typed code yet, so these don't stop them syncing.
    pub(crate) codegen_fixups: &'static [(&'static str, &'static str)],
}

/// Teiride (`teiride/teiride-app`, `core/crates/sync/schema.toml`).
pub(crate) const TEIRIDE: App = App {
    name: "teiride",
    ext: "toml",
    schema: include_str!("teiride/schema.toml"),
    released: include_str!("teiride/released.toml"),
    fixups: &[],
    // Live location (teiride-app #964) added collection 35 and channel `live` and kept `version = 1`.
    known_breaking: &["version_not_raised"],
    // `family_space.space` would be named like the record's own `space`.
    codegen_fixups: &[("\nspace = { tag = 1,", "\nspace_id = { tag = 1,")],
};

/// Tithipatra (`teispace/tithipatra-core`, `crates/model/schema.json`).
pub(crate) const TITHIPATRA: App = App {
    name: "tithipatra",
    ext: "json",
    schema: include_str!("tithipatra/schema.json"),
    released: include_str!("tithipatra/released.json"),
    // teisync's collection names are lower_snake_case; the app names one in lowerCamelCase.
    fixups: &[("\"holidayProfile\"", "\"holiday_profile\"")],
    // tithipatra-core #390 added `holidayProfile` and kept `version = 1`.
    known_breaking: &["version_not_raised"],
    codegen_fixups: &[],
};

/// Every app.
pub(crate) const APPS: &[App] = &[TEIRIDE, TITHIPATRA];

impl App {
    /// `text` with the fixups made.
    pub(crate) fn fixed(&self, text: &str) -> String {
        self.fixups.iter().fold(text.to_owned(), |t, (from, to)| t.replace(from, to))
    }

    /// Loads `text` as it is, in the app's format.
    pub(crate) fn parse(&self, text: &str) -> Result<Schema, SchemaError> {
        if self.ext == "json" { Schema::from_json(text) } else { Schema::from_toml(text) }
    }

    /// The app's schema now, fixups made.
    pub(crate) fn current(&self) -> Schema {
        self.parse(&self.fixed(self.schema))
            .unwrap_or_else(|e| panic!("{}: schema.{} no longer loads: {e}", self.name, self.ext))
    }

    /// The copy before, fixups made.
    pub(crate) fn before(&self) -> Schema {
        self.parse(&self.fixed(self.released))
            .unwrap_or_else(|e| panic!("{}: released.{} no longer loads: {e}", self.name, self.ext))
    }
}
