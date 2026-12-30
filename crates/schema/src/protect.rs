//! What a field's value means for privacy (design §5.1): its class, whether the server encrypts it, and the privacy
//! manifest that lists both.
//!
//! ```toml
//! [collections.profile]
//! id = 3
//! subject = "person"                  # whose data a record is: an account, or any id the app gives a person
//! [collections.profile.fields]
//! person   = { tag = 1, type = "uuid", merge = "immutable" }
//! nickname = { tag = 2, type = "text", class = "c2" }
//! birth    = { tag = 3, type = "text", class = "c3", server_encrypt = "subject_key" }
//! ```
//!
//! Encryption here is the server's, in readable and server spaces: devices send and receive plain values, and the
//! server's database (its backups too) holds them sealed. Destroying the key makes every copy unreadable. Private
//! spaces are end-to-end encrypted already and ignore it.

use serde::{Deserialize, Serialize};
use teisync_merge::MergeKind;

use crate::model::{Collection, CollectionKind, Field, FieldType, Privacy, Schema};
use crate::parse::SchemaError;
use crate::visibility::Visibility;

/// How sensitive a field's values are, from public to secret. It decides where they may go besides the space itself.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldClass {
    /// Public: anyone may see it.
    C0,
    /// Internal: not about a person.
    C1,
    /// Personal: about a person. Never logged.
    C2,
    /// Sensitive: harmful if exposed, or sensitive by law. Never logged or sent in events.
    C3,
    /// Secret: breaks security if exposed (keys, tokens, codes). Never logged, sent in events or exported.
    C4,
}

/// Which key the server seals a field's values with in its database.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerEncrypt {
    /// The space's key, destroyed with the space.
    SpaceKey,
    /// The key of the record's subject (the collection's `subject` field), one per person across the tenant's
    /// spaces. Destroying it makes everything sealed for that person unreadable.
    SubjectKey,
}

impl Field {
    /// Whether logs may carry its values: public and internal ones only. A field with no class may hold anything,
    /// so it may not be logged.
    pub fn may_log(&self) -> bool {
        self.server_encrypt.is_none() && matches!(self.class, Some(FieldClass::C0 | FieldClass::C1))
    }

    /// Whether events for the app's backend may carry its values: the outbox keeps them in clear, so never sensitive
    /// or secret ones, nor one the server encrypts.
    pub fn may_emit(&self) -> bool {
        self.server_encrypt.is_none() && !matches!(self.class, Some(FieldClass::C3 | FieldClass::C4))
    }

    /// Whether an export of a person's data carries its values: all but secrets.
    pub fn may_export(&self) -> bool {
        self.class != Some(FieldClass::C4)
    }

    /// Whether the server's search index may hold its words (design §14.2 B6): one events may carry (the index is
    /// in clear too), that reaches the server (`local` fields never do), and that every reader of its record sees
    /// (a field with its own visibility would let a search reveal it).
    pub fn may_index_on_server(&self) -> bool {
        self.may_emit() && !self.local && !self.retired && self.visibility == Visibility::Space
    }
}

impl Collection {
    /// The `fts` fields the server indexes in readable and server spaces ([`Field::may_index_on_server`]), in `fts`
    /// order; none for a collection that is private (`privacy = "private"`) or stays on devices.
    pub fn server_fts(&self) -> Vec<&Field> {
        if self.kind != CollectionKind::Table || self.privacy == Privacy::Private || !self.sync {
            return Vec::new();
        }
        self.fts.iter().filter_map(|n| self.fields.get(n)).filter(|f| f.may_index_on_server()).collect()
    }

    /// Whether the server encrypts any of its fields (retired ones too: their old values stay sealed).
    pub fn server_encrypts(&self) -> bool {
        self.fields.values().any(|f| f.server_encrypt.is_some())
    }
}

impl Schema {
    /// Whether the server encrypts any field.
    pub fn server_encrypts(&self) -> bool {
        self.collections.values().any(Collection::server_encrypts)
    }

    /// What the schema says about privacy, field by field.
    pub fn privacy_manifest(&self) -> PrivacyManifest {
        let mut collections: Vec<&Collection> = self.collections.values().collect();
        collections.sort_by_key(|c| c.id);
        PrivacyManifest {
            version: self.version,
            collections: collections.into_iter().map(CollectionPrivacy::new).collect(),
        }
    }
}

/// Every collection and field with what decides who may see it, for a person or a privacy review to read.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct PrivacyManifest {
    /// The schema's version.
    pub version: u32,
    /// Its collections, by id.
    pub collections: Vec<CollectionPrivacy>,
}

/// One collection in the [`PrivacyManifest`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct CollectionPrivacy {
    /// Its name.
    pub name: String,
    /// `table`, `kv` or `append`. The last two have no fields, so nothing here describes their values.
    pub kind: &'static str,
    /// Whether it syncs (`false`: it never leaves the device).
    pub sync: bool,
    /// Whether it is private in every space (`privacy = "private"`).
    pub private: bool,
    /// Who may read its records: `space`, `roles:[…]` or `subject:<field>` (design §6.3.2).
    pub visibility: String,
    /// The field that says whose data a record is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// What a private space shows the server of its records as a whole: `blinded_created_month` when it loads by
    /// recency (design §6.3, §7.2), a keyed hash per epoch of the month each record a sealed change touches was made
    /// in. It shows which changes share a month; the hash doesn't reveal the month, but the server can often infer it
    /// from the times of those changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposed: Option<&'static str>,
    /// Its fields, by tag.
    pub fields: Vec<FieldPrivacy>,
}

/// One field in the [`PrivacyManifest`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)] // four separate facts about a field
pub struct FieldPrivacy {
    /// Its name.
    pub name: String,
    /// Its class; `null` when the schema doesn't say.
    pub class: Option<FieldClass>,
    /// The key the server seals it with, if it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_encrypt: Option<ServerEncrypt>,
    /// Who may read its values, within those who see the record.
    pub visibility: String,
    /// What a private space shows the server of it (`exposed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposed: Option<String>,
    /// Whether logs may carry its values.
    pub log: bool,
    /// Whether events for the app's backend may carry its values: not a private or unsynced collection's, nor a
    /// retired field's.
    pub events: bool,
    /// Whether an export carries its values.
    pub export: bool,
    /// Whether it is retired (old values may remain).
    pub retired: bool,
}

impl CollectionPrivacy {
    fn new(c: &Collection) -> Self {
        let mut fields: Vec<&Field> = c.fields.values().collect();
        fields.sort_by_key(|f| f.tag);
        let emits = c.sync && c.privacy != Privacy::Private;
        Self {
            name: c.name.clone(),
            kind: match c.kind {
                CollectionKind::Table => "table",
                CollectionKind::Kv => "kv",
                CollectionKind::Append => "append",
            },
            sync: c.sync,
            private: c.privacy == Privacy::Private,
            visibility: readers(c, &c.visibility),
            subject: c.subject.and_then(|t| c.field_by_tag(t)).map(|f| f.name.clone()),
            exposed: (c.sync && c.load.recent().is_some()).then_some("blinded_created_month"),
            fields: fields
                .into_iter()
                .map(|f| FieldPrivacy {
                    name: f.name.clone(),
                    class: f.class,
                    server_encrypt: f.server_encrypt,
                    visibility: readers(c, &f.visibility),
                    exposed: f.exposed.clone(),
                    log: f.may_log(),
                    events: emits && !f.retired && f.may_emit(),
                    export: f.may_export(),
                    retired: f.retired,
                })
                .collect(),
        }
    }
}

/// A visibility as the schema writes it, its subject field by name.
fn readers(c: &Collection, v: &Visibility) -> String {
    match v {
        Visibility::Subject(tag) => {
            c.field_by_tag(*tag).map_or_else(|| v.to_string(), |f| format!("subject:{}", f.name))
        }
        _ => v.to_string(),
    }
}

/// Whether a value of type `ty` can hold a file reference where the schema says so.
fn holds_file(ty: &FieldType) -> bool {
    match ty {
        FieldType::Blob => true,
        FieldType::List(t) | FieldType::Set(t) | FieldType::Map(t) => holds_file(t),
        _ => false,
    }
}

/// Checks a collection's `subject` and the fields the server encrypts. The server must be able to merge, select and
/// deliver records without opening a sealed value, so a field whose plain value it needs is refused.
pub(crate) fn check(c: &Collection) -> Result<(), SchemaError> {
    let bad = |why: String| Err(SchemaError::Invalid(why));
    if let Some(f) = c.subject.and_then(|t| c.field_by_tag(t)) {
        let at = format!("collection `{}`: subject `{}`", c.name, f.name);
        if !matches!(f.ty, FieldType::Uuid | FieldType::Ref(_) | FieldType::Text) {
            return bad(format!("{at} can't hold an id (uuid, ref or text)"));
        }
        if f.merge != MergeKind::Immutable {
            return bad(format!("{at} needs `merge = \"immutable\"`: a record stays one person's"));
        }
        if f.server_encrypt.is_some() {
            return bad(format!("{at} can't be encrypted: it names the key"));
        }
    }
    for f in c.fields.values() {
        let Some(key) = f.server_encrypt else { continue };
        let at = format!("field `{}.{}`: server_encrypt", c.name, f.name);
        if !c.sync || c.privacy == Privacy::Private {
            return bad(format!(
                "{at} needs a collection the server reads (not sync = false or privacy = \"private\")"
            ));
        }
        if !matches!(f.merge, MergeKind::Lww | MergeKind::Ref | MergeKind::Immutable | MergeKind::Review) {
            return bad(format!("{at} needs a merge that only compares stamps (lww, ref, immutable or review)"));
        }
        if holds_file(&f.ty) {
            return bad(format!("{at} doesn't cover a file's bytes; use `upload = \"sealed\"`"));
        }
        if f.exposed.is_some() || f.franking {
            return bad(format!("{at} can't go with `exposed` or `franking`"));
        }
        if key == ServerEncrypt::SubjectKey && c.subject.is_none() {
            return bad(format!("{at} = \"subject_key\" needs the collection's `subject`"));
        }
        let decides = |v: &Visibility| matches!(v, Visibility::Subject(t) if *t == f.tag);
        if decides(&c.visibility) || c.fields.values().any(|o| decides(&o.visibility)) {
            return bad(format!(
                "{at} can't be a visibility subject: the server reads it to know who may see a record"
            ));
        }
        if let Some(index) = c.indexes.iter().find(|(_, cols)| cols.contains(&f.name)).map(|(n, _)| n) {
            return bad(format!("{at} can't be used in index `{index}`"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A schema with one `profile` collection: `head` goes in the collection, `fields` beside its subject field.
    fn profile(head: &str, fields: &str, rest: &str) -> Result<Schema, SchemaError> {
        Schema::from_toml(&format!(
            "version = 2\n[collections.profile]\nid = 3\n{head}\n[collections.profile.fields]\n\
             person = {{ tag = 1, type = \"uuid\", merge = \"immutable\" }}\n{fields}\n{rest}"
        ))
    }

    const SUBJECT: &str = "subject = \"person\"";

    #[test]
    fn classes_and_keys_load() {
        let s = profile(
            SUBJECT,
            "nick = { tag = 2, type = \"text\", class = \"c2\" }\n\
             birth = { tag = 3, type = \"text\", class = \"c3\", server_encrypt = \"subject_key\" }\n\
             kin = { tag = 4, type = \"ref<profile>\", server_encrypt = \"space_key\" }",
            "",
        )
        .unwrap();
        let c = s.collection("profile").unwrap();
        assert_eq!(c.subject, Some(teisync_foundation::FieldTag(1)));
        assert_eq!(c.fields["nick"].class, Some(FieldClass::C2));
        assert_eq!(c.fields["birth"].server_encrypt, Some(ServerEncrypt::SubjectKey));
        assert_eq!(c.fields["kin"].server_encrypt, Some(ServerEncrypt::SpaceKey));
        assert!(s.server_encrypts());
        assert!(!profile("", "", "").unwrap().server_encrypts());
    }

    #[test]
    fn a_class_decides_where_values_go() {
        let s = profile(
            SUBJECT,
            "a = { tag = 10, type = \"text\", class = \"c0\" }\nb = { tag = 11, type = \"text\", class = \"c1\" }\n\
             c = { tag = 12, type = \"text\", class = \"c2\" }\nd = { tag = 13, type = \"text\", class = \"c3\" }\n\
             e = { tag = 14, type = \"text\", class = \"c4\" }\nf = { tag = 15, type = \"text\" }\n\
             g = { tag = 16, type = \"text\", class = \"c1\", server_encrypt = \"space_key\" }",
            "",
        )
        .unwrap();
        let of = |test: fn(&Field) -> bool| -> String {
            s.collections["profile"]
                .live_fields()
                .into_iter()
                .skip(1)
                .filter(|f| test(f))
                .map(|f| f.name.clone())
                .collect()
        };
        assert_eq!(of(Field::may_log), "ab", "not an unclassed field, nor an encrypted one");
        assert_eq!(of(Field::may_emit), "abcf");
        assert_eq!(of(Field::may_export), "abcdfg");
    }

    #[test]
    fn what_the_server_must_read_cannot_be_encrypted() {
        let enc = |ty: &str, extra: &str| {
            format!("x = {{ tag = 2, type = \"{ty}\", server_encrypt = \"space_key\"{extra} }}")
        };
        let stream = |part: &str| format!("[streams.mine]\ncollection = \"profile\"\n{part}");
        let x_i64 = enc("i64", "");
        let cases = [
            (profile("", &enc("i64", ", merge = \"max\""), ""), "only compares stamps"),
            (profile("", &enc("i64", ", merge = \"counter\""), ""), "only compares stamps"),
            (profile("", &enc("set<text>", ""), ""), "only compares stamps"),
            (profile("", &enc("map<text>", ""), ""), "only compares stamps"),
            (profile("", &enc("text", ", merge = \"order\""), ""), "only compares stamps"),
            (profile("", &enc("blob", ""), ""), "file's bytes"),
            (profile("", &enc("list<blob>", ""), ""), "file's bytes"),
            (profile("", &enc("i64", ", exposed = \"day_bucket\""), ""), "exposed"),
            (profile("", &enc("bytes", ", franking = true"), ""), "franking"),
            (profile("sync = false", &x_i64, ""), "the server reads"),
            (profile("privacy = \"private\"", &x_i64, ""), "the server reads"),
            (profile("", &x_i64, "[collections.profile.indexes]\nby_x = [\"person\", \"x\"]"), "index `by_x`"),
            (profile("visibility = \"subject:x\"", &enc("uuid", ""), ""), "visibility subject"),
            (
                profile(
                    "",
                    &format!("{}\ny = {{ tag = 3, type = \"text\", visibility = \"subject:x\" }}", enc("uuid", "")),
                    "",
                ),
                "visibility subject",
            ),
            (profile("", &x_i64, &stream("where = { x = 1 }")), "encrypted"),
            (profile("", &x_i64, &stream("by = { x = \"param:x\" }")), "encrypted"),
            (profile("", &x_i64, &stream("since = { field = \"x\", days = 3 }")), "encrypted"),
        ];
        for (i, (got, want)) in cases.into_iter().enumerate() {
            let err = got.unwrap_err().to_string();
            assert!(err.contains(want), "case {i}: {err} should mention {want}");
        }
    }

    #[test]
    fn a_subject_names_the_key() {
        let birth = "birth = { tag = 2, type = \"text\", server_encrypt = \"subject_key\" }";
        let with = |head: &str, who: &str| {
            Schema::from_toml(&format!(
                "version = 1\n[collections.p]\nid = 1\n{head}\n[collections.p.fields]\nwho = {{ {who} }}\n{birth}"
            ))
        };
        for who in
            ["tag = 1, type = \"text\", merge = \"immutable\"", "tag = 1, type = \"ref<p>\", merge = \"immutable\""]
        {
            assert!(with("subject = \"who\"", who).is_ok(), "{who}");
        }
        let id = "tag = 1, type = \"uuid\", merge = \"immutable\"";
        let cases = [
            (with("", id), "needs the collection's `subject`"),
            (with("subject = \"nobody\"", id), "no live field `nobody`"),
            (with("subject = \"who\"", "tag = 1, type = \"uuid\""), "immutable"),
            (with("subject = \"who\"", "tag = 1, type = \"i64\", merge = \"immutable\""), "can't hold an id"),
            (with("subject = \"birth\"", id), "immutable"),
            (with("subject = \"who\"", &format!("{id}, server_encrypt = \"space_key\"")), "names the key"),
            (with("subject = \"who\"", &format!("{id}, retired = true")), "no live field `who`"),
        ];
        for (i, (got, want)) in cases.into_iter().enumerate() {
            let err = got.unwrap_err().to_string();
            assert!(err.contains(want), "case {i}: {err} should mention {want}");
        }
        let unknown = with("subject = \"who\"", &format!("{id}, class = \"c9\"")).unwrap_err();
        assert!(matches!(unknown, SchemaError::Syntax(_)), "{unknown}");
    }

    #[test]
    fn the_manifest_says_a_collection_loading_by_recency_exposes_created_months() {
        let s = Schema::from_toml(
            "version = 1\n[collections.ride]\nid = 1\nload = { instant_within = \"90d\", by = \"at\" }\n\
             fields = { at = { tag = 1, type = \"i64\" } }\n[collections.note]\nid = 2\nfields = {}\n",
        )
        .unwrap();
        let got = serde_json::to_value(s.privacy_manifest()).unwrap();
        assert_eq!(got["collections"][0]["exposed"], "blinded_created_month");
        assert!(got["collections"][1].get("exposed").is_none());
    }

    #[test]
    fn the_manifest_lists_every_field() {
        let s = profile(
            SUBJECT,
            "birth = { tag = 3, type = \"text\", class = \"c3\", server_encrypt = \"subject_key\", \
             visibility = \"subject:person\" }\n\
             day = { tag = 2, type = \"i64\", exposed = \"day_bucket\", retired = true }",
            "[collections.prefs]\nid = 1\nkind = \"kv\"\nsync = false",
        )
        .unwrap();
        let got = serde_json::to_value(s.privacy_manifest()).unwrap();
        let field = |name: &str, log: bool, events: bool| {
            serde_json::json!({
                "name": name, "class": null, "visibility": "space", "log": log, "events": events, "export": true,
                "retired": false,
            })
        };
        let mut day = field("day", false, false);
        day["exposed"] = "day_bucket".into();
        day["retired"] = true.into();
        let mut birth = field("birth", false, false);
        birth["visibility"] = "subject:person".into();
        birth["class"] = "c3".into();
        birth["server_encrypt"] = "subject_key".into();
        let want = serde_json::json!({
            "version": 2,
            "collections": [
                { "name": "prefs", "kind": "kv", "sync": false, "private": false, "visibility": "space", "fields": [] },
                {
                    "name": "profile", "kind": "table", "sync": true, "private": false, "visibility": "space",
                    "subject": "person",
                    "fields": [field("person", false, true), day, birth],
                },
            ],
        });
        assert_eq!(got, want);

        let events = |head: &str| {
            let s = profile(head, "nick = { tag = 2, type = \"text\", class = \"c2\" }", "").unwrap();
            s.privacy_manifest().collections[0].fields[1].events
        };
        assert!(events(""));
        assert!(!events("privacy = \"private\"") && !events("sync = false"), "the server has no values to send");
    }
}
