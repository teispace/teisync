//! What both languages generate from: records with names checked once, here.

use std::collections::BTreeSet;

use teisync_merge::MergeKind;
use teisync_schema::{CollectionKind, FieldType, Schema};

/// Why the schema can't become code.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodegenError {
    /// Two collections, or two fields of a collection, get the same name in code.
    #[error("{0}")]
    Clash(String),
    /// A name doesn't start with a letter or has characters other than letters, digits and `_`.
    #[error("`{0}` can't be a name in code")]
    Name(String),
    /// The Kotlin package isn't a dotted list of identifiers.
    #[error("`{0}` isn't a Kotlin package name")]
    Package(String),
}

/// How a field is written, from its merge kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Writes {
    /// One value (lww, max, min, order, ref, immutable): `set`.
    Register,
    /// A review field: `set` and `resolve`.
    Review,
    /// A resettable `max` or `min` (`resettable = true`): `set`, and `reset` to start over.
    Resettable,
    /// A counter: `add` a delta.
    Counter,
    /// A set: `add` and `remove` an element.
    Set,
    /// A map: `put` a key, and `del` one (not in `map<max>` and `map<min>`, whose keys are only put).
    Map {
        /// Whether keys are deleted.
        del: bool,
    },
    /// A `map<counter>`: `add` a delta to a key.
    MapCounter,
    /// A `map<set>`: `add` and `remove` an element of a key.
    MapSet,
}

/// One field of a record.
#[derive(Debug)]
pub(crate) struct Field {
    /// Its name in the schema.
    pub(crate) name: String,
    /// Its property in code (`lowerCamel`, escaped when a keyword).
    pub(crate) prop: String,
    /// Its name inside method names (`UpperCamel`).
    pub(crate) upper: String,
    /// Its type.
    pub(crate) ty: FieldType,
    /// How it's written.
    pub(crate) writes: Writes,
    /// Its schema type and merge kind, for docs.
    pub(crate) doc: String,
    /// Its old names, each with a deprecated accessor and deprecated ops in code.
    pub(crate) aliases: Vec<Alias>,
    /// Deprecated (the reason, or empty): its ops are marked deprecated.
    pub(crate) deprecated: Option<String>,
}

/// An old name of a field (schema `aliases`), as code spells it.
#[derive(Debug)]
pub(crate) struct Alias {
    /// The old name in the schema.
    pub(crate) name: String,
    /// Its property in code (`lowerCamel`, escaped when a keyword).
    pub(crate) prop: String,
    /// Its name inside method names (`UpperCamel`).
    pub(crate) upper: String,
}

impl Field {
    /// A set's element type, a map's value type.
    pub(crate) fn element(&self) -> FieldType {
        match &self.ty {
            FieldType::List(t) | FieldType::Set(t) | FieldType::Map(t) => (**t).clone(),
            _ => FieldType::Any,
        }
    }
}

/// A field type as both SDK runtimes build and read its values: a scalar has a constructor and a reader of one name
/// (Kotlin's `Values.int` and `RecordValue.int`, Swift's `Value.int` and `RecordValue.int`), and lists, sets and maps
/// go element by element.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shape<'a> {
    /// A scalar: the name of its constructor and reader.
    Scalar(&'static str),
    /// Already a value (`blob`, `any`), so nothing builds it: the name of its reader.
    Value(&'static str),
    /// A list or set of this.
    List(&'a FieldType),
    /// A map from text to this.
    Map(&'a FieldType),
}

impl<'a> Shape<'a> {
    /// The shape of `t`.
    pub(crate) fn of(t: &'a FieldType) -> Self {
        match t {
            FieldType::Bool => Self::Scalar("bool"),
            FieldType::I64 => Self::Scalar("int"),
            FieldType::F64 => Self::Scalar("double"),
            FieldType::Text => Self::Scalar("text"),
            FieldType::Bytes => Self::Scalar("bytes"),
            FieldType::Uuid | FieldType::Ref(_) => Self::Scalar("uuid"),
            FieldType::Blob => Self::Value("blob"),
            FieldType::Any => Self::Value("any"),
            FieldType::List(t) | FieldType::Set(t) => Self::List(t),
            FieldType::Map(t) => Self::Map(t),
        }
    }
}

/// One table collection as a record type.
#[derive(Debug)]
pub(crate) struct Record {
    /// The collection's name.
    pub(crate) collection: String,
    /// Its id, for docs.
    pub(crate) id: u32,
    /// The type's name (`UpperCamel`).
    pub(crate) name: String,
    /// The live fields, by tag.
    pub(crate) fields: Vec<Field>,
}

/// Properties every record has besides its fields.
const OWN: [&str; 3] = ["space", "id", "deleted"];

/// Whether `s` is a plain identifier (a letter, then letters, digits and `_`).
pub(crate) fn is_identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic()) && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A property name, in backticks when it is one of the language's keywords.
fn escape(plain: String, reserved: &[&str]) -> String {
    if reserved.contains(&plain.as_str()) { format!("`{plain}`") } else { plain }
}

/// A property as plain text, for messages: without the backticks a keyword gets.
pub(crate) fn unescaped(prop: &str) -> &str {
    prop.trim_matches('`')
}

/// `text` inside a doc comment, on one line, never closing it or opening another (Kotlin's comments nest).
pub(crate) fn doc_text(text: &str) -> String {
    text.replace(['\n', '\r'], " ").replace("*/", "* /").replace("/*", "/ *")
}

/// `text` inside a double-quoted string literal of Swift, or of Kotlin (where `$` starts a template), on one line.
pub(crate) fn quoted(text: &str, kotlin: bool) -> String {
    let text = text.replace('\\', "\\\\").replace('"', "\\\"").replace(['\n', '\r'], " ");
    if kotlin { text.replace('$', "\\$") } else { text }
}

/// `task_log` → `TaskLog`.
fn upper_camel(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            c.next().map_or_else(String::new, |f| f.to_ascii_uppercase().to_string() + c.as_str())
        })
        .collect()
}

/// `started_at` → `startedAt`.
fn lower_camel(s: &str) -> String {
    let u = upper_camel(s);
    let mut c = u.chars();
    c.next().map_or_else(String::new, |f| f.to_ascii_lowercase().to_string() + c.as_str())
}

/// The schema spelling of a type (`list<text>`), for docs.
pub(crate) fn type_doc(t: &FieldType) -> String {
    match t {
        FieldType::Bool => "bool".into(),
        FieldType::I64 => "i64".into(),
        FieldType::F64 => "f64".into(),
        FieldType::Text => "text".into(),
        FieldType::Bytes => "bytes".into(),
        FieldType::Uuid => "uuid".into(),
        FieldType::Ref(c) => format!("ref<{c}>"),
        FieldType::Blob => "blob".into(),
        FieldType::List(t) => format!("list<{}>", type_doc(t)),
        FieldType::Set(t) => format!("set<{}>", type_doc(t)),
        FieldType::Map(t) => format!("map<{}>", type_doc(t)),
        FieldType::Any => "any".into(),
    }
}

fn writes(f: &teisync_schema::Field) -> Writes {
    if f.resettable {
        return Writes::Resettable;
    }
    match f.merge {
        MergeKind::Counter => Writes::Counter,
        MergeKind::Set => Writes::Set,
        MergeKind::Map => Writes::Map { del: true },
        MergeKind::MapMax | MergeKind::MapMin => Writes::Map { del: false },
        MergeKind::MapCounter => Writes::MapCounter,
        MergeKind::MapSet => Writes::MapSet,
        MergeKind::Review => Writes::Review,
        _ => Writes::Register,
    }
}

/// The table collections of `schema` as records, with names checked against `reserved` (the language's keywords).
pub(crate) fn records(schema: &Schema, reserved: &[&str]) -> Result<Vec<Record>, CodegenError> {
    let mut out = Vec::new();
    let mut types = BTreeSet::new();
    for c in schema.collections.values().filter(|c| c.kind == CollectionKind::Table) {
        if !is_identifier(&c.name) {
            return Err(CodegenError::Name(c.name.clone()));
        }
        let name = upper_camel(&c.name);
        if !types.insert(name.clone()) {
            return Err(CodegenError::Clash(format!("two collections become the type {name}")));
        }
        let mut props: BTreeSet<String> = OWN.iter().map(|s| (*s).to_owned()).collect();
        let mut fields = Vec::new();
        for f in c.live_fields() {
            if !is_identifier(&f.name) {
                return Err(CodegenError::Name(f.name.clone()));
            }
            let plain = lower_camel(&f.name);
            if !props.insert(plain.clone()) {
                return Err(CodegenError::Clash(format!(
                    "field `{}` of `{}` becomes `{plain}`, which another field or the record itself uses",
                    f.name, c.name
                )));
            }
            let prop = escape(plain, reserved);
            let merge = teisync_schema::merge_name(f.merge);
            let mut aliases = Vec::new();
            for a in &f.aliases {
                if !is_identifier(a) {
                    return Err(CodegenError::Name(a.clone()));
                }
                let plain = lower_camel(a);
                if !props.insert(plain.clone()) {
                    return Err(CodegenError::Clash(format!(
                        "alias `{a}` of `{}.{}` becomes `{plain}`, which another field or the record itself uses",
                        c.name, f.name
                    )));
                }
                aliases.push(Alias { name: a.clone(), prop: escape(plain, reserved), upper: upper_camel(a) });
            }
            fields.push(Field {
                name: f.name.clone(),
                prop,
                upper: upper_camel(&f.name),
                doc: format!("{}, merged {merge}{}", type_doc(&f.ty), if f.resettable { ", resettable" } else { "" }),
                ty: f.ty.clone(),
                writes: writes(f),
                aliases,
                deprecated: f.deprecated.clone(),
            });
        }
        out.push(Record { collection: c.name.clone(), id: c.id.0, name, fields });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(upper_camel("task_log"), "TaskLog");
        assert_eq!(lower_camel("started_at"), "startedAt");
        assert_eq!(lower_camel("x"), "x");
        assert!(is_identifier("a_1") && !is_identifier("1a") && !is_identifier("a-b") && !is_identifier(""));
    }
}
