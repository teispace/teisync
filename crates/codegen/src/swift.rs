//! Swift records: a `struct` per table collection over the `Teisync` module's types.

use teisync_schema::FieldType;

use crate::model::{Field, Record, Shape, Writes, doc_text, quoted, unescaped};

/// Swift keywords, escaped with backticks when a field uses one.
pub(crate) const RESERVED: [&str; 51] = [
    "associatedtype",
    "class",
    "deinit",
    "enum",
    "extension",
    "fileprivate",
    "func",
    "import",
    "init",
    "inout",
    "internal",
    "let",
    "open",
    "operator",
    "private",
    "precedencegroup",
    "protocol",
    "public",
    "rethrows",
    "static",
    "struct",
    "subscript",
    "typealias",
    "var",
    "break",
    "case",
    "catch",
    "continue",
    "default",
    "defer",
    "do",
    "else",
    "fallthrough",
    "for",
    "guard",
    "if",
    "in",
    "repeat",
    "return",
    "throw",
    "switch",
    "where",
    "while",
    "as",
    "await",
    "false",
    "is",
    "nil",
    "self",
    "super",
    "true",
];

/// The Swift type of a field's values.
fn ty(t: &FieldType) -> String {
    match t {
        FieldType::Bool => "Bool".into(),
        FieldType::I64 => "Int64".into(),
        FieldType::F64 => "Double".into(),
        FieldType::Text => "String".into(),
        FieldType::Bytes | FieldType::Uuid | FieldType::Ref(_) => "Foundation.Data".into(),
        FieldType::Blob | FieldType::Any => "Teisync.Value".into(),
        FieldType::List(t) | FieldType::Set(t) => format!("[{}]", ty(t)),
        FieldType::Map(t) => format!("[String: {}]", ty(t)),
    }
}

/// An expression that turns `expr` (of type `ty(t)`) into a `Teisync.Value`.
fn encode(t: &FieldType, expr: &str, depth: usize) -> String {
    let e = format!("e{depth}");
    match Shape::of(t) {
        Shape::Scalar(f) => format!("Teisync.Value.{f}({expr})"),
        Shape::Value(_) => expr.into(),
        Shape::List(t) => format!("Teisync.Value.list({expr}.map {{ {e} in {} }})", encode(t, &e, depth + 1)),
        Shape::Map(t) => format!("Teisync.Value.map({expr}.mapValues {{ {e} in {} }})", encode(t, &e, depth + 1)),
    }
}

/// A function `(Teisync.Value) throws -> ty(t)`.
fn decode(t: &FieldType) -> String {
    match Shape::of(t) {
        Shape::Scalar(f) | Shape::Value(f) => format!("Teisync.RecordValue.{f}"),
        Shape::List(t) => format!("{{ try Teisync.RecordValue.list($0, {}) }}", decode(t)),
        Shape::Map(t) => format!("{{ try Teisync.RecordValue.map($0, {}) }}", decode(t)),
    }
}

/// `@available(*, deprecated…)` and a line break, or "".
fn deprecated(message: Option<&str>) -> String {
    match message {
        None => String::new(),
        Some("") => "@available(*, deprecated)\n    ".into(),
        Some(m) => format!("@available(*, deprecated, message: \"{}\")\n    ", quoted(m, false)),
    }
}

/// A field's ops, named by `upper` (the field's name, or an alias's), with `attr` before each.
fn field_ops(f: &Field, upper: &str, attr: &str, out: &mut String) {
    let name = &f.name;
    let id = "_ id: Foundation.Data";
    let mut op = |doc: String, sig: String, body: String| {
        emit!(
            out,
            "\n    /// {doc}\n    {attr}public static func {sig} -> Teisync.WriteOp {{\n        {body}\n    }}\n"
        );
    };
    let optional = |method: &str| {
        let value = match encode(&f.ty, "e0", 1) {
            e if e == "e0" => "value ?? Teisync.Value.null".to_owned(),
            e => format!("value.map {{ e0 in {e} }} ?? Teisync.Value.null"),
        };
        format!("Teisync.WriteOp.{method}(Self.collection, id: id, \"{name}\", {value})")
    };
    let elem = f.element();
    match f.writes {
        Writes::Register | Writes::Review | Writes::Resettable => {
            let t = ty(&f.ty);
            op(
                format!("Writes `{name}` (nil clears it)."),
                format!("set{upper}({id}, _ value: {t}?)"),
                optional("set"),
            );
            if f.writes == Writes::Review {
                op(
                    format!("Picks the value of `{name}`, clearing the conflicts shown to the person."),
                    format!("resolve{upper}({id}, _ value: {t}?)"),
                    optional("resolve"),
                );
            }
            if f.writes == Writes::Resettable {
                op(
                    format!("Resets `{name}` to `value`: it beats every value written before it, larger or not."),
                    format!("reset{upper}({id}, _ value: {t}?)"),
                    optional("reset"),
                );
            }
        }
        Writes::Counter => op(
            format!("Adds `delta` (may be negative) to `{name}`."),
            format!("add{upper}({id}, _ delta: Int64)"),
            format!("Teisync.WriteOp.add(Self.collection, id: id, \"{name}\", delta)"),
        ),
        Writes::Set => {
            let (t, e) = (ty(&elem), encode(&elem, "element", 0));
            op(
                format!("Adds an element to `{name}`."),
                format!("add{upper}({id}, _ element: {t})"),
                format!("Teisync.WriteOp.setAdd(Self.collection, id: id, \"{name}\", {e})"),
            );
            op(
                format!("Removes an element from `{name}`."),
                format!("remove{upper}({id}, _ element: {t})"),
                format!("Teisync.WriteOp.setRemove(Self.collection, id: id, \"{name}\", {e})"),
            );
        }
        Writes::Map { del } => {
            let (t, e) = (ty(&elem), encode(&elem, "value", 0));
            op(
                format!("Puts `key` in `{name}`."),
                format!("put{upper}({id}, key: String, _ value: {t})"),
                format!("Teisync.WriteOp.put(Self.collection, id: id, \"{name}\", key: key, {e})"),
            );
            if del {
                op(
                    format!("Deletes `key` from `{name}`."),
                    format!("del{upper}({id}, key: String)"),
                    format!("Teisync.WriteOp.del(Self.collection, id: id, \"{name}\", key: key)"),
                );
            }
        }
        Writes::MapCounter => op(
            format!("Adds `delta` (may be negative) to `key` of `{name}`."),
            format!("add{upper}({id}, key: String, _ delta: Int64)"),
            format!("Teisync.WriteOp.mapAdd(Self.collection, id: id, \"{name}\", key: key, delta)"),
        ),
        Writes::MapSet => {
            // Each key's set: the element is the set's.
            let inner = match &elem {
                FieldType::Set(t) => (**t).clone(),
                t => t.clone(),
            };
            let (t, e) = (ty(&inner), encode(&inner, "element", 0));
            op(
                format!("Adds an element to `key` of `{name}`."),
                format!("add{upper}({id}, key: String, _ element: {t})"),
                format!("Teisync.WriteOp.mapSetAdd(Self.collection, id: id, \"{name}\", key: key, {e})"),
            );
            op(
                format!("Removes an element from `key` of `{name}`."),
                format!("remove{upper}({id}, key: String, _ element: {t})"),
                format!("Teisync.WriteOp.mapSetRemove(Self.collection, id: id, \"{name}\", key: key, {e})"),
            );
        }
    }
}

fn record(r: &Record, out: &mut String) {
    let (name, coll) = (&r.name, &r.collection);
    emit!(
        out,
        "\n/// A `{coll}` record (collection {}).\npublic struct {name}: Sendable, Equatable {{\n    /// The collection's name.\n    public static let collection = \"{coll}\"\n\n    /// Its space (16 bytes).\n    public var space: Foundation.Data\n    /// Its id (16 bytes).\n    public var id: Foundation.Data\n    /// Whether it's in Trash.\n    public var deleted: Bool\n",
        r.id
    );
    for f in &r.fields {
        let note = f.deprecated.as_deref().map_or_else(String::new, |why| format!(" Deprecated{}.", reason(why)));
        emit!(out, "    /// `{}`: {}.{note}\n    public var {}: {}?\n", f.name, f.doc, f.prop, ty(&f.ty));
    }
    for f in &r.fields {
        for a in &f.aliases {
            emit!(
                out,
                "    /// `{}`, the old name of `{}`.\n    @available(*, deprecated, renamed: \"{}\")\n    public var {}: {}? {{\n        get {{ {} }}\n        set {{ {} = newValue }}\n    }}\n",
                a.name,
                f.name,
                unescaped(&f.prop),
                a.prop,
                ty(&f.ty),
                f.prop,
                f.prop
            );
        }
    }

    emit!(
        out,
        "\n    /// A `{coll}` row as a record; throws `.invalid` when a field doesn't hold its schema type.\n    public init(_ row: Teisync.Row) throws {{\n        space = row.space\n        id = row.id\n        deleted = row.deleted\n"
    );
    for f in &r.fields {
        emit!(out, "        {} = try Teisync.RecordValue.field(row, \"{}\", {})\n", f.prop, f.name, decode(&f.ty));
    }
    out.push_str("    }\n");

    emit!(
        out,
        "\n    /// Creates a `{coll}` record (a new id unless `id` is given; it comes back in `WriteReply.created`).\n    /// Fields left nil stay unset.\n    public static func create(\n        id: Foundation.Data = Foundation.Data()"
    );
    for f in &r.fields {
        emit!(out, ",\n        {}: {}? = nil", f.prop, ty(&f.ty));
    }
    out.push_str("\n    ) -> Teisync.WriteOp {\n        var _fields: [String: Teisync.Value] = [:]\n");
    for f in &r.fields {
        emit!(out, "        if let {p} {{ _fields[\"{}\"] = {} }}\n", f.name, encode(&f.ty, &f.prop, 0), p = f.prop);
    }
    out.push_str("        return Teisync.WriteOp.create(Self.collection, id: id, _fields)\n    }\n");

    for f in &r.fields {
        field_ops(f, &f.upper, &deprecated(f.deprecated.as_deref()), out);
        for a in &f.aliases {
            let renamed = format!("`{}` is renamed `{}`", a.name, f.name);
            field_ops(f, &a.upper, &deprecated(Some(&renamed)), out);
        }
    }

    emit!(
        out,
        r"
    /// Moves a record to Trash.
    public static func delete(_ id: Foundation.Data) -> Teisync.WriteOp {{
        Teisync.WriteOp.delete(Self.collection, id: id)
    }}

    /// Brings a record back from Trash.
    public static func restore(_ id: Foundation.Data) -> Teisync.WriteOp {{
        Teisync.WriteOp.restore(Self.collection, id: id)
    }}

    /// A `{coll}` record (also when in Trash), or nil.
    public static func get(
        _ client: Teisync.TeisyncClient, space: Foundation.Data, id: Foundation.Data
    ) async throws -> Self? {{
        guard let row = try await client.get(space: space, collection: Self.collection, id: id) else {{ return nil }}
        return try Self(row)
    }}

    /// The `{coll}` records in a space, oldest first; `trash` lists deleted ones instead.
    public static func list(
        _ client: Teisync.TeisyncClient, space: Foundation.Data, trash: Bool = false
    ) async throws -> [Self] {{
        try await client.list(space: space, collection: Self.collection, trash: trash).map {{ try Self($0) }}
    }}

    /// A `{coll}` record, live: `get` now, then again each time a change touches the collection in the space and the
    /// record is different (`TeisyncClient.observe`).
    public static func observe(
        _ client: Teisync.TeisyncClient, space: Foundation.Data, id: Foundation.Data
    ) -> Swift.AsyncThrowingStream<Self?, Swift.Error> {{
        client.observe(collections: [Self.collection], space: space) {{ try await get(client, space: space, id: id) }}
    }}

    /// The `{coll}` records in a space, live: `list` now, then again each time a change touches them and the list is
    /// different (`TeisyncClient.observe`).
    public static func observeList(
        _ client: Teisync.TeisyncClient, space: Foundation.Data, trash: Bool = false
    ) -> Swift.AsyncThrowingStream<[Self], Swift.Error> {{
        client.observe(collections: [Self.collection], space: space) {{
            try await list(client, space: space, trash: trash)
        }}
    }}
}}
"
    );
}

/// `: why` for a doc comment, or "" when no reason is given.
pub(crate) fn reason(why: &str) -> String {
    if why.is_empty() { String::new() } else { format!(": {}", doc_text(why)) }
}

/// The whole file.
pub(crate) fn file(version: u32, records: &[Record]) -> String {
    let mut out = format!(
        "// Typed records for schema version {version}, generated by teisync-codegen. Don't edit; regenerate.\n\nimport Foundation\nimport Teisync\n"
    );
    for r in records {
        record(r, &mut out);
    }
    out
}
