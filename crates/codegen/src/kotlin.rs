//! Kotlin records: a `data class` per table collection over the `com.teispace.teisync` types.

use teisync_schema::FieldType;

use crate::model::{Field, Record, Shape, Writes, quoted, unescaped};
use crate::swift::reason;

/// Kotlin's hard keywords, escaped with backticks when a field uses one.
pub(crate) const RESERVED: [&str; 28] = [
    "as",
    "break",
    "class",
    "continue",
    "do",
    "else",
    "false",
    "for",
    "fun",
    "if",
    "in",
    "interface",
    "is",
    "null",
    "object",
    "package",
    "return",
    "super",
    "this",
    "throw",
    "true",
    "try",
    "typealias",
    "typeof",
    "val",
    "var",
    "when",
    "while",
];

/// The Kotlin type of a field's values.
fn ty(t: &FieldType) -> String {
    match t {
        FieldType::Bool => "Boolean".into(),
        FieldType::I64 => "Long".into(),
        FieldType::F64 => "Double".into(),
        FieldType::Text => "String".into(),
        FieldType::Bytes | FieldType::Uuid | FieldType::Ref(_) => "ByteString".into(),
        FieldType::Blob | FieldType::Any => "TeisyncValue".into(),
        FieldType::List(t) | FieldType::Set(t) => format!("List<{}>", ty(t)),
        FieldType::Map(t) => format!("Map<String, {}>", ty(t)),
    }
}

/// An expression that turns `expr` (of type `ty(t)`) into a `TeisyncValue`.
fn encode(t: &FieldType, expr: &str, depth: usize) -> String {
    let e = format!("e{depth}");
    match Shape::of(t) {
        Shape::Scalar(f) => format!("TeisyncValues.{f}({expr})"),
        Shape::Value(_) => expr.into(),
        Shape::List(t) => format!("TeisyncValues.list({expr}.map {{ {e} -> {} }})", encode(t, &e, depth + 1)),
        Shape::Map(t) => {
            format!("TeisyncValues.map({expr}.mapValues {{ (_, {e}) -> {} }})", encode(t, &e, depth + 1))
        }
    }
}

/// A function `(TeisyncValue) -> ty(t)`.
fn decode(t: &FieldType, depth: usize) -> String {
    let v = format!("v{depth}");
    match Shape::of(t) {
        Shape::Scalar(f) | Shape::Value(f) => format!("TeisyncRecordValue::{f}"),
        Shape::List(t) => format!("{{ {v} -> TeisyncRecordValue.list({v}, {}) }}", decode(t, depth + 1)),
        Shape::Map(t) => format!("{{ {v} -> TeisyncRecordValue.map({v}, {}) }}", decode(t, depth + 1)),
    }
}

/// `@Deprecated(…)` and a line break, or "".
fn deprecated(message: Option<&str>) -> String {
    message.map_or_else(String::new, |m| {
        format!("@Deprecated(\"{}\")\n        ", quoted(if m.is_empty() { "Deprecated" } else { m }, true))
    })
}

/// A field's ops, named by `upper` (the field's name, or an alias's), with `attr` before each.
fn field_ops(f: &Field, upper: &str, attr: &str, out: &mut String) {
    let name = &f.name;
    let id = "id: ByteString";
    let mut op = |doc: String, sig: String, body: String| {
        emit!(out, "\n        /** {doc} */\n        {attr}public fun {sig}: TeisyncWriteOp =\n            {body}\n");
    };
    let optional = |method: &str| {
        let value = match encode(&f.ty, "value", 0) {
            e if e == "value" => "value ?: TeisyncValues.NULL".to_owned(),
            e => format!("if (value == null) TeisyncValues.NULL else {e}"),
        };
        format!("TeisyncOps.{method}(COLLECTION, id, \"{name}\", {value})")
    };
    let elem = f.element();
    match f.writes {
        Writes::Register | Writes::Review | Writes::Resettable => {
            let t = ty(&f.ty);
            op(format!("Writes `{name}` (null clears it)."), format!("set{upper}({id}, value: {t}?)"), optional("set"));
            if f.writes == Writes::Review {
                op(
                    format!("Picks the value of `{name}`, clearing the conflicts shown to the person."),
                    format!("resolve{upper}({id}, value: {t}?)"),
                    optional("resolve"),
                );
            }
            if f.writes == Writes::Resettable {
                op(
                    format!("Resets `{name}` to [value]: it beats every value written before it, larger or not."),
                    format!("reset{upper}({id}, value: {t}?)"),
                    optional("reset"),
                );
            }
        }
        Writes::Counter => op(
            format!("Adds [delta] (may be negative) to `{name}`."),
            format!("add{upper}({id}, delta: Long)"),
            format!("TeisyncOps.add(COLLECTION, id, \"{name}\", delta)"),
        ),
        Writes::Set => {
            let (t, e) = (ty(&elem), encode(&elem, "element", 0));
            op(
                format!("Adds an element to `{name}`."),
                format!("add{upper}({id}, element: {t})"),
                format!("TeisyncOps.setAdd(COLLECTION, id, \"{name}\", {e})"),
            );
            op(
                format!("Removes an element from `{name}`."),
                format!("remove{upper}({id}, element: {t})"),
                format!("TeisyncOps.setRemove(COLLECTION, id, \"{name}\", {e})"),
            );
        }
        Writes::Map { del } => {
            let (t, e) = (ty(&elem), encode(&elem, "value", 0));
            op(
                format!("Puts [key] in `{name}`."),
                format!("put{upper}({id}, key: String, value: {t})"),
                format!("TeisyncOps.put(COLLECTION, id, \"{name}\", key, {e})"),
            );
            if del {
                op(
                    format!("Deletes [key] from `{name}`."),
                    format!("del{upper}({id}, key: String)"),
                    format!("TeisyncOps.del(COLLECTION, id, \"{name}\", key)"),
                );
            }
        }
        Writes::MapCounter => op(
            format!("Adds [delta] (may be negative) to [key] of `{name}`."),
            format!("add{upper}({id}, key: String, delta: Long)"),
            format!("TeisyncOps.mapAdd(COLLECTION, id, \"{name}\", key, delta)"),
        ),
        Writes::MapSet => {
            // Each key's set: the element is the set's.
            let inner = match &elem {
                FieldType::Set(t) => (**t).clone(),
                t => t.clone(),
            };
            let (t, e) = (ty(&inner), encode(&inner, "element", 0));
            op(
                format!("Adds an element to [key] of `{name}`."),
                format!("add{upper}({id}, key: String, element: {t})"),
                format!("TeisyncOps.mapSetAdd(COLLECTION, id, \"{name}\", key, {e})"),
            );
            op(
                format!("Removes an element from [key] of `{name}`."),
                format!("remove{upper}({id}, key: String, element: {t})"),
                format!("TeisyncOps.mapSetRemove(COLLECTION, id, \"{name}\", key, {e})"),
            );
        }
    }
}

fn record(r: &Record, out: &mut String) {
    let (name, coll) = (&r.name, &r.collection);
    emit!(
        out,
        "\n/** A `{coll}` record (collection {}). */\npublic data class {name}(\n    /** Its space (16 bytes). */\n    public val space: ByteString,\n    /** Its id (16 bytes). */\n    public val id: ByteString,\n    /** Whether it's in Trash. */\n    public val deleted: Boolean,\n",
        r.id
    );
    for f in &r.fields {
        let note = f.deprecated.as_deref().map_or_else(String::new, |why| format!(" Deprecated{}.", reason(why)));
        emit!(out, "    /** `{}`: {}.{note} */\n    public val {}: {}?,\n", f.name, f.doc, f.prop, ty(&f.ty));
    }
    out.push_str(") {\n");
    for f in &r.fields {
        for a in &f.aliases {
            emit!(
                out,
                "    /** `{}`, the old name of `{}`. */\n    @Deprecated(\"Renamed to {}\", ReplaceWith(\"{}\"))\n    public val {}: {}?\n        get() = {}\n\n",
                a.name,
                f.name,
                unescaped(&f.prop),
                quoted(&f.prop, true),
                a.prop,
                ty(&f.ty),
                f.prop
            );
        }
    }
    emit!(
        out,
        "    public companion object {{\n        /** The collection's name. */\n        public const val COLLECTION: String = \"{coll}\"\n\n        /** A `{coll}` row as a record; throws [TeisyncException] when a field doesn't hold its schema type. */\n        public fun fromRow(row: TeisyncRow): {name} =\n            {name}(\n                space = row.space,\n                id = row.id,\n                deleted = row.deleted,\n"
    );
    for f in &r.fields {
        emit!(
            out,
            "                {} = TeisyncRecordValue.field(row, \"{}\", {}),\n",
            f.prop,
            f.name,
            decode(&f.ty, 0)
        );
    }
    out.push_str("            )\n");

    emit!(
        out,
        "\n        /**\n         * Creates a `{coll}` record (a new id unless [id] is given; it comes back in `WriteReply.createdList`).\n         * Fields left null stay unset.\n         */\n        public fun create(\n            id: ByteString = ByteString.EMPTY,\n"
    );
    for f in &r.fields {
        emit!(out, "            {}: {}? = null,\n", f.prop, ty(&f.ty));
    }
    out.push_str("        ): TeisyncWriteOp {\n            val _fields = LinkedHashMap<String, TeisyncValue>()\n");
    for f in &r.fields {
        emit!(
            out,
            "            if ({p} != null) _fields[\"{}\"] = {}\n",
            f.name,
            encode(&f.ty, &f.prop, 0),
            p = f.prop
        );
    }
    out.push_str("            return TeisyncOps.create(COLLECTION, _fields, id)\n        }\n");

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
        /** Moves a record to Trash. */
        public fun delete(id: ByteString): TeisyncWriteOp = TeisyncOps.delete(COLLECTION, id)

        /** Brings a record back from Trash. */
        public fun restore(id: ByteString): TeisyncWriteOp = TeisyncOps.restore(COLLECTION, id)

        /** A `{coll}` record (also when in Trash), or null. */
        public suspend fun get(client: TeisyncClient, space: ByteString, id: ByteString): {name}? =
            client.get(space, COLLECTION, id)?.let(::fromRow)

        /** The `{coll}` records in a space, oldest first; [trash] lists deleted ones instead. */
        public suspend fun list(client: TeisyncClient, space: ByteString, trash: Boolean = false): List<{name}> =
            client.list(space, COLLECTION, trash).map(::fromRow)

        /**
         * A `{coll}` record, live: [get] now, then again each time a change touches the collection in the space and
         * the record is different ([TeisyncClient.observe]).
         */
        public fun observe(client: TeisyncClient, space: ByteString, id: ByteString): kotlinx.coroutines.flow.Flow<{name}?> =
            client.observe(setOf(COLLECTION), space) {{ get(client, space, id) }}

        /**
         * The `{coll}` records in a space, live: [list] now, then again each time a change touches them and the list
         * is different ([TeisyncClient.observe]).
         */
        public fun observeList(
            client: TeisyncClient,
            space: ByteString,
            trash: Boolean = false,
        ): kotlinx.coroutines.flow.Flow<List<{name}>> =
            client.observe(setOf(COLLECTION), space) {{ list(client, space, trash) }}
    }}
}}
"
    );
}

/// The whole file.
pub(crate) fn file(version: u32, package: &str, records: &[Record]) -> String {
    let mut out = format!(
        "// Typed records for schema version {version}, generated by teisync-codegen. Don't edit; regenerate.\n@file:Suppress(\"ktlint\", \"RedundantVisibilityModifier\", \"LocalVariableName\")\n\npackage {package}\n\nimport com.google.protobuf.ByteString\nimport com.teispace.teisync.TeisyncClient\nimport com.teispace.teisync.TeisyncException\nimport com.teispace.teisync.Ops as TeisyncOps\nimport com.teispace.teisync.RecordValue as TeisyncRecordValue\nimport com.teispace.teisync.Row as TeisyncRow\nimport com.teispace.teisync.Value as TeisyncValue\nimport com.teispace.teisync.Values as TeisyncValues\nimport com.teispace.teisync.WriteOp as TeisyncWriteOp\n"
    );
    for r in records {
        record(r, &mut out);
    }
    out
}
