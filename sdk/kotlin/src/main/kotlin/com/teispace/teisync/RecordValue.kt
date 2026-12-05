// Typed reads of field values, for the records teisync-codegen generates from an app schema. Each function checks
// the value's kind and throws a TeisyncException (ERROR_CODE_INVALID) naming the field when it doesn't match.
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.teispace.teisync.proto.sync.v1.ValueMsg.KindCase

/** Reads typed values out of rows. Generated records call these; apps rarely need them directly. */
public object RecordValue {
    /** The field [name] of [row], decoded; null when absent or null. */
    public fun <T> field(row: Row, name: String, decode: (Value) -> T): T? {
        val value = row.fieldsMap[name] ?: return null
        if (isNull(value)) return null
        return try {
            decode(value)
        } catch (e: TeisyncException) {
            throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "field $name: ${e.detail}")
        }
    }

    /** Whether [value] holds no value. */
    public fun isNull(value: Value): Boolean =
        value.kindCase == KindCase.NULL_VALUE || value.kindCase == KindCase.KIND_NOT_SET

    public fun bool(v: Value): Boolean = expect(v, KindCase.BOOL_VALUE, "bool").boolValue

    public fun int(v: Value): Long = expect(v, KindCase.I64_VALUE, "i64").i64Value

    public fun double(v: Value): Double = expect(v, KindCase.F64_VALUE, "f64").f64Value

    public fun text(v: Value): String = expect(v, KindCase.TEXT_VALUE, "text").textValue

    public fun bytes(v: Value): ByteString = expect(v, KindCase.BYTES_VALUE, "bytes").bytesValue

    /** A 16-byte id (uuid and ref fields). */
    public fun uuid(v: Value): ByteString = expect(v, KindCase.UUID_VALUE, "uuid").uuidValue

    /** A file reference, kept as the value [TeisyncClient.fetch] and [TeisyncClient.uploadState] take. */
    public fun blob(v: Value): Value = expect(v, KindCase.BLOB_VALUE, "blob")

    /** Any value, as it is. */
    public fun any(v: Value): Value = v

    /** A list (list and set fields), each element decoded. */
    public fun <T> list(v: Value, element: (Value) -> T): List<T> =
        expect(v, KindCase.LIST_VALUE, "list").listValue.itemsList.map(element)

    /** A map with text keys, each value decoded. */
    public fun <T> map(v: Value, element: (Value) -> T): Map<String, T> =
        expect(v, KindCase.MAP_VALUE, "map").mapValue.entriesMap.mapValues { (_, e) -> element(e) }

    private fun expect(v: Value, kind: KindCase, want: String): Value {
        if (v.kindCase != kind) {
            val found = if (isNull(v)) "null" else v.kindCase.name.removeSuffix("_VALUE").lowercase()
            throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "expected $want, found $found")
        }
        return v
    }
}
