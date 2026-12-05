// Typed reads of field values, for the records teisync-codegen generates from an app schema. Each function checks
// the value's kind and throws `TeisyncError(.invalid, …)` naming the field when it doesn't match.

import Foundation

/// Reads typed values out of rows. Generated records call these; apps rarely need them directly.
public enum RecordValue {
    /// The field `name` of `row`, decoded; nil when absent or null.
    public static func field<T>(_ row: Row, _ name: String, _ decode: (Value) throws -> T) throws -> T? {
        guard let value = row.fields[name], !isNull(value) else { return nil }
        do {
            return try decode(value)
        } catch let e as TeisyncError {
            throw TeisyncError(.invalid, "field \(name): \(e.message)")
        }
    }

    /// Whether `value` holds no value.
    public static func isNull(_ value: Value) -> Bool {
        switch value.kind {
        case .nullValue?, nil: true
        default: false
        }
    }

    public static func bool(_ v: Value) throws -> Bool {
        guard case .boolValue(let b)? = v.kind else { throw mismatch("bool", v) }
        return b
    }

    public static func int(_ v: Value) throws -> Int64 {
        guard case .i64Value(let i)? = v.kind else { throw mismatch("i64", v) }
        return i
    }

    public static func double(_ v: Value) throws -> Double {
        guard case .f64Value(let d)? = v.kind else { throw mismatch("f64", v) }
        return d
    }

    public static func text(_ v: Value) throws -> String {
        guard case .textValue(let s)? = v.kind else { throw mismatch("text", v) }
        return s
    }

    public static func bytes(_ v: Value) throws -> Data {
        guard case .bytesValue(let b)? = v.kind else { throw mismatch("bytes", v) }
        return b
    }

    /// A 16-byte id (uuid and ref fields).
    public static func uuid(_ v: Value) throws -> Data {
        guard case .uuidValue(let id)? = v.kind else { throw mismatch("uuid", v) }
        return id
    }

    /// A file reference, kept as the value `fetch` and `uploadState` take.
    public static func blob(_ v: Value) throws -> Value {
        guard case .blobValue? = v.kind else { throw mismatch("blob", v) }
        return v
    }

    /// Any value, as it is.
    public static func any(_ v: Value) throws -> Value { v }

    /// A list (list and set fields), each element decoded.
    public static func list<T>(_ v: Value, _ element: (Value) throws -> T) throws -> [T] {
        guard case .listValue(let l)? = v.kind else { throw mismatch("list", v) }
        return try l.items.map(element)
    }

    /// A map with text keys, each value decoded.
    public static func map<T>(_ v: Value, _ element: (Value) throws -> T) throws -> [String: T] {
        guard case .mapValue(let m)? = v.kind else { throw mismatch("map", v) }
        return try m.entries.mapValues(element)
    }

    private static func mismatch(_ want: String, _ v: Value) -> TeisyncError {
        let found: String =
            switch v.kind {
            case .nullValue?, nil: "null"
            case .boolValue?: "bool"
            case .i64Value?: "i64"
            case .f64Value?: "f64"
            case .textValue?: "text"
            case .bytesValue?: "bytes"
            case .uuidValue?: "uuid"
            case .listValue?: "list"
            case .mapValue?: "map"
            case .blobValue?: "blob"
            }
        return TeisyncError(.invalid, "expected \(want), found \(found)")
    }
}
