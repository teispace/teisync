// Building values, write ops and intents. The generated Kotlin DSL (valueMsg { }, writeOp { }) covers every op; these
// are each op in one line.
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.teispace.teisync.proto.client.v1.WriteOpKt
import com.teispace.teisync.proto.client.v1.mutationCall
import com.teispace.teisync.proto.client.v1.writeOp
import com.teispace.teisync.proto.sync.v1.valueList
import com.teispace.teisync.proto.sync.v1.valueMap
import com.teispace.teisync.proto.sync.v1.valueMsg

/** Field values. */
public object Values {
    /** Text. */
    public fun text(s: String): Value = valueMsg { textValue = s }

    /** A 64-bit integer. */
    public fun int(i: Long): Value = valueMsg { i64Value = i }

    /** A 64-bit float. */
    public fun double(d: Double): Value = valueMsg { f64Value = d }

    /** True or false. */
    public fun bool(b: Boolean): Value = valueMsg { boolValue = b }

    /** Raw bytes. */
    public fun bytes(b: ByteString): Value = valueMsg { bytesValue = b }

    /** A 16-byte id. */
    public fun uuid(id: ByteString): Value = valueMsg { uuidValue = id }

    /** An ordered list. */
    public fun list(items: List<Value>): Value = valueMsg { listValue = valueList { this.items += items } }

    /** A map with text keys. */
    public fun map(entries: Map<String, Value>): Value = valueMsg { mapValue = valueMap { this.entries.putAll(entries) } }

    /** No value. */
    public val NULL: Value = valueMsg { nullValue = true }
}

/** The intent of a write (`task.finish@2`), for servers that re-run it; pass it to [TeisyncClient.write]. */
public fun mutation(name: String, version: Int, args: Value = Values.NULL): MutationCall =
    mutationCall {
        this.name = name
        this.version = version
        this.args = args
    }

/** Write ops. */
public object Ops {
    /** Creates a record (a new id unless [id] is given; the id comes back in [WriteReply.getCreatedList]). */
    public fun create(collection: String, fields: Map<String, Value>, id: ByteString = ByteString.EMPTY): WriteOp =
        writeOp {
            create = WriteOpKt.create {
                this.collection = collection
                this.id = id
                this.fields.putAll(fields)
            }
        }

    /**
     * The one record for [key] (a settings row, one metric per day): created with [fields] under its derived id
     * ([TeisyncClient.recordId]) unless this device holds it already, in which case it stays as it is. Its id comes
     * back in [WriteReply.getCreatedList] either way.
     */
    public fun ensure(collection: String, key: ByteString, fields: Map<String, Value> = emptyMap()): WriteOp =
        writeOp {
            ensure = WriteOpKt.ensure {
                this.collection = collection
                this.key = key
                this.fields.putAll(fields)
            }
        }

    /**
     * Marks record [id] a duplicate of record [to] (design §4.3): reads of [id] answer with [to], lists and searches
     * leave [id] out, and references to it resolve to [to] ([TeisyncClient.resolve]). [to] must be the smaller id;
     * when several redirects name targets for one record, the smallest wins. [id]'s fields aren't merged: copy what
     * should survive into [to] in the same write. A redirect isn't undone.
     */
    public fun redirect(collection: String, id: ByteString, to: ByteString): WriteOp =
        writeOp {
            redirect = WriteOpKt.redirect {
                this.collection = collection
                this.id = id
                this.to = to
            }
        }

    /** Writes a field. */
    public fun set(collection: String, id: ByteString, field: String, value: Value): WriteOp =
        writeOp { set = setMessage(collection, id, field, value) }

    /** Picks the value of a review field. */
    public fun resolve(collection: String, id: ByteString, field: String, value: Value): WriteOp =
        writeOp { resolve = setMessage(collection, id, field, value) }

    /**
     * Resets a resettable `max` or `min` field (`resettable = true`) to [value]: it beats every value written before
     * it, larger or not (a season's best starting over). Sets after it merge as `max` (`min`) again.
     */
    public fun reset(collection: String, id: ByteString, field: String, value: Value): WriteOp =
        writeOp { reset = setMessage(collection, id, field, value) }

    private fun setMessage(collection: String, id: ByteString, field: String, value: Value) =
        WriteOpKt.set {
            this.collection = collection
            this.id = id
            this.field = field
            this.value = value
        }

    /** Adds [delta] (may be negative) to a counter field. */
    public fun add(collection: String, id: ByteString, field: String, delta: Long): WriteOp =
        writeOp {
            add = WriteOpKt.add {
                this.collection = collection
                this.id = id
                this.field = field
                this.delta = delta
            }
        }

    /** Adds an element to a set field. */
    public fun setAdd(collection: String, id: ByteString, field: String, elem: Value): WriteOp =
        writeOp { setAdd = setElem(collection, id, field, elem) }

    /** Removes an element from a set field. */
    public fun setRemove(collection: String, id: ByteString, field: String, elem: Value): WriteOp =
        writeOp { setRemove = setElem(collection, id, field, elem) }

    private fun setElem(collection: String, id: ByteString, field: String, elem: Value) =
        WriteOpKt.setElem {
            this.collection = collection
            this.id = id
            this.field = field
            this.elem = elem
        }

    /** Puts [key] in a map field. */
    public fun put(collection: String, id: ByteString, field: String, key: String, value: Value): WriteOp =
        writeOp {
            put = WriteOpKt.put {
                this.collection = collection
                this.id = id
                this.field = field
                this.key = key
                this.value = value
            }
        }

    /** Deletes [key] from a map field. */
    public fun del(collection: String, id: ByteString, field: String, key: String): WriteOp =
        writeOp {
            del = WriteOpKt.del {
                this.collection = collection
                this.id = id
                this.field = field
                this.key = key
            }
        }

    /** Adds [delta] (may be negative) to [key] of a `map<counter>` field: each key is a counter. */
    public fun mapAdd(collection: String, id: ByteString, field: String, key: String, delta: Long): WriteOp =
        writeOp {
            mapAdd = WriteOpKt.mapAdd {
                this.collection = collection
                this.id = id
                this.field = field
                this.key = key
                this.delta = delta
            }
        }

    /** Adds an element to [key] of a `map<set>` field: each key is a set. */
    public fun mapSetAdd(collection: String, id: ByteString, field: String, key: String, elem: Value): WriteOp =
        writeOp { mapSetAdd = mapSetElem(collection, id, field, key, elem) }

    /** Removes an element from [key] of a `map<set>` field (the adds this device has seen). */
    public fun mapSetRemove(collection: String, id: ByteString, field: String, key: String, elem: Value): WriteOp =
        writeOp { mapSetRemove = mapSetElem(collection, id, field, key, elem) }

    private fun mapSetElem(collection: String, id: ByteString, field: String, key: String, elem: Value) =
        WriteOpKt.mapSetElem {
            this.collection = collection
            this.id = id
            this.field = field
            this.key = key
            this.elem = elem
        }

    /** Moves a record to Trash. */
    public fun delete(collection: String, id: ByteString): WriteOp = writeOp { delete = recordRef(collection, id) }

    /** Brings a record back from Trash. */
    public fun restore(collection: String, id: ByteString): WriteOp = writeOp { restore = recordRef(collection, id) }

    private fun recordRef(collection: String, id: ByteString) =
        WriteOpKt.recordRef {
            this.collection = collection
            this.id = id
        }

    /** Puts an entry in a kv collection, expiring at [expiresAtMs] (Unix ms) if given. */
    public fun kvPut(collection: String, key: ByteString, value: Value, expiresAtMs: Long? = null): WriteOp =
        writeOp {
            kvPut = WriteOpKt.kvPut {
                this.collection = collection
                this.key = key
                this.value = value
                if (expiresAtMs != null) this.expiresAtMs = expiresAtMs
            }
        }

    /** Deletes an entry from a kv collection. */
    public fun kvDel(collection: String, key: ByteString): WriteOp =
        writeOp {
            kvDel = WriteOpKt.kvDel {
                this.collection = collection
                this.key = key
            }
        }

    /** Writes one chunk of an append collection (its id comes back in [WriteReply.getCreatedList]). */
    public fun append(collection: String, items: List<Value>): WriteOp =
        writeOp {
            append = WriteOpKt.append {
                this.collection = collection
                this.items += items
            }
        }
}
