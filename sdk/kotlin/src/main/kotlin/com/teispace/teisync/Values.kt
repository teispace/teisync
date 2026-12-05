// Building values and write ops. The generated Kotlin DSL (valueMsg { }, writeOp { }) covers every op; these are
// the common ones in one line.
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.teispace.teisync.proto.client.v1.WriteOpKt
import com.teispace.teisync.proto.client.v1.writeOp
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

    /** No value. */
    public val NULL: Value = valueMsg { nullValue = true }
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

    /** Writes a field. */
    public fun set(collection: String, id: ByteString, field: String, value: Value): WriteOp =
        writeOp {
            set = WriteOpKt.set {
                this.collection = collection
                this.id = id
                this.field = field
                this.value = value
            }
        }

    /** Moves a record to Trash. */
    public fun delete(collection: String, id: ByteString): WriteOp =
        writeOp {
            delete = WriteOpKt.recordRef {
                this.collection = collection
                this.id = id
            }
        }
}
