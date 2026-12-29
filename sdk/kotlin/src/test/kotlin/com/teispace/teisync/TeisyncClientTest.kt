package com.teispace.teisync

import com.google.protobuf.ByteString
import com.teispace.teisync.proto.client.v1.StatusItem
import java.io.File
import java.nio.ByteBuffer
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.path.createTempDirectory
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

// These tests drive the real engine: the host build of the JNI shim (target/debug/libteisync_jni), loaded through
// the `teisync.library.path` system property that build.gradle.kts sets.

private val schema = """
    version = 1
    [collections.note]
    id = 1
    fields = { body = { tag = 1, type = "text" } }
    fts = ["body"]
    history_days = 90
    [collections.prefs]
    id = 2
    kind = "kv"
    [collections.card]
    id = 3
    [collections.card.fields]
    title = { tag = 1, type = "text", merge = "review" }
    likes = { tag = 2, type = "i64", merge = "counter" }
    tags = { tag = 3, type = "set<text>" }
    meta = { tag = 4, type = "map<text>" }
    photo = { tag = 5, type = "blob" }
    avatar = { tag = 6, type = "blob", upload = "direct", max_bytes = 10, types = ["image/*"], variants = { thumb = { max = 64 } } }
    best = { tag = 7, type = "i64", merge = "max", resettable = true }
    [collections.points]
    id = 4
    kind = "append"
    [collections.ride]
    id = 5
    fields = { name = { tag = 1, type = "text" } }
    [collections.track]
    id = 6
    kind = "append"
    parent = "ride"
""".trimIndent()

private fun newSpace(): ByteString {
    val u = UUID.randomUUID()
    return ByteString.copyFrom(ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array())
}

private fun test(block: suspend kotlinx.coroutines.CoroutineScope.() -> Unit) =
    runBlocking(Dispatchers.Default) { withTimeout(20_000) { block() } }

class TeisyncClientTest {
    @Test
    fun liveReads() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val note = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("one"))))).getCreated(0)
            val lists = Channel<List<Row>>(Channel.UNLIMITED)
            val records = Channel<Row?>(Channel.UNLIMITED)
            val counts = Channel<Long>(Channel.UNLIMITED)
            val jobs = listOf(
                launch { client.observeList(space, "note").collect { lists.send(it) } },
                launch { client.observeRecord(space, "note", note).collect { records.send(it) } },
                launch {
                    client.observeQuery("SELECT count(*) FROM c_note", collections = setOf("note"))
                        .collect { counts.send(it[0][0].i64Value) }
                },
            )
            // Each starts with what is there now; its change stream is open by then, so no later write is missed.
            assertEquals(1, lists.receive().size)
            assertEquals("one", records.receive()?.fieldsMap?.get("body")?.textValue)
            assertEquals(1L, counts.receive())

            // Writes elsewhere (another space, a kv collection) don't make a new list.
            client.write(newSpace(), listOf(Ops.create("note", mapOf("body" to Values.text("elsewhere")))))
            client.write(space, listOf(Ops.kvPut("prefs", ByteString.copyFromUtf8("k"), Values.text("v"))))
            client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("two")))))
            assertEquals(listOf("one", "two"), lists.receive().map { it.fieldsMap["body"]?.textValue })
            // The query reads every space, so the other space's note counts too (a count in between may be skipped).
            while (counts.receive() != 3L) continue

            // The record changes only with its own writes.
            client.write(space, listOf(Ops.set("note", note, "body", Values.text("edited"))))
            assertEquals("edited", records.receive()?.fieldsMap?.get("body")?.textValue)
            assertTrue(records.tryReceive().isFailure)
            jobs.forEach { it.cancelAndJoin() }
        }
    }

    @Test
    fun search() = test {
        TeisyncClient(schema).use { client ->
            val home = newSpace()
            val work = newSpace()
            suspend fun note(space: ByteString, body: String) =
                client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text(body))))).getCreated(0)
            val a = note(home, "Trip to Pokhara")
            val b = note(work, "Pokhara office")
            val both = client.search("note", "pokh").map { it.id }.toSet()
            assertEquals("the last word is a prefix, in every space", setOf(a, b), both)
            val inHome = client.search("note", "pokhara trip ", space = home)
            assertEquals(listOf(a), inHome.map { it.id })
            assertEquals(home, inHome[0].space)
            assertFalse(inHome[0].hasSnippet())
            val marks = SearchSnippet.newBuilder().setOpen("<b>").setClose("</b>").build()
            assertEquals("Pokhara <b>office</b>", client.search("note", "office", space = work, snippet = marks)[0].snippet)
            assertTrue(client.search("note", "kathmandu").isEmpty())
            // Nepali and Hindi: either script finds the other.
            val valley = note(home, "काठमाडौं उपत्यका")
            assertEquals(listOf(valley), client.search("note", "kathmandu ").map { it.id })
            assertEquals(setOf(a, b), client.search("note", "पोखरा ").map { it.id }.toSet())
            assertInvalid { client.search("ride", "x") }
        }
    }

    @Test
    fun historyUndoAndTrash() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val id = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("draft"))))).getCreated(0)
            val edit = client.write(space, listOf(Ops.set("note", id, "body", Values.text("final"))))
            var history = client.history(space, "note", id)
            assertEquals(2, history.size)
            assertEquals(edit.changeId, history[0].changeId)
            assertEquals(client.deviceId, history[0].device)
            assertEquals("body", history[0].fieldsList[0].field)
            assertEquals("draft", history[0].fieldsList[0].before.textValue)
            assertEquals("final", history[0].fieldsList[0].after.textValue)
            assertTrue(history[1].created)

            val undone = client.undo(edit.changeId)
            assertTrue(undone.undone)
            assertEquals(16, undone.changeId.size())
            assertTrue(undone.skippedList.isEmpty())
            assertEquals("draft", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)

            val deleted = client.write(space, listOf(Ops.delete("note", id)))
            var trash = client.trash(space)
            assertEquals(listOf(id), trash.map { it.row.id })
            assertEquals("note", trash[0].collection)
            assertFalse("no retention_days", trash[0].hasExpiresMs())
            history = client.history(space, "note", id)
            assertTrue(history[0].hasDeleted() && history[0].deleted)
            client.undo(deleted.changeId)
            trash = client.trash(space)
            assertTrue("restored", trash.isEmpty())
            try {
                client.undo(newSpace())
                fail("no such change")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
        }
    }

    @Test
    fun openWriteRead() = test {
        TeisyncClient(schema).use { client ->
            assertEquals(16, client.deviceId.size())
            assertFalse(TeisyncClient.version.isEmpty())
            val space = newSpace()

            val reply = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("hi from Kotlin")))))
            assertEquals(1, reply.createdCount)
            val id = reply.getCreated(0)

            assertEquals("hi from Kotlin", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
            // Who wrote it (design §14.1, G1): unknown until a server has named this device's account.
            val row = client.get(space, "note", id)!!
            assertTrue(row.createdBy.isEmpty() && row.updatedBy.isEmpty())
            assertTrue(row.createdHlc > 0 && row.updatedHlc >= row.createdHlc)
            assertEquals(1, client.list(space, "note").size)
            val rows = client.query("SELECT body, ?1 FROM c_note", listOf(Values.int(7)))
            assertEquals(1, rows.size)
            assertEquals("hi from Kotlin", rows[0].first().textValue)
            assertEquals(7L, rows[0].last().i64Value)

            client.write(space, listOf(Ops.set("note", id, "body", Values.text("edited"))))
            assertEquals("edited", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
            client.write(space, listOf(Ops.delete("note", id)))
            assertTrue(client.list(space, "note").isEmpty())
            assertEquals(1, client.list(space, "note", trash = true).size)

            assertNull(client.get(space, "note", newSpace()))
            assertNull(client.kvGet(space, "prefs", ByteString.copyFromUtf8("theme")))

            client.start()
            client.setToken("token")
            client.stop()
        }
    }

    @Test
    fun seriesAppendReadAndDelete() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val ride = client.write(space, listOf(Ops.create("ride", mapOf("name" to Values.text("Hills"))))).getCreated(0)
            // A 1 Hz track: time (ms), latitude and longitude (degrees × 10⁷), 300 points a chunk.
            fun track(t0: Long) = LongArray(900) { i ->
                val t = t0 + i / 3
                when (i % 3) {
                    0 -> t * 1000
                    1 -> 277_000_000 + t * 95
                    else -> 853_000_000 - t * 61
                }
            }
            assertEquals(1L, client.appendSeries(space, "track", ride, 3, track(0)))
            assertEquals(2L, client.appendSeries(space, "track", ride, 3, track(300)))

            val range = client.readSeries(space, "track", ride, from = 290_000, to = 310_000)
            assertEquals(2, range.partsCount)
            assertFalse(range.more)
            val keys = range.partsList.flatMap { p -> p.points.valuesList.filterIndexed { i, _ -> i % 3 == 0 } }
            assertEquals((290L until 310L).map { it * 1000 }, keys)
            val page = client.readSeries(space, "track", ride, limit = 400)
            assertEquals(400 * 3, page.partsList.sumOf { it.points.valuesCount })
            assertTrue(page.more)

            assertInvalid { client.appendSeries(space, "track", ride, 2, longArrayOf(1, 2, 3)) }
            client.deleteSeries(space, "track", ride)
            assertEquals(0, client.readSeries(space, "track", ride).partsCount)
            assertInvalid { client.appendSeries(space, "track", ride, 3, track(600)) }
        }
    }

    @Test
    fun errorsCarryCodes() = test {
        TeisyncClient(schema).use { client ->
            try {
                client.list(newSpace(), "missing")
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
            try {
                client.write(ByteString.copyFromUtf8("short"), listOf(Ops.create("note", emptyMap())))
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // Handing the account over (#126) needs a link this client approved, and a wait of 0 or more.
            for ((wait, code) in listOf(0L to ErrorCode.ERROR_CODE_NOT_FOUND, -1L to ErrorCode.ERROR_CODE_INVALID)) {
                try {
                    client.handOver("00", wait)
                    fail("expected an error")
                } catch (e: TeisyncException) {
                    assertEquals(code, e.code)
                }
            }
        }
        try {
            TeisyncClient("not = [valid")
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
    }

    @Test
    fun storeKeyEncryptsTheStore() = test {
        val dir = createTempDirectory("teisync-key").toFile()
        try {
            val path = File(dir, "store.db").path
            val key = ByteString.copyFrom(ByteArray(32) { 1 })
            try {
                TeisyncClient(schema, path = path, storeKey = ByteString.copyFrom(ByteArray(16) { 1 }))
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }

            // The engine links SQLite3 Multiple Ciphers: the store is encrypted from its first page.
            val space = newSpace()
            val (device, id) = TeisyncClient(schema, path = path, storeKey = key).use { client ->
                val reply = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("kept")))))
                client.deviceId to reply.getCreated(0)
            }
            val header = File(path).readBytes().copyOf(16)
            assertFalse(header.contentEquals("SQLite format 3\u0000".toByteArray()))

            // The same key reopens it; another key, or none, doesn't.
            TeisyncClient(schema, path = path, storeKey = key).use { client ->
                assertEquals(device, client.deviceId)
                assertEquals("kept", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
            }
            try {
                TeisyncClient(schema, path = path, storeKey = ByteString.copyFrom(ByteArray(32) { 2 }))
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            try {
                TeisyncClient(schema, path = path)
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertNotEquals(ErrorCode.ERROR_CODE_UNSUPPORTED, e.code)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun jsonSchemasOpen() = test {
        val json = """{"version":1,"collections":{"note":{"id":1,"fields":{"body":{"tag":1,"type":"text"}}}}}"""
        TeisyncClient(json, format = SchemaFormat.JSON).use { client ->
            assertTrue(client.list(newSpace(), "note").isEmpty())
        }
    }

    @Test
    fun streams() = test {
        val client = TeisyncClient(schema)
        assertEquals(SyncStatus.SYNC_STATUS_STOPPED, client.status().first())

        val space = newSpace()
        // Started undispatched, each collector has opened its engine stream and asked for an item before the
        // writes. Three writes, one credit at a time: each item is asked for, then delivered.
        val items = async(start = CoroutineStart.UNDISPATCHED) { client.changes().take(3).toList() }
        val first = async(start = CoroutineStart.UNDISPATCHED) { client.changes().first() }
        repeat(3) { client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("n$it"))))) }
        assertEquals("note", first.await().getRecords(0).collection)
        val seen = items.await()
        assertEquals(3, seen.size)
        assertTrue(seen.all { it.getRecords(0).collection == "note" && it.getRecords(0).idsCount == 1 })

        // Closing the client ends a stream in flight with a CancellationException.
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            try {
                client.changes().collect {}
                "ended"
            } catch (_: CancellationException) {
                "cancelled"
            }
        }
        client.close()
        assertEquals("cancelled", pending.await())
    }

    @Test
    fun aRevokedStatusDecodes() {
        // status = SYNC_STATUS_REVOKED (5): the device was removed; sync stays off (design §8b).
        val item = StatusItem.parseFrom(byteArrayOf(0x08, 0x05))
        assertEquals(SyncStatus.SYNC_STATUS_REVOKED, item.status)
        assertEquals(5, SyncStatus.SYNC_STATUS_REVOKED.number)
    }

    @Test
    fun cancellingTheCollectorCancelsTheStream() = test {
        TeisyncClient(schema).use { client ->
            val seen = mutableListOf<SyncStatus>()
            val job = launch { client.status().collect { seen += it } }
            while (seen.isEmpty()) kotlinx.coroutines.delay(10)
            job.cancelAndJoin()
            assertTrue(job.isCancelled)
            // The client still works after a cancelled stream.
            assertEquals(SyncStatus.SYNC_STATUS_STOPPED, client.status().first())
        }
    }

    @Test
    fun cancellingACallReturnsPromptly() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            repeat(50) {
                val job = launch { client.list(space, "note") }
                job.cancelAndJoin()
            }
            // Calls that were cancelled leave the engine usable.
            assertTrue(client.list(space, "note").isEmpty())
        }
    }

    @Test
    fun aClosedClientRefusesCalls() = test {
        val client = TeisyncClient(schema)
        client.close()
        client.close()
        try {
            client.list(newSpace(), "note")
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
        try {
            client.status().first()
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
    }

    @Test
    fun concurrentCallsAndClose() = test {
        // Many coroutines call while another closes: each call either completes, fails as closed, or is cancelled;
        // nothing crashes or hangs. A call whose blocking work had not started when the engine closed currently ends
        // INTERNAL "task N was cancelled" rather than CANCELLED (crates/capi engine.rs maps the JoinError to
        // Internal); accepted here until the engine reports it as CANCELLED.
        repeat(5) {
            val client = TeisyncClient(schema)
            val space = newSpace()
            val calls = List(32) {
                async {
                    try {
                        client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("x")))))
                        "ok"
                    } catch (e: TeisyncException) {
                        if (e.code == ErrorCode.ERROR_CODE_INTERNAL && e.detail.endsWith("was cancelled")) {
                            "cancelled"
                        } else {
                            e.code.name
                        }
                    } catch (_: CancellationException) {
                        "cancelled"
                    }
                }
            }
            client.close()
            val outcomes = calls.map { it.await() }.toSet()
            assertTrue(outcomes.toString(), outcomes.all { it in setOf("ok", "ERROR_CODE_INVALID", "cancelled") })
        }
    }

    @Test
    fun everyWriteOpAndAnIntent() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val id = client.write(space, listOf(Ops.create("card", mapOf("title" to Values.text("draft"))))).getCreated(0)
            val reply = client.write(
                space,
                listOf(
                    Ops.resolve("card", id, "title", Values.text("final")),
                    Ops.add("card", id, "likes", 3),
                    Ops.setAdd("card", id, "tags", Values.text("work")),
                    Ops.setAdd("card", id, "tags", Values.text("gone")),
                    Ops.setRemove("card", id, "tags", Values.text("gone")),
                    Ops.put("card", id, "meta", "mood", Values.text("sunny")),
                    Ops.put("card", id, "meta", "drop", Values.text("x")),
                    Ops.kvPut("prefs", ByteString.copyFromUtf8("z"), Values.text("last")),
                    Ops.kvPut("prefs", ByteString.copyFromUtf8("a"), Values.text("first"), expiresAtMs = Long.MAX_VALUE / 2),
                    Ops.append("points", listOf(Values.list(listOf(Values.double(27.7), Values.double(85.3))))),
                ),
                mutation("card.publish", 2, Values.map(mapOf("at" to Values.int(1)))),
            )
            assertEquals(16, reply.changeId.size())
            assertEquals(1, reply.createdCount) // the append chunk
            client.write(space, listOf(Ops.del("card", id, "meta", "drop")))
            val row = client.get(space, "card", id)!!.fieldsMap
            assertEquals(3L, row["likes"]?.i64Value)
            assertEquals(listOf("work"), row["tags"]?.listValue?.itemsList?.map { it.textValue })
            assertEquals(setOf("mood"), row["meta"]?.mapValue?.entriesMap?.keys)
            assertEquals(
                listOf("a", "z"),
                client.kvEntries(space, "prefs").map { it.key.toStringUtf8() },
            )

            client.write(space, listOf(Ops.delete("card", id), Ops.kvDel("prefs", ByteString.copyFromUtf8("z"))))
            assertTrue(client.get(space, "card", id)!!.deleted)
            client.write(space, listOf(Ops.restore("card", id)))
            assertFalse(client.get(space, "card", id)!!.deleted)
            assertEquals(1, client.kvEntries(space, "prefs").size)

            // A resettable max: a reset beats the larger value before it; sets after it merge as max again.
            for ((op, want) in listOf(
                Ops.set("card", id, "best", Values.int(90)) to 90L,
                Ops.reset("card", id, "best", Values.int(5)) to 5L,
                Ops.set("card", id, "best", Values.int(3)) to 5L,
                Ops.set("card", id, "best", Values.int(7)) to 7L,
            )) {
                client.write(space, listOf(op))
                assertEquals(want, client.get(space, "card", id)!!.fieldsMap["best"]?.i64Value)
            }
        }
    }

    @Test
    fun windowsAreKeptOnTheDevice() = test {
        TeisyncClient(schema).use { client ->
            val params = mapOf("post" to Values.text("p1"))
            val id = client.subscribe("comments", params)
            assertEquals(id, client.subscribe("comments", params))
            val window = client.window(id)!!
            assertEquals("comments", window.stream)
            assertEquals(0L, window.listVersion)
            // A page is a subscription of its own; no next page before the server answers.
            val cursor = ByteString.copyFrom(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 20))
            val page = client.subscribePage("comments", params, limit = 20, cursor = cursor)
            assertNotEquals(id, page)
            val paged = client.window(page)!!
            assertEquals(cursor, paged.paramsMap["@cursor"]!!.bytesValue)
            assertTrue(paged.nextCursor.isEmpty)
            client.unsubscribe(page)
            client.refresh(id)
            client.unsubscribe(id)
            assertNull(client.window(id))
        }
    }

    @Test
    fun filesStageAndReadBackOffline() = test {
        val dir = kotlin.io.path.createTempDirectory("teisync-files").toFile()
        try {
            // Never started, so nothing uploads: the files stay staged and read back from this device.
            TeisyncClient(schema, files = FilesConfig(dir.path, url = "http://127.0.0.1:9")).use { client ->
                val space = newSpace()
                val inline = client.attach(space, ByteString.copyFromUtf8("tiny"), "text/plain", FileMode.FILE_MODE_INLINE)
                assertEquals("tiny", client.fetch(inline).toStringUtf8())
                val photo = ByteString.copyFrom(ByteArray(50_000) { (it % 251).toByte() })
                val value = client.attach(space, photo, "image/jpeg", name = "photo.jpg")
                client.write(space, listOf(Ops.create("card", mapOf("photo" to value))))
                assertEquals(UploadPhase.UPLOAD_PHASE_QUEUED, client.uploadState(value)?.phase)
                assertEquals(photo, client.fetch(value))
                assertNull(client.uploadState(Values.text("not a file")))
            }
            TeisyncClient(schema).use { client ->
                try {
                    client.attach(newSpace(), ByteString.copyFromUtf8("x"), "text/plain")
                    fail("files are off")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun backgroundTransferPlansOffline() = test {
        val dir = kotlin.io.path.createTempDirectory("teisync-plans").toFile()
        try {
            TeisyncClient(schema, files = FilesConfig(dir.path, url = "http://127.0.0.1:9")).use { client ->
                val space = newSpace()
                val photo = ByteString.copyFrom(ByteArray(50_000) { (it % 251).toByte() })
                val value = client.attach(space, photo, "image/jpeg", name = "photo.jpg")
                // A file this device holds needs no task: it is written at once.
                val dest = File(dir, "photo.jpg")
                assertTrue(client.planDownload(value, dest.path).tasksList.isEmpty())
                assertEquals(photo, ByteString.copyFrom(dest.readBytes()))
                // No server to ask for URLs: the upload goes back to the queue with backoff, and the plan says when.
                val plan = client.planUploads()
                assertTrue(plan.tasksList.isEmpty())
                assertTrue(plan.nextAtMs > 0)
                assertTrue(plan.onMetered)
                assertFalse(plan.onLowPower)
                assertEquals(1, client.uploadState(value)?.attempts)
                assertEquals(TransferState.TRANSFER_STATE_UNKNOWN, client.reportTransfer(99).state)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun attachForAFieldChecksItsUploadPolicy() = test {
        val dir = kotlin.io.path.createTempDirectory("teisync-policy").toFile()
        try {
            TeisyncClient(schema, files = FilesConfig(dir.path, url = "http://127.0.0.1:9")).use { client ->
                val space = newSpace()
                try {
                    client.attachField(space, "card", "avatar", ByteString.copyFrom(ByteArray(11)), "image/png")
                    fail("over max_bytes")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_TOO_LARGE, e.code)
                }
                try {
                    client.attachField(space, "card", "avatar", ByteString.copyFromUtf8("hi"), "text/plain")
                    fail("not an image")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
                }
                val png = ByteString.copyFromUtf8("png")
                val value = client.attachField(space, "card", "avatar", png, "image/png")
                assertEquals(png, client.fetch(value))
                // Not an image this build decodes: no variants, and asking for one says so.
                val info = client.fileInfo(value)
                assertEquals(3L, info.size)
                assertEquals("image/png", info.mediaType)
                assertEquals(FileMode.FILE_MODE_DIRECT, info.mode)
                assertEquals(emptyList<String>(), info.variantsList)
                assertNull(client.fetchVariant(value, "thumb"))
                assertFalse(client.fetchVariantToPath(value, "thumb", java.io.File(dir, "t.jpg").path))
                val big = java.io.File(dir, "big.png").apply { writeBytes(ByteArray(11)) }
                try {
                    client.attachFieldPath(space, "card", "avatar", big.path, "image/png")
                    fail("over max_bytes")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_TOO_LARGE, e.code)
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun exportAndImportIntoALocalSpace() = test {
        val dir = createTempDirectory("teisync-export").toFile()
        try {
            TeisyncClient(schema).use { client ->
                val space = newSpace()
                val id = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("exported"))))).getCreated(0)
                val path = File(dir, "space.zip").path
                val out = client.exportSpace(space, path)
                assertEquals(1L, out.counts.records)
                assertTrue(out.missingFilesList.isEmpty())
                val back = client.importSpace(path)
                assertEquals(1L, back.counts.records)
                assertNotEquals(space, back.space)
                assertEquals("exported", client.get(back.space, "note", id)?.fieldsMap?.get("body")?.textValue)
                try {
                    client.importSpace(File(dir, "nope.zip").path)
                    fail("no such file")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_IO, e.code)
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun signOutKeepsALocalCopyAndDiscardsTheRest() = test {
        TeisyncClient(schema).use { client ->
            val account = newSpace()
            val draft = Ops.create("note", mapOf("body" to Values.text("draft")))
            val id = client.write(account, listOf(draft)).getCreated(0)
            assertEquals(1L, client.unsynced().changes)
            // Never started: the flush moves nothing and returns what is left once the timeout passes.
            assertEquals(1L, client.flush(timeoutMs = 50).changes)
            val pending = client.pending().map { it.changeId }

            val guest = client.createLocalSpace("guest")
            val spaces = client.localSpaces()
            assertEquals(listOf(guest), spaces.map { it.space })
            assertEquals("guest", spaces[0].kind)
            assertEquals(1L, client.copyToLocal(guest, CopyToLocal.Pending))

            client.discardPending(pending)
            assertEquals(0L, client.unsynced().changes)
            assertNull(client.get(account, "note", id))
            assertEquals("draft", client.get(guest, "note", id)?.fieldsMap?.get("body")?.textValue)

            assertEquals(1L, client.importLocal(guest, account).records)
            client.deleteLocalSpace(guest)
            assertTrue(client.localSpaces().isEmpty())
            try {
                client.deleteLocalSpace(account)
                fail("a space that syncs isn't local")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
        }
    }

    @Test
    fun wipeKeepingLocalSpacesThenEverything() = test {
        val dir = createTempDirectory("teisync-wipe").toFile()
        try {
            val path = File(dir, "store.db").path
            val key = ByteString.copyFrom(ByteArray(32) { 3 })
            val space = newSpace()
            val client = TeisyncClient(schema, path = path, storeKey = key)
            val device = client.deviceId
            val id = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("kept"))))).getCreated(0)
            val zip = File(dir, "space.zip").path
            client.exportSpace(space, zip)
            val local = client.importSpace(zip).space

            // Keeping the local spaces: the account's data goes, the client closes, the file stays for the next one.
            client.wipe(keepLocal = true)
            try {
                client.get(local, "note", id)
                fail("the client is closed")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            assertTrue(File(path).exists())
            val next = TeisyncClient(schema, path = path, storeKey = key)
            assertNotEquals(device, next.deviceId)
            assertEquals("kept", next.get(local, "note", id)?.fieldsMap?.get("body")?.textValue)
            assertNull(next.get(space, "note", id))

            // A full wipe deletes the database files.
            next.wipe()
            assertFalse(File(path).exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun autoMlsIsAnOpenOption() = test {
        // On, off or the engine's default, with an account (whose keyring takes the setting): the engine opens.
        for (autoMls in listOf(null, true, false)) {
            val root = ByteString.copyFrom(ByteArray(32) { 7 })
            TeisyncClient(schema, accountRoot = root, autoMls = autoMls).use { client ->
                assertTrue(client.spaces().isEmpty())
            }
        }
    }

    @Test
    fun accountsAndDerivedIds() = test {
        TeisyncClient(schema, accountRoot = ByteString.copyFrom(ByteArray(32) { 7 })).use { client ->
            val card = client.accountCard()
            assertEquals(32, card.identity.size())
            assertFalse(card.card.isEmpty)
            val space = newSpace()
            assertFalse(client.hasKey(space))
            assertTrue(client.members(space).isEmpty())
            // Share links need the server; a malformed link is refused before anything is sent.
            try {
                client.createShare(space, "text/plain", "t", ByteString.copyFromUtf8("x"))
                fail("share links need apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            try {
                client.readShare("https://example.com/s/no-fragment")
                fail("not a share link")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // Live share links: none sealed for yet, and a malformed link is refused before anything is sent.
            assertTrue(client.liveShares().isEmpty())
            assertFalse(client.dropLiveShare(ByteString.copyFrom(ByteArray(16))))
            try {
                client.addLiveShare(space, "location", "https://example.com/s/no-fragment")
                fail("not a share link")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // Scheduled notifications need the server; a bad name is refused before anything is sent.
            try {
                client.scheduleNotify(
                    "ride",
                    space,
                    FireWhen.Silence(60_000),
                    notifyClass = NotifyClass.NOTIFY_CLASS_CRITICAL,
                    payload = ByteString.copyFromUtf8("x"),
                    label = "test/v1/alert",
                    disclosed = mapOf("kind" to Values.text("ride")),
                )
                fail("scheduled notifications need apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // One the rider's location on a channel keeps quiet goes the same way.
            try {
                client.scheduleNotify(
                    "ride",
                    space,
                    FireWhen.SilenceOn(60_000, "location"),
                    notifyClass = NotifyClass.NOTIFY_CLASS_CRITICAL,
                )
                fail("scheduled notifications need apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            assertNotEquals(FireWhen.SilenceOn(60_000, "location"), FireWhen.Silence(60_000))
            try {
                client.scheduleNotify("ride", space, FireWhen.SilenceOn(60_000, ""))
                fail("a channel is needed")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            try {
                client.extendScheduled("a/b")
                fail("not a timer's name")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            try {
                client.scheduled()
                fail("scheduled notifications need apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // Support access (#191) needs the server too: listing and deciding fail without apiUrl.
            try {
                client.supportRequests()
                fail("support access needs apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            for (decide in listOf<suspend (String) -> Unit>(
                { client.approveSupport(it) },
                { client.denySupport(it) },
                { client.revokeSupport(it) },
            )) {
                try {
                    decide("00112233445566778899aabbccddeeff")
                    fail("support access needs apiUrl")
                } catch (e: TeisyncException) {
                    assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
                }
            }
            // A space never opened private here; opening one needs the server, which starts its key log.
            assertEquals(PrivateState.PRIVATE_STATE_NOT_OPENED, client.privateState(space))
            try {
                client.openPrivateSpace(space)
                fail("opening a private space needs apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
            // Sealing for a space needs its key; opening needs the key of the epoch a sealed payload names.
            try {
                client.sealForSpace(space, "test/v1/alert", ByteString.EMPTY, ByteString.copyFromUtf8("x"))
                fail("no key for the space")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
            try {
                client.openSealed(space, "test/v1/alert", ByteString.EMPTY, ByteString.copyFrom(ByteArray(200)))
                fail("no key for its epoch")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
            try {
                client.addMember(space, Role.ROLE_WRITER, card = card.card)
                fail("private spaces need apiUrl")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }

            val tenant = newSpace()
            val account = client.accountId(tenant, "https://auth.test", "user-1")
            assertEquals(16, account.size())
            assertEquals(account, client.accountId(tenant, "https://auth.test", "user-1"))
            val personal = client.personalSpace(tenant, account)
            assertEquals(16, personal.size())
            assertFalse(personal == account)
            val other = client.accountId(tenant, "https://auth.test", "user-2")
            val dm = client.directSpace(tenant, "dm", account, other)
            assertEquals(16, dm.size())
            assertEquals(dm, client.directSpace(tenant, "dm", other, account))
            val settings = client.recordId(space, "note", ByteString.copyFromUtf8("settings"))
            assertEquals(16, settings.size())
            // Ensure creates the one record under that id; once the device holds it, it leaves the record's edits.
            val key = ByteString.copyFromUtf8("settings")
            val made = client.write(space, listOf(Ops.ensure("note", key, mapOf("body" to Values.text("first")))))
            assertEquals(listOf(settings), made.createdList)
            client.write(space, listOf(Ops.set("note", settings, "body", Values.text("edited"))))
            val again = client.write(space, listOf(Ops.ensure("note", key, mapOf("body" to Values.text("second")))))
            assertEquals(listOf(settings), again.createdList)
            assertEquals("edited", client.get(space, "note", settings)?.fieldsMap?.get("body")?.textValue)
            // A duplicate redirected to the smaller id reads as that record; a redirect to a larger id is refused.
            val two = listOf(
                Ops.create("note", mapOf("body" to Values.text("one"))),
                Ops.create("note", mapOf("body" to Values.text("two"))),
            )
            val ids = client.write(space, two).createdList
            val (small, big) = ids.sortedWith(ByteString.unsignedLexicographicalComparator())
            assertInvalid { client.write(space, listOf(Ops.redirect("note", small, big))) }
            client.write(space, listOf(Ops.redirect("note", big, small)))
            assertEquals(small, client.resolve(space, "note", big))
            val winner = client.get(space, "note", big)
            assertEquals(small, winner?.id)
            assertEquals(big, winner?.redirectedFrom)
            // Leaving with one's records (#156) needs another space, and an account the server has named.
            assertInvalid { client.leaveWith(space, space, 0) }
            assertInvalid { client.leaveWith(space, newSpace(), 0) }
            assertInvalid { client.leaveWith(space, newSpace(), -1) }
        }
    }

    private suspend fun assertInvalid(block: suspend () -> Unit) {
        try {
            block()
            fail("expected ERROR_CODE_INVALID")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
        }
    }

    @Test
    fun pushTargetsNeedAServerAndAnotherProcessOpensWithABundle() = test {
        TeisyncClient(schema, accountRoot = ByteString.copyFrom(ByteArray(32) { 7 })).use { client ->
            val space = newSpace()
            assertInvalid { client.setPushTarget("fcm", PushPlatform.PUSH_PLATFORM_FCM, "token") }
            assertInvalid { client.pushTargets() }
            assertInvalid {
                client.notify(space, notifyClass = NotifyClass.NOTIFY_CLASS_CRITICAL, payload = ByteString.copyFromUtf8("x"), label = "test/v1/a")
            }
            try {
                client.noticeBundle(listOf(space))
                fail("a space this device doesn't know")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }

            // A bundle for a space whose pushes carry their payload as given, built by hand; FCM's data map opens
            // with it on a throwaway engine.
            val bundle = ByteString.copyFromUtf8("TSNB")
                .concat(ByteString.copyFrom(byteArrayOf(1, 0, 1)))
                .concat(space)
                .concat(ByteString.copyFrom(ByteArray(4)))
            val buf = ByteBuffer.wrap(space.toByteArray())
            val uuid = UUID(buf.long, buf.long).toString()
            val fields = """{"id":"n1:d:fcm","notice":"n1","space":"$uuid","class":"critical","sealed":"aGk=","created_ms":7}"""
            val push = TeisyncClient.pushJson(mapOf("teisync" to fields, "disclosed" to """{"title":"Ride \"6\""}"""))
            val opened = TeisyncClient.openPush(bundle, push, "test/v1/a")
            assertEquals(ByteString.copyFromUtf8("hi"), opened.payload)
            assertEquals(space, opened.space)
            assertEquals(NotifyClass.NOTIFY_CLASS_CRITICAL, opened.notifyClass)
            assertTrue(opened.sender.isEmpty)
            assertEquals(Values.text("Ride \"6\""), opened.disclosedMap["title"])
            assertInvalid { TeisyncClient.openPush(ByteString.copyFromUtf8("TSNB"), push, "test/v1/a") }
            assertInvalid { client.openPush("{}".toByteArray(), "test/v1/a") }
        }
    }

    @Test
    fun ephemeralGrantsAndRecoveryOffline() = test {
        val client = TeisyncClient(schema, windowTtlMs = 60_000)
        val space = newSpace()
        // Never connected: no grants, no account, nobody present; a send while offline is dropped.
        assertTrue(client.spaces().isEmpty())
        assertNull(client.account())
        client.send(space, "location", Values.text("27.7,85.3"))
        assertTrue(client.presence(space, "location").isEmpty())
        // Over HTTP it needs apiUrl.
        val here = EphemeralMessage(space, "location", Values.text("27.7,85.3"))
        assertInvalid { client.sendEphemeralHttp(listOf(here)) }
        assertInvalid { client.askToJoin(space) }
        // Watching works offline; no count before the server tells one.
        client.watch(space, "location")
        client.unwatch(space, "location")
        client.unwatch(space, "location")
        assertNull(client.watchers(space, "location"))

        val code = client.newRecoveryCode()
        assertEquals(26 + 6, code.length)
        assertEquals(code, client.parseRecoveryCode(code.lowercase().replace('-', ' ')))
        assertInvalid { client.parseRecoveryCode("not a code") }
        assertInvalid { client.saveRecovery(code) }
        assertInvalid { client.recover(code, "token") }
        assertInvalid { client.accountHasKeys("token") }
        // Passkeys: a fixed PRF input, a stable ref per credential; saving needs an account, recovering a url.
        assertEquals(32, client.passkeyPrfInput().size())
        val cred = ByteString.copyFromUtf8("cred")
        assertEquals(client.passkeyRef(cred), client.passkeyRef(cred))
        assertNotEquals(client.passkeyRef(cred), client.passkeyRef(ByteString.copyFromUtf8("other")))
        val prf = ByteString.copyFrom(ByteArray(32) { 1 })
        assertInvalid { client.savePasskeyWrap(cred, prf) }
        assertInvalid { client.recoverWithPasskey(cred, prf, "token") }
        // Locking everything needs an account; so do a private space's identity changes.
        assertInvalid { client.rotateAccount(listOf(ByteString.copyFrom(ByteArray(16) { 1 }))) }
        assertInvalid { client.adoptAccountChange() }
        assertInvalid { client.resetAccount("token") }
        assertInvalid { client.identityChanges(ByteString.copyFrom(ByteArray(16) { 1 })) }
        // Recovery contacts: starting needs a url; a session or ask this engine never began isn't found.
        assertInvalid { client.contactRecoveryStart("token") }
        for (block in listOf<suspend () -> Unit>(
            { client.contactRecoveryFinish("nope") },
            { client.recoveryAskApprove("nope") },
        )) {
            try {
                block()
                fail("expected ERROR_CODE_NOT_FOUND")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_NOT_FOUND, e.code)
            }
        }

        // Franking: fresh 32-byte opening keys, HMAC-SHA256 commitments, nothing for a record never franked.
        val k1 = client.frankingOpeningKey()
        assertEquals(32, k1.size())
        assertNotEquals(k1, client.frankingOpeningKey())
        val commitment =
            client.frankingCommitment(ByteString.copyFrom(ByteArray(32) { 7 }), ByteString.copyFromUtf8("meet at six"))
        assertEquals(
            "d36f2ab48b0735670d11d9f819bd6f2fe7c6a4304050d337432441c7f0f85452",
            commitment.toByteArray().joinToString("") { "%02x".format(it) },
        )
        assertInvalid { client.frankingCommitment(ByteString.copyFrom(ByteArray(31)), ByteString.EMPTY) }
        assertNull(client.franking(ByteString.copyFrom(ByteArray(16) { 1 }), ByteString.copyFrom(ByteArray(16) { 2 })))

        // The ephemeral flow ends with a CancellationException when the client closes.
        val heard = async(start = CoroutineStart.UNDISPATCHED) {
            try {
                client.ephemeral().first()
                fail("nothing is heard offline")
            } catch (_: CancellationException) {
            }
        }
        client.close()
        heard.await()
    }

    @Test
    fun signedRecordsVerify() = test {
        val signed = """
            version = 1
            [collections.service]
            id = 1
            signed = true
            fields = { work = { tag = 1, type = "text" }, sig = { tag = 9, type = "bytes", signature = true } }
        """.trimIndent()
        val space = newSpace()
        val entry = listOf(Ops.create("service", mapOf("work" to Values.text("new chain"))))
        TeisyncClient(signed).use { client -> assertInvalid { client.write(space, entry) } }
        TeisyncClient(signed, accountRoot = ByteString.copyFrom(ByteArray(32) { 9 })).use { client ->
            val id = client.write(space, entry).getCreated(0)
            var sig = client.verifyRecord(space, "service", id)!!
            assertEquals(SignatureStatus.SIGNATURE_STATUS_INTACT, sig.status)
            assertEquals(client.deviceId, sig.device)
            assertEquals(client.accountCard().identity, sig.identity)
            assertEquals("new chain", sig.signedMap["work"]?.textValue)

            client.write(space, listOf(Ops.set("service", id, "work", Values.text("new chain and tyre"))))
            sig = client.verifyRecord(space, "service", id)!!
            assertEquals(SignatureStatus.SIGNATURE_STATUS_EDITED, sig.status)
            assertEquals(listOf("work"), sig.editedList)
            assertNull(client.verifyRecord(space, "service", newSpace()))
        }
    }

    @Test
    fun invitationsNeedAnAccountAndAServer() = test {
        val space = newSpace()
        TeisyncClient(schema).use { assertInvalid { it.invitations() } }
        TeisyncClient(schema, accountRoot = ByteString.copyFrom(ByteArray(32) { 9 })).use { client ->
            assertTrue(client.invitations().isEmpty())
            val card = client.accountCard()
            assertInvalid { client.invite(space, Role.ROLE_READER, card = card.card, history = false) }
            assertInvalid { client.accept(space) }
            assertInvalid { client.decline(space) }
            assertInvalid { client.leave(space) }
            assertInvalid { client.attachSpace(space, newSpace()) }
            assertInvalid { client.detachSpace(space) }
            assertInvalid { client.setRole(space, Role.ROLE_ADMIN, identity = card.identity) }
            assertInvalid { client.deletePrivateSpace(space) }
            assertInvalid { client.createInvite(space, Role.ROLE_WRITER) }
            assertInvalid { client.invites(space) }
            assertInvalid { client.revokeInvite(space, ByteString.copyFrom(ByteArray(16) { 1 })) }
            assertInvalid { client.redeemInvite("0000-0000-0000-0000") }
        }
    }

    @Test
    fun syncInfoAndConflicts() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            var info = client.syncInfo()
            assertEquals(SyncStatus.SYNC_STATUS_STOPPED, info.status)
            assertEquals(0L, info.pending)
            assertFalse(info.hasLastError())
            val reply = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("waiting")))))
            info = client.syncInfo()
            assertEquals(1L, info.pending)
            assertTrue(client.conflicts(space, "note", reply.getCreated(0)).isEmpty())
            assertTrue(client.conflicted(space, "note").isEmpty())
            assertTrue(client.observeConflicts(space, "note", reply.getCreated(0)).first().isEmpty())

            // Live: the count now, then again after a write puts another change in the outbox.
            val infos = Channel<SyncInfo>(Channel.UNLIMITED)
            val job = launch { client.observeSyncInfo().collect { infos.send(it) } }
            assertEquals(1L, withTimeout(5_000) { infos.receive() }.pending)
            client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("another")))))
            assertEquals(2L, withTimeout(5_000) { infos.receive() }.pending)
            job.cancel()
        }
    }

    @Test
    fun outboxAndAttachFromAPath() = test {
        val dir = createTempDirectory("teisync-kt").toFile()
        try {
            TeisyncClient(schema, files = FilesConfig(File(dir, "files").path, "http://127.0.0.1:9")).use { client ->
                val space = newSpace()
                val reply = client.write(
                    space,
                    listOf(Ops.create("note", mapOf("body" to Values.text("waiting")))),
                    mutation("note.add", 1),
                )
                val pending = client.pending()
                assertEquals(1, pending.size)
                assertEquals(reply.changeId, pending[0].changeId)
                assertEquals("note", pending[0].getRecords(0).collection)
                assertEquals(reply.createdList, pending[0].getRecords(0).idsList)
                assertEquals("note.add", pending[0].mutation.name)
                assertTrue(client.pending(newSpace(), limit = 5).isEmpty())
                assertTrue(client.couldntSync().isEmpty())
                assertTrue(client.quarantined().isEmpty())
                assertTrue("no handshake yet: nothing dropped", client.leftSpaces().isEmpty())
                client.dismissLeftSpaces(listOf(space))
                assertTrue("offline: no claim decided", client.lostClaims().isEmpty())
                client.dismissLostClaims(listOf(reply.changeId))
                assertInvalid { client.dismissLostClaims(listOf(ByteString.copyFrom(byteArrayOf(1, 2, 3)))) }
                assertInvalid { client.dismissLeftSpaces(listOf(ByteString.copyFrom(byteArrayOf(1, 2, 3)))) }
                // Waking a space is a request to pull it, offline too.
                client.wakeSpace(space)
                assertInvalid { client.wakeSpace(ByteString.copyFrom(byteArrayOf(1, 2, 3))) }

                val clip = ByteArray(120_000) { (it % 249).toByte() }
                val file = File(dir, "clip.bin").apply { writeBytes(clip) }
                val value = client.attachPath(space, file.path, "video/mp4", name = "clip.bin")
                assertTrue(client.fetch(value).toByteArray().contentEquals(clip))
                val copy = File(dir, "copy.bin")
                client.fetchToPath(value, copy.path)
                assertTrue(copy.readBytes().contentEquals(clip))
                assertInvalid { client.attachPath(space, File(dir, "nope").path, "x/y") }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pinUnpinAndOffload() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val note = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("keep"))))).getCreated(0)
            client.pin(space, "note", note)
            val pinned = client.pinned(space)
            assertEquals(1, pinned.size)
            assertEquals("note", pinned[0].collection)
            assertEquals(note, pinned[0].id)
            client.unpin(space, "note", note)
            assertTrue(client.pinned(space).isEmpty())
            // A record this device holds opens without a server; nothing was let go of for its age.
            assertEquals(note, client.openRecord(space, "note", note)?.id)
            assertTrue(client.evicted(space, "note").isEmpty())
            try {
                client.offload(Values.text("not a file"))
                fail("expected an error")
            } catch (e: TeisyncException) {
                assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
            }
        }
    }
}
