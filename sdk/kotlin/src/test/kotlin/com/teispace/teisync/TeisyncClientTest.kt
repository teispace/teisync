package com.teispace.teisync

import com.google.protobuf.ByteString
import java.io.File
import java.nio.ByteBuffer
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.path.createTempDirectory
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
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
    history_days = 30
    fields = { body = { tag = 1, type = "text" } }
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
    fun openWriteRead() = test {
        TeisyncClient(schema).use { client ->
            assertEquals(16, client.deviceId.size())
            assertFalse(TeisyncClient.version.isEmpty())
            val space = newSpace()

            val reply = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("hi from Kotlin")))))
            assertEquals(1, reply.createdCount)
            val id = reply.getCreated(0)

            assertEquals("hi from Kotlin", client.get(space, "note", id)?.fieldsMap?.get("body")?.textValue)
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
        }
        try {
            TeisyncClient("not = [valid")
            fail("expected an error")
        } catch (e: TeisyncException) {
            assertEquals(ErrorCode.ERROR_CODE_INVALID, e.code)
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
    fun accountsAndDerivedIds() = test {
        TeisyncClient(schema, accountRoot = ByteString.copyFrom(ByteArray(32) { 7 })).use { client ->
            val card = client.accountCard()
            assertEquals(32, card.identity.size())
            assertFalse(card.card.isEmpty)
            val space = newSpace()
            assertFalse(client.hasKey(space))
            assertTrue(client.members(space).isEmpty())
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
            assertEquals(16, client.recordId(space, "card", ByteString.copyFromUtf8("settings")).size())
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
    fun ephemeralGrantsAndRecoveryOffline() = test {
        val client = TeisyncClient(schema, windowTtlMs = 60_000)
        val space = newSpace()
        // Never connected: no grants, no account, nobody present; a send while offline is dropped.
        assertTrue(client.spaces().isEmpty())
        assertNull(client.account())
        client.send(space, "location", Values.text("27.7,85.3"))
        assertTrue(client.presence(space, "location").isEmpty())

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
            assertInvalid { client.setRole(space, Role.ROLE_ADMIN, identity = card.identity) }
            assertInvalid { client.deletePrivateSpace(space) }
            assertInvalid { client.createInvite(space, Role.ROLE_WRITER) }
            assertInvalid { client.invites(space) }
            assertInvalid { client.revokeInvite(space, ByteString.copyFrom(ByteArray(16) { 1 })) }
            assertInvalid { client.redeemInvite("0000-0000-0000-0000") }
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
    fun signOutFlushDiscardAndWipe() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val one = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("one"))))).getCreated(0)
            val two = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("two"))))).getCreated(0)
            assertEquals(Unsynced(2, 0), client.unsynced())

            // Never started: a flush waits out its timeout and says what is left.
            val left = client.flush(20)
            assertEquals(2L, left.changes)
            assertFalse(left.isEmpty)

            // "2 changes not synced": discard the first; it is undone here and no longer listed.
            val pending = client.pending()
            client.discardPending(listOf(pending[0].changeId))
            assertNull(client.get(space, "note", one))
            assertTrue(client.get(space, "note", two) != null)
            assertEquals(listOf(pending[1].changeId), client.pending().map { it.changeId })
            assertInvalid { client.discardPending(listOf(ByteString.copyFrom(ByteArray(3)))) }

            // A wipe leaves nothing.
            client.wipe()
            assertNull(client.get(space, "note", two))
            assertTrue(client.unsynced().isEmpty)
        }
    }

    @Test
    fun localSpacesHistoryUndoTrashAndExport() = test {
        TeisyncClient(schema).use { client ->
            val space = newSpace()
            val note = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("draft"))))).getCreated(0)

            // A local space keeps a copy of what is pending, and imports into an account space.
            val guest = client.createLocalSpace("guest")
            assertEquals(listOf("guest"), client.localSpaces().map { it.kind })
            assertEquals(1L, client.copyToLocal(guest, pending = true))
            assertTrue(client.get(guest, "note", note) != null)
            assertInvalid { client.copyToLocal(guest, pending = true, space = space) }
            val account = newSpace()
            assertEquals(1L, client.importLocal(guest, account).records)
            assertTrue(client.get(account, "note", note) != null)
            client.deleteLocalSpace(guest)
            assertEquals(0, client.localSpaces().size)

            // History and undo.
            val edit = client.write(space, listOf(Ops.set("note", note, "body", Values.text("final")))).changeId
            val history = client.history(space, "note", note)
            assertEquals(2, history.size)
            assertEquals(edit, history[0].change)
            assertEquals("body", history[0].getFields(0).field)
            assertTrue(history[1].created)
            val undone = client.undo(edit)
            assertEquals(16, undone.change.size())
            assertEquals(0, undone.skippedCount)
            assertEquals(Values.text("draft"), client.get(space, "note", note)!!.fieldsMap["body"])

            // Trash.
            val gone = client.write(space, listOf(Ops.create("note", mapOf("body" to Values.text("gone"))))).getCreated(0)
            client.write(space, listOf(Ops.delete("note", gone)))
            val trash = client.trash(space)
            assertEquals(listOf("note"), trash.map { it.collection })
            assertEquals(gone, trash[0].row.id)

            // Export to a zip, and back into a new local space.
            val zip = File(createTempDirectory("teisync-export").toFile(), "notes.zip")
            val out = client.exportTo(space, zip.path)
            assertEquals(1L, out.items)
            val back = client.importFrom(zip.path)
            assertEquals(Values.text("draft"), client.get(back, "note", note)!!.fieldsMap["body"])
            zip.parentFile.deleteRecursively()

            // Signing out can keep the local spaces.
            client.wipeKeepingLocal()
            assertNull(client.get(space, "note", note))
            assertEquals(Values.text("draft"), client.get(back, "note", note)!!.fieldsMap["body"])
        }
    }
}
