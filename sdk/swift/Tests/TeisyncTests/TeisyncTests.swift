import Foundation
import Teisync
import XCTest

private let schema = """
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" }, \
  tags = { tag = 3, type = "set<text>" }, meta = { tag = 4, type = "map<text>" }, photo = { tag = 5, type = "blob" }, \
  avatar = { tag = 6, type = "blob", upload = "direct", max_bytes = 10, types = ["image/*"], \
  variants = { thumb = { max = 64 } } }, best = { tag = 7, type = "i64", merge = "max", resettable = true } }
fts = ["body", "tags"]
history_days = 90
[collections.prefs]
id = 2
kind = "kv"
[collections.ride]
id = 3
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 4
kind = "append"
parent = "ride"
"""

private func newSpace() -> Data {
    withUnsafeBytes(of: UUID().uuid) { Data($0) }
}

final class TeisyncTests: XCTestCase {
    func testOpenWriteRead() async throws {
        let client = try TeisyncClient(schema: schema)
        XCTAssertEqual(client.deviceID.count, 16)
        XCTAssertFalse(TeisyncClient.version.isEmpty)
        let space = newSpace()

        let reply = try await client.write(space: space, [.create("note", ["body": .text("hi from Swift")])])
        XCTAssertEqual(reply.created.count, 1)
        let id = reply.created[0]

        let row = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "hi from Swift")
        let rows = try await client.list(space: space, collection: "note")
        XCTAssertEqual(rows.count, 1)
        let q = try await client.query("SELECT body, ?1 FROM c_note", [.int(7)])
        XCTAssertEqual(q.count, 1)
        XCTAssertEqual(q.first?.first?.textValue, "hi from Swift")
        XCTAssertEqual(q.first?.last?.i64Value, 7)
        client.close()
    }

    func testHistoryUndoAndTrash() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let id = try await client.write(space: space, [.create("note", ["body": .text("draft")])]).created[0]
        let edit = try await client.write(space: space, [.set("note", id: id, "body", .text("final"))])
        var history = try await client.history(space: space, collection: "note", id: id)
        XCTAssertEqual(history.count, 2)
        XCTAssertEqual(history[0].changeID, edit.changeID)
        XCTAssertEqual(history[0].device, client.deviceID)
        XCTAssertEqual(history[0].fields.first?.field, "body")
        XCTAssertEqual(history[0].fields.first?.before.textValue, "draft")
        XCTAssertEqual(history[0].fields.first?.after.textValue, "final")
        XCTAssertTrue(history[1].created)

        let undone = try await client.undo(changeID: edit.changeID)
        XCTAssertTrue(undone.undone)
        XCTAssertEqual(undone.changeID.count, 16)
        XCTAssertTrue(undone.skipped.isEmpty)
        let row = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "draft")

        let deleted = try await client.write(space: space, [.delete("note", id: id)])
        var trash = try await client.trash(space: space)
        XCTAssertEqual(trash.map(\.row.id), [id])
        XCTAssertEqual(trash.first?.collection, "note")
        XCTAssertFalse(trash.first?.hasExpiresMs ?? true, "no retention_days")
        history = try await client.history(space: space, collection: "note", id: id)
        XCTAssertTrue(history[0].hasDeleted && history[0].deleted)
        _ = try await client.undo(changeID: deleted.changeID)
        trash = try await client.trash(space: space)
        XCTAssertTrue(trash.isEmpty, "restored")
        do {
            _ = try await client.undo(changeID: newSpace())
            XCTFail("no such change")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        client.close()
    }

    func testSearch() async throws {
        let client = try TeisyncClient(schema: schema)
        let (home, work) = (newSpace(), newSpace())
        let a = try await client.write(space: home, [.create("note", ["body": .text("Trip to Pokhara")])]).created[0]
        let b = try await client.write(space: work, [.create("note", ["body": .text("Pokhara office")])]).created[0]
        let both = try await client.search(collection: "note", text: "pokh")
        XCTAssertEqual(Set(both.map(\.id)), [a, b], "the last word is a prefix, in every space")
        let inHome = try await client.search(space: home, collection: "note", text: "pokhara trip ")
        XCTAssertEqual(inHome.map(\.id), [a])
        XCTAssertEqual(inHome.first?.space, home)
        XCTAssertFalse(inHome.first?.hasSnippet ?? true)
        var marks = SearchSnippet()
        marks.open = "<b>"
        marks.close = "</b>"
        let excerpt = try await client.search(space: work, collection: "note", text: "office", snippet: marks)
        XCTAssertEqual(excerpt.first?.snippet, "Pokhara <b>office</b>")
        let none = try await client.search(collection: "note", text: "kathmandu")
        XCTAssertTrue(none.isEmpty)
        // Nepali and Hindi: either script finds the other.
        let valley = try await client.write(space: home, [.create("note", ["body": .text("काठमाडौं उपत्यका")])]).created[0]
        let romanised = try await client.search(collection: "note", text: "kathmandu ")
        XCTAssertEqual(romanised.map(\.id), [valley])
        let devanagari = try await client.search(collection: "note", text: "पोखरा ")
        XCTAssertEqual(Set(devanagari.map(\.id)), [a, b])
        do {
            _ = try await client.search(collection: "ride", text: "x")
            XCTFail("ride has no fts fields")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        client.close()
    }

    func testExportAndImportIntoALocalSpace() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let id = try await client.write(space: space, [.create("note", ["body": .text("exported")])]).created[0]
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("space.zip").path
        let out = try await client.exportSpace(space, to: path)
        XCTAssertEqual(out.counts.records, 1)
        XCTAssertTrue(out.missingFiles.isEmpty)
        let back = try await client.importSpace(from: path)
        XCTAssertEqual(back.counts.records, 1)
        XCTAssertNotEqual(back.space, space)
        let row = try await client.get(space: back.space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "exported")
        do {
            _ = try await client.importSpace(from: dir.appendingPathComponent("nope.zip").path)
            XCTFail("no such file")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .io)
        }
        client.close()
    }

    func testSeriesAppendReadAndDelete() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let ride = try await client.write(space: space, [.create("ride", ["name": .text("Hills")])]).created[0]
        // A 1 Hz track: time (ms), latitude and longitude (degrees × 10⁷), 300 points a chunk.
        // Typed step by step: one literal expression is too slow for some Swift compilers to type-check.
        func track(_ t0: Int64) -> [Int64] {
            var values: [Int64] = []
            for t in t0..<t0 + 300 {
                let lat: Int64 = 277_000_000 + t * 95
                let lon: Int64 = 853_000_000 - t * 61
                values += [t * 1000, lat, lon]
            }
            return values
        }
        let first = try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 3, values: track(0))
        let second = try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 3, values: track(300))
        XCTAssertEqual([first, second], [1, 2])

        let range = try await client.readSeries(space: space, collection: "track", parent: ride, from: 290_000, to: 310_000)
        XCTAssertEqual(range.parts.count, 2)
        XCTAssertFalse(range.more)
        let keys = range.parts.flatMap { p in stride(from: 0, to: p.points.values.count, by: 3).map { p.points.values[$0] } }
        XCTAssertEqual(keys, (290..<310).map { Int64($0) * 1000 })
        let page = try await client.readSeries(space: space, collection: "track", parent: ride, limit: 400)
        XCTAssertEqual(page.parts.reduce(0) { $0 + $1.points.values.count }, 1200)
        XCTAssertTrue(page.more)

        do {
            try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 2, values: [1, 2, 3])
            XCTFail("expected invalid")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        try await client.deleteSeries(space: space, collection: "track", parent: ride)
        let gone = try await client.readSeries(space: space, collection: "track", parent: ride)
        XCTAssertTrue(gone.parts.isEmpty)
        client.close()
    }

    func testErrorsCarryCodes() async throws {
        let client = try TeisyncClient(schema: schema)
        do {
            _ = try await client.list(space: newSpace(), collection: "missing")
            XCTFail("expected an error")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        XCTAssertThrowsError(try TeisyncClient(schema: "not = [valid")) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
        }
        // Handing the account over (#126) needs a link this client approved, and a wait of 0 or more.
        let refusals: [(String, TimeInterval, ErrorCode)] = [("00", 0, .notFound), ("00", -1, .invalid), ("00", .nan, .invalid)]
        for (id, wait, code) in refusals {
            do {
                _ = try await client.handOver(linkId: id, wait: wait)
                XCTFail("expected an error")
            } catch let e as TeisyncError {
                XCTAssertEqual(e.code, code)
            }
        }
        // Leaving with one's records (#156) needs another space, and an account the server has named.
        let space = newSpace()
        for to in [space, newSpace()] {
            do {
                _ = try await client.leaveWith(from: space, to: to, timeout: 0)
                XCTFail("expected invalid")
            } catch let e as TeisyncError {
                XCTAssertEqual(e.code, .invalid)
            }
        }
    }

    func testStoreKeyEncryptsTheStore() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("store.db").path
        let key = Data(repeating: 1, count: 32)
        XCTAssertThrowsError(try TeisyncClient(schema: schema, path: path, storeKey: Data(repeating: 1, count: 16))) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
        }

        // The engine links SQLite3 Multiple Ciphers: the store is encrypted from its first page.
        let space = newSpace()
        let client = try TeisyncClient(schema: schema, path: path, storeKey: key)
        let device = client.deviceID
        let id = try await client.write(space: space, [.create("note", ["body": .text("kept")])]).created[0]
        client.close()
        let header = try XCTUnwrap(FileManager.default.contents(atPath: path)).prefix(16)
        XCTAssertNotEqual(header, Data("SQLite format 3\0".utf8))

        // The same key reopens it; another key, or none, doesn't.
        let again = try TeisyncClient(schema: schema, path: path, storeKey: key)
        XCTAssertEqual(again.deviceID, device)
        let row = try await again.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "kept")
        again.close()
        XCTAssertThrowsError(try TeisyncClient(schema: schema, path: path, storeKey: Data(repeating: 2, count: 32))) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
        }
        XCTAssertThrowsError(try TeisyncClient(schema: schema, path: path))
    }

    func testSignOutKeepsALocalCopyAndDiscardsTheRest() async throws {
        let client = try TeisyncClient(schema: schema)
        let account = newSpace()
        let id = try await client.write(space: account, [.create("note", ["body": .text("draft")])]).created[0]
        var left = try await client.unsynced()
        XCTAssertEqual(left.changes, 1)
        // Never started: the flush moves nothing and returns what is left once the timeout passes.
        left = try await client.flush(timeout: 0.05)
        XCTAssertEqual(left.changes, 1)
        let pending = try await client.pending().map(\.changeID)

        let guest = try await client.createLocalSpace(kind: "guest")
        let spaces = try await client.localSpaces()
        XCTAssertEqual(spaces.map(\.space), [guest])
        XCTAssertEqual(spaces[0].kind, "guest")
        let copied = try await client.copyToLocal(guest, .pending)
        XCTAssertEqual(copied, 1)

        try await client.discardPending(pending)
        left = try await client.unsynced()
        XCTAssertEqual(left.changes, 0)
        let discarded = try await client.get(space: account, collection: "note", id: id)
        XCTAssertNil(discarded)
        let kept = try await client.get(space: guest, collection: "note", id: id)
        XCTAssertEqual(kept?.fields["body"]?.textValue, "draft")

        let imported = try await client.importLocal(guest, into: account)
        XCTAssertEqual(imported.records, 1)
        try await client.deleteLocalSpace(guest)
        let none = try await client.localSpaces()
        XCTAssertTrue(none.isEmpty)
        do {
            try await client.deleteLocalSpace(account)
            XCTFail("a space that syncs isn't local")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
    }

    func testWipeKeepingLocalSpacesThenEverything() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("store.db").path
        let key = Data(repeating: 3, count: 32)
        let space = newSpace()
        let client = try TeisyncClient(schema: schema, path: path, storeKey: key)
        let device = client.deviceID
        let id = try await client.write(space: space, [.create("note", ["body": .text("kept")])]).created[0]
        let zip = dir.appendingPathComponent("space.zip").path
        _ = try await client.exportSpace(space, to: zip)
        let local = try await client.importSpace(from: zip).space

        // Keeping the local spaces: the account's data goes, the client closes, the file stays for the next one.
        try await client.wipe(keepLocal: true)
        do {
            _ = try await client.get(space: local, collection: "note", id: id)
            XCTFail("the client is closed")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: path))
        let next = try TeisyncClient(schema: schema, path: path, storeKey: key)
        XCTAssertNotEqual(next.deviceID, device)
        let kept = try await next.get(space: local, collection: "note", id: id)
        XCTAssertEqual(kept?.fields["body"]?.textValue, "kept")
        let gone = try await next.get(space: space, collection: "note", id: id)
        XCTAssertNil(gone)

        // A full wipe deletes the database files.
        try await next.wipe()
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testStreams() async throws {
        let client = try TeisyncClient(schema: schema)
        var status = try client.status().makeAsyncIterator()
        let first = try await status.next()
        XCTAssertEqual(first, .stopped)

        let space = newSpace()
        let changes = try client.changes()
        let writer = Task {
            try await client.write(space: space, [.create("note", ["body": .text("one")])])
        }
        var it = changes.makeAsyncIterator()
        let item = try await it.next()
        XCTAssertEqual(item?.records.first?.collection, "note")
        _ = try await writer.value
        client.close()
        do {
            _ = try await it.next()
            XCTFail("a closed client ends its streams")
        } catch is CancellationError {}
    }

    func testLiveReads() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let note = try await client.write(space: space, [.create("note", ["body": .text("one")])]).created[0]
        var lists = client.observeList(space: space, collection: "note").makeAsyncIterator()
        var records = client.observeRecord(space: space, collection: "note", id: note).makeAsyncIterator()
        var counts = client.observeQuery("SELECT count(*) FROM c_note", collections: ["note"]).makeAsyncIterator()
        // Each starts with what is there now; its change stream is open by then, so no later write is missed.
        let first = try await lists.next()
        XCTAssertEqual(first?.count, 1)
        let record = try await records.next()
        XCTAssertEqual(record??.fields["body"]?.textValue, "one")
        let count = try await counts.next()
        XCTAssertEqual(count?.first?.first?.i64Value, 1)

        // Writes elsewhere (another space, a kv collection) don't make a new list.
        try await client.write(space: newSpace(), [.create("note", ["body": .text("elsewhere")])])
        try await client.write(space: space, [.kvPut("prefs", key: Data("k".utf8), .text("v"))])
        try await client.write(space: space, [.create("note", ["body": .text("two")])])
        let second = try await lists.next()
        XCTAssertEqual(second?.map { $0.fields["body"]?.textValue }, ["one", "two"])
        // The query reads every space, so the other space's note counts too (a count in between may be skipped).
        var n: Int64 = 0
        while n != 3 { n = try await counts.next()?.first?.first?.i64Value ?? 3 }

        // The record changes only with its own writes.
        try await client.write(space: space, [.set("note", id: note, "body", .text("edited"))])
        let edited = try await records.next()
        XCTAssertEqual(edited??.fields["body"]?.textValue, "edited")

        let third = try await lists.next()
        XCTAssertEqual(third?.first?.fields["body"]?.textValue, "edited")

        // Closing the client ends them.
        client.close()
        let end = try await lists.next()
        XCTAssertNil(end)
    }

    func testCloseWhileCallsAreInFlight() async throws {
        // close() on one thread while others call in: every call either completes, sees the client closed, or is
        // cancelled by the close; none touches a freed handle.
        for _ in 0..<20 {
            let client = try TeisyncClient(schema: schema)
            let space = newSpace()
            try await withThrowingTaskGroup(of: Void.self) { group in
                for i in 0..<16 {
                    group.addTask {
                        do {
                            if i % 2 == 0 {
                                _ = try await client.list(space: space, collection: "note")
                            } else {
                                var it = try client.status().makeAsyncIterator()
                                _ = try await it.next()
                            }
                        } catch let e as TeisyncError {
                            XCTAssertEqual(e.code, .invalid, "only 'the client is closed': \(e)")
                        } catch is CancellationError {}
                    }
                }
                group.addTask { client.close() }
                try await group.waitForAll()
            }
        }
    }

    func testEveryWriteOpAndAnIntent() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let id = try await client.write(space: space, [.create("note", ["body": .text("draft")])]).created[0]
        let reply = try await client.write(
            space: space,
            [
                .set("note", id: id, "body", .text("final")),
                .add("note", id: id, "likes", 3),
                .setAdd("note", id: id, "tags", .text("work")),
                .setAdd("note", id: id, "tags", .text("gone")),
                .setRemove("note", id: id, "tags", .text("gone")),
                .put("note", id: id, "meta", key: "mood", .text("sunny")),
                .put("note", id: id, "meta", key: "drop", .text("x")),
                .kvPut("prefs", key: Data("z".utf8), .text("last")),
                .kvPut("prefs", key: Data("a".utf8), .text("first"), expiresAtMs: UInt64.max / 2),
            ],
            mutation: MutationCall("note.publish", version: 2, args: .map(["at": .int(1)])))
        XCTAssertEqual(reply.changeID.count, 16)
        try await client.write(space: space, [.del("note", id: id, "meta", key: "drop")])
        let row = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "final")
        XCTAssertEqual(row?.fields["likes"]?.i64Value, 3)
        XCTAssertEqual(row?.fields["tags"]?.listValue.items.map(\.textValue), ["work"])
        XCTAssertEqual(row?.fields["meta"]?.mapValue.entries["mood"]?.textValue, "sunny")
        XCTAssertNil(row?.fields["meta"]?.mapValue.entries["drop"])
        let kv = try await client.kvEntries(space: space, collection: "prefs")
        XCTAssertEqual(kv.map(\.key), [Data("a".utf8), Data("z".utf8)])

        try await client.write(space: space, [.delete("note", id: id), .kvDel("prefs", key: Data("z".utf8))])
        let deleted = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(deleted?.deleted, true)
        try await client.write(space: space, [.restore("note", id: id)])
        let restored = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(restored?.deleted, false)
        let left = try await client.kvEntries(space: space, collection: "prefs")
        XCTAssertEqual(left.count, 1)

        // A resettable max: a reset beats the larger value before it; sets after it merge as max again.
        let best = { try await client.get(space: space, collection: "note", id: id)?.fields["best"]?.i64Value }
        for (op, want) in [
            (WriteOp.set("note", id: id, "best", .int(90)), 90),
            (.reset("note", id: id, "best", .int(5)), 5),
            (.set("note", id: id, "best", .int(3)), 5),
            (.set("note", id: id, "best", .int(7)), 7),
        ] as [(WriteOp, Int64)] {
            try await client.write(space: space, [op])
            let got = try await best()
            XCTAssertEqual(got, want)
        }
        client.close()
    }

    func testWindowsAreKeptOnTheDevice() async throws {
        let client = try TeisyncClient(schema: schema)
        let id = try await client.subscribe(stream: "comments", params: ["post": .text("p1")])
        let again = try await client.subscribe(stream: "comments", params: ["post": .text("p1")])
        XCTAssertEqual(id, again)
        let window = try await client.window(id)
        XCTAssertEqual(window?.stream, "comments")
        XCTAssertEqual(window?.listVersion, 0)
        // A page is a subscription of its own; no next page before the server answers.
        let cursor = Data([0, 0, 0, 0, 0, 0, 0, 20])
        let page = try await client.subscribePage(
            stream: "comments", params: ["post": .text("p1")], limit: 20, cursor: cursor)
        XCTAssertNotEqual(page, id)
        let paged = try await client.window(page)
        XCTAssertEqual(paged?.params["@cursor"]?.bytesValue, cursor)
        XCTAssertEqual(paged?.nextCursor, Data())
        try await client.unsubscribe(page)
        try await client.refresh(id)
        try await client.unsubscribe(id)
        let gone = try await client.window(id)
        XCTAssertNil(gone)
        client.close()
    }

    func testFilesStageAndReadBackOffline() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        // Never started, so nothing is uploaded: the files stay staged and read back from this device.
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.path))
        let space = newSpace()
        let inline = try await client.attach(space: space, Data("tiny".utf8), mode: .inline, mediaType: "text/plain")
        let inlineBytes = try await client.fetch(inline)
        XCTAssertEqual(inlineBytes, Data("tiny".utf8))
        let photo = Data((0..<50_000).map { UInt8($0 % 251) })
        let value = try await client.attach(space: space, photo, mediaType: "image/jpeg", name: "photo.jpg")
        try await client.write(space: space, [.create("note", ["photo": value])])
        let state = try await client.uploadState(value)
        XCTAssertEqual(state?.phase, .queued)
        let back = try await client.fetch(value)
        XCTAssertEqual(back, photo)
        client.close()

        let noFiles = try TeisyncClient(schema: schema)
        do {
            _ = try await noFiles.attach(space: space, photo, mediaType: "image/jpeg")
            XCTFail("files are off")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
    }

    func testBackgroundTransferPlansOffline() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.path))
        let space = newSpace()
        let photo = Data((0..<50_000).map { UInt8($0 % 251) })
        let value = try await client.attach(space: space, photo, mediaType: "image/jpeg", name: "photo.jpg")
        // A file this device holds needs no task: it is written at once.
        let dest = dir.appendingPathComponent("photo.jpg").path
        let download = try await client.planDownload(value, to: dest)
        XCTAssertTrue(download.tasks.isEmpty)
        XCTAssertEqual(FileManager.default.contents(atPath: dest), photo)
        // No server to ask for URLs: the upload goes back to the queue with backoff, and the plan says when.
        let plan = try await client.planUploads()
        XCTAssertTrue(plan.tasks.isEmpty)
        XCTAssertGreaterThan(plan.nextAtMs, 0)
        XCTAssertTrue(plan.onMetered)
        XCTAssertFalse(plan.onLowPower)
        let state = try await client.uploadState(value)
        XCTAssertEqual(state?.attempts, 1)
        let report = try await client.reportTransfer(task: 99)
        XCTAssertEqual(report.state, .unknown)
        client.close()
    }

    func testAttachForAFieldChecksItsUploadPolicy() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.path))
        let space = newSpace()
        do {
            _ = try await client.attach(
                space: space, Data(count: 11), collection: "note", field: "avatar", mediaType: "image/png")
            XCTFail("over max_bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .tooLarge)
        }
        do {
            _ = try await client.attach(
                space: space, Data("hi".utf8), collection: "note", field: "avatar", mediaType: "text/plain")
            XCTFail("not an image")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let value = try await client.attach(
            space: space, Data("png".utf8), collection: "note", field: "avatar", mediaType: "image/png")
        let back = try await client.fetch(value)
        XCTAssertEqual(back, Data("png".utf8))
        // Not an image this build decodes: no variants, and asking for one says so.
        let info = try await client.fileInfo(value)
        XCTAssertEqual(info.size, 3)
        XCTAssertEqual(info.mediaType, "image/png")
        XCTAssertEqual(info.mode, .direct)
        XCTAssertEqual(info.variants, [])
        let thumb = try await client.fetchVariant(value, name: "thumb")
        XCTAssertNil(thumb)
        let found = try await client.fetchVariant(value, name: "thumb", to: dir.appendingPathComponent("t.jpg").path)
        XCTAssertFalse(found)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent("big.png")
        try Data(count: 11).write(to: file)
        do {
            _ = try await client.attach(
                space: space, path: file.path, collection: "note", field: "avatar", mediaType: "image/png")
            XCTFail("over max_bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .tooLarge)
        }
        client.close()
    }

    func testAccountsAndDerivedIDs() async throws {
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 7, count: 32))
        let card = try await client.accountCard()
        XCTAssertEqual(card.identity.count, 32)
        XCTAssertFalse(card.card.isEmpty)
        let space = newSpace()
        let hasKey = try await client.hasKey(space: space)
        XCTAssertFalse(hasKey)
        // A space never opened private here; opening one needs the server, which starts its key log.
        let state = try await client.privateState(space: space)
        XCTAssertEqual(state, .notOpened)
        do {
            try await client.openPrivateSpace(space)
            XCTFail("opening a private space needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let members = try await client.members(space: space)
        XCTAssertTrue(members.isEmpty)
        // Share links need the server; a malformed link is refused before anything is sent.
        do {
            _ = try await client.createShare(space: space, contentType: "text/plain", title: "t", body: Data("x".utf8))
            XCTFail("share links need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.readShare(url: "https://example.com/s/no-fragment")
            XCTFail("not a share link")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Live share links: none sealed for yet, and a malformed link is refused before anything is sent.
        let none = try await client.liveShares()
        XCTAssertTrue(none.isEmpty)
        let dropped = try await client.dropLiveShare(id: Data(count: 16))
        XCTAssertFalse(dropped)
        do {
            _ = try await client.addLiveShare(space: space, channel: "location", url: "https://example.com/s/no-fragment")
            XCTFail("not a share link")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Scheduled notifications need the server; a bad name is refused before anything is sent.
        do {
            _ = try await client.scheduleNotify(
                name: "ride", space: space, when: .silence(60_000), notifyClass: .critical,
                payload: Data("x".utf8), label: "test/v1/alert", disclosed: ["kind": .text("ride")]
            )
            XCTFail("scheduled notifications need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // One the rider's location on a channel keeps quiet goes the same way.
        do {
            _ = try await client.scheduleNotify(
                name: "ride", space: space, when: .silenceOn(60_000, channel: "location"), notifyClass: .critical
            )
            XCTFail("scheduled notifications need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        XCTAssertNotEqual(FireWhen.silenceOn(60_000, channel: "location"), .silence(60_000))
        do {
            _ = try await client.scheduleNotify(name: "ride", space: space, when: .silenceOn(60_000, channel: ""))
            XCTFail("a channel is needed")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.extendScheduled(name: "a/b")
            XCTFail("not a timer's name")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.scheduled()
            XCTFail("scheduled notifications need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Support access (#191) needs the server too: listing and deciding fail without apiURL.
        do {
            _ = try await client.supportRequests()
            XCTFail("support access needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.approveSupport(id: "00112233445566778899aabbccddeeff")
            XCTFail("support access needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.denySupport(id: "00112233445566778899aabbccddeeff")
            XCTFail("support access needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.revokeSupport(id: "00112233445566778899aabbccddeeff")
            XCTFail("support access needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Sealing for a space needs its key; opening needs the key of the epoch a sealed payload names.
        do {
            _ = try await client.sealForSpace(space: space, label: "test/v1/alert", plaintext: Data("x".utf8))
            XCTFail("no key for the space")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            _ = try await client.openSealed(space: space, label: "test/v1/alert", sealed: Data(count: 200))
            XCTFail("no key for its epoch")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            try await client.addMember(space: space, card: card.card, role: .writer)
            XCTFail("private spaces need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        let tenant = newSpace()
        let account = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "user-1")
        let same = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "user-1")
        XCTAssertEqual(account.count, 16)
        XCTAssertEqual(account, same)
        let personal = try await client.personalSpace(tenant: tenant, account: account)
        XCTAssertEqual(personal.count, 16)
        XCTAssertNotEqual(personal, account)
        let other = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "user-2")
        let dm = try await client.directSpace(tenant: tenant, kind: "dm", account, other)
        XCTAssertEqual(dm.count, 16)
        let reversed = try await client.directSpace(tenant: tenant, kind: "dm", other, account)
        XCTAssertEqual(dm, reversed)
        let settings = try await client.recordID(space: space, collection: "note", key: Data("settings".utf8))
        XCTAssertEqual(settings.count, 16)
        // Ensure creates the one record under that id; once the device holds it, it leaves the record's edits.
        let key = Data("settings".utf8)
        let made = try await client.write(space: space, [.ensure("note", key: key, ["body": .text("first")])])
        XCTAssertEqual(made.created, [settings])
        _ = try await client.write(space: space, [.set("note", id: settings, "body", .text("edited"))])
        let again = try await client.write(space: space, [.ensure("note", key: key, ["body": .text("second")])])
        XCTAssertEqual(again.created, [settings])
        let row = try await client.get(space: space, collection: "note", id: settings)
        XCTAssertEqual(row?.fields["body"]?.textValue, "edited")
        // A duplicate redirected to the smaller id reads as that record; a redirect to a larger id is refused.
        let ids = try await client.write(space: space, [
            .create("note", ["body": .text("one")]), .create("note", ["body": .text("two")]),
        ]).created
        let (small, big) = ids[0].lexicographicallyPrecedes(ids[1]) ? (ids[0], ids[1]) : (ids[1], ids[0])
        do {
            _ = try await client.write(space: space, [.redirect("note", id: small, to: big)])
            XCTFail("a redirect points to a smaller id")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        _ = try await client.write(space: space, [.redirect("note", id: big, to: small)])
        let resolved = try await client.resolve(space: space, collection: "note", id: big)
        XCTAssertEqual(resolved, small)
        let winner = try await client.get(space: space, collection: "note", id: big)
        XCTAssertEqual(winner?.id, small)
        XCTAssertEqual(winner?.redirectedFrom, big)
        client.close()
    }

    func testPushTargetsNeedAServerAndAnExtensionOpensWithABundle() async throws {
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 7, count: 32))
        let space = newSpace()
        do {
            try await client.setPushTarget(id: "apns", platform: .apns, token: "a1b2", topic: "com.example.app")
            XCTFail("push targets need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.pushTargets()
            XCTFail("push targets need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.notify(space: space, notifyClass: .critical, payload: Data("x".utf8), label: "test/v1/a")
            XCTFail("notifications need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.noticeBundle(spaces: [space])
            XCTFail("a space this device doesn't know")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }

        // A bundle for a space whose pushes carry their payload as given, built by hand: an extension opens a push
        // with it on a throwaway engine.
        var bundle = Data("TSNB".utf8) + Data([1, 0, 1])
        bundle += space + Data([0, 0, 0, 0])
        let uuid = UUID(uuid: space.withUnsafeBytes { $0.load(as: uuid_t.self) }).uuidString.lowercased()
        let aps: [String: Any] = ["alert": ["body": "New message"], "mutable-content": 1]
        let fields: [String: Any] = [
            "id": "n1:d:apns", "notice": "n1", "space": uuid, "class": "time_sensitive",
            "sealed": Data("hi".utf8).base64EncodedString(), "created_ms": 7,
        ]
        let userInfo: [AnyHashable: Any] = ["aps": aps, "teisync": fields]
        let push = try TeisyncClient.pushJSON(userInfo)
        let opened = try await TeisyncClient.openPush(bundle: bundle, push: push, label: "test/v1/a")
        XCTAssertEqual(opened.payload, Data("hi".utf8))
        XCTAssertEqual(opened.space, space)
        XCTAssertEqual(opened.notifyClass, .timeSensitive)
        XCTAssertTrue(opened.sender.isEmpty)
        do {
            _ = try await TeisyncClient.openPush(bundle: Data("TSNB".utf8), push: push, label: "test/v1/a")
            XCTFail("not a bundle")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.openPush(Data("{}".utf8), label: "test/v1/a")
            XCTFail("not a teisync push")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        client.close()
    }

    func testAutoMlsIsAnOpenOption() async throws {
        // On, off or the engine's default, with an account (whose keyring takes the setting): the engine opens.
        for autoMls in [nil, true, false] as [Bool?] {
            let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 7, count: 32), autoMls: autoMls)
            let spaces = try await client.spaces()
            XCTAssertTrue(spaces.isEmpty)
            client.close()
        }
    }

    func testEphemeralGrantsAndRecoveryOffline() async throws {
        let client = try TeisyncClient(schema: schema, windowTTL: 60)
        let space = newSpace()
        // Never connected: no grants, no account, nobody present; a send while offline is dropped.
        let spaces = try await client.spaces()
        XCTAssertTrue(spaces.isEmpty)
        let account = try await client.account()
        XCTAssertNil(account)
        try await client.send(space: space, channel: "location", .text("27.7,85.3"))
        let present = try await client.presence(space: space, channel: "location")
        XCTAssertTrue(present.isEmpty)
        do {
            let here = EphemeralMessage(space: space, channel: "location", .text("27.7,85.3"))
            _ = try await client.sendEphemeralHTTP([here])
            XCTFail("sending over HTTP needs apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Watching works offline; no count before the server tells one.
        try await client.watch(space: space, channel: "location")
        try await client.unwatch(space: space, channel: "location")
        try await client.unwatch(space: space, channel: "location")
        let watchers = try await client.watchers(space: space, channel: "location")
        XCTAssertNil(watchers)
        let heard = try client.ephemeral()

        let code = try await client.newRecoveryCode()
        XCTAssertEqual(code.count, 26 + 6)
        let typed = try await client.parseRecoveryCode(code.lowercased().replacingOccurrences(of: "-", with: " "))
        XCTAssertEqual(typed, code)
        do {
            _ = try await client.parseRecoveryCode("not a code")
            XCTFail("not a code")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.saveRecovery(code: code)
            XCTFail("saving needs an account and a server")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Passkeys: a fixed PRF input, a stable ref per credential; saving needs an account, recovering a url.
        let prfInput = try await client.passkeyPRFInput()
        XCTAssertEqual(prfInput.count, 32)
        let ref = try await client.passkeyRef(credentialID: Data("cred".utf8))
        let again = try await client.passkeyRef(credentialID: Data("cred".utf8))
        let other = try await client.passkeyRef(credentialID: Data("other".utf8))
        XCTAssertEqual(ref, again)
        XCTAssertNotEqual(ref, other)
        do {
            try await client.savePasskeyWrap(credentialID: Data("cred".utf8), prf: Data(repeating: 1, count: 32))
            XCTFail("saving needs an account and a server")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.recoverWithPasskey(credentialID: Data("cred".utf8), prf: Data(repeating: 1, count: 32), token: "t")
            XCTFail("recovering needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Locking everything needs an account; so do a private space's identity changes.
        do {
            _ = try await client.rotateAccount(keep: [Data(repeating: 1, count: 16)])
            XCTFail("locking everything needs an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.resetAccount(token: "t")
            XCTFail("starting fresh needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.adoptAccountChange()
            XCTFail("taking a new root key needs an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.identityChanges(space: Data(repeating: 1, count: 16))
            XCTFail("private spaces need an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Recovery contacts: starting needs a url; a session or ask this engine never began isn't found.
        do {
            _ = try await client.contactRecoveryStart(token: "t")
            XCTFail("recovering needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.contactRecoveryFinish(session: "nope")
            XCTFail("no such recovery")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            try await client.recoveryAskApprove(id: "nope")
            XCTFail("no such ask")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            _ = try await client.recover(code: code, token: "t")
            XCTFail("recovering needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.accountHasKeys(token: "t")
            XCTFail("asking needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        // Franking: fresh 32-byte opening keys, HMAC-SHA256 commitments, nothing for a record never franked.
        let k1 = try await client.frankingOpeningKey()
        XCTAssertEqual(k1.count, 32)
        let k2 = try await client.frankingOpeningKey()
        XCTAssertNotEqual(k1, k2)
        let commitment = try await client.frankingCommitment(
            openingKey: Data(repeating: 7, count: 32), plaintext: Data("meet at six".utf8))
        XCTAssertEqual(
            commitment.map { String(format: "%02x", $0) }.joined(),
            "d36f2ab48b0735670d11d9f819bd6f2fe7c6a4304050d337432441c7f0f85452")
        do {
            _ = try await client.frankingCommitment(openingKey: Data(count: 31), plaintext: Data())
            XCTFail("an opening key is 32 bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let none = try await client.franking(space: Data(repeating: 1, count: 16), record: Data(repeating: 2, count: 16))
        XCTAssertNil(none)

        client.close()
        var it = heard.makeAsyncIterator()
        do {
            _ = try await it.next()
            XCTFail("a closed client ends its streams")
        } catch is CancellationError {}
    }

    func testSignedRecordsVerify() async throws {
        let signed = """
        version = 1
        [collections.service]
        id = 1
        signed = true
        fields = { work = { tag = 1, type = "text" }, sig = { tag = 9, type = "bytes", signature = true } }
        """
        let space = newSpace()
        let plain = try TeisyncClient(schema: signed)
        do {
            _ = try await plain.write(space: space, [.create("service", ["work": .text("new chain")])])
            XCTFail("signing needs an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        plain.close()

        let client = try TeisyncClient(schema: signed, accountRoot: Data(repeating: 9, count: 32))
        let id = try await client.write(space: space, [.create("service", ["work": .text("new chain")])]).created[0]
        var sig = try await client.verifyRecord(space: space, collection: "service", id: id)
        XCTAssertEqual(sig?.status, .intact)
        XCTAssertEqual(sig?.device, client.deviceID)
        let card = try await client.accountCard()
        XCTAssertEqual(sig?.identity, card.identity)
        XCTAssertEqual(sig?.signed["work"]?.textValue, "new chain")

        _ = try await client.write(space: space, [.set("service", id: id, "work", .text("new chain and tyre"))])
        sig = try await client.verifyRecord(space: space, collection: "service", id: id)
        XCTAssertEqual(sig?.status, .edited)
        XCTAssertEqual(sig?.edited, ["work"])
        let none = try await client.verifyRecord(space: space, collection: "service", id: newSpace())
        XCTAssertNil(none)
        client.close()
    }

    func testInvitationsNeedAnAccountAndAServer() async throws {
        let space = newSpace()
        let plain = try TeisyncClient(schema: schema)
        do {
            _ = try await plain.invitations()
            XCTFail("invitations need an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 9, count: 32))
        let invitations = try await client.invitations()
        XCTAssertTrue(invitations.isEmpty)
        let card = try await client.accountCard()
        for attempt in 0..<13 {
            do {
                switch attempt {
                case 0: try await client.invite(space: space, card: card.card, role: .reader, history: false)
                case 1: try await client.accept(space: space)
                case 2: try await client.leave(space: space)
                case 3: try await client.setRole(space: space, identity: card.identity, role: .admin)
                case 4: try await client.deletePrivateSpace(space: space)
                case 5: _ = try await client.createInvite(space: space, role: .writer)
                case 6: _ = try await client.invites(space: space)
                case 7: try await client.revokeInvite(space: space, id: Data(repeating: 1, count: 16))
                case 8: _ = try await client.redeemInvite(code: "0000-0000-0000-0000")
                case 9: try await client.attachSpace(space, to: Data(repeating: 2, count: 16))
                case 10: try await client.detachSpace(space)
                case 11: _ = try await client.askToJoin(space)
                default: try await client.decline(space: space)
                }
                XCTFail("no server")
            } catch let e as TeisyncError {
                XCTAssertEqual(e.code, .invalid)
            }
        }
        client.close()
        plain.close()
    }

    func testSyncInfoAndConflicts() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        var info = try await client.syncInfo()
        XCTAssertEqual(info.status, .stopped)
        XCTAssertEqual(info.pending, 0)
        XCTAssertFalse(info.hasLastError)
        let reply = try await client.write(space: space, [.create("note", ["body": .text("waiting")])])
        info = try await client.syncInfo()
        XCTAssertEqual(info.pending, 1)
        let open = try await client.conflicts(space: space, collection: "note", id: reply.created[0])
        XCTAssertTrue(open.isEmpty)
        let records = try await client.conflicted(space: space, collection: "note")
        XCTAssertTrue(records.isEmpty)
        var conflicts = client.observeConflicts(space: space, collection: "note", id: reply.created[0])
            .makeAsyncIterator()
        let none = try await conflicts.next()
        XCTAssertEqual(none?.isEmpty, true)

        // Live: the count now, then again after a write puts another change in the outbox.
        var infos = client.observeSyncInfo().makeAsyncIterator()
        let now = try await infos.next()
        XCTAssertEqual(now?.pending, 1)
        _ = try await client.write(space: space, [.create("note", ["body": .text("another")])])
        let next = try await infos.next()
        XCTAssertEqual(next?.pending, 2)
        client.close()
    }

    func testOutboxAndAttachFromAPath() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.appendingPathComponent("files").path))
        let space = newSpace()
        let reply = try await client.write(
            space: space, [.create("note", ["body": .text("waiting")])], mutation: MutationCall("note.add", version: 1))
        let pending = try await client.pending()
        XCTAssertEqual(pending.count, 1)
        XCTAssertEqual(pending.first?.changeID, reply.changeID)
        XCTAssertEqual(pending.first?.records.first?.collection, "note")
        XCTAssertEqual(pending.first?.records.first?.ids, reply.created)
        XCTAssertEqual(pending.first?.mutation.name, "note.add")
        let none = try await client.pending(space: newSpace(), limit: 5)
        XCTAssertTrue(none.isEmpty)
        let refused = try await client.couldntSync()
        XCTAssertTrue(refused.isEmpty)
        let held = try await client.quarantined()
        XCTAssertTrue(held.isEmpty)
        let left = try await client.leftSpaces()
        XCTAssertTrue(left.isEmpty, "no handshake yet: nothing dropped")
        try await client.dismissLeftSpaces([space])
        let lost = try await client.lostClaims()
        XCTAssertTrue(lost.isEmpty, "offline: no claim decided")
        try await client.dismissLostClaims([Data(repeating: 1, count: 16)])
        do {
            try await client.dismissLostClaims([Data([1, 2, 3])])
            XCTFail("a change id has 16 bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.dismissLeftSpaces([Data([1, 2, 3])])
            XCTFail("a space id has 16 bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Waking a space is a request to pull it, offline too.
        try await client.wakeSpace(space)
        do {
            try await client.wakeSpace(Data([1, 2, 3]))
            XCTFail("a space id has 16 bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        let file = dir.appendingPathComponent("clip.bin")
        let clip = Data((0..<120_000).map { UInt8($0 % 249) })
        try clip.write(to: file)
        let value = try await client.attach(space: space, path: file.path, mediaType: "video/mp4", name: "clip.bin")
        let back = try await client.fetch(value)
        XCTAssertEqual(back, clip)
        let copy = dir.appendingPathComponent("copy.bin")
        try await client.fetch(value, to: copy.path)
        XCTAssertEqual(try Data(contentsOf: copy), clip)
        do {
            _ = try await client.attach(space: space, path: dir.appendingPathComponent("nope").path, mediaType: "x/y")
            XCTFail("no such file")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        client.close()
    }

    func testPinUnpinAndOffload() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let note = try await client.write(space: space, [.create("note", ["body": .text("keep")])]).created[0]
        try await client.pin(space: space, collection: "note", id: note)
        let pinned = try await client.pinned(space: space)
        XCTAssertEqual(pinned.map(\.collection), ["note"])
        XCTAssertEqual(pinned.map(\.id), [note])
        try await client.unpin(space: space, collection: "note", id: note)
        let none = try await client.pinned(space: space)
        XCTAssertTrue(none.isEmpty)
        // A record this device holds opens without a server; nothing was let go of for its age.
        let opened = try await client.openRecord(space: space, collection: "note", id: note)
        XCTAssertEqual(opened?.id, note)
        let evicted = try await client.evicted(space: space, collection: "note")
        XCTAssertTrue(evicted.isEmpty)
        do {
            _ = try await client.offload(.text("not a file"))
            XCTFail("expected invalid")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        client.close()
    }
}
