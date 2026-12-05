import Foundation
import Teisync
import XCTest

private let schema = """
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" }, \
  tags = { tag = 3, type = "set<text>" }, meta = { tag = 4, type = "map<text>" }, photo = { tag = 5, type = "blob" } }
[collections.prefs]
id = 2
kind = "kv"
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
                .setAdd("note", id: id, "tags", .text("ride")),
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
        XCTAssertEqual(row?.fields["tags"]?.listValue.items.map(\.textValue), ["ride"])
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
        client.close()
    }

    func testWindowsAreKeptOnTheDevice() async throws {
        let client = try TeisyncClient(schema: schema)
        let id = try await client.subscribe(stream: "comments", params: ["ride": .text("r1")])
        let again = try await client.subscribe(stream: "comments", params: ["ride": .text("r1")])
        XCTAssertEqual(id, again)
        let window = try await client.window(id)
        XCTAssertEqual(window?.stream, "comments")
        XCTAssertEqual(window?.listVersion, 0)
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
        let value = try await client.attach(space: space, photo, mediaType: "image/jpeg", name: "ride.jpg")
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

    func testAccountsAndDerivedIDs() async throws {
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 7, count: 32))
        let card = try await client.accountCard()
        XCTAssertEqual(card.identity.count, 32)
        XCTAssertFalse(card.card.isEmpty)
        let space = newSpace()
        let hasKey = try await client.hasKey(space: space)
        XCTAssertFalse(hasKey)
        let members = try await client.members(space: space)
        XCTAssertTrue(members.isEmpty)
        do {
            try await client.addMember(space: space, card: card.card, role: .writer)
            XCTFail("private spaces need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        let tenant = newSpace()
        let account = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "rider-1")
        let same = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "rider-1")
        XCTAssertEqual(account.count, 16)
        XCTAssertEqual(account, same)
        let personal = try await client.personalSpace(tenant: tenant, account: account)
        XCTAssertEqual(personal.count, 16)
        XCTAssertNotEqual(personal, account)
        let settings = try await client.recordID(space: space, collection: "note", key: Data("settings".utf8))
        XCTAssertEqual(settings.count, 16)
        client.close()
    }
}
