import Foundation
import Teisync
import XCTest

private let schema = """
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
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
}
