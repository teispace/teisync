import Foundation
import Teisync
import XCTest

/// The schema Records.swift was generated from (teisync-codegen's test schema).
private let recordsSchema = try! String(
    contentsOf: URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().appendingPathComponent("../../../../crates/codegen/tests/records.toml"),
    encoding: .utf8)

private func newID() -> Data { withUnsafeBytes(of: UUID().uuid) { Data($0) } }

final class RecordsTests: XCTestCase {
    func testTypedRecordsRoundTrip() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let client = try TeisyncClient(
            schema: recordsSchema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.path))
        defer { client.close() }
        let space = newID()
        let (project, owner) = (newID(), newID())
        let photo = try await client.attach(space: space, Data("tiny".utf8), mode: .inline, mediaType: "image/png")

        let created = try await client.write(space: space, [
            Todo.create(
                title: "Plan", estimateHours: 12.5, votes: 2, done: false, raw: Data([1, 2]), projectId: project,
                owner: owner, photo: photo, tags: ["dawn"], durations: [3.5, 4.25], notes: ["sky": "clear"],
                extra: .int(9), grid: [[1, 2], [3]])
        ])
        let id = created.created[0]
        let todo = try await Todo.get(client, space: space, id: id)
        XCTAssertEqual(todo?.title, "Plan")
        XCTAssertEqual(todo?.estimateHours, 12.5)
        XCTAssertEqual(todo?.votes, 2)
        XCTAssertEqual(todo?.done, false)
        XCTAssertEqual(todo?.raw, Data([1, 2]))
        XCTAssertEqual(todo?.projectId, project)
        XCTAssertEqual(todo?.owner, owner)
        XCTAssertEqual(todo?.tags, ["dawn"])
        XCTAssertEqual(todo?.durations, [3.5, 4.25])
        XCTAssertEqual(todo?.notes, ["sky": "clear"])
        XCTAssertEqual(todo?.extra, .int(9))
        XCTAssertEqual(todo?.grid, [[1, 2], [3]])
        let bytes = try await client.fetch(XCTUnwrap(todo?.photo))
        XCTAssertEqual(bytes, Data("tiny".utf8))

        // Ops shaped by merge kinds.
        try await client.write(space: space, [
            Todo.addVotes(id, 3),
            Todo.addTags(id, "dusk"),
            Todo.putNotes(id, key: "wind", "calm"),
            Todo.setEstimateHours(id, 9),  // max: a smaller value doesn't win
            Todo.resolveTitle(id, "The plan"),
            Todo.setDone(id, nil),
        ])
        try await client.write(space: space, [Todo.removeTags(id, "dawn"), Todo.delNotes(id, key: "sky")])
        let after = try await Todo.get(client, space: space, id: id)
        XCTAssertEqual(after?.votes, 5)
        XCTAssertEqual(after?.tags, ["dusk"])
        XCTAssertEqual(after?.notes, ["wind": "calm"])
        XCTAssertEqual(after?.estimateHours, 12.5)
        XCTAssertEqual(after?.title, "The plan")
        XCTAssertNil(after?.done)

        // A resettable max: a reset beats the larger value before it.
        try await client.write(space: space, [Todo.setBestStreak(id, 9)])
        try await client.write(space: space, [Todo.resetBestStreak(id, 1), Todo.setBestStreak(id, 0)])
        let reset = try await Todo.get(client, space: space, id: id)
        XCTAssertEqual(reset?.bestStreak, 1)

        // A map<counter> and a map<set>: each key is a counter or a set.
        try await client.write(space: space, [
            Todo.addTallies(id, key: "yes", 2), Todo.addTallies(id, key: "yes", 1), Todo.addReactions(id, key: "up", id),
        ])
        let keyed = try await Todo.get(client, space: space, id: id)
        XCTAssertEqual(keyed?.tallies, ["yes": 3])
        XCTAssertEqual(keyed?.reactions, ["up": [id]])
        try await client.write(space: space, [Todo.removeReactions(id, key: "up", id)])
        let unreacted = try await Todo.get(client, space: space, id: id)
        XCTAssertTrue(unreacted?.reactions?.isEmpty ?? true)

        try await client.write(space: space, [Todo.delete(id)])
        let live = try await Todo.list(client, space: space)
        XCTAssertTrue(live.isEmpty)
        let trash = try await Todo.list(client, space: space, trash: true)
        XCTAssertEqual(trash.map(\.id), [id])
        try await client.write(space: space, [Todo.restore(id)])

        // Live and typed: the list now, then again after a write changes it.
        var lists = Todo.observeList(client, space: space).makeAsyncIterator()
        let restored = try await lists.next()
        XCTAssertEqual(restored?.map(\.id), [id])
        var one = Todo.observe(client, space: space, id: id).makeAsyncIterator()
        let first = try await one.next()
        XCTAssertEqual(first??.id, id)
        try await client.write(space: space, [Todo.delete(id)])
        let emptied = try await lists.next()
        XCTAssertEqual(emptied?.isEmpty, true)
        let deleted = try await one.next()
        XCTAssertEqual(deleted??.deleted, true)
        try await client.write(space: space, [Todo.restore(id)])

        // A renamed field's old name (an alias): a deprecated property and ops that write the new name.
        try await client.write(space: space, [Todo.setEstimate(id, 20)])
        let renamed = try await Todo.get(client, space: space, id: id)
        XCTAssertEqual(renamed?.estimateHours, 20)
        XCTAssertEqual(renamed?.estimate, renamed?.estimateHours)

        // Fields named after keywords.
        let p = try await client.write(space: space, [UserProfile.create(func: "hi", val: 3)]).created[0]
        let profile = try await UserProfile.get(client, space: space, id: p)
        XCTAssertEqual(profile?.func, "hi")
        XCTAssertEqual(profile?.default, "hi")
        XCTAssertEqual(profile?.val, 3)
    }

    func testAMistypedFieldIsAnInvalidError() {
        var row = Row()
        row.fields["done"] = .text("yes")
        XCTAssertThrowsError(try Todo(row)) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
            XCTAssertEqual((e as? TeisyncError)?.message, "field done: expected bool, found text")
        }
        let empty = try? Todo(Row())
        XCTAssertNotNil(empty)
        XCTAssertNil(empty?.title)
    }
}
