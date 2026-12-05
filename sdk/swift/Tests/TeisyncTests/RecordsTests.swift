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
        let (route, rider) = (newID(), newID())
        let photo = try await client.attach(space: space, Data("tiny".utf8), mode: .inline, mediaType: "image/png")

        let created = try await client.write(space: space, [
            Ride.create(
                title: "Pass", distanceKm: 12.5, laps: 2, done: false, raw: Data([1, 2]), routeId: route,
                rider: rider, photo: photo, tags: ["dawn"], splits: [3.5, 4.25], notes: ["sky": "clear"],
                extra: .int(9), legs: [[1, 2], [3]])
        ])
        let id = created.created[0]
        let ride = try await Ride.get(client, space: space, id: id)
        XCTAssertEqual(ride?.title, "Pass")
        XCTAssertEqual(ride?.distanceKm, 12.5)
        XCTAssertEqual(ride?.laps, 2)
        XCTAssertEqual(ride?.done, false)
        XCTAssertEqual(ride?.raw, Data([1, 2]))
        XCTAssertEqual(ride?.routeId, route)
        XCTAssertEqual(ride?.rider, rider)
        XCTAssertEqual(ride?.tags, ["dawn"])
        XCTAssertEqual(ride?.splits, [3.5, 4.25])
        XCTAssertEqual(ride?.notes, ["sky": "clear"])
        XCTAssertEqual(ride?.extra, .int(9))
        XCTAssertEqual(ride?.legs, [[1, 2], [3]])
        let bytes = try await client.fetch(XCTUnwrap(ride?.photo))
        XCTAssertEqual(bytes, Data("tiny".utf8))

        // Ops shaped by merge kinds.
        try await client.write(space: space, [
            Ride.addLaps(id, 3),
            Ride.addTags(id, "dusk"),
            Ride.putNotes(id, key: "wind", "calm"),
            Ride.setDistanceKm(id, 9),  // max: a smaller value doesn't win
            Ride.resolveTitle(id, "The Pass"),
            Ride.setDone(id, nil),
        ])
        try await client.write(space: space, [Ride.removeTags(id, "dawn"), Ride.delNotes(id, key: "sky")])
        let after = try await Ride.get(client, space: space, id: id)
        XCTAssertEqual(after?.laps, 5)
        XCTAssertEqual(after?.tags, ["dusk"])
        XCTAssertEqual(after?.notes, ["wind": "calm"])
        XCTAssertEqual(after?.distanceKm, 12.5)
        XCTAssertEqual(after?.title, "The Pass")
        XCTAssertNil(after?.done)

        try await client.write(space: space, [Ride.delete(id)])
        let live = try await Ride.list(client, space: space)
        XCTAssertTrue(live.isEmpty)
        let trash = try await Ride.list(client, space: space, trash: true)
        XCTAssertEqual(trash.map(\.id), [id])
        try await client.write(space: space, [Ride.restore(id)])

        // Fields named after keywords.
        let p = try await client.write(space: space, [RiderProfile.create(func: "hi", val: 3)]).created[0]
        let profile = try await RiderProfile.get(client, space: space, id: p)
        XCTAssertEqual(profile?.func, "hi")
        XCTAssertEqual(profile?.val, 3)
    }

    func testAMistypedFieldIsAnInvalidError() {
        var row = Row()
        row.fields["done"] = .text("yes")
        XCTAssertThrowsError(try Ride(row)) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
            XCTAssertEqual((e as? TeisyncError)?.message, "field done: expected bool, found text")
        }
        let empty = try? Ride(Row())
        XCTAssertNotNil(empty)
        XCTAssertNil(empty?.title)
    }
}
