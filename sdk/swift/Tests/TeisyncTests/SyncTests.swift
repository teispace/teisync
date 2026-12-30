import CryptoKit
import Foundation
import Teisync
import XCTest

/// The schema the test server runs with (`scripts/with-test-server.sh` passes the same file).
private let syncSchema = try! String(
    contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("sync.toml"),
    encoding: .utf8)

/// Two devices of one account syncing through a real `teisync-server`: a record, a series and its delete.
///
/// Runs when `TEISYNC_TEST_SERVER` (host:port), `TEISYNC_TEST_TENANT`, `TEISYNC_TEST_ISSUER` and
/// `TEISYNC_TEST_SECRET` (the tenant's `hs256_dev_secret`) are set, as `scripts/with-test-server.sh` sets them;
/// skipped otherwise.
final class SyncTests: XCTestCase {
    private struct Server {
        let addr: String
        let tenant: UUID
        let issuer: String
        let secret: String
    }

    private func server() throws -> Server {
        let env = ProcessInfo.processInfo.environment
        guard let addr = env["TEISYNC_TEST_SERVER"], let tenant = env["TEISYNC_TEST_TENANT"].flatMap(UUID.init),
            let issuer = env["TEISYNC_TEST_ISSUER"], let secret = env["TEISYNC_TEST_SECRET"]
        else { throw XCTSkip("no test server (run scripts/with-test-server.sh)") }
        return Server(addr: addr, tenant: tenant, issuer: issuer, secret: secret)
    }

    func testRecordsAndASeriesSyncBetweenTwoDevices() async throws {
        let s = try server()
        let subject = "swift-\(UUID().uuidString.lowercased())"
        let token = hs256(["iss": s.issuer, "sub": subject, "aud": "teisync"], secret: s.secret)
        let open = {
            try TeisyncClient(
                schema: syncSchema, token: token, serverURL: "ws://\(s.addr)/v1/sync", apiURL: "http://\(s.addr)")
        }
        let (phone, watch) = (try open(), try open())
        defer {
            phone.close()
            watch.close()
        }
        XCTAssertNotEqual(phone.deviceID, watch.deviceID)
        let tenant = withUnsafeBytes(of: s.tenant.uuid) { Data($0) }
        let account = try await phone.accountID(tenant: tenant, issuer: s.issuer, subject: subject)
        let space = try await phone.personalSpace(tenant: tenant, account: account)

        // Written before either device connects.
        let ride = try await phone.write(space: space, [.create("ride", ["name": .text("Hills")])]).created[0]
        var points: [Int64] = []
        for t in Int64(0)..<200 {
            let lat: Int64 = 277_000_000 + t * 95
            points += [t * 1000, lat]
        }
        let chunk = try await phone.appendSeries(space: space, collection: "track", parent: ride, columns: 2, values: points)
        XCTAssertEqual(chunk, 1)
        try await phone.start()
        try await watch.start()

        try await eventually("the ride reaches the other device") {
            try await watch.get(space: space, collection: "ride", id: ride)?.fields["name"]?.textValue == "Hills"
        }
        try await eventually("the track reaches the other device") {
            let read = try await watch.readSeries(space: space, collection: "track", parent: ride)
            return read.parts.flatMap(\.points.values) == points
        }
        // Who wrote it (design §14.1, G1): the account, on the device that wrote it and, once the server has named
        // the device, on the other.
        let mine = try await phone.get(space: space, collection: "ride", id: ride)
        XCTAssertEqual(mine?.createdBy, account)
        XCTAssertEqual(mine?.updatedBy, account)
        try await eventually("the other device names the ride's author") {
            try await watch.get(space: space, collection: "ride", id: ride)?.createdBy == account
        }
        let range = try await watch.readSeries(space: space, collection: "track", parent: ride, from: 10_000, to: 12_000)
        XCTAssertEqual(range.parts.flatMap(\.points.values), [10_000, 277_000_950, 11_000, 277_001_045])

        // The other device writes back, and deletes the series.
        try await watch.write(space: space, [.set("ride", id: ride, "name", .text("Hills at dawn"))])
        try await watch.deleteSeries(space: space, collection: "track", parent: ride)
        try await eventually("the edit and the delete reach the first device") {
            let name = try await phone.get(space: space, collection: "ride", id: ride)?.fields["name"]?.textValue
            let track = try await phone.readSeries(space: space, collection: "track", parent: ride)
            return name == "Hills at dawn" && track.parts.isEmpty
        }
        try await phone.stop()
        try await watch.stop()
    }

    /// Files handed to a `URLSession` (design §9, "Handed to the OS"): the engine plans, the session moves the bytes,
    /// each finished task is reported, and the engine commits the upload and checks the download. An ephemeral
    /// session stands in for the background one, which only an app on a device can run (relaunches included).
    func testFilesGoThroughAURLSession() async throws {
        let s = try server()
        let subject = "swift-\(UUID().uuidString.lowercased())"
        let token = hs256(["iss": s.issuer, "sub": subject, "aud": "teisync"], secret: s.secret)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let open = { (name: String) in
            try TeisyncClient(
                schema: syncSchema, token: token, serverURL: "ws://\(s.addr)/v1/sync", apiURL: "http://\(s.addr)",
                files: FilesConfig(directory: dir.appendingPathComponent(name).path))
        }
        let (phone, tablet) = (try open("phone"), try open("tablet"))
        defer {
            phone.close()
            tablet.close()
        }
        let tenant = withUnsafeBytes(of: s.tenant.uuid) { Data($0) }
        let account = try await phone.accountID(tenant: tenant, issuer: s.issuer, subject: subject)
        let space = try await phone.personalSpace(tenant: tenant, account: account)
        // The server makes the personal space on the first sync. The phone's own worker sees no network, so every
        // byte goes through the session (which ignores those conditions).
        try await phone.setTransferConditions(online: false, metered: false, lowPower: false)
        try await phone.start()
        try await tablet.start()
        let ride = try await phone.write(space: space, [.create("ride", ["name": .text("Coast")])]).created[0]
        try await eventually("the space exists on the server") {
            try await tablet.get(space: space, collection: "ride", id: ride) != nil
        }

        let reports = Reports()
        let phoneTransfers = BackgroundTransfers(
            client: phone, configuration: .ephemeral, onReport: { _, r in reports.add(r.state) })
        defer { phoneTransfers.invalidate() }
        // Two whole 4 MiB chunks and a short one, and the manifest.
        let photo = Data((0..<9_000_000).map { UInt8(truncatingIfNeeded: ($0 &* 2_654_435_761) >> 7) })
        let value = try await phone.attach(space: space, photo, mediaType: "image/jpeg", name: "ride.jpg")
        let started = try await phoneTransfers.handOffUploads()
        let state = try await phone.uploadState(value)
        XCTAssertEqual(started, 4, "\(String(describing: state))")
        try await eventually("the session uploads the photo and the engine commits it") {
            try await phone.uploadState(value)?.phase == .done
        }
        // The engine commits before `reportTransfer` returns, so `onReport` hears of it a moment after the phase shows.
        try await eventually("every report comes") { reports.states.count == 4 }
        XCTAssertEqual(reports.states.filter { $0 == .done }.count, 1)
        XCTAssertEqual(reports.states.filter { $0 == .pending }.count, 3)
        let again = try await phoneTransfers.handOffUploads()
        XCTAssertEqual(again, 0, "nothing left to hand off")

        // Another device downloads it through its own session; it lands at the path once checked.
        let tabletTransfers = BackgroundTransfers(client: tablet, configuration: .ephemeral)
        defer { tabletTransfers.invalidate() }
        let dest = dir.appendingPathComponent("ride.jpg").path
        let here = try await tabletTransfers.download(value, to: dest)
        XCTAssertFalse(here)
        try await eventually("the session downloads the photo") {
            FileManager.default.contents(atPath: dest) == photo
        }
    }

    /// Polls `check` every 100 ms for up to 30 s.
    private func eventually(_ what: String, _ check: () async throws -> Bool) async throws {
        for _ in 0..<300 {
            if try await check() { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTFail("timed out: \(what)")
    }
}

/// A sign-in token signed with HS256 (the server's development secrets), valid for an hour.
private func hs256(_ claims: [String: String], secret: String) -> String {
    let now = Int(Date().timeIntervalSince1970)
    var body: [String: Any] = claims
    body["iat"] = now
    body["exp"] = now + 3600
    func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    let header = b64url(try! JSONSerialization.data(withJSONObject: ["alg": "HS256", "typ": "JWT"]))
    let payload = b64url(try! JSONSerialization.data(withJSONObject: body))
    let input = "\(header).\(payload)"
    let mac = HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: SymmetricKey(data: Data(secret.utf8)))
    return "\(input).\(b64url(Data(mac)))"
}

/// The states `BackgroundTransfers` reported, from any thread.
private final class Reports: @unchecked Sendable {
    private let lock = NSLock()
    private var all: [TransferState] = []

    func add(_ s: TransferState) {
        lock.lock(); defer { lock.unlock() }
        all.append(s)
    }

    var states: [TransferState] {
        lock.lock(); defer { lock.unlock() }
        return all
    }
}
