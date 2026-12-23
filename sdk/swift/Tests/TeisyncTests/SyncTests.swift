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
