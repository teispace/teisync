@testable import Teisync
import XCTest

final class StatusTests: XCTestCase {
    /// The status a removed device's stream turns to (design §8b): the device erased what it held for the account.
    func testARevokedStatusIsKnown() {
        XCTAssertEqual(SyncStatus(rawValue: 5), .revoked)
        XCTAssertEqual(SyncStatus.revoked.rawValue, 5)
    }
}
