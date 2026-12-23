import Foundation
@testable import Teisync
import XCTest

final class ErrorTests: XCTestCase {
    /// A client.v1 `Error` the engine sends for a rate-limited request carries the server's wait.
    func testAnErrorCarriesTheServersWait() {
        // code = QUOTA (6), message = "slow", retry_after_ms = 1500 (varint 0xdc 0x0b).
        let encoded = Data([0x08, 0x06, 0x12, 0x04] + Array("slow".utf8) + [0x18, 0xDC, 0x0B])
        let e = TeisyncError(encoded: encoded)
        XCTAssertEqual(e.code, .quota)
        XCTAssertEqual(e.message, "slow")
        XCTAssertEqual(e.retryAfterMs, 1500)
    }

    func testAnErrorWithoutAWaitHasZero() {
        let e = TeisyncError(encoded: Data([0x08, 0x01]))
        XCTAssertEqual(e.code, .retry)
        XCTAssertEqual(e.retryAfterMs, 0)
        XCTAssertEqual(TeisyncError(.invalid, "bad").retryAfterMs, 0)
    }
}
