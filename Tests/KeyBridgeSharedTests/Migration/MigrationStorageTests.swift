import Darwin
import XCTest
@testable import KeyBridgeShared

final class MigrationStorageTests: XCTestCase {
    func testRejectsUntrustedOrUnwritableAncestorsAndPrivatePaths() throws {
        for restricted in [true, false] {
            func check(_ bits: mode_t, aclAbsent: Bool = true) throws {
                try SecureDirectory.validateMode(S_IFDIR | bits, directory: true, privateMode: restricted, aclAbsent: aclAbsent)
            }
            try check(0o700)
            XCTAssertThrowsError(try check(0o700, aclAbsent: false))
            XCTAssertThrowsError(try check(0o555))
            XCTAssertThrowsError(try check(0o600))
            XCTAssertThrowsError(try check(0o775))
            XCTAssertThrowsError(try check(0o707))
            if restricted { XCTAssertThrowsError(try check(0o755)) }
            else { try check(0o755) }
        }
    }

    func testPreRenameErrorsDiscardOnlyTheStagedCopy() throws {
        let stages = ["validate", "write", "synchronize", "close", "reauthorize", "rename"]
        for failed in stages {
            var discarded = 0
            var visited = [String]()
            XCTAssertThrowsError(try SecureDirectory.publishTemporary({
                for stage in stages {
                    visited.append(stage)
                    if stage == failed { throw MigrationFailure.storage }
                }
            }, discard: { discarded += 1 }))
            XCTAssertEqual(discarded, 1)
            XCTAssertEqual(visited.last, failed)
        }
        try SecureDirectory.publishTemporary({}, discard: { XCTFail("published file must not be removed") })
    }
}
