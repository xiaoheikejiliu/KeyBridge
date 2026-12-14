import XCTest
@testable import KeyBridgeShared

final class KeychainArchiveTests: XCTestCase {
    private let login = "login.keychain-db"

    func testArchiveMustExistBeforeCreate() {
        XCTAssertThrowsError(try LoginKeychainAdapter.archive(path: login, moveExclusive: { _, _ in false }) {
            XCTFail("归档失败时不得重建")
            return true
        }) { XCTAssertEqual($0 as? KeychainSyncError, .archiveFailed) }
    }

    func testRestoreNeverOverwritesPartiallyCreatedFile() {
        for partial in [false, true] {
            var files = [login: 1]
            var backup = ""
            XCTAssertThrowsError(try LoginKeychainAdapter.archive(path: login, moveExclusive: { from, to in
                guard files[to] == nil, let original = files.removeValue(forKey: from) else { return false }
                files[to] = original
                return true
            }) {
                XCTAssertNil(files[self.login])
                backup = files.keys.first ?? ""
                XCTAssertTrue(backup.hasPrefix(self.login + ".archived-"))
                if partial { files[self.login] = 2 }
                return false
            }) {
                XCTAssertEqual($0 as? KeychainSyncError, partial ? .rebuildFailedArchiveRetained : .rebuildFailedOriginalRestored)
            }
            XCTAssertEqual(files, partial ? [backup: 1, login: 2] : [login: 1])
        }
    }
}
