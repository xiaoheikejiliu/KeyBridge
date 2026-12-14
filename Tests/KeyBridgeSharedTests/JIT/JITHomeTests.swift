import Darwin
import XCTest
@testable import KeyBridgeShared

final class JITHomeTests: XCTestCase {
    func testCleanupRejectsReplacedPathOrDescriptorEvenWithSameOwner() throws {
        var original = stat()
        original.st_dev = 3
        original.st_ino = 42
        original.st_uid = 501
        original.st_mode = S_IFDIR | 0o700
        let pin = JITDirectoryID(original)
        try pin.validate(descriptor: original, path: original)
        var moved = original, replaced = original, link = original
        moved.st_dev += 1
        replaced.st_ino += 1
        link.st_mode = S_IFLNK | 0o700
        for invalid in [moved, replaced, link] {
            XCTAssertThrowsError(try pin.validate(descriptor: original, path: invalid))
            XCTAssertThrowsError(try pin.validate(descriptor: invalid, path: original))
            XCTAssertThrowsError(try pin.validate(descriptor: invalid, path: invalid))
        }
    }
}
