import XCTest
@testable import KeyBridgeShared

final class SecureBufferTests: XCTestCase {
    func testOwnStorageAndInputAreOverwritten() throws {
        var input: [UInt8] = [65, 66, 67]
        let buffer = try SecureBuffer(consuming: &input)
        XCTAssertEqual(input, [0, 0, 0])
        buffer.withUnsafeBytes { XCTAssertEqual(Array($0), [65, 66, 67]) }
        buffer.wipe()
        buffer.wipe()
        buffer.withUnsafeBytes { XCTAssertEqual(Array($0), [0, 0, 0]) }
    }

    func testDescriptionAndMirrorAreRedacted() throws {
        var input: [UInt8] = [65, 66, 67]
        let buffer = try SecureBuffer(consuming: &input)
        XCTAssertEqual(String(describing: buffer), "<SecureBuffer: 已隐藏>")
        XCTAssertEqual(String(reflecting: buffer), buffer.description)
        XCTAssertTrue(Mirror(reflecting: buffer).children.isEmpty)
    }

    func testRejectedInputIsAlsoCleared() {
        var input = [UInt8](repeating: 7, count: 65_537)
        XCTAssertThrowsError(try SecureBuffer(consuming: &input))
        XCTAssertTrue(input.allSatisfy { $0 == 0 })
    }
}
