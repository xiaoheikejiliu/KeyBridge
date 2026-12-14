import Foundation
import XCTest
@_spi(Daemon) @testable import KeyBridgeShared

final class PasswordTransportTests: XCTestCase {
    func testDataAndUTF16Consumption() throws {
        var data = Data("测试🌊".utf8)
        let buffer = try data.consumePassword()
        XCTAssertTrue(data.allSatisfy { $0 == 0 })
        try buffer.withConsumedPassword { value in
            XCTAssertEqual(value as String, "测试🌊")
        }
        XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
    }

    func testInvalidDataWipedOnFailure() throws {
        var large = Data(repeating: 1, count: 65_537)
        XCTAssertThrowsError(try large.consumePassword())
        XCTAssertTrue(large.allSatisfy { $0 == 0 })
        for bytes: [UInt8] in [[97, 0], [0xFF]] {
            var data = Data(bytes)
            let buffer = try data.consumePassword()
            XCTAssertThrowsError(try buffer.withConsumedPassword { _ in XCTFail() }) { error in
                XCTAssertEqual(error as? KeyBridgeXPCError, .invalidPassword)
            }
            XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        }
    }
}
