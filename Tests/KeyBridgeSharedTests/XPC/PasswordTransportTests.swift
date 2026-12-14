import Foundation
import XCTest
@testable import KeyBridgeShared

final class PasswordTransportTests: XCTestCase {
    func testOriginalSendStorageErasedEvenWithRetainedWireViewAndThrowingSend() throws {
        for size in [1, 8, 14, 128] { try checkSendStorage(size: size) }
    }

    private func checkSendStorage(size: Int) throws {
        var bytes = [UInt8](repeating: 42, count: size)
        let source = try SecureBuffer(consuming: &bytes)
        let transport = PasswordTransport(consuming: source)
        XCTAssertTrue(source.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        var retained: Data?
        try transport.withBytes { original in
            XCTAssertTrue(original.allSatisfy { $0 == 42 })
            XCTAssertThrowsError(try transport.withWireData { view in
                XCTAssertTrue(view.withUnsafeBytes { $0.baseAddress == original.baseAddress })
                retained = view
                throw KeyBridgeXPCError.disconnected
            })
            XCTAssertTrue(original.allSatisfy { $0 == 0 })
        }
        XCTAssertEqual(retained, Data(repeating: 0, count: size))
    }

    func testOriginalReceiveStorageErasedForShortAndLongData() throws {
        for size in [1, 8, 128] {
            let wire = Data(repeating: 42, count: size)
            let transport = try PasswordTransport(receiving: wire)
            try transport.withBytes { original in
                XCTAssertTrue(original.allSatisfy { $0 == 42 })
                let buffer = try transport.consumeBuffer()
                defer { buffer.wipe() }
                XCTAssertTrue(original.allSatisfy { $0 == 0 })
                XCTAssertTrue(buffer.withUnsafeBytes { $0.elementsEqual(wire) })
            }
            XCTAssertTrue(wire.allSatisfy { $0 == 42 }) // 未写入只读的 XPC 输入
        }
    }

    func testUTF16ConsumptionAndInvalidData() throws {
        let buffer = try PasswordTransport(receiving: Data("测试🌊".utf8)).consumeBuffer()
        try buffer.withConsumedPassword { value in XCTAssertEqual(value as String, "测试🌊") }
        XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        for data in [Data(), Data(repeating: 1, count: 65_537)] {
            XCTAssertThrowsError(try PasswordTransport(receiving: data))
        }
        for bytes: [UInt8] in [[97, 0], [0xFF]] {
            let invalid = try PasswordTransport(receiving: Data(bytes)).consumeBuffer()
            XCTAssertThrowsError(try invalid.withConsumedPassword { _ in XCTFail() }) { error in
                XCTAssertEqual(error as? KeyBridgeXPCError, .invalidPassword)
            }
            XCTAssertTrue(invalid.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        }
    }
}
