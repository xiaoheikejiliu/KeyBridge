import OpenDirectory
import XCTest
@testable import KeyBridgeShared

func syncBuffer(_ byte: UInt8 = 65) throws -> SecureBuffer {
    var bytes = [UInt8](repeating: byte, count: 12)
    return try SecureBuffer(consuming: &bytes)
}

func wiped(_ buffer: SecureBuffer) -> Bool {
    buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
}

final class PasswordDriftTests: XCTestCase {
    private struct Stub: LocalPasswordVerifier {
        let status: PasswordDrift?
        func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
            guard let status else { throw KeyBridgeXPCError.serviceUnavailable }
            return status
        }
    }

    func testDetectorConsumesOnEveryExit() throws {
        for status: PasswordDrift? in [.inSync, .drifted, .localAccountMissing, .indeterminate, nil] {
            let input = try syncBuffer()
            let detector = PasswordDriftDetector(verifier: Stub(status: status))
            XCTAssertEqual(detector.detect(username: "alice", newPassword: input), status ?? .indeterminate)
            XCTAssertTrue(wiped(input))
        }
    }

    func testOnlyExplicitLocalMismatchMeansDrift() {
        let classify = OpenDirectoryPasswordVerifier.classify
        let invalid = Int(kODErrorCredentialsInvalid.rawValue)
        XCTAssertEqual(classify(true, nil), .inSync)
        XCTAssertEqual(classify(false, nil), .indeterminate)
        XCTAssertEqual(classify(false, CFErrorCreate(nil, kODErrorDomainFramework, invalid, nil)), .drifted)
        XCTAssertEqual(classify(false, CFErrorCreate(nil, kCFErrorDomainPOSIX, invalid, nil)), .indeterminate)
        for code in [kODErrorCredentialsAccountLocked, kODErrorCredentialsServerTimeout, kODErrorCredentialsPasswordExpired] {
            XCTAssertEqual(classify(false, CFErrorCreate(nil, kODErrorDomainFramework, Int(code.rawValue), nil)), .indeterminate)
        }
    }
}
