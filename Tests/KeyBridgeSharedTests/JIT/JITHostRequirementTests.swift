import Foundation
import Security
import XCTest
@testable import KeyBridgeShared

/// 实验室实测（macOS 27，Apple 芯片）：特权机制由 authorizationhost 的 XPC 子进程
/// authorizationhosthelper.<arch> 加载，插件里 SecCodeCopySelf 拿到的是 helper 而非 authorizationhost，
/// 只认 authorizationhost 会让 JIT 建号令牌永远申请失败。直接用本机真实系统程序校验宿主要求。
final class JITHostRequirementTests: XCTestCase {
    private let machServices = "/System/Library/Frameworks/Security.framework/Versions/A/MachServices"

    private func satisfies(_ path: String) throws -> Bool {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
              let code else { throw XCTSkip("本机没有 \(path)") }
        var requirement: SecRequirement?
        XCTAssertEqual(SecRequirementCreateWithString(JITWriteAuthorization.authPluginHostRequirement as CFString,
                                                      [], &requirement), errSecSuccess)
        let checked = try XCTUnwrap(requirement)
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), checked) == errSecSuccess
    }

    func testPrivilegedPluginHostsSatisfyRequirement() throws {
        let host = machServices + "/authorizationhost.bundle"
        XCTAssertTrue(try satisfies(host))
        XCTAssertTrue(try satisfies(host + "/Contents/XPCServices/authorizationhosthelper.arm64.xpc"))
        XCTAssertTrue(try satisfies(host + "/Contents/XPCServices/authorizationhosthelper.x86_64.xpc"))
    }

    func testNonPrivilegedHostsAndOtherAppleCodeAreRejected() throws {
        XCTAssertFalse(try satisfies(machServices + "/SecurityAgent.bundle"))
        XCTAssertFalse(try satisfies(machServices + "/SecurityAgent.bundle/Contents/XPCServices/SecurityAgentHelper-arm64.xpc"))
        XCTAssertFalse(try satisfies("/usr/bin/true"))
    }
}
