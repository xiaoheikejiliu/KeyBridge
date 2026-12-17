import Foundation
import OpenDirectory
import XCTest
import os
@testable import KeyBridgeShared

final class LocalAccountTests: XCTestCase {
    func testShortNames() throws {
        for name in ["amy", "Alice.X-2_u", "42", String(repeating: "z", count: 64)] {
            try LocalAccountPolicy.validate(username: name)
        }
        for name in ["", "_sys", "-x", "a/b", ".a", "x.", "a..b", "a\nb", "a\0", "a b", "K", "a@domain", String(repeating: "z", count: 65)] {
            XCTAssertThrowsError(try LocalAccountPolicy.validate(username: name))
        }
        for name in ["root", "ROOT", "Guest", "nobody", "daemon", "system"] {
            XCTAssertThrowsError(try LocalAccountPolicy.validate(username: name)) { error in
                XCTAssertEqual(error as? KeyBridgeXPCError, .accountNotAllowed)
            }
        }
    }

    private let localUser = [kODAttributeTypeMetaNodeLocation: ["/Local/Default"],
                             kODAttributeTypeUniqueID: ["501"],
                             kODAttributeTypeUserShell: ["/bin/zsh"],
                             kODAttributeTypeNFSHomeDirectory: ["/Users/amy"],
                             kODAttributeTypeAuthenticationAuthority: [";ShadowHash;HASHLIST:test"]]

    func testRejectsServiceAccountsEvenForRoot() {
        let invalid = [kODAttributeTypeUserShell: ["/usr/bin/false", "/sbin/nologin", "/bin/false", "/usr/sbin/NOLOGIN"],
                       kODAttributeTypeNFSHomeDirectory: ["/var/empty", "/private/var/empty/", "/dev/null", "/var//empty/", "/"]]
        for (key, paths) in invalid {
            for value: [String]? in paths.map({ [$0] }) + [nil, [], [""], ["relative"], ["/x", "/y"]] {
                var attributes = localUser
                attributes[key] = value
                XCTAssertThrowsError(try LocalAccountPolicy.authorize(username: "amy", recordName: "amy",
                    attributes: attributes as NSDictionary, callerUID: 0)) {
                    XCTAssertEqual($0 as? KeyBridgeXPCError, .accountNotAllowed)
                }
            }
        }
    }

    func testOnlyLocalPrimaryNameAndAuthorizedUID() throws {
        var attributes = localUser
        func authorize(_ caller: uid_t, recordName: String = "amy") throws -> uid_t {
            try LocalAccountPolicy.authorize(username: "amy", recordName: recordName,
                                             attributes: attributes as NSDictionary, callerUID: caller)
        }
        XCTAssertEqual(try authorize(501), 501)
        XCTAssertEqual(try authorize(0), 501)
        XCTAssertThrowsError(try authorize(502)) { XCTAssertEqual($0 as? KeyBridgeXPCError, .permissionDenied) }
        XCTAssertThrowsError(try authorize(0, recordName: "alias"))
        for ids in [["0"], ["500"], ["-2"], ["4294967295"], ["501", "502"], [], ["+501"]] {
            attributes[kODAttributeTypeUniqueID] = ids
            XCTAssertThrowsError(try authorize(0))
        }
        attributes[kODAttributeTypeUniqueID] = ["502"]
        XCTAssertEqual(try authorize(502), 502)
        attributes[kODAttributeTypeOriginalNodeName] = ["/Active Directory"]
        XCTAssertThrowsError(try authorize(0))
        attributes[kODAttributeTypeOriginalNodeName] = nil
        attributes[kODAttributeTypeMetaNodeLocation] = ["/Search"]
        XCTAssertThrowsError(try authorize(0))
        attributes[kODAttributeTypeMetaNodeLocation] = ["/Local/Default"]
        attributes[kODAttributeTypeAuthenticationAuthority]?.append(";LocalCachedUser;test")
        XCTAssertThrowsError(try authorize(0))
        attributes[kODAttributeTypeAuthenticationAuthority] = nil
        XCTAssertThrowsError(try authorize(0))
    }

    /// OpenDirectory 不向非 root 返回 AuthenticationAuthority，登录窗口的只读漂移验证跑在 _securityagent（UID 92）。
    /// 只有声明「对调用者不可见」且确实缺失时才跳过该项；看得到就完整校验，其余条件一律不放宽。
    func testReadOnlyVerifyToleratesAuthorityHiddenFromNonRoot() throws {
        var attributes = localUser
        attributes[kODAttributeTypeAuthenticationAuthority] = nil
        func readOnly() throws -> uid_t {
            try LocalAccountPolicy.authorize(username: "amy", recordName: "amy", attributes: attributes as NSDictionary,
                                             callerUID: 0, authorityHiddenFromCaller: true)
        }
        XCTAssertEqual(try readOnly(), 501)
        XCTAssertThrowsError(try LocalAccountPolicy.authorize(username: "amy", recordName: "amy",
                                                              attributes: attributes as NSDictionary, callerUID: 0))
        attributes[kODAttributeTypeAuthenticationAuthority] = [";ShadowHash;HASHLIST:test", ";LocalCachedUser;test"]
        XCTAssertThrowsError(try readOnly())
        attributes[kODAttributeTypeAuthenticationAuthority] = [";Kerberosv5;;amy@LKDC;"]
        XCTAssertThrowsError(try readOnly())
        attributes[kODAttributeTypeAuthenticationAuthority] = nil
        attributes[kODAttributeTypeOriginalNodeName] = ["/Active Directory"]
        XCTAssertThrowsError(try readOnly())
        attributes[kODAttributeTypeOriginalNodeName] = nil
        attributes[kODAttributeTypeUniqueID] = ["500"]
        XCTAssertThrowsError(try readOnly())
    }

    func testRateLimitedCallerNeverReachesDirectory() throws {
        let lookups = OSAllocatedUnfairLock(initialState: 0)
        let service = OpenDirectoryLocalAccountService(limiter: FailureLimiter(limit: 1)) { _, _ in
            lookups.withLock { $0 += 1 }
            throw KeyBridgeXPCError.accountNotAllowed
        }
        var a: [UInt8] = [1], b: [UInt8] = [2]
        let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
        defer { old.wipe(); new.wipe() }
        for (uid, expected) in [(501, KeyBridgeXPCError.accountNotAllowed), (501, .rateLimited), (502, .accountNotAllowed)] {
            XCTAssertThrowsError(try service.changePassword(username: "amy", callerUID: uid_t(uid),
                                                             oldPassword: old, newPassword: new)) {
                XCTAssertEqual($0 as? KeyBridgeXPCError, expected)
            }
        }
        XCTAssertEqual(lookups.withLock { $0 }, 2)
    }

    func testBoundedTableRetainsActiveAndReclaimsExpiredUsers() throws {
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let limiter = FailureLimiter(limit: 1, window: .seconds(10), capacity: 2, now: { clock.withLock { $0 } })
        XCTAssertThrowsError(try limiter.attempt(uid: 501) { throw KeyBridgeXPCError.passwordChangeFailed })
        try limiter.attempt(uid: 502) {
            XCTAssertThrowsError(try limiter.attempt(uid: 503) { XCTFail() }) {
                XCTAssertEqual($0 as? KeyBridgeXPCError, .rateLimited)
            }
            XCTAssertThrowsError(try limiter.attempt(uid: 501) { XCTFail() })
            clock.withLock { $0 += .seconds(10) }
            try limiter.attempt(uid: 503) {} // 回收过期的 501，不能驱逐在途的 502
            XCTAssertThrowsError(try limiter.attempt(uid: 502) { XCTFail() })
        }
        try limiter.attempt(uid: 504) { try limiter.attempt(uid: 505) {} }
    }

    func testSlidingFailureWindowAndConcurrentAdmission() throws {
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let limiter = FailureLimiter(limit: 2, window: .seconds(10), now: { clock.withLock { $0 } })
        func fail() {
            XCTAssertThrowsError(try limiter.attempt(uid: 501) { throw KeyBridgeXPCError.passwordChangeFailed }) {
                XCTAssertEqual($0 as? KeyBridgeXPCError, .passwordChangeFailed)
            }
        }
        func expectBlocked() {
            XCTAssertThrowsError(try limiter.attempt(uid: 501) { XCTFail() }) {
                XCTAssertEqual($0 as? KeyBridgeXPCError, .rateLimited)
            }
        }
        fail()
        try limiter.attempt(uid: 501) { expectBlocked() }
        clock.withLock { $0 += .seconds(3) }
        fail()
        expectBlocked()
        try limiter.attempt(uid: 502) {}
        clock.withLock { $0 += .seconds(7) }
        fail() // 仅最早一项过期
        expectBlocked()
        clock.withLock { $0 += .seconds(10) }
        try limiter.attempt(uid: 501) {}
    }
}
