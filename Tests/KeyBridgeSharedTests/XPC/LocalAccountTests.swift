import Foundation
import OpenDirectory
import XCTest
import os
import KeyBridgeShared

// 相对符号链接让 SwiftPM 测试编译 Daemon 的真实策略代码（不含 main.swift）。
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

    func testOnlyLocalPrimaryNameAndAuthorizedUID() throws {
        var attributes = [kODAttributeTypeMetaNodeLocation: ["/Local/Default"],
                          kODAttributeTypeUniqueID: ["501"],
                          kODAttributeTypeAuthenticationAuthority: [";ShadowHash;HASHLIST:test"]]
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
