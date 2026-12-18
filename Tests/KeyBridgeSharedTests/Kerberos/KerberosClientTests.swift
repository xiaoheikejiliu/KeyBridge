import Foundation
import os
import XCTest
@testable import KeyBridgeShared

private final class FakeGSS: GSSOperating {
    let lifetime = OSAllocatedUnfairLock<UInt32?>(initialState: nil)
    let renewals = OSAllocatedUnfairLock(initialState: 0)
    let fieldLengths = OSAllocatedUnfairLock(initialState: [Int]())
    func acquire(_ principal: String, password: GSSPassword, beforeSubmit: () throws -> Void) throws {
        try beforeSubmit()
        XCTAssertEqual(principal, "staff@EXAMPLE.TEST")
        let length = try password.withString { secret in
            let length = CFStringGetLength(secret)
            if length == 3 {
                XCTAssertEqual((0..<length).map { CFStringGetCharacterAtIndex(secret, $0) }, [0xd83d, 0xdd11, 0x4e2d])
            }
            return length
        }
        fieldLengths.withLock { $0.append(length) }
    }
    func change(_ principal: String, old: GSSPassword, new: GSSPassword, beforeSubmit: () throws -> Void) throws {
        try acquire(principal, password: old, beforeSubmit: beforeSubmit)
        try acquire(principal, password: new, beforeSubmit: beforeSubmit)
    }
    func remainingLifetime(_ principal: String) throws -> UInt32? { lifetime.withLock { $0 } }
    func renew(_ principal: String, beforeSubmit: () throws -> Void) throws {
        try beforeSubmit()
        renewals.withLock { $0 += 1 }
    }
}

private struct FixedClock: RenewalClock {
    let time = Date(timeIntervalSince1970: 1_000_000)
    func now() -> Date { time }
    func sleep(for delay: Duration) async throws { throw CancellationError() }
}

final class KerberosClientTests: XCTestCase {
    private let principal = "staff@EXAMPLE.TEST"
    private func client(_ fake: FakeGSS) throws -> GSSKerberosClient {
        try GSSKerberosClient(principal: principal, config: KeyBridgeConfig.parse(["adDomain": "example.test"]).config,
                              backend: fake, lane: GSSCallLane(), clock: FixedClock())
    }
    private func makeBuffer(_ input: [UInt8]) throws -> SecureBuffer {
        try input.withUnsafeBytes(SecureBuffer.init(copying:))
    }
    private func assertWiped(_ b: SecureBuffer, line: UInt = #line) {
        b.withUnsafeBytes { XCTAssertTrue($0.allSatisfy { $0 == 0 }, line: line) }
    }

    func testAcquireAndChangeConsumeBuffersAndPreserveUnicode() async throws {
        let fake = FakeGSS(), api = try client(fake)
        // 合成的 UTF-8 标量，含一个代理对与一个中日韩字符。
        let p = try makeBuffer([0xf0, 0x9f, 0x94, 0x91, 0xe4, 0xb8, 0xad])
        try await api.acquireTGT(principal: "staff@example.test", password: p)
        assertWiped(p)
        let old = try makeBuffer([65]), new = try makeBuffer([66, 67])
        try await api.changePassword(principal: principal, old: old, new: new)
        assertWiped(old); assertWiped(new)
        XCTAssertEqual(fake.fieldLengths.withLock { $0 }, [3, 1, 2])
    }

    func testMalformedSecretsAndWrongPrincipalNeverReachBackend() async throws {
        let fake = FakeGSS(), api = try client(fake)
        for bytes: [UInt8] in [[0xc0, 0x80], [65, 0, 66]] {
            let old = try makeBuffer(bytes), new = try makeBuffer([65])
            do { try await api.changePassword(principal: principal, old: old, new: new); XCTFail() }
            catch { XCTAssertEqual(error as? KerberosError, .invalidPassword) }
            assertWiped(old); assertWiped(new)
        }
        for user in ["staff", "other@EXAMPLE.TEST", "staff@OTHER.TEST", "staff@EXAMPLE.TEST\u{0}"] {
            let password = try makeBuffer([65])
            do { try await api.acquireTGT(principal: user, password: password); XCTFail() }
            catch { XCTAssertEqual(error as? KerberosError, .invalidPrincipal) }
            assertWiped(password)
        }
        XCTAssertTrue(fake.fieldLengths.withLock { $0.isEmpty })
    }

    func testNativeRouteDoesNotSilentlyIgnoreExplicitPin() {
        let config = KeyBridgeConfig.parse(["adDomain": "example.test", "kdcOverrides": ["pinned.example.test"]]).config
        XCTAssertThrowsError(try GSSKerberosClient(principal: principal, config: config, routingVerifier: .init { [] })) {
            XCTAssertEqual($0 as? KerberosError, .kdcRouteMismatch(expected: ["pinned.example.test"], actual: []))
        }
        XCTAssertThrowsError(try GSSKerberosClient(principal: principal, config: KeyBridgeConfig())) {
            XCTAssertEqual($0 as? KerberosError, .notConfigured)
        }
    }

    func testMatchingRouteAdmitsGSSButLaterDriftBlocksSubmission() async throws {
        let config = KeyBridgeConfig.parse(["adDomain": "example.test", "kdcOverrides": ["dc"]]).config
        let file = OSAllocatedUnfairLock(initialState: try KerberosConfigRenderer.render(config: config))
        let fake = FakeGSS()
        let api = try GSSKerberosClient(principal: principal, config: config, backend: fake, lane: GSSCallLane(),
                                        clock: FixedClock(), routingVerifier: .init { [file.withLock { $0 }] })
        try await api.acquireTGT(principal: principal, password: makeBuffer([65]))
        file.withLock { $0 = $0.replacingOccurrences(of: "= dc", with: "= drift") }
        let secret = try makeBuffer([65])
        do { try await api.acquireTGT(principal: principal, password: secret); XCTFail() }
        catch { XCTAssertEqual(error as? KerberosError, .kdcRouteMismatch(expected: ["dc"], actual: ["drift"])) }
        assertWiped(secret)
        XCTAssertEqual(fake.fieldLengths.withLock { $0 }, [1])
    }

    func testOnlyAnUnexpiredTicketInsideWindowIsRenewed() async throws {
        let fake = FakeGSS(), api = try client(fake)
        let clock = FixedClock()
        for (seconds, status, shouldRenew): (UInt32?, TicketStatus, Bool) in [
            (nil, .missing, false), (0, .expired, false), (60, .valid(expiresAt: clock.time.addingTimeInterval(60)), true),
            (61, .valid(expiresAt: clock.time.addingTimeInterval(61)), false),
        ] {
            fake.lifetime.withLock { $0 = seconds }
            let actual = try await api.ticketStatus()
            XCTAssertEqual(actual, status)
            XCTAssertEqual(actual.remainingLifetime(at: clock.time), TimeInterval(seconds ?? 0))
            let renewed = try await api.renewIfNeeded(threshold: 60)
            XCTAssertEqual(renewed, shouldRenew)
        }
        XCTAssertEqual(fake.renewals.withLock { $0 }, 1)
        do { _ = try await api.renewIfNeeded(threshold: .nan); XCTFail() }
        catch { XCTAssertEqual(error as? KerberosError, .invalidThreshold) }
    }

    func testErrorMappingUsesNativeMinorWithoutParsingSensitiveDescriptions() throws {
        for (minor, expected): (Int32, KerberosError) in [
            (-1765328360, .incorrectPassword), (-1765328361, .passwordExpired), (-1765328352, .ticketExpired),
            (-1765328228, .kdcUnreachable), (ETIMEDOUT, .timedOut), (-1765328189, .noTicket),
        ] {
            let info = ["kGSSMinorErrorCode": NSNumber(value: UInt32(bitPattern: minor))] as CFDictionary
            let cf = try XCTUnwrap(CFErrorCreate(nil, "org.h5l.GSS" as CFString, 13 << 16, info))
            XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: cf), expected)
        }
        let noMinor = try XCTUnwrap(CFErrorCreate(nil, "org.h5l.GSS" as CFString, 13 << 16, nil))
        XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: noMinor), .gss(major: 13 << 16, minor: 0))
        XCTAssertEqual(KerberosError.mapped(major: 11 << 16, minor: 0), .ticketExpired)
        XCTAssertEqual(KerberosError.mapped(major: 13 << 16, minor: -17), .gss(major: 13 << 16, minor: -17))
    }

    /// 实测 Samba/AD：改密时旧口令错在预认证就失败（PREAUTH_FAILED）；新口令不合策略时 kpasswd 结果码非 0，
    /// Heimdal 报 BAD_INTEGRITY。只有改密路径据此区分，取票路径里 BAD_INTEGRITY 仍是口令错误。
    func testChangePathSeparatesPolicyRejectionFromWrongOldPassword() throws {
        func detail(_ minor: Int32) throws -> CFError {
            let info = ["kGSSMinorErrorCode": NSNumber(value: UInt32(bitPattern: minor))] as CFDictionary
            return try XCTUnwrap(CFErrorCreate(nil, "org.h5l.GSS" as CFString, 13 << 16, info))
        }
        XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: try detail(-1765328353), changingPassword: true),
                       .passwordChangeRejected)
        XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: try detail(-1765328360), changingPassword: true),
                       .incorrectPassword)
        XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: try detail(-1765328353)), .incorrectPassword)
        XCTAssertEqual(KerberosError.from(major: 13 << 16, detail: try detail(-1765328228), changingPassword: true),
                       .kdcUnreachable)
    }
}
