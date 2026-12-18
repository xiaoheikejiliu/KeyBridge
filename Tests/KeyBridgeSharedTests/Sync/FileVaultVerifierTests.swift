import os
import XCTest
@testable import KeyBridgeShared

final class FileVaultVerifierTests: XCTestCase {
    private static let id = UUID()
    private static let enabled = "sysadminctl[42] Secure token is ENABLED for user alice\n"
    private static let disabled = "Secure token is DISABLED for user alice."
    private static func row(_ id: UUID) -> String {
        "Cryptographic users for disk3s1 (1 found)\n+-- \(id)\n    Type: Local Open Directory User\n"
    }

    private final class Fixture: FileVaultReading, PrivilegedTokenRefresher {
        let status: String, token: String, users: String
        let reads = OSAllocatedUnfairLock(initialState: [FileVaultRead]())
        let writes = OSAllocatedUnfairLock(initialState: [TokenRefreshPlan]())
        let repair: Bool

        init(status: String = "FileVault is On.", token: String = enabled, users: String = row(id), repair: Bool = false) {
            self.status = status
            self.token = token
            self.users = users
            self.repair = repair
        }

        func read(_ command: FileVaultRead) -> String? {
            reads.withLock { $0.append(command) }
            let fixed = repair && writes.withLock { !$0.isEmpty }
            switch command {
            case .status: return status
            case .token: return fixed ? enabled : token
            case .cryptoUsers: return fixed ? row(id) : users
            }
        }

        func refresh(authorization: consuming FileVaultWriteAuthorization) -> Bool {
            let target = authorization.username
            let guid = authorization.guid
            let plan = authorization.plan
            XCTAssertEqual(target, "alice")
            XCTAssertEqual(guid, id)
            writes.withLock { $0.append(plan) }
            return true
        }

        func check(uid: uid_t = 0, authorized: Bool = true, trusted: Bool = true, expectedGUID: UUID? = id,
                   fullName: String? = nil) -> FileVaultStatus {
            SystemFileVaultVerifier(runner: self, guid: { _ in id }, fullName: { _ in fullName },
                                    gate: { TokenWriteGate(uid: uid, authorized: authorized, trustedDaemon: trusted) },
                                    refresher: self).verifyAndPlan(username: "alice", expectedGUID: expectedGUID)
        }
    }

    func testOffStopsAfterStatus() {
        let off = Fixture(status: "FileVault is Off.")
        XCTAssertEqual(off.check(), .disabled)
        XCTAssertEqual(off.reads.withLock { $0 }, [.status])
        XCTAssertTrue(off.writes.withLock { $0.isEmpty })
    }

    func testMembershipRequiresBothChecks() {
        let on = Fixture()
        XCTAssertEqual(on.check(), .membershipVerified)
        XCTAssertEqual(on.reads.withLock { $0 }, [.status, .token("alice"), .cryptoUsers])
        XCTAssertTrue(on.writes.withLock { $0.isEmpty })
    }

    func testExistingMembershipRejectsMissingOrReplacedOriginalGUID() {
        let on = Fixture()
        XCTAssertEqual(on.check(expectedGUID: nil), .identityUnknown)
        XCTAssertEqual(on.check(expectedGUID: UUID()), .identityUnknown)
        XCTAssertTrue(on.writes.withLock { $0.isEmpty })
    }

    /// 虚拟机实测（2026-12-17，FileVault 开启后漂移登录）：sysadminctl 按全名报告，只认短名会把每次同步判成失败。
    func testSecureTokenReportedByFullNameIsAccepted() {
        let named = Fixture(token: "2026-12-17 07:37:45.601 sysadminctl[1353:15560] Secure token is ENABLED for user Alice Lab\n")
        XCTAssertEqual(named.check(fullName: "Alice Lab"), .membershipVerified)
        XCTAssertEqual(named.check(fullName: nil), .tokenUnknown)
        XCTAssertEqual(named.check(fullName: "Bob Lab"), .tokenUnknown)
        XCTAssertTrue(named.writes.withLock { $0.isEmpty })
    }

    /// 同一次实测：刚开启 FileVault 时加密还在进行，状态多一行进度，仍应按开启核对。
    func testEncryptionInProgressStillCountsAsOn() {
        XCTAssertEqual(Fixture(status: "FileVault is On.\nEncryption in progress: Percent completed = 25\n").check(),
                       .membershipVerified)
        for status in ["FileVault is On.\nEncryption in progress: Percent completed = many",
                       "FileVault is On.\nEncryption in progress: Percent completed = 25\nextra line",
                       "FileVault is Off.\nDecryption in progress: Percent completed = 40"] {
            XCTAssertEqual(Fixture(status: status).check(), .statusUnknown, status)
        }
    }

    func testUnknownDoesNotAuthorizeRefresh() {
        for (fixture, status): (Fixture, FileVaultStatus) in [
            (Fixture(status: "FileVault is On.\nDecryption in progress."), .statusUnknown),
            (Fixture(token: "Secure token is ENABLED for user bob"), .tokenUnknown),
            (Fixture(token: Self.enabled + Self.disabled), .tokenUnknown),
            (Fixture(token: "Error: " + Self.disabled), .tokenUnknown),
            (Fixture(users: Self.row(UUID()) + "Error: output incomplete"), .cryptoUsersUnknown),
            (Fixture(users: Self.row(Self.id).replacingOccurrences(of: "1 found", with: "2 found")), .cryptoUsersUnknown),
            (Fixture(users: Self.row(Self.id).replacingOccurrences(of: "Local Open Directory User", with: "Recovery User")), .cryptoUsersUnknown)
        ] {
            XCTAssertEqual(fixture.check(), status)
            XCTAssertTrue(fixture.writes.withLock { $0.isEmpty })
        }
    }

    func testEachWriteGatePhysicallyBlocksCallback() {
        let disabled = Fixture(token: Self.disabled)
        XCTAssertEqual(disabled.check(uid: 501), .refreshRequired(.secureToken, .rootRequired))
        XCTAssertEqual(disabled.check(authorized: false), .refreshRequired(.secureToken, .authorizationRequired))
        XCTAssertTrue(disabled.writes.withLock { $0.isEmpty })
        let wrongID = Fixture(users: Self.row(UUID()))
        XCTAssertEqual(wrongID.check(uid: 501), .refreshRequired(.cryptoUser, .rootRequired))
        XCTAssertTrue(wrongID.writes.withLock { $0.isEmpty })
    }

    func testRootAndExplicitWriteFlagAloneCannotIssuePermit() {
        let fixture = Fixture(token: Self.disabled)
        XCTAssertEqual(fixture.check(trusted: false), .refreshRequired(.secureToken, .untrustedProcess))
        XCTAssertTrue(fixture.writes.withLock { $0.isEmpty })
    }

    func testRefreshRechecksAndNeverLoops() {
        let fixture = Fixture(token: Self.disabled, users: Self.row(UUID()), repair: true)
        XCTAssertEqual(fixture.check(), .refreshedAndVerified)
        XCTAssertEqual(fixture.writes.withLock { $0 }, [.secureTokenAndCryptoUser])
        let stale = Fixture(token: Self.disabled)
        XCTAssertEqual(stale.check(), .refreshRequired(.secureToken, .postcheckFailed))
        XCTAssertEqual(stale.writes.withLock { $0 }, [.secureToken])
    }
}
