import os
import XCTest
@testable import KeyBridgeShared

private final class SyncFixture: LocalPasswordVerifier, LocalPasswordUpdater, KeychainSyncAdapter, GUIDBoundFileVaultVerifier {
    enum Call { case probe, od, reencrypt, archive, fileVault }
    private let history = OSAllocatedUnfairLock(initialState: [(Call, [SecureBuffer])]())
    let drift: PasswordDrift
    let odFailure: LocalUpdateError?
    let keychainFailure: KeychainSyncError?
    let vault: FileVaultStatus
    let originalGUID: UUID?
    let boundVerifier: SystemFileVaultVerifier?

    init(_ drift: PasswordDrift = .drifted, odFailure: LocalUpdateError? = nil,
         keychainFailure: KeychainSyncError? = nil, vault: FileVaultStatus = .membershipVerified,
         originalGUID: UUID? = UUID(), boundVerifier: SystemFileVaultVerifier? = nil) {
        self.originalGUID = originalGUID
        self.boundVerifier = boundVerifier
        self.drift = drift
        self.odFailure = odFailure
        self.keychainFailure = keychainFailure
        self.vault = vault
    }

    var calls: [Call] { history.withLock { $0.map(\.0) } }
    var allWiped: Bool { history.withLock { $0.flatMap(\.1).allSatisfy(wiped) } }

    private func observe(_ call: Call, _ inputs: SecureBuffer?...) {
        let live = inputs.compactMap { $0 }
        XCTAssertTrue(allWiped, "上一步的缓冲区仍然有效")
        XCTAssertTrue(live.allSatisfy { !wiped($0) })
        history.withLock { $0.append((call, live)) }
    }

    func verify(username: String, password: SecureBuffer) -> PasswordDrift {
        observe(.probe, password)
        return drift
    }

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) -> UUID? {
        observe(.od, oldPassword, newPassword)
        if let odFailure { throw odFailure }
        // 模拟 XPC 主动清零；钥匙串仍需收到未损坏的输入。
        oldPassword?.wipe()
        newPassword.wipe()
        return originalGUID
    }

    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        observe(.reencrypt, oldPassword, newPassword)
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.allSatisfy { $0 == 66 } })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.allSatisfy { $0 == 65 } })
        if let keychainFailure { throw keychainFailure }
    }

    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        observe(.archive, newPassword)
        if let keychainFailure { throw keychainFailure }
    }

    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        observe(.fileVault)
        XCTAssertEqual(originalGUID, self.originalGUID)
        return boundVerifier?.verifyBinding(username: username, originalGUID: originalGUID) ?? vault
    }

    func verifyAndPlan(username: String) -> FileVaultStatus {
        XCTAssertEqual(drift, .inSync, "不可用当前身份替代改密记录")
        observe(.fileVault)
        return vault
    }

    func run(hasOld: Bool = true, reset: Bool = false, policy: KeychainResetPolicy = .deny,
             mode: CredentialSyncMode = .normal, expectedGUID: UUID? = nil) async throws -> CredentialSyncResult {
        let old = hasOld ? try syncBuffer(66) : nil
        let new = try syncBuffer()
        let coordinator = CredentialSyncCoordinator(detector: .init(verifier: self), updater: self, keychain: self,
                                                    fileVault: self, resetPolicy: policy)
        let result = await coordinator.synchronize(username: "alice", newPassword: new, oldPassword: old,
                                                   forgottenKeychainPassword: reset, mode: mode,
                                                   expectedGUID: expectedGUID)
        XCTAssertTrue(wiped(new))
        XCTAssertTrue(old.map(wiped) ?? true)
        XCTAssertTrue(allWiped)
        return result
    }
}

final class CredentialSyncTests: XCTestCase {
    func testNoWritesForSyncedMissingIndeterminateOrPendingPrompt() async throws {
        for (drift, expected): (PasswordDrift, ODStatus) in [(.inSync, .inSync), (.localAccountMissing, .localAccountMissing),
                                                            (.indeterminate, .indeterminate), (.drifted, .oldPasswordRequired)] {
            let fixture = SyncFixture(drift)
            let result = try await fixture.run(hasOld: drift != .drifted, policy: .allowArchiveAndRebuild)
            XCTAssertEqual(result.odStatus, expected)
            XCTAssertEqual(result.keychainStatus, .notAttempted)
            XCTAssertEqual(result.fileVaultStatus, .notAttempted)
            XCTAssertEqual(fixture.calls, [.probe])
        }
    }

    func testOrderedSyncWipesBetweenStagesAndDoesNotClaimEFIUnlock() async throws {
        let fixture = SyncFixture()
        let result = try await fixture.run()
        XCTAssertEqual(fixture.calls, [.probe, .od, .reencrypt, .fileVault])
        XCTAssertEqual(result.odStatus, .updated)
        XCTAssertEqual(result.keychainStatus, .reencrypted)
        XCTAssertEqual(result.fileVaultStatus, .membershipVerified)
        XCTAssertEqual(result.prebootConsistencyNote, .membershipOnly)
        XCTAssertTrue(result.shouldPromptOnNextColdBoot)
    }

    func testFileVaultChecksODRecordEvenWhenReplacementHasValidMembership() async throws {
        struct Reader: FileVaultReading {
            let current: UUID
            func read(_ command: FileVaultRead) -> String? {
                switch command {
                case .status: return "FileVault is On."
                case .token: return "Secure token is ENABLED for user alice."
                case .cryptoUsers:
                    return "Cryptographic users for disk3s1 (1 found)\n+-- \(current)\n    Type: Local Open Directory User\n"
                }
            }
        }
        let current = UUID()
        for original: UUID? in [nil, UUID(), current] {
            let verifier = SystemFileVaultVerifier(runner: Reader(current: current), guid: { _ in current },
                gate: { XCTFail("不能申请刷新"); return .init(uid: 501, authorized: false, trustedDaemon: false) },
                refresher: nil)
            let fixture = SyncFixture(originalGUID: original, boundVerifier: verifier)
            let result = try await fixture.run()
            XCTAssertEqual(result.odStatus, .updated)
            XCTAssertEqual(result.keychainStatus, .reencrypted)
            XCTAssertEqual(result.fileVaultStatus, original == current ? .membershipVerified : .identityUnknown)
            XCTAssertEqual(fixture.calls, original == nil ? [.probe, .od, .reencrypt] : [.probe, .od, .reencrypt, .fileVault])
        }
    }

    func testMissingGUIDCannotBecomeSuccessViaAdapter() async throws {
        for status: FileVaultStatus in [.membershipVerified, .refreshedAndVerified, .disabled, .statusUnknown] {
            let fixture = SyncFixture(vault: status, originalGUID: nil)
            let result = try await fixture.run()
            XCTAssertEqual(result.fileVaultStatus, .identityUnknown)
            XCTAssertEqual(fixture.calls, [.probe, .od, .reencrypt])
        }
    }

    func testUnknownAndRejectedODNeverRetryOrAdvance() async throws {
        for failure: LocalUpdateError in [.rejected, .timedOut, .disconnected, .outcomeUnknown] {
            let fixture = SyncFixture(odFailure: failure)
            let result = try await fixture.run()
            XCTAssertEqual(result.odStatus, failure == .rejected ? .rejected : .outcomeUnknown(failure))
            XCTAssertEqual(result.keychainStatus, .notAttempted)
            XCTAssertEqual(result.fileVaultStatus, .notAttempted)
            XCTAssertEqual(result.shouldPromptOnNextColdBoot, failure != .rejected)
            XCTAssertEqual(fixture.calls, [.probe, .od])
        }
    }

    func testKeychainFailureDoesNotResetOrRollback() async throws {
        let fixture = SyncFixture(keychainFailure: .changeFailed)
        let result = try await fixture.run(policy: .allowArchiveAndRebuild)
        XCTAssertEqual(result.odStatus, .updated)
        XCTAssertEqual(result.keychainStatus, .failed(.changeFailed))
        XCTAssertEqual(result.fileVaultStatus, .notAttempted)
        XCTAssertEqual(result.prebootConsistencyNote, .lastSyncedPasswordMayBeRequired)
        XCTAssertEqual(fixture.calls, [.probe, .od, .reencrypt])
    }

    func testArchiveRequiresConsentPolicyAndSuccessfulOD() async throws {
        let denied = SyncFixture()
        let refused = try await denied.run(hasOld: false, reset: true)
        XCTAssertEqual(refused.keychainStatus, .resetDenied)
        XCTAssertEqual(denied.calls, [.probe])

        let noRecovery = SyncFixture(odFailure: .oldPasswordRequired)
        let blocked = try await noRecovery.run(hasOld: false, reset: true, policy: .allowArchiveAndRebuild)
        XCTAssertEqual(blocked.odStatus, .oldPasswordRequired)
        XCTAssertEqual(noRecovery.calls, [.probe, .od])

        let authorized = SyncFixture(vault: .disabled)
        let reset = try await authorized.run(hasOld: false, reset: true, policy: .allowArchiveAndRebuild)
        XCTAssertEqual(reset.keychainStatus, .archivedAndRebuilt)
        XCTAssertEqual(reset.fileVaultStatus, .disabled)
        XCTAssertFalse(reset.shouldPromptOnNextColdBoot)
        XCTAssertEqual(authorized.calls, [.probe, .od, .archive, .fileVault])

        let retained = SyncFixture(keychainFailure: .rebuildFailedArchiveRetained)
        let partial = try await retained.run(reset: true, policy: .allowArchiveAndRebuild)
        XCTAssertEqual(partial.keychainStatus, .failed(.rebuildFailedArchiveRetained))
        XCTAssertEqual(retained.calls, [.probe, .od, .archive])
    }

    func testFileVaultFailurePreservesBothPriorCommits() async throws {
        let fixture = SyncFixture(vault: .refreshRequired(.cryptoUser, .authorizationRequired))
        let result = try await fixture.run()
        XCTAssertEqual(result.odStatus, .updated)
        XCTAssertEqual(result.keychainStatus, .reencrypted)
        XCTAssertEqual(result.fileVaultStatus, fixture.vault)
        XCTAssertTrue(result.shouldPromptOnNextColdBoot)
        XCTAssertEqual(fixture.calls, [.probe, .od, .reencrypt, .fileVault])
    }

    func testExplicitRepairAfterODDoesNotWriteOD() async throws {
        let fixture = SyncFixture(.inSync)
        let repaired = try await fixture.run(mode: .repairKeychainAndFileVault, expectedGUID: fixture.originalGUID)
        XCTAssertEqual(repaired.odStatus, .inSync)
        XCTAssertEqual(repaired.keychainStatus, .reencrypted)
        XCTAssertEqual(repaired.fileVaultStatus, .membershipVerified)
        XCTAssertEqual(fixture.calls, [.probe, .reencrypt, .fileVault])

        // 显式续补缺失原 OD GUID 时，无论底层 FileVault 处于何种状态均严格返回 identityUnknown。
        for vault: FileVaultStatus in [.membershipVerified, .disabled, .statusUnknown, .tokenUnknown] {
            let missingGUID = SyncFixture(.inSync, vault: vault, originalGUID: nil)
            let unverified = try await missingGUID.run(mode: .repairKeychainAndFileVault, expectedGUID: nil)
            XCTAssertEqual(unverified.odStatus, .inSync)
            XCTAssertEqual(unverified.keychainStatus, .reencrypted)
            XCTAssertEqual(unverified.fileVaultStatus, .identityUnknown)
            XCTAssertEqual(missingGUID.calls, [.probe, .reencrypt])
        }

        let failed = SyncFixture(.inSync, keychainFailure: .changeFailed)
        let partial = try await failed.run(mode: .repairKeychainAndFileVault, expectedGUID: failed.originalGUID)
        XCTAssertEqual(partial.keychainStatus, .failed(.changeFailed))
        XCTAssertTrue(partial.shouldPromptOnNextColdBoot)
        XCTAssertEqual(failed.calls, [.probe, .reencrypt])
    }

    func testFileVaultOnlyRepairSkipsBothCommittedSteps() async throws {
        let fixture = SyncFixture(.inSync, vault: .tokenUnknown)
        let partial = try await fixture.run(hasOld: false, mode: .repairFileVaultOnly, expectedGUID: fixture.originalGUID)
        XCTAssertEqual(partial.odStatus, .inSync)
        XCTAssertEqual(partial.keychainStatus, .notAttempted)
        XCTAssertEqual(partial.fileVaultStatus, .tokenUnknown)
        XCTAssertTrue(partial.shouldPromptOnNextColdBoot)
        XCTAssertEqual(fixture.calls, [.probe, .fileVault])

        for vault: FileVaultStatus in [.membershipVerified, .disabled, .statusUnknown] {
            let noGUID = SyncFixture(.inSync, vault: vault, originalGUID: nil)
            let blocked = try await noGUID.run(hasOld: false, mode: .repairFileVaultOnly, expectedGUID: nil)
            XCTAssertEqual(blocked.fileVaultStatus, .identityUnknown)
            XCTAssertEqual(noGUID.calls, [.probe])
        }
    }

    func testRepairCannotFallBackToODWriteOrImplicitArchive() async throws {
        for mode: CredentialSyncMode in [.repairKeychainAndFileVault, .repairFileVaultOnly] {
            let drift = SyncFixture()
            let result = try await drift.run(mode: mode)
            XCTAssertEqual(result.odStatus, .repairRequiresInSync)
            XCTAssertEqual(drift.calls, [.probe])
        }
        let denied = SyncFixture(.inSync)
        let blocked = try await denied.run(hasOld: false, reset: true, mode: .repairKeychainAndFileVault)
        XCTAssertEqual(blocked.keychainStatus, .resetDenied)
        XCTAssertEqual(denied.calls, [.probe])
    }

    func testAliasedInputRejectedBeforeProbe() async throws {
        let fixture = SyncFixture()
        let coordinator = CredentialSyncCoordinator(detector: .init(verifier: fixture), updater: fixture,
                                                    keychain: fixture, fileVault: fixture)
        let shared = try syncBuffer()
        let result = await coordinator.synchronize(username: "alice", newPassword: shared, oldPassword: shared)
        XCTAssertEqual(result.odStatus, .invalidInput)
        XCTAssertTrue(fixture.calls.isEmpty)
        XCTAssertTrue(wiped(shared))
    }
}
