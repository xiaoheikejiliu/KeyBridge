import os
import XCTest
@testable import KeyBridgeShared

private final class SyncFixture: LocalPasswordVerifier, LocalPasswordUpdater, KeychainSyncAdapter, FileVaultTokenVerifier {
    enum Call { case probe, od, reencrypt, archive, fileVault }
    private let history = OSAllocatedUnfairLock(initialState: [(Call, [SecureBuffer])]())
    let drift: PasswordDrift
    let odFailure: LocalUpdateError?
    let keychainFailure: KeychainSyncError?
    let vault: FileVaultStatus

    init(_ drift: PasswordDrift = .drifted, odFailure: LocalUpdateError? = nil,
         keychainFailure: KeychainSyncError? = nil, vault: FileVaultStatus = .membershipVerified) {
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

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer) async throws(LocalUpdateError) {
        observe(.od, oldPassword, newPassword)
        if let odFailure { throw odFailure }
        // 模拟 XPC 主动清零；钥匙串仍需收到未损坏的输入。
        oldPassword?.wipe()
        newPassword.wipe()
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

    func verifyAndPlan(username: String) -> FileVaultStatus {
        observe(.fileVault)
        return vault
    }

    func run(hasOld: Bool = true, reset: Bool = false, policy: KeychainResetPolicy = .deny,
             mode: CredentialSyncMode = .normal) async throws -> CredentialSyncResult {
        let old = hasOld ? try syncBuffer(66) : nil
        let new = try syncBuffer()
        let coordinator = CredentialSyncCoordinator(detector: .init(verifier: self), updater: self, keychain: self,
                                                    fileVault: self, resetPolicy: policy)
        let result = await coordinator.synchronize(username: "alice", newPassword: new, oldPassword: old,
                                                   forgottenKeychainPassword: reset, mode: mode)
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

    func testDaemonFileVaultFailureAfterODStopsCoordinatorWithoutReplay() async throws {
        let fixture = SyncFixture()
        try await withFileVaultFailureClient { client in
            let coordinator = CredentialSyncCoordinator(detector: .init(verifier: fixture), updater: client,
                                                        keychain: fixture, fileVault: fixture)
            var a: [UInt8] = [1, 2, 3], b = [UInt8](repeating: 4, count: 128)
            let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
            let result = await coordinator.synchronize(username: "alice", newPassword: new, oldPassword: old)
            XCTAssertEqual(result.odStatus, .outcomeUnknown(.outcomeUnknown))
            XCTAssertEqual(result.keychainStatus, .notAttempted)
            XCTAssertEqual(result.fileVaultStatus, .notAttempted)
            XCTAssertTrue(result.shouldPromptOnNextColdBoot)
            XCTAssertEqual(fixture.calls, [.probe])
            XCTAssertTrue(wiped(old) && wiped(new))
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
        let repaired = try await fixture.run(mode: .repairKeychainAndFileVault)
        XCTAssertEqual(repaired.odStatus, .inSync)
        XCTAssertEqual(repaired.keychainStatus, .reencrypted)
        XCTAssertEqual(repaired.fileVaultStatus, .membershipVerified)
        XCTAssertEqual(fixture.calls, [.probe, .reencrypt, .fileVault])

        let failed = SyncFixture(.inSync, keychainFailure: .changeFailed)
        let partial = try await failed.run(mode: .repairKeychainAndFileVault)
        XCTAssertEqual(partial.keychainStatus, .failed(.changeFailed))
        XCTAssertTrue(partial.shouldPromptOnNextColdBoot)
        XCTAssertEqual(failed.calls, [.probe, .reencrypt])
    }

    func testFileVaultOnlyRepairSkipsBothCommittedSteps() async throws {
        let fixture = SyncFixture(.inSync, vault: .tokenUnknown)
        let partial = try await fixture.run(hasOld: false, mode: .repairFileVaultOnly)
        XCTAssertEqual(partial.odStatus, .inSync)
        XCTAssertEqual(partial.keychainStatus, .notAttempted)
        XCTAssertEqual(partial.fileVaultStatus, .tokenUnknown)
        XCTAssertTrue(partial.shouldPromptOnNextColdBoot)
        XCTAssertEqual(fixture.calls, [.probe, .fileVault])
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
