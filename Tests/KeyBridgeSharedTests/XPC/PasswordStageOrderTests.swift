import XCTest
import os
@testable import KeyBridgeShared

/// 两个编排器使用真实 DaemonClient / DaemonEndpoint；仅替换会接触系统账号、钥匙串或磁盘的后端。
private struct SessionStages: KerberosClient, LoginKeychainService, LocalPasswordVerifier, KeychainSyncAdapter, GUIDBoundFileVaultVerifier {
    let calls: OSAllocatedUnfairLock<[String]>
    let vault: FileVaultStatus

    func changePassword(old: SecureBuffer, new: SecureBuffer) async throws {
        try reencrypt(username: "alice", oldPassword: old, newPassword: new)
    }
    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        calls.withLock { $0.append("Keychain") }
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.elementsEqual([1, 2, 3]) })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.elementsEqual(repeatElement(UInt8(4), count: 128)) })
        oldPassword.wipe(); newPassword.wipe()
    }
    func verifyAndPlan(username: String) -> FileVaultStatus {
        XCTFail("改密后不能按用户名自举身份")
        return .identityUnknown
    }
    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        calls.withLock { $0.append("FileVault") }
        if let originalGUID { XCTAssertEqual(originalGUID, MockAccounts.guid) }
        return originalGUID == MockAccounts.guid ? vault : .identityUnknown
    }
    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) { XCTFail() }
    func verify(username: String, password: SecureBuffer) -> PasswordDrift { .drifted }
    func acquireTGT(principal: String, password: SecureBuffer) async throws { password.wipe() }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws { XCTFail() }
    func ticketStatus() async throws -> TicketStatus { .missing }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { false }
}

final class PasswordStageOrderTests: XCTestCase {
    func testLocalUpdaterReturnsCommittedRecordsGUIDToFinalStage() async throws {
        let accounts = MockAccounts()
        let stages = SessionStages(calls: accounts.stages, vault: .membershipVerified)
        let coordinator = CredentialSyncCoordinator(detector: .init(verifier: stages),
            updater: LocalAccountPasswordUpdater(accounts: accounts), keychain: stages, fileVault: stages)
        var a: [UInt8] = [1, 2, 3], b = [UInt8](repeating: 4, count: 128)
        let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
        let result = await coordinator.synchronize(username: "alice", newPassword: new, oldPassword: old)
        XCTAssertEqual(result.odStatus, .updated)
        XCTAssertEqual(result.keychainStatus, .reencrypted)
        XCTAssertEqual(result.fileVaultStatus, .membershipVerified)
        XCTAssertEqual(stages.calls.withLock { $0 }, ["OD", "Keychain", "FileVault"])
        for buffer in [old, new] { XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
    }

    func testAgentAndCoordinatorFinishKeychainBeforeVaultAndNeverReplayOD() async throws {
        for agent in [true, false] {
            for vault: FileVaultStatus in [.membershipVerified, .statusUnknown] {
                let server = AnonymousServer { _, _, _, _ in
                    XCTAssertTrue(agent, "协调器的 OD 更新器不应调用 FileVault")
                    return vault
                }
                defer { server.listener.invalidate() }
                let session = SessionStages(calls: server.accounts.stages, vault: vault)
                var a: [UInt8] = [1, 2, 3], b = [UInt8](repeating: 4, count: 128)
                let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
                if agent {
                    let workflow = AgentPasswordWorkflow(config: KeyBridgeConfig.parse(["allowManualSync": true]).config,
                        kerberos: session, daemon: server.client(), keychain: session, localUsername: "alice")
                    let result = await workflow.manualSync(principal: "alice@TEST", oldLocal: old, newDomain: new) { true }
                    XCTAssertEqual(result, .synced(fileVaultConfirmed: vault == .membershipVerified))
                    var state = AgentState()
                    state.lastSyncResult = result
                    let report = try state.healthReport(network: .online)
                    XCTAssertEqual(report.lastSyncOutcome, vault == .membershipVerified ? .success : .degraded)
                    XCTAssertEqual(report.recentErrorCode, vault == .membershipVerified ? nil : .syncFailed)
                    XCTAssertEqual(server.audit.recentEvents().last?.errorCode, vault == .membershipVerified ? nil : .fileVaultVerificationFailed)
                } else {
                    let coordinator = CredentialSyncCoordinator(detector: .init(verifier: session), updater: server.client(),
                                                                keychain: session, fileVault: session)
                    let result = await coordinator.synchronize(username: "alice", newPassword: new, oldPassword: old)
                    XCTAssertEqual(result.odStatus, .updated)
                    XCTAssertEqual(result.keychainStatus, .reencrypted)
                    XCTAssertEqual(result.fileVaultStatus, .identityUnknown)
                }
                XCTAssertEqual(session.calls.withLock { $0 }, agent ? ["OD", "Keychain", "FileVault"] : ["OD", "Keychain"])
                for buffer in [old, new] { XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
            }
        }
    }
}
