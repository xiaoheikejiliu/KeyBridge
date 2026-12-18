import KeyBridgeShared
import XCTest

private actor Trace: KerberosClient, AgentDaemonService, LoginKeychainService {
    enum Scenario { case success, oldAccepted, newAccepted, uncertain, denied, policyRejected, daemonError, vaultError, keychainError, cancelAfterAD, cancelAfterDaemon }
    private let scenario: Scenario
    private var calls: [String] = []
    private var buffers: [SecureBuffer] = []

    init(_ scenario: Scenario) { self.scenario = scenario }

    private func record(_ stage: String, _ inputs: SecureBuffer...) {
        XCTAssertTrue(buffers.allSatisfy(isWiped), "上一阶段口令应已清零")
        calls.append(stage)
        buffers += inputs
        for input in inputs { XCTAssertFalse(isWiped(input)) }
    }

    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws {
        record("AD", old, new)
        old.wipe(); new.wipe()
        switch scenario {
        case .oldAccepted, .newAccepted, .uncertain: throw KerberosError.timedOut
        case .denied: throw KerberosError.incorrectPassword
        case .policyRejected: throw KerberosError.passwordChangeRejected
        case .cancelAfterAD: withUnsafeCurrentTask { $0?.cancel() }
        default: break
        }
    }

    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        let isNew = password.withUnsafeBytes { $0.first == 2 }
        record(isNew ? "TGT-new" : "TGT-old", password)
        password.wipe()
        if scenario == .uncertain { throw KerberosError.kdcUnreachable }
        if scenario == .denied || (scenario == .oldAccepted && isNew) { throw KerberosError.incorrectPassword }
    }

    func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) async throws {
        XCTAssertEqual(username, "local")
        record("daemon", oldPassword, newPassword)
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.first == 1 })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.first == 2 })
        if scenario == .daemonError { throw KeyBridgeXPCError.timedOut }
        oldPassword.wipe(); newPassword.wipe()
        if scenario == .cancelAfterDaemon { withUnsafeCurrentTask { $0?.cancel() } }
    }

    func syncFileVault(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws {
        record("vault", oldPassword, newPassword)
        if scenario == .vaultError { throw KeyBridgeXPCError.fileVaultSyncFailed }
    }

    func changePassword(old: SecureBuffer, new: SecureBuffer) async throws {
        record("keychain", old, new)
        XCTAssertTrue(old.withUnsafeBytes { $0.first == 1 })
        XCTAssertTrue(new.withUnsafeBytes { $0.first == 2 })
        if scenario == .keychainError { throw KeyBridgeXPCError.passwordChangeFailed }
        // 故意不清零，验证编排层兜底。
    }

    func denyManualSync() -> Bool {
        record("policy")
        return false
    }

    func check(_ expected: [String]) {
        XCTAssertEqual(calls, expected)
        XCTAssertTrue(buffers.allSatisfy(isWiped))
    }

    func ticketStatus() async throws -> TicketStatus { .missing }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { false }
    func health() async throws -> DaemonHealth { .init(version: "test", isRoot: true) }
}

private func isWiped(_ buffer: SecureBuffer) -> Bool {
    buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
}

private func buffer(_ byte: UInt8) throws -> SecureBuffer {
    var bytes = [UInt8](repeating: byte, count: 12)
    return try SecureBuffer(consuming: &bytes)
}

final class AgentPasswordWorkflowTests: XCTestCase {
    private func run(_ scenario: Trace.Scenario, manual: Bool? = nil, expected: AgentPasswordResult,
                     calls: [String]) async throws {
        let trace = Trace(scenario)
        let config = KeyBridgeConfig.parse(["allowManualSync": manual ?? false]).config
        let workflow = AgentPasswordWorkflow(config: config, kerberos: trace, daemon: trace,
                                             keychain: trace, localUsername: "local")
        let old = try buffer(1), new = try buffer(2)
        let result = await Task {
            if manual != nil {
                return await workflow.manualSync(principal: "fixture@TEST", oldLocal: old, newDomain: new) { true }
            }
            return await workflow.changePassword(principal: "fixture@TEST", old: old, new: new)
        }.value
        XCTAssertEqual(result, expected)
        XCTAssertTrue(isWiped(old) && isWiped(new))
        await trace.check(calls)
    }

    func testChangeAndReconciliationNeverResubmit() async throws {
        try await run(.success, expected: .synced, calls: ["AD", "daemon", "keychain", "vault"])
        try await run(.newAccepted, expected: .synced, calls: ["AD", "TGT-new", "daemon", "keychain", "vault"])
        try await run(.oldAccepted, expected: .confirmedOldPassword, calls: ["AD", "TGT-new", "TGT-old"])
        try await run(.uncertain, expected: .indeterminate(.unreachable), calls: ["AD", "TGT-new"])
        // 旧口令错与新口令被策略拒绝要分开提示；两者都不对账、不触碰本地。
        try await run(.denied, expected: .incorrectOldPassword, calls: ["AD"])
        try await run(.policyRejected, expected: .newPasswordRejected, calls: ["AD"])
    }

    func testPartialSyncAndCancellation() async throws {
        try await run(.vaultError, expected: .synced(fileVaultConfirmed: false), calls: ["AD", "daemon", "keychain", "vault"])
        try await run(.daemonError, expected: .localSyncUnconfirmed(domainChanged: true), calls: ["AD", "daemon"])
        try await run(.keychainError, expected: .keychainNotUpdated, calls: ["AD", "daemon", "keychain"])
        try await run(.cancelAfterAD, expected: .localSyncUnconfirmed(domainChanged: true), calls: ["AD"])
        try await run(.cancelAfterDaemon, expected: .keychainNotUpdated, calls: ["AD", "daemon"])
    }

    func testManualPolicyAndDomainValidationPrecedeLocalSync() async throws {
        try await run(.success, manual: false, expected: .manualSyncDisabled, calls: [])
        try await run(.denied, manual: true, expected: .authenticationFailed, calls: ["TGT-new"])
        try await run(.success, manual: true, expected: .synced, calls: ["TGT-new", "daemon", "keychain", "vault"])
    }

    func testPolicyRevokedAfterTGTStopsBeforeLocalWrite() async throws {
        let trace = Trace(.success)
        let config = KeyBridgeConfig.parse(["allowManualSync": true]).config
        let workflow = AgentPasswordWorkflow(config: config, kerberos: trace, daemon: trace, keychain: trace)
        let old = try buffer(1), new = try buffer(2)
        let result = await workflow.manualSync(principal: "fixture@TEST", oldLocal: old, newDomain: new) {
            await trace.denyManualSync()
        }
        XCTAssertEqual(result, .manualSyncDisabled)
        XCTAssertTrue(isWiped(old) && isWiped(new))
        await trace.check(["TGT-new", "policy"])
    }

    func testLoginAndPreCancelledChange() async throws {
        let trace = Trace(.success)
        let workflow = AgentPasswordWorkflow(config: .init(), kerberos: trace, daemon: trace, keychain: trace)
        let password = try buffer(2)
        let login = await workflow.login(principal: "fixture@TEST", password: password)
        XCTAssertEqual(login, .loggedIn)
        XCTAssertTrue(isWiped(password))
        let old = try buffer(1), new = try buffer(2)
        let result = await Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await workflow.changePassword(principal: "fixture@TEST", old: old, new: new)
        }.value
        XCTAssertEqual(result, .cancelled)
        XCTAssertTrue(isWiped(old) && isWiped(new))
        await trace.check(["TGT-new"])
    }
}
