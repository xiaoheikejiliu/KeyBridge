import Foundation
import os
import XCTest
@testable import KeyBridgeShared

private final class MockEngineIO: LoginEngineIO, @unchecked Sendable {
    private struct Storage {
        var contextStrings: [String: String] = [:]
        var contextSecrets: [String: [UInt8]] = [:]
        var hints: [String: [UInt8]] = [:]
        var results: [LoginResult] = []
        var clearedKeys: [String] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: Storage())

    init(username: String? = "alice", password: String? = "NewDomainPass!123") {
        lock.withLock { s in
            if let username { s.contextStrings[LoginEngineHintKey.environmentUsername] = username }
            if let password { s.contextSecrets[LoginEngineHintKey.environmentPassword] = Array(password.utf8) }
        }
    }

    var results: [LoginResult] { lock.withLock { $0.results } }
    var hints: [String: [UInt8]] { lock.withLock { $0.hints } }
    var clearedKeys: [String] { lock.withLock { $0.clearedKeys } }

    func setUsername(_ value: String) {
        lock.withLock { $0.contextStrings[LoginEngineHintKey.environmentUsername] = value }
    }

    func setRawHint(key: String, bytes: [UInt8]) {
        lock.withLock { $0.hints[key] = bytes }
    }

    func readContextString(key: String) -> String? {
        lock.withLock { $0.contextStrings[key] }
    }

    func readContextSecret(key: String) throws -> SecureBuffer? {
        guard var raw = lock.withLock({ $0.contextSecrets[key] }) else { return nil }
        return try SecureBuffer(consuming: &raw)
    }

    func readHintData(key: String) -> Data? {
        lock.withLock { $0.hints[key].map { Data($0) } }
    }

    func writeHintData(key: String, data: Data) throws {
        lock.withLock { $0.hints[key] = Array(data) }
    }

    func readHintSecret(key: String) throws -> SecureBuffer? {
        guard var raw = lock.withLock({ $0.hints[key] }), !raw.isEmpty else { return nil }
        return try SecureBuffer(consuming: &raw)
    }

    func writeHintSecret(key: String, secret: SecureBuffer) throws {
        let copy = secret.withUnsafeBytes { Array($0) }
        lock.withLock { $0.hints[key] = copy }
    }

    func clearHint(key: String) {
        lock.withLock { s in
            s.clearedKeys.append(key)
            s.hints.removeValue(forKey: key)
        }
    }

    func setResult(_ result: LoginResult) {
        lock.withLock { $0.results.append(result) }
    }
}

private struct MockPrompter: LoginOldPasswordPrompting {
    let makeChoice: @Sendable (Bool) -> LoginOldPasswordChoice

    func prompt(username: String, allowArchive: Bool, deadline: DispatchTime) async -> LoginOldPasswordChoice {
        makeChoice(allowArchive)
    }
}

private final class StageMocks: KerberosClient, LDAPClient, LocalPasswordVerifier, LoginLocalUpdater,
                                KeychainSyncAdapter, GUIDBoundFileVaultVerifier, JITCommandRunner, JITDirectory,
                                @unchecked Sendable {
    private let state = OSAllocatedUnfairLock(initialState: State())
    struct State {
        var kerberosError: Error?
        var drift: PasswordDrift = .inSync
        var attributes = ADPasswordAttributes(userAccountControl: 0x0200, pwdLastSet: 133_500_000_000_000_000,
                                              passwordExpiryTime: Int64.max, memberOf: [])
        var odGUID: UUID? = UUID()
        var stages: [String] = []
        var createdPlan: JITAccountPlan?
        var verifiedGUID: UUID?
    }

    func configure(_ mutate: @Sendable (inout State) -> Void) { state.withLock(mutate) }
    var stages: [String] { state.withLock { $0.stages } }
    var createdPlan: JITAccountPlan? { state.withLock { $0.createdPlan } }
    var verifiedGUID: UUID? { state.withLock { $0.verifiedGUID } }

    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        defer { password.wipe() }
        state.withLock { $0.stages.append("kerberos") }
        if let err = state.withLock({ $0.kerberosError }) { throw err }
    }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws { old.wipe(); new.wipe() }
    func ticketStatus() async throws -> TicketStatus { .missing }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { false }

    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        state.withLock { $0.stages.append("ldap"); return $0.attributes }
    }

    func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
        defer { password.wipe() }
        return state.withLock { $0.stages.append("drift"); return $0.drift }
    }

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID? {
        defer { oldPassword?.wipe(); newPassword.wipe() }
        return state.withLock { $0.stages.append("od"); return $0.odGUID }
    }

    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { oldPassword.wipe(); newPassword.wipe() }
        state.withLock { $0.stages.append("keychain-reencrypt") }
    }

    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) {
        defer { newPassword.wipe() }
        state.withLock { $0.stages.append("keychain-archive") }
    }

    func verifyAndPlan(username: String) -> FileVaultStatus { .identityUnknown }

    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        state.withLock { s in
            s.stages.append("filevault")
            s.verifiedGUID = originalGUID
        }
        return originalGUID != nil ? .membershipVerified : .identityUnknown
    }

    func run(_ command: JITCommand, authorization: JITWriteAuthorization, until deadline: DispatchTime) throws {}
    func preflight(_ auth: JITWriteAuthorization) throws { state.withLock { $0.stages.append("jit-preflight") } }
    func create(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        state.withLock { s in s.stages.append("jit-create"); s.createdPlan = auth.plan }
    }
    func prepareHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {}
    func captureHome(_ auth: JITWriteAuthorization) throws {}
    func setAdmin(_ enabled: Bool, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        state.withLock { $0.stages.append(enabled ? "jit-admin" : "jit-standard") }
    }
    func publishHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {}
    func setPassword(_ value: CFString, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        state.withLock { $0.stages.append("jit-password") }
    }
    func removeHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {}
    func deleteAccount(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {}
}

private struct MockBoot: BootArgumentsReading {
    let args: String
    func bootArguments() throws -> String { args }
}

private struct StagePath: NetworkPathObserver {
    let snapshot: NetworkSnapshot?
    func updates() -> AsyncStream<NetworkSnapshot> { AsyncStream { $0.finish() } }
    func cancel() {}
}

private struct StageTCP: TCPProbing {
    let reachable: Bool
    func connect(to endpoint: IntranetEndpoint, deadline: DispatchTime) async -> Bool { reachable }
}

final class LoginStageHandoffTests: XCTestCase {
    private func makeSnapshot(overrides: [String: Any] = [:],
                              forced: Set<ConfigKey> = [.adDomain, .kerberosRealm, .kdcOverrides, .ldapsHost]) -> ConfigSnapshot {
        var raw: [String: Any] = [
            "adDomain": "corp.example.test",
            "kerberosRealm": "CORP.EXAMPLE.TEST",
            "kdcOverrides": ["dc1.corp.example.test:88"],
            "ldapsHost": "dc1.corp.example.test",
            "networkTimeout": 4.0,
        ]
        for (k, v) in overrides { raw[k] = v }
        let parsed = KeyBridgeConfig.parse(raw)
        return ConfigSnapshot(config: parsed.config, forcedKeys: forced, issues: parsed.issues)
    }

    private func makeController(snapshot: ConfigSnapshot, mocks: StageMocks, online: Bool = true,
                                resetPolicy: KeychainResetPolicy = .deny, euid: uid_t = 0) -> (LoginStageController, AuditCollector) {
        let probe = IntranetReachabilityProbe(observer: StagePath(snapshot: .init(isSatisfied: online)),
                                              tcp: StageTCP(reachable: online))
        let routing = AuthRoutingDecisionEngine(network: probe, boot: MockBoot(args: ""))
        let audit = AuditCollector()
        let jit = LoginJITBackend(runner: mocks, directory: mocks, effectiveUID: { euid })
        let sync = LoginSyncBackend(verifier: mocks, updater: mocks, keychain: mocks,
                                    fileVault: mocks, resetPolicy: resetPolicy)
        let controller = LoginStageController(
            loadSnapshot: { snapshot },
            routing: routing,
            kerberos: { _, _, _ in mocks },
            directory: { _ in mocks },
            driftDetector: PasswordDriftDetector(verifier: mocks),
            isLocalAdmin: { _ in false },
            localSnapshot: { JITLocalSnapshot(users: ["bob": 501], usedUIDs: [501], homes: ["/Users/bob"]) },
            jitBackend: jit,
            syncBackend: sync,
            authorizeJIT: { JITWriteAuthorization.simulated(for: $0) },
            resetPolicy: resetPolicy,
            effectiveUID: { euid },
            audit: audit
        )
        return (controller, audit)
    }

    func testTwoStageDriftedSyncPreservesStageOrderBindsGUIDAndClearsVolatileHints() async throws {
        let mocks = StageMocks()
        let expectedGUID = UUID()
        mocks.configure { $0.drift = .drifted; $0.odGUID = expectedGUID }
        let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO()
        let prompt = MockPrompter { allowArchive in
            XCTAssertFalse(allowArchive)
            var bytes = Array("OldLocalPass!1".utf8)
            return .confirmed(try! SecureBuffer(consuming: &bytes))
        }

        await controller.runLogin(io: io, prompt: prompt)
        XCTAssertEqual(io.results, [.allow])
        XCTAssertNotNil(io.hints[LoginEngineHintKey.stageIntent])
        XCTAssertNotNil(io.hints[LoginEngineHintKey.oldCredential])

        await controller.runApply(io: io)
        XCTAssertEqual(io.results, [.allow, .allow])
        XCTAssertTrue(io.hints.isEmpty, "apply 结束后必须立即清除全部私有 volatile 键")
        XCTAssertEqual(mocks.stages, ["kerberos", "drift", "drift", "od", "keychain-reencrypt", "filevault"])
        XCTAssertEqual(mocks.verifiedGUID, expectedGUID)
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)
    }

    func testDriftedSyncCancelledReturnsUserCanceledWithoutLeavingHints() async {
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted }
        let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO()

        await controller.runLogin(io: io, prompt: MockPrompter { _ in .cancelled })
        XCTAssertEqual(io.results, [.userCanceled])
        XCTAssertTrue(io.hints.isEmpty)
    }

    func testTwoStageJITRespectsAllowJITAdminElevationDoubleGuard() async {
        let adminDN = "CN=Mac-Admins,OU=IT,DC=corp,DC=example,DC=test"
        // 1) 未开启 allowJITAdminElevation：即使命中 adminGroups 也强制建标准用户。
        do {
            let mocks = StageMocks()
            mocks.configure {
                $0.drift = .localAccountMissing
                $0.attributes = ADPasswordAttributes(userAccountControl: 0x0200, pwdLastSet: 133_500_000_000_000_000,
                                                     passwordExpiryTime: Int64.max, memberOf: [adminDN])
            }
            let snapshot = makeSnapshot(
                overrides: ["allowJITAdminElevation": false, "adminGroups": [adminDN]],
                forced: [.adDomain, .kerberosRealm, .kdcOverrides, .ldapsHost, .allowJITAdminElevation, .adminGroups]
            )
            let (controller, _) = makeController(snapshot: snapshot, mocks: mocks)
            let io = MockEngineIO()
            await controller.runLogin(io: io, prompt: MockPrompter { _ in .cancelled })
            await controller.runApply(io: io)
            XCTAssertEqual(mocks.createdPlan?.role, .standard)
            XCTAssertFalse(mocks.stages.contains("jit-admin"))
            XCTAssertTrue(io.hints.isEmpty)
        }
        // 2) 强制开启 allowJITAdminElevation 且命中 adminGroups：允许授予管理员角色。
        do {
            let mocks = StageMocks()
            mocks.configure {
                $0.drift = .localAccountMissing
                $0.attributes = ADPasswordAttributes(userAccountControl: 0x0200, pwdLastSet: 133_500_000_000_000_000,
                                                     passwordExpiryTime: Int64.max, memberOf: [adminDN])
            }
            let snapshot = makeSnapshot(
                overrides: ["allowJITAdminElevation": true, "adminGroups": [adminDN]],
                forced: [.adDomain, .kerberosRealm, .kdcOverrides, .ldapsHost, .allowJITAdminElevation, .adminGroups]
            )
            let (controller, _) = makeController(snapshot: snapshot, mocks: mocks)
            let io = MockEngineIO()
            await controller.runLogin(io: io, prompt: MockPrompter { _ in .cancelled })
            await controller.runApply(io: io)
            XCTAssertEqual(mocks.createdPlan?.role, .admin)
            XCTAssertTrue(mocks.stages.contains("jit-admin"))
            XCTAssertTrue(io.hints.isEmpty)
        }
    }

    func testApplyRejectsNonRootMismatchedUserAndExpiredIntentWhileClearingHints() async throws {
        // 非 root 直接拒绝写入并清零私有键
        do {
            let mocks = StageMocks()
            let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks, euid: 501)
            let io = MockEngineIO()
            let intent = LoginStageIntent(action: .syncReencrypt, username: "alice", deadline: .now() + .seconds(3))
            io.setRawHint(key: LoginEngineHintKey.stageIntent, bytes: Array(try intent.encode()))
            io.setRawHint(key: LoginEngineHintKey.oldCredential, bytes: Array("OldPass".utf8))
            await controller.runApply(io: io)
            XCTAssertEqual(io.results, [.allow])
            XCTAssertTrue(io.hints.isEmpty)
            XCTAssertTrue(mocks.stages.isEmpty)
            XCTAssertEqual(audit.recentEvents().last?.errorCode, .unauthorizedCaller)
        }
        // 用户名不匹配拒绝写入并清零私有键
        do {
            let mocks = StageMocks()
            let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks, euid: 0)
            let io = MockEngineIO(username: "mallory")
            let intent = LoginStageIntent(action: .syncReencrypt, username: "alice", deadline: .now() + .seconds(3))
            io.setRawHint(key: LoginEngineHintKey.stageIntent, bytes: Array(try intent.encode()))
            io.setRawHint(key: LoginEngineHintKey.oldCredential, bytes: Array("OldPass".utf8))
            await controller.runApply(io: io)
            XCTAssertEqual(io.results, [.allow])
            XCTAssertTrue(io.hints.isEmpty)
            XCTAssertTrue(mocks.stages.isEmpty)
            XCTAssertEqual(audit.recentEvents().last?.errorCode, .policyRejected)
        }
    }

    func testOfflineAndWrongPasswordDecisions() async {
        let mocks = StageMocks()
        let (offlineController, _) = makeController(snapshot: makeSnapshot(), mocks: mocks, online: false)
        let ioOffline = MockEngineIO()
        await offlineController.runLogin(io: ioOffline, prompt: MockPrompter { _ in .cancelled })
        XCTAssertEqual(ioOffline.results, [.allow])
        XCTAssertTrue(mocks.stages.isEmpty)

        mocks.configure { $0.kerberosError = KerberosError.incorrectPassword }
        let (onlineController, _) = makeController(snapshot: makeSnapshot(), mocks: mocks, online: true)
        let ioWrong = MockEngineIO()
        await onlineController.runLogin(io: ioWrong, prompt: MockPrompter { _ in .cancelled })
        XCTAssertEqual(ioWrong.results, [.deny])
        XCTAssertTrue(ioWrong.hints.isEmpty)
    }

    func testPrivilegedKeychainAdapterRejectsNonRootAndDebugAuthPluginJITTokenIsNil() throws {
        let adapter = PrivilegedUserKeychainAdapter(effectiveUID: { 501 },
                                                    switchIdentity: { _, _ in XCTFail("非 root 不得切换身份"); return -1 },
                                                    restoreIdentity: { 0 })
        var a = Array("old123".utf8), b = Array("new456".utf8)
        let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
        XCTAssertThrowsError(try adapter.reencrypt(username: "alice", oldPassword: old, newPassword: new)) { err in
            XCTAssertEqual(err as? KeychainSyncError, .wrongUserContext)
        }
        XCTAssertTrue(old.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertTrue(new.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })

        let plan = JITAccountPlan(shortName: "alice", displayName: "alice", uid: 502, role: .standard)
        XCTAssertNil(JITWriteAuthorization.acquireForAuthPlugin(for: plan))
    }
}
