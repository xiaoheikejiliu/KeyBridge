import Darwin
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

    func setRawHint(key: String, bytes: [UInt8]) {
        lock.withLock { $0.hints[key] = bytes }
    }

    /// 模拟系统在登录阶段和特权阶段之间改写上下文里的密码。
    func setContextSecret(key: String, value: String) {
        lock.withLock { $0.contextSecrets[key] = Array(value.utf8) }
    }

    func contextSecret(key: String) -> [UInt8]? {
        lock.withLock { $0.contextSecrets[key] }
    }

    func writeContextSecret(key: String, secret: SecureBuffer) throws {
        let copy = secret.withUnsafeBytes { Array($0) }
        lock.withLock { $0.contextSecrets[key] = copy }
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

    @discardableResult
    func clearHint(key: String) -> Bool {
        lock.withLock { s in
            s.clearedKeys.append(key)
            s.hints.removeValue(forKey: key)
        }
        return true
    }

    func setResult(_ result: LoginResult) {
        lock.withLock { $0.results.append(result) }
    }
}

private struct MockPrompter: LoginOldPasswordPrompting {
    var delay: Duration = .zero
    let onPrompt: @Sendable (String, LoginPromptHost) -> Void
    let makeChoice: @Sendable (Bool) -> LoginOldPasswordChoice

    init(delay: Duration = .zero, onPrompt: @escaping @Sendable (String, LoginPromptHost) -> Void = { _, _ in },
         makeChoice: @escaping @Sendable (Bool) -> LoginOldPasswordChoice) {
        self.delay = delay
        self.onPrompt = onPrompt
        self.makeChoice = makeChoice
    }

    func prompt(username: String, allowArchive: Bool, host: LoginPromptHost, deadline: DispatchTime,
                isCorrect: @escaping @Sendable (SecureBuffer) -> Bool) async -> LoginOldPasswordChoice {
        onPrompt(username, host)
        // 模拟用户在提示框里花的时间。
        if delay > .zero { try? await Task.sleep(for: delay) }
        return makeChoice(allowArchive)
    }
}

/// 像真实提示框一样：每次按确定都先问 isCorrect，答错就原地重输，直到答对才交出旧密码。
private final class RetryingPrompter: LoginOldPasswordPrompting, @unchecked Sendable {
    private let attempts: [String]
    private let lock = OSAllocatedUnfairLock(initialState: [Bool]())
    var checks: [Bool] { lock.withLock { $0 } }

    init(attempts: [String]) { self.attempts = attempts }

    func prompt(username: String, allowArchive: Bool, host: LoginPromptHost, deadline: DispatchTime,
                isCorrect: @escaping @Sendable (SecureBuffer) -> Bool) async -> LoginOldPasswordChoice {
        for attempt in attempts {
            var bytes = Array(attempt.utf8)
            guard let buffer = try? SecureBuffer(consuming: &bytes) else { return .failed }
            let accepted = isCorrect(buffer)
            lock.withLock { $0.append(accepted) }
            if accepted { return .confirmed(buffer) }
            buffer.wipe()
        }
        return .cancelled
    }
}

private final class StageMocks: KerberosClient, LDAPClient, LocalPasswordVerifier, LoginLocalUpdater,
                                KeychainSyncAdapter, GUIDBoundFileVaultVerifier, JITCommandRunner, JITDirectory,
                                @unchecked Sendable {
    private let state = OSAllocatedUnfairLock(initialState: State())
    struct State {
        var kerberosError: Error?
        var kerberosDelayMs: Int = 0
        var drift: PasswordDrift = .inSync
        var attributes = ADPasswordAttributes(userAccountControl: 0x0200, pwdLastSet: 133_500_000_000_000_000,
                                              passwordExpiryTime: Int64.max, memberOf: [])
        var odGUID: UUID? = UUID()
        var stages: [String] = []
        var createdPlan: JITAccountPlan?
        var verifiedGUID: UUID?
        /// 设置后，KDC 只认这个密码。
        var adPassword: [UInt8]?
        var odNewPassword: [UInt8]?
        var odFails = false
        /// 设置后，本机只认这个密码（其他一律算 drifted）。
        var localPassword: [UInt8]?
    }

    func configure(_ mutate: @Sendable (inout State) -> Void) { state.withLock(mutate) }
    var stages: [String] { state.withLock { $0.stages } }
    var createdPlan: JITAccountPlan? { state.withLock { $0.createdPlan } }
    var verifiedGUID: UUID? { state.withLock { $0.verifiedGUID } }
    var odNewPassword: [UInt8]? { state.withLock { $0.odNewPassword } }

    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        defer { password.wipe() }
        let given = password.withUnsafeBytes { Array($0) }
        let (err, delay) = state.withLock { s -> (Error?, Int) in
            s.stages.append("kerberos")
            if let expected = s.adPassword, expected != given { return (KerberosError.incorrectPassword, 0) }
            return (s.kerberosError, s.kerberosDelayMs)
        }
        if delay > 0 { try await Task.sleep(for: .milliseconds(delay)) }
        if let err { throw err }
    }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws { old.wipe(); new.wipe() }
    func ticketStatus() async throws -> TicketStatus { .missing }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { false }

    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        state.withLock { $0.stages.append("ldap"); return $0.attributes }
    }

    func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
        defer { password.wipe() }
        let given = password.withUnsafeBytes { Array($0) }
        return state.withLock { s in
            s.stages.append("drift")
            if let local = s.localPassword { return given == local ? .inSync : .drifted }
            return s.drift
        }
    }

    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID? {
        defer { oldPassword?.wipe(); newPassword.wipe() }
        let given = newPassword.withUnsafeBytes { Array($0) }
        let fails = state.withLock { s -> Bool in
            s.stages.append("od")
            if !s.odFails { s.odNewPassword = given }
            return s.odFails
        }
        if fails { throw .rejected }
        return state.withLock { $0.odGUID }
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
                                adminConfigured: OSAllocatedUnfairLock<Bool> = .init(initialState: false), euid: uid_t = 0,
                                routingCreations: OSAllocatedUnfairLock<Int>? = nil,
                                promptTimeout: TimeInterval = LoginStageController.defaultOldPasswordPromptTimeout)
        -> (LoginStageController, AuditCollector) {
        let audit = AuditCollector()
        let jit = LoginJITBackend(runner: mocks, directory: mocks, effectiveUID: { euid }, lane: JITWriteLane())
        let controller = LoginStageController(
            loadSnapshot: { snapshot },
            makeRouting: {
                routingCreations?.withLock { $0 += 1 }
                let probe = IntranetReachabilityProbe(observer: StagePath(snapshot: .init(isSatisfied: online)),
                                                      tcp: StageTCP(reachable: online))
                return AuthRoutingDecisionEngine(network: probe, boot: MockBoot(args: ""))
            },
            kerberos: { _, _, _ in mocks },
            directory: { _ in mocks },
            driftDetector: PasswordDriftDetector(verifier: mocks),
            isLocalAdmin: { _ in false },
            localSnapshot: { JITLocalSnapshot(users: ["bob": 501], usedUIDs: [501], homes: ["/Users/bob"]) },
            jitBackend: jit,
            makeSyncBackend: { _, policy in
                LoginSyncBackend(verifier: mocks, updater: mocks, keychain: mocks, fileVault: mocks, resetPolicy: policy)
            },
            authorizeJIT: { JITWriteAuthorization.simulated(for: $0) },
            resetPolicy: { snapshot in
                LoginStageController.effectiveResetPolicy(config: snapshot.config,
                                                          adminConfigured: adminConfigured.withLock { $0 })
            },
            effectiveUID: { euid },
            audit: audit,
            oldPasswordPromptTimeout: promptTimeout
        )
        return (controller, audit)
    }

    func testTwoStageDriftedSyncReverifiesADInApplyPreservesStageOrderAndClearsHints() async throws {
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
        // login 阶段做 1 次 kerberos+drift；apply 阶段独立向 AD 复验 kerberos 后再按 OD→Keychain→FileVault 执行。
        XCTAssertEqual(mocks.stages, ["kerberos", "drift", "kerberos", "drift", "od", "keychain-reencrypt", "filevault"])
        XCTAssertEqual(mocks.verifiedGUID, expectedGUID)
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)
    }

    /// 开了 FileVault、开机解锁后第一次登录：系统在登录阶段之后把上下文里的密码换成了解锁磁盘用的旧密码（2026-12-17 虚拟机实测）。
    /// 特权阶段要用登录阶段已向 AD 验证过的新密码，同步成功后再把新密码写回上下文，后面的本地认证和钥匙串解锁才对得上。
    func testApplyUsesLoginVerifiedPasswordWhenSystemSwapsContextPassword() async throws {
        let newPassword = "NewDomainPass!123", oldPassword = "OldLocalPass!1"
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted; $0.odGUID = UUID(); $0.adPassword = Array(newPassword.utf8) }
        let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO(password: newPassword)
        let prompt = MockPrompter { _ in
            var bytes = Array(oldPassword.utf8)
            return .confirmed(try! SecureBuffer(consuming: &bytes))
        }

        await controller.runLogin(io: io, prompt: prompt)
        io.setContextSecret(key: LoginEngineHintKey.environmentPassword, value: oldPassword)
        await controller.runApply(io: io)

        XCTAssertEqual(mocks.stages, ["kerberos", "drift", "kerberos", "drift", "od", "keychain-reencrypt", "filevault"])
        XCTAssertEqual(mocks.odNewPassword, Array(newPassword.utf8))
        XCTAssertEqual(io.contextSecret(key: LoginEngineHintKey.environmentPassword), Array(newPassword.utf8))
        XCTAssertTrue(io.hints.isEmpty, "新密码交接 Hint 用完必须清掉")
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)
    }

    /// 本地密码没改成功时不能动上下文：保持系统原样，按原来的 fail-open 处理。
    /// 忘了旧密码：MDM 打开 allowKeychainReset 且保存了管理员凭据时，提示框提供「忘了旧密码」；
    /// 选了它，特权阶段不带旧密码改本地密码（由管理员凭据重置），归档旧钥匙串并新建，再核对 FileVault。
    func testForgottenOldPasswordResetsLocallyAndRebuildsKeychainWhenAdminIsSaved() async throws {
        let newPassword = "NewDomainPass2"
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted; $0.odGUID = UUID(); $0.adPassword = Array(newPassword.utf8) }
        let (controller, audit) = makeController(snapshot: makeSnapshot(overrides: ["allowKeychainReset": true]),
                                                 mocks: mocks, adminConfigured: .init(initialState: true))
        let io = MockEngineIO()
        io.setContextSecret(key: LoginEngineHintKey.environmentPassword, value: newPassword)
        let prompt = MockPrompter { allowArchive in
            XCTAssertTrue(allowArchive)
            return .archiveAndRebuild
        }

        await controller.runLogin(io: io, prompt: prompt)
        XCTAssertNotNil(io.hints[LoginEngineHintKey.stageIntent])
        XCTAssertNil(io.hints[LoginEngineHintKey.oldCredential])

        await controller.runApply(io: io)
        XCTAssertEqual(mocks.stages, ["kerberos", "drift", "kerberos", "drift", "od", "keychain-archive", "filevault"])
        XCTAssertEqual(mocks.odNewPassword, Array(newPassword.utf8))
        XCTAssertEqual(io.contextSecret(key: LoginEngineHintKey.environmentPassword), Array(newPassword.utf8))
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)
    }

    /// 只开策略、没保存管理员，或者只保存了管理员、策略没开：都不提供「忘了旧密码」。
    func testForgottenOldPasswordNeedsBothPolicyAndSavedAdmin() async {
        for (policy, admin) in [(true, false), (false, true)] {
            let mocks = StageMocks()
            mocks.configure { $0.drift = .drifted }
            let (controller, _) = makeController(snapshot: makeSnapshot(overrides: ["allowKeychainReset": policy]),
                                                 mocks: mocks, adminConfigured: .init(initialState: admin))
            let offered = OSAllocatedUnfairLock(initialState: [Bool]())
            let prompt = MockPrompter { allowArchive in
                offered.withLock { $0.append(allowArchive) }
                return .cancelled
            }
            await controller.runLogin(io: MockEngineIO(), prompt: prompt)
            XCTAssertEqual(offered.withLock { $0 }, [false], "policy=\(policy) admin=\(admin)")
        }
    }

    /// 登录阶段之后管理员凭据被删掉：特权阶段按当时的状态重新判断，拒绝执行，不改任何东西。
    func testForgottenOldPasswordIsRejectedInApplyWhenAdminWasRemovedMeanwhile() async {
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted; $0.odGUID = UUID() }
        let admin = OSAllocatedUnfairLock(initialState: true)
        let (controller, audit) = makeController(snapshot: makeSnapshot(overrides: ["allowKeychainReset": true]),
                                                 mocks: mocks, adminConfigured: admin)
        let io = MockEngineIO()
        await controller.runLogin(io: io, prompt: MockPrompter { _ in .archiveAndRebuild })
        admin.withLock { $0 = false }
        await controller.runApply(io: io)
        XCTAssertFalse(mocks.stages.contains("od"))
        XCTAssertEqual(audit.recentEvents().last?.errorCode, .policyRejected)
    }

    /// 2026-12-18 虚拟机实测：旧密码输错后照样交给特权阶段，改本地密码失败，登录卡在提示框上且没有任何提示。
    /// 旧密码必须先在本机核对，错了就在提示框里重输，不能交出去。
    func testWrongOldPasswordIsAskedAgainBeforeHandoff() async throws {
        let oldPassword = "OldLocalPass1"
        let newPassword = "NewDomainPass2"
        let mocks = StageMocks()
        mocks.configure {
            $0.localPassword = Array(oldPassword.utf8)
            $0.adPassword = Array(newPassword.utf8)
            $0.odGUID = UUID()
        }
        let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO()
        io.setContextSecret(key: LoginEngineHintKey.environmentPassword, value: newPassword)
        let prompt = RetryingPrompter(attempts: ["WrongGuess9", oldPassword])

        await controller.runLogin(io: io, prompt: prompt)
        XCTAssertEqual(prompt.checks, [false, true])
        XCTAssertEqual(io.hints[LoginEngineHintKey.oldCredential], Array(oldPassword.utf8))

        await controller.runApply(io: io)
        XCTAssertEqual(mocks.odNewPassword, Array(newPassword.utf8))
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)
    }

    func testFailedLocalUpdateLeavesContextPasswordAlone() async throws {
        let newPassword = "NewDomainPass!123", oldPassword = "OldLocalPass!1"
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted; $0.odFails = true; $0.adPassword = Array(newPassword.utf8) }
        let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO(password: newPassword)
        let prompt = MockPrompter { _ in
            var bytes = Array(oldPassword.utf8)
            return .confirmed(try! SecureBuffer(consuming: &bytes))
        }

        await controller.runLogin(io: io, prompt: prompt)
        io.setContextSecret(key: LoginEngineHintKey.environmentPassword, value: oldPassword)
        await controller.runApply(io: io)

        XCTAssertEqual(io.contextSecret(key: LoginEngineHintKey.environmentPassword), Array(oldPassword.utf8))
        XCTAssertTrue(io.hints.isEmpty)
    }

    func testOldPasswordPromptHasItsOwnTimeLimitOutsideTheNetworkBudget() async throws {
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted }
        // 网络预算 0.5 秒；用户花 1 秒输入旧密码，handoff 仍须提交，apply 仍须完成同步。
        let (controller, audit) = makeController(snapshot: makeSnapshot(overrides: ["networkTimeout": 0.5]), mocks: mocks)
        let io = MockEngineIO()
        let prompt = MockPrompter(delay: .seconds(1)) { _ in
            var bytes = Array("OldLocalPass!1".utf8)
            return .confirmed(try! SecureBuffer(consuming: &bytes))
        }
        await controller.runLogin(io: io, prompt: prompt)
        XCTAssertEqual(io.results, [.allow])
        XCTAssertNotNil(io.hints[LoginEngineHintKey.stageIntent], "用户输入耗时超过网络预算也必须提交 handoff")
        XCTAssertNotNil(io.hints[LoginEngineHintKey.oldCredential])
        await controller.runApply(io: io)
        XCTAssertEqual(audit.recentEvents().last?.kind, .passwordSync)
        XCTAssertEqual(audit.recentEvents().last?.outcome, .success)

        // 超过提示框自己的时限：fail-open 放行，不留任何 Hint。
        let (strict, strictAudit) = makeController(snapshot: makeSnapshot(), mocks: mocks, promptTimeout: 0.2)
        let late = MockEngineIO()
        await strict.runLogin(io: late, prompt: prompt)
        XCTAssertEqual(late.results, [.allow])
        XCTAssertTrue(late.hints.isEmpty)
        XCTAssertEqual(strictAudit.recentEvents().last?.errorCode, .timedOut)
    }

    func testDriftPromptTellsTheLoginWindowWhichUserItIsAndClearsThatAfterwards() async {
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted }
        let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let seen = OSAllocatedUnfairLock(initialState: [(host: LoginPromptHost, suggested: [UInt8]?)]())

        // 真实登录窗口：SecurityAgent 写入的 authorize-right 带结尾 NUL。
        let io = MockEngineIO()
        io.setRawHint(key: LoginEngineHintKey.authorizeRight, bytes: Array("system.login.console".utf8) + [0])
        await controller.runLogin(io: io, prompt: MockPrompter(onPrompt: { _, host in
            let suggested = io.hints[LoginEngineHintKey.suggestedUser]
            seen.withLock { $0.append((host, suggested)) }
        }) { _ in .cancelled })
        // 登录窗口按 suggested-user 显示插件界面上方的用户；不写就显示上一个登录的人。
        XCTAssertEqual(seen.withLock { $0.first?.host }, .loginWindow)
        XCTAssertEqual(seen.withLock { $0.first?.suggested }, Array("alice".utf8) + [0])
        XCTAssertNil(io.hints[LoginEngineHintKey.suggestedUser], "提示框结束后要清掉，免得重试登录时用户列表只剩一个人")
        XCTAssertTrue(io.clearedKeys.contains(LoginEngineHintKey.suggestedUser))

        // 其他授权（实验室测试入口、普通认证对话框）按对话框样式显示。
        let dialog = MockEngineIO()
        dialog.setRawHint(key: LoginEngineHintKey.authorizeRight, bytes: Array("com.keybridge.lab.login".utf8))
        await controller.runLogin(io: dialog, prompt: MockPrompter(onPrompt: { _, host in
            seen.withLock { $0.append((host, nil)) }
        }) { _ in .cancelled })
        await controller.runLogin(io: MockEngineIO(), prompt: MockPrompter(onPrompt: { _, host in
            seen.withLock { $0.append((host, nil)) }
        }) { _ in .cancelled })
        XCTAssertEqual(seen.withLock { $0.map(\.host) }, [.loginWindow, .dialog, .dialog])
    }

    func testDriftedPromptDistinguishesUserCancelFromInternalFailure() async {
        let mocks = StageMocks()
        mocks.configure { $0.drift = .drifted }
        let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks)

        let ioCancel = MockEngineIO()
        await controller.runLogin(io: ioCancel, prompt: MockPrompter { _ in .cancelled })
        XCTAssertEqual(ioCancel.results, [.userCanceled])
        XCTAssertTrue(ioCancel.hints.isEmpty)

        // 内部错误/空输入/分配失败必须 fail-open 返回 .allow，绝不能冒充用户取消。
        let ioFail = MockEngineIO()
        await controller.runLogin(io: ioFail, prompt: MockPrompter { _ in .failed })
        XCTAssertEqual(ioFail.results, [.allow])
        XCTAssertTrue(ioFail.hints.isEmpty)
    }

    func testForgedApplyHintCannotBypassPrivilegedADReverificationOrElevate() async throws {
        // 即使伪造了 jitProvision Hint 且不经过 login，apply 也会亲自调用 Kerberos 验证；AD 拒绝时绝不建号。
        let mocks = StageMocks()
        mocks.configure { $0.kerberosError = KerberosError.incorrectPassword }
        let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks)
        let io = MockEngineIO()
        let forged = LoginStageIntent(action: .jitProvision, username: "alice", deadline: .now() + .seconds(3))
        io.setRawHint(key: LoginEngineHintKey.stageIntent, bytes: Array(try forged.encode()))

        await controller.runApply(io: io)
        XCTAssertEqual(io.results, [.allow])
        XCTAssertTrue(io.hints.isEmpty)
        XCTAssertNil(mocks.createdPlan)
        XCTAssertEqual(mocks.stages, ["kerberos"])
        XCTAssertEqual(audit.recentEvents().last?.errorCode, .authenticationFailed)
    }

    func testTwoStageJITRespectsAllowJITAdminElevationDoubleGuardAndFetchesAuthoritativeLDAPInApply() async {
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
            // login 和 apply 两阶段各拉一次权威 LDAPS，apply 不采信 Hint 里的组成员。
            XCTAssertEqual(mocks.stages.filter { $0 == "ldap" }.count, 2)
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
        // 3) AD 密码已过期（pwdLastSet == 0）拒绝 JIT 建号。
        do {
            let mocks = StageMocks()
            mocks.configure {
                $0.drift = .localAccountMissing
                $0.attributes = ADPasswordAttributes(userAccountControl: 0x0200, pwdLastSet: 0,
                                                     passwordExpiryTime: Int64.max, memberOf: [])
            }
            let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks)
            let io = MockEngineIO()
            await controller.runLogin(io: io, prompt: MockPrompter { _ in .cancelled })
            XCTAssertEqual(io.results, [.deny])
            XCTAssertTrue(io.hints.isEmpty)
        }
    }

    func testApplyRejectsNonRootMismatchedUserExpiredAndTimedOutWorkWithoutInitializingNetworkOnIdleApply() async throws {
        // 无意图 apply 不初始化网络观察器
        do {
            let routingCount = OSAllocatedUnfairLock(initialState: 0)
            let mocks = StageMocks()
            let (controller, _) = makeController(snapshot: makeSnapshot(), mocks: mocks, routingCreations: routingCount)
            let io = MockEngineIO()
            await controller.runApply(io: io)
            XCTAssertEqual(io.results, [.allow])
            XCTAssertEqual(routingCount.withLock { $0 }, 0)
        }
        // 非 root 拒绝写入并清零私有键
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
        // 已过期意图立即拒绝并清零私有键
        do {
            let mocks = StageMocks()
            let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks, euid: 0)
            let io = MockEngineIO()
            let expired = LoginStageIntent(action: .jitProvision, username: "alice", deadline: .now() - .seconds(1))
            io.setRawHint(key: LoginEngineHintKey.stageIntent, bytes: Array(try expired.encode()))
            await controller.runApply(io: io)
            XCTAssertEqual(io.results, [.allow])
            XCTAssertTrue(io.hints.isEmpty)
            XCTAssertTrue(mocks.stages.isEmpty)
            XCTAssertEqual(audit.recentEvents().last?.errorCode, .timedOut)
        }
        // apply 执行期间挂起超出剩余预算时，外层硬截止必须及时 fail-open 返回 .allow
        do {
            let mocks = StageMocks()
            mocks.configure { $0.kerberosDelayMs = 1500 }
            let (controller, audit) = makeController(snapshot: makeSnapshot(), mocks: mocks, euid: 0)
            let io = MockEngineIO()
            let tight = LoginStageIntent(action: .jitProvision, username: "alice", deadline: .now() + .milliseconds(220))
            io.setRawHint(key: LoginEngineHintKey.stageIntent, bytes: Array(try tight.encode()))
            let start = ContinuousClock.now
            await controller.runApply(io: io)
            XCTAssertLessThan(start.duration(to: .now), .milliseconds(900))
            XCTAssertEqual(io.results, [.allow])
            XCTAssertTrue(io.hints.isEmpty)
            XCTAssertEqual(audit.recentEvents().last?.errorCode, .timedOut)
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

    func testAuthPluginCannotAcquireJITWriteAuthorization() {
        let plan = JITAccountPlan(shortName: "alice", displayName: "alice", uid: 502, role: .standard)
        XCTAssertNil(JITWriteAuthorization.acquireForAuthPlugin(for: plan))
    }
}
