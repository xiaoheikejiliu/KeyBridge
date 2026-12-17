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

    func prompt(username: String, allowArchive: Bool, host: LoginPromptHost,
                deadline: DispatchTime) async -> LoginOldPasswordChoice {
        onPrompt(username, host)
        // 模拟用户在提示框里花的时间。
        if delay > .zero { try? await Task.sleep(for: delay) }
        return makeChoice(allowArchive)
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
    }

    func configure(_ mutate: @Sendable (inout State) -> Void) { state.withLock(mutate) }
    var stages: [String] { state.withLock { $0.stages } }
    var createdPlan: JITAccountPlan? { state.withLock { $0.createdPlan } }
    var verifiedGUID: UUID? { state.withLock { $0.verifiedGUID } }

    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        defer { password.wipe() }
        let (err, delay) = state.withLock { s -> (Error?, Int) in
            s.stages.append("kerberos")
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
                                resetPolicy: KeychainResetPolicy = .deny, euid: uid_t = 0,
                                routingCreations: OSAllocatedUnfairLock<Int>? = nil,
                                promptTimeout: TimeInterval = LoginStageController.defaultOldPasswordPromptTimeout)
        -> (LoginStageController, AuditCollector) {
        let audit = AuditCollector()
        let jit = LoginJITBackend(runner: mocks, directory: mocks, effectiveUID: { euid }, lane: JITWriteLane())
        let sync = LoginSyncBackend(verifier: mocks, updater: mocks, keychain: mocks,
                                    fileVault: mocks, resetPolicy: resetPolicy)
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
            makeSyncBackend: { _ in sync },
            authorizeJIT: { JITWriteAuthorization.simulated(for: $0) },
            resetPolicy: resetPolicy,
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

    func testPrivilegedKeychainAdapterIsolatesThreadRejectsRestoreFailureAndNonRoot() throws {
        // 1) 非 root 拒绝并擦除缓冲区
        let nonRoot = PrivilegedUserKeychainAdapter(effectiveUID: { 501 },
                                                    switchIdentity: { _, _ in XCTFail("非 root 不得切换身份"); return -1 },
                                                    restoreIdentity: { 0 })
        var a = Array("old123".utf8), b = Array("new456".utf8)
        let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
        XCTAssertThrowsError(try nonRoot.reencrypt(username: "alice", oldPassword: old, newPassword: new)) { err in
            XCTAssertEqual(err as? KeychainSyncError, .wrongUserContext)
        }
        XCTAssertTrue(old.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        XCTAssertTrue(new.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })

        // 2) 必须在独立短寿命线程执行；即使操作成功，只要线程身份恢复失败也必须抛出 .wrongUserContext
        let callerThread = pthread_mach_thread_np(pthread_self())
        let workerDifferentThread = OSAllocatedUnfairLock(initialState: false)
        let restoreFailed = PrivilegedUserKeychainAdapter(
            effectiveUID: { 0 },
            switchIdentity: { _, _ in
                workerDifferentThread.withLock { $0 = pthread_mach_thread_np(pthread_self()) != callerThread }
                return 0
            },
            restoreIdentity: { -1 },
            lookupAccount: { _ in (uid: 501, gid: 20, home: "/Users/alice") },
            executeInContext: { _, _, _, _ in }
        )
        var c = Array("old123".utf8), d = Array("new456".utf8)
        let old2 = try SecureBuffer(consuming: &c), new2 = try SecureBuffer(consuming: &d)
        XCTAssertThrowsError(try restoreFailed.reencrypt(username: "alice", oldPassword: old2, newPassword: new2)) { err in
            XCTAssertEqual(err as? KeychainSyncError, .wrongUserContext)
        }
        XCTAssertTrue(workerDifferentThread.withLock { $0 }, "凭据切换必须在独立短寿命线程上执行")

        let plan = JITAccountPlan(shortName: "alice", displayName: "alice", uid: 502, role: .standard)
        XCTAssertNil(JITWriteAuthorization.acquireForAuthPlugin(for: plan))

        // 3) 钥匙串提交前窗口失效必须阻止写入且不调用 executeInContext
        let windowExpired = PrivilegedUserKeychainAdapter(
            effectiveUID: { 0 },
            switchIdentity: { _, _ in XCTFail("窗口已失效不应切换身份"); return 0 },
            restoreIdentity: { 0 },
            beforeCommit: { false },
            lookupAccount: { _ in (uid: 501, gid: 20, home: "/Users/alice") },
            executeInContext: { _, _, _, _ in XCTFail("窗口已失效不应执行钥匙串写入") }
        )
        var e = Array("old123".utf8), f = Array("new456".utf8)
        let old3 = try SecureBuffer(consuming: &e), new3 = try SecureBuffer(consuming: &f)
        XCTAssertThrowsError(try windowExpired.reencrypt(username: "alice", oldPassword: old3, newPassword: new3)) { err in
            XCTAssertEqual(err as? KeychainSyncError, .unavailable)
        }
    }
}
