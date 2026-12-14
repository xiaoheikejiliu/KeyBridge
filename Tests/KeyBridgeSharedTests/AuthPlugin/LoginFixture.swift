import Foundation
import os
import XCTest
@testable import KeyBridgeShared

/// 仅合成输入。禁止使用系统回调、网络、目录、用户钥匙串或实际写入令牌。
final class LoginFixture: Sendable {
    enum Scenario {
        case drift, inSync, missing, offline, safeMode, escape, unconfigured, probeTimeout
        case wrongPassword, kdcTimeout, lateSuccess, cancelled, archive, syncFailure, forwardFailure
        case promptTimeout, deactivated, stalledUpdate, cancelledUpdate, stalledJIT
    }
    let scenario: Scenario
    let releaseJIT = DispatchSemaphore(value: 0)
    private let gate = OSAllocatedUnfairLock<CheckedContinuation<Void, Never>?>(initialState: nil)
    var updateSuspended: Bool { gate.withLock { $0 != nil } }
    func resumeUpdate() {
        let continuation = gate.withLock { value in
            defer { value = nil }
            return value
        }
        continuation?.resume()
    }
    let username = "sampleuser"
    let accountGUID = UUID()
    let audit = AuditCollector(sink: SilentSink())
    private struct SilentSink: AuditSink { func record(_ event: AuditEvent) {} }
    private let trace = OSAllocatedUnfairLock(initialState: [String]())
    private let buffers = OSAllocatedUnfairLock(initialState: [SecureBuffer]())
    private let results = OSAllocatedUnfairLock(initialState: [LoginResult]())
    private let deadline = OSAllocatedUnfairLock<DispatchTime?>(initialState: nil)
    var steps: [String] { trace.withLock { $0 } }
    var delivered: [LoginResult] { results.withLock { $0 } }
    var probeDeadline: DispatchTime? { deadline.withLock { $0 } }
    func mark(_ step: String) { trace.withLock { $0.append(step) } }

    init(_ scenario: Scenario) { self.scenario = scenario }

    private func track(_ value: SecureBuffer) {
        buffers.withLock { $0.append(value) }
    }

    private func testBytes(previous: Bool = false) throws -> SecureBuffer {
        var bytes = Array((previous ? "synthetic-local" : "synthetic-domain").utf8)
        let value = try SecureBuffer(consuming: &bytes)
        XCTAssertTrue(bytes.allSatisfy { $0 == 0 })
        track(value)
        return value
    }

    func checkWiped(file: StaticString = #filePath, line: UInt = #line) {
        let seen = buffers.withLock { $0 }
        XCTAssertFalse(seen.isEmpty, file: file, line: line)
        for value in seen {
            XCTAssertTrue(value.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }, file: file, line: line)
        }
    }

    func run(groups: ADGroupPrivilegeMapper = .init(), resetPolicy: KeychainResetPolicy = .deny) async throws {
        let network = IntranetReachabilityProbe(observer: self, dns: self, tcp: self)
        let coordinator = LoginMechanismCoordinator(routing: .init(network: network, boot: self),
            directory: self, groups: groups, resetPolicy: resetPolicy, audit: audit)
        let short: [Scenario] = [.probeTimeout, .lateSuccess, .promptTimeout, .stalledUpdate, .stalledJIT]
        let timeout = short.contains(scenario) ? 0.18 : 1.0
        var values: [String: Any] = ["networkTimeout": timeout, "kdcOverrides": ["dc.example.test"]]
        if scenario != .unconfigured { values["kerberosRealm"] = "example.test" }
        let config = KeyBridgeConfig.parse(values)
        let snapshot = ConfigSnapshot(config: config.config, forcedKeys: [], issues: config.issues)
        let policy = try EmergencyEscapePolicy(enabled: true, adminAccounts: [username])
        let context = TestContext(fixture: self)
        let detector = PasswordDriftDetector(verifier: self)
        let sync = LoginSyncBackend(verifier: self, updater: self, keychain: self,
                                    fileVault: self, resetPolicy: resetPolicy)
        let previous: [Scenario] = [.drift, .syncFailure, .promptTimeout, .deactivated, .stalledUpdate, .cancelledUpdate]
        let session = try ProvidedAccountSession(username: username, input: testBytes(),
            previous: previous.contains(scenario) ? testBytes(previous: true) : nil,
            kerberos: { [self] remaining in
                XCTAssertGreaterThan(remaining, 0)
                if scenario == .lateSuccess { XCTAssertLessThan(remaining, 0.15) }
                return self
            }, detector: detector, sync: sync,
            jit: LoginJITBackend(runner: self, directory: self, effectiveUID: { 0 }),
            snapshot: { .init(users: [:], usedUIDs: [501], homes: []) },
            authorize: { plan in
                XCTAssertEqual(plan.role, .standard)
                XCTAssertEqual(plan.uid, 502)
                return .simulated(for: plan)
            })
        let start = ContinuousClock.now
        await coordinator.invoke(context: context, session: session, snapshot: snapshot, policy: policy,
                                 request: .init(isLocalAdministrator: scenario == .escape), prompt: self)
        XCTAssertLessThan(start.duration(to: .now), .seconds(5))
        XCTAssertEqual(delivered.count, 1)
        XCTAssertEqual(audit.recentEvents().count, 1)
        checkWiped()
    }

    private struct TestContext: LoginAuthorizationContext {
        let fixture: LoginFixture
        var username: String? { fixture.username }
        func forwardVerifiedIdentity() throws {
            if fixture.scenario == .forwardFailure { throw POSIXError(.EIO) }
            fixture.mark("forward")
        }
        func setResult(_ result: LoginResult) {
            fixture.checkWiped()
            fixture.results.withLock { $0.append(result) }
        }
    }
}

extension LoginFixture: NetworkPathObserver, BootArgumentsReading, TCPProbing, SRVQuerying {
    var snapshot: NetworkSnapshot? { .init(isSatisfied: scenario != .offline) }
    func updates() -> AsyncStream<NetworkSnapshot> { AsyncStream { $0.finish() } }
    func cancel() {}
    func bootArguments() throws -> String { scenario == .safeMode ? "-v -x" : "" }
    func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] {
        XCTFail("固定端点不得发起 DNS 查询")
        return []
    }
    func connect(to endpoint: IntranetEndpoint, deadline: DispatchTime) async -> Bool {
        mark("probe")
        self.deadline.withLock { $0 = deadline }
        if scenario == .probeTimeout { try? await Task.sleep(for: .seconds(2)) }
        if scenario == .lateSuccess { try? await Task.sleep(for: .milliseconds(30)) }
        return true
    }
}

extension LoginFixture: OldPasswordPrompting {
    func choose(allowArchive: Bool, deadline: DispatchTime) async throws -> OldPasswordChoice {
        mark("prompt")
        XCTAssertEqual(deadline, probeDeadline)
        if scenario == .promptTimeout || scenario == .deactivated { try? await Task.sleep(for: .seconds(2)) }
        if scenario == .cancelled { return .cancelled }
        if scenario == .archive { return .archiveAndRebuild }
        return .confirmed
    }
}

extension LoginFixture: KerberosClient, LDAPClient, LocalPasswordVerifier {
    func acquireTGT(principal: String, password: SecureBuffer) async throws {
        mark("tgt")
        track(password)
        XCTAssertEqual(principal, username + "@EXAMPLE.TEST")
        XCTAssertTrue(password.withUnsafeBytes { $0.elementsEqual("synthetic-domain".utf8) })
        switch scenario {
        case .wrongPassword: throw KerberosError.incorrectPassword
        case .kdcTimeout: throw KerberosError.timedOut
        case .lateSuccess:
            // 不合作的后端：忽略取消，逾期回报成功。
            await withCheckedContinuation { continuation in
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.28) { continuation.resume() }
            }
        default: break
        }
    }
    func renewIfNeeded(threshold: TimeInterval) async throws -> Bool { XCTFail(); return false }
    func ticketStatus() async throws -> TicketStatus { XCTFail(); return .missing }
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws { XCTFail() }
    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        mark("ldap")
        return .init(userAccountControl: 0x10000, memberOf: ["CN=Staff,DC=example,DC=test"])
    }
    func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
        mark("verify")
        track(password)
        switch scenario {
        case .missing, .stalledJIT: return .localAccountMissing
        case .inSync, .forwardFailure: return .inSync
        default: return .drifted
        }
    }
}

extension LoginFixture: LoginLocalUpdater, KeychainSyncAdapter, GUIDBoundFileVaultVerifier {
    func update(username: String, oldPassword: SecureBuffer?, newPassword: SecureBuffer,
                window: LoginWriteWindow) async throws(LocalUpdateError) -> UUID? {
        XCTAssertEqual(window.deadline, probeDeadline)
        if let oldPassword { track(oldPassword) }
        track(newPassword)
        if scenario == .stalledUpdate || scenario == .cancelledUpdate {
            await withCheckedContinuation { continuation in
                gate.withLock { $0 = continuation }
            }
            mark("resumed")
        }
        guard (try? window.check()) != nil else { mark("expired"); throw .timedOut }
        mark("od")
        if scenario == .syncFailure { throw .disconnected }
        return accountGUID
    }
    func reencrypt(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws(KeychainSyncError) {
        mark("keychain")
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.elementsEqual("synthetic-local".utf8) })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.elementsEqual("synthetic-domain".utf8) })
    }
    func archiveAndRebuild(username: String, newPassword: SecureBuffer) throws(KeychainSyncError) { mark("archive") }
    func verifyBinding(username: String, originalGUID: UUID?) -> FileVaultStatus {
        XCTAssertEqual(originalGUID, accountGUID)
        mark("vault")
        return originalGUID == accountGUID ? .membershipVerified : .identityUnknown
    }
    func verifyAndPlan(username: String) -> FileVaultStatus { XCTFail("缺少原身份"); return .identityUnknown }
}

extension LoginFixture: JITCommandRunner, JITDirectory {
    func run(_ command: JITCommand, authorization: JITWriteAuthorization, until deadline: DispatchTime) { mark("home") }
    func preflight(_ auth: JITWriteAuthorization) {
        if scenario == .stalledJIT {
            mark("preflight")
            _ = releaseJIT.wait(timeout: .now() + 2)
            mark("resumed")
        }
    }
    func create(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        XCTAssertLessThanOrEqual(deadline, try XCTUnwrap(probeDeadline))
        mark("create")
    }
    func prepareHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) {}
    func captureHome(_ auth: JITWriteAuthorization) {}
    func publishHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) { mark("publish") }
    func setAdmin(_ enabled: Bool, auth: JITWriteAuthorization, until deadline: DispatchTime) { XCTFail() }
    func setPassword(_ value: CFString, auth: JITWriteAuthorization, until deadline: DispatchTime) { mark("set") }
    func removeHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) { XCTFail() }
    func deleteAccount(_ auth: JITWriteAuthorization, until deadline: DispatchTime) { XCTFail() }
}
