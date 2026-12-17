import Foundation
import XCTest
import os
@_spi(Daemon) @testable import KeyBridgeShared

final class MockAccounts: LocalAccountService {
    static let guid = UUID()
    let currentGUID = OSAllocatedUnfairLock(initialState: Optional(guid))
    let stages = OSAllocatedUnfairLock(initialState: [String]())
    let captured = OSAllocatedUnfairLock(initialState: [SecureBuffer]())
    let entered = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)

    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer,
                        afterChange: (UUID?) -> Void) throws {
        stages.withLock { $0.append("OD") }
        XCTAssertEqual(callerUID, geteuid())
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.elementsEqual([1, 2, 3]) })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.elementsEqual(repeatElement(UInt8(4), count: 128)) })
        captured.withLock { $0 = [oldPassword, newPassword] }
        entered.signal()
        switch username {
        case "alice": oldPassword.wipe(); newPassword.wipe()
        case "blocked": throw KeyBridgeXPCError.rateLimited
        case "slow": _ = release.wait(timeout: .now() + 3)
        default: throw NSError(domain: "private-details", code: 42)
        }
        afterChange(currentGUID.withLock { $0 })
    }

    func withAuthorizedGUID(username: String, callerUID: uid_t, perform: (UUID?) throws -> Void) throws {
        XCTAssertEqual(callerUID, geteuid())
        XCTAssertEqual(username, "alice")
        stages.withLock { $0.append("FileVault") }
        try perform(currentGUID.withLock { $0 })
    }
}

/// 只有测试 target 中的匿名 listener 导出未设置签名要求的连接。
final class AnonymousServer: NSObject, NSXPCListenerDelegate {
    let accounts: MockAccounts
    let listener = NSXPCListener.anonymous()
    let status: DaemonHealth
    let reject: Bool

    let audit = AuditCollector()
    let endpoint: DaemonEndpoint

    init(isRoot: Bool = true, reject: Bool = false, aggregator: MDMHealthAggregator? = nil,
         verifier: @escaping DaemonEndpoint.Verifier = { _, _, _, _ in .membershipVerified }) {
        accounts = MockAccounts()
        status = DaemonHealth(version: "0.1.0", isRoot: isRoot)
        endpoint = try! DaemonEndpoint(health: status, accounts: accounts, audit: audit, aggregator: aggregator, verifier: verifier)
        self.reject = reject
        super.init()
        listener.delegate = self
        listener.activate()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard !reject else { return false }
        connection.exportedInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        connection.exportedObject = endpoint
        connection.activate()
        return true
    }

    func client(timeout: TimeInterval = 2) -> DaemonClient {
        let endpoint = listener.endpoint
        return DaemonClient(timeout: timeout) { NSXPCConnection(listenerEndpoint: endpoint) }
    }
}

private func change(_ client: DaemonClient, username: String, transaction: UUID? = nil, vault: Bool = false) async throws {
    var a: [UInt8] = [1, 2, 3], b = [UInt8](repeating: 4, count: 128)
    let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
    defer { assertWiped([old, new]) }
    if let transaction {
        if vault { try await client.syncFileVault(username: username, oldPassword: old, newPassword: new, transaction: transaction) }
        else { try await client.syncLocalPassword(username: username, oldPassword: old, newPassword: new, transaction: transaction) }
    } else { try await client.syncLocalPassword(username: username, oldPassword: old, newPassword: new) }
}

private func assertWiped(_ buffers: [SecureBuffer]) {
    XCTAssertEqual(buffers.count, 2)
    for buffer in buffers {
        XCTAssertTrue(buffer.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
    }
}

/// 在激活时同步模拟系统中断，检查处理器返回前已废弃连接，而非仅靠 request 的 defer。
private final class InterruptedConnection: NSXPCConnection {
    private var invalidated = false

    override func activate() {
        super.activate()
        interruptionHandler?()
        XCTAssertTrue(invalidated)
    }

    override func invalidate() {
        invalidated = true
        super.invalidate()
    }
}

private final class VaultFixture: FileVaultReading, CredentialedFileVaultRefresher {
    let guid = MockAccounts.guid
    let repair: Bool
    let buffers = OSAllocatedUnfairLock(initialState: [SecureBuffer]())
    init(repair: Bool) { self.repair = repair }

    func read(_ command: FileVaultRead) -> String? {
        switch command {
        case .status: "FileVault is On."
        case .token: "Secure token is \(buffers.withLock { $0.isEmpty } ? "DISABLED" : "ENABLED") for user alice"
        case .cryptoUsers: "Cryptographic users for disk (1 found)\n+-- \(guid)\nType: Local Open Directory User"
        }
    }

    func refresh(authorization: consuming FileVaultWriteAuthorization, old: SecureBuffer, new: SecureBuffer) -> Bool {
        XCTAssertEqual(authorization.plan, .secureToken)
        XCTAssertEqual(authorization.guid, guid)
        XCTAssertTrue(old.withUnsafeBytes { $0.elementsEqual([1, 2, 3]) })
        XCTAssertTrue(new.withUnsafeBytes { $0.elementsEqual(repeatElement(UInt8(4), count: 128)) })
        buffers.withLock { $0 += [old, new] }
        return repair
    }
}

/// 模拟离线内网：XPC 双向验签要等 trustd 的联网吊销检查超时，首个回复要晚几秒才到。
private final class SlowHandshakeServer: NSObject, NSXPCListenerDelegate, KeyBridgeDaemonXPC {
    let inner = AnonymousServer()
    let listener = NSXPCListener.anonymous()
    let delay: TimeInterval

    init(delay: TimeInterval) {
        self.delay = delay
        super.init()
        listener.delegate = self
        listener.activate()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        connection.exportedObject = self
        connection.activate()
        return true
    }

    func client(timeout: TimeInterval, handshakeTimeout: TimeInterval) -> DaemonClient {
        let endpoint = listener.endpoint
        return DaemonClient(timeout: timeout, handshakeTimeout: handshakeTimeout) { NSXPCConnection(listenerEndpoint: endpoint) }
    }

    func ping(withReply reply: @escaping (Data) -> Void) {
        Thread.sleep(forTimeInterval: delay)
        inner.endpoint.ping(withReply: reply)
    }
    func health(withReply reply: @escaping (Data) -> Void) {
        Thread.sleep(forTimeInterval: delay)
        inner.endpoint.health(withReply: reply)
    }
    func reportAgentHealth(_ payload: Data, withReply reply: @escaping (Data?) -> Void) {
        inner.endpoint.reportAgentHealth(payload, withReply: reply)
    }
    func syncLocalPassword(username: String, oldPassword: Data, newPassword: Data, transaction: UUID?,
                           withReply reply: @escaping (Data?) -> Void) {
        inner.endpoint.syncLocalPassword(username: username, oldPassword: oldPassword, newPassword: newPassword,
                                         transaction: transaction, withReply: reply)
    }
    func syncFileVault(username: String, oldPassword: Data, newPassword: Data, transaction: UUID,
                       withReply reply: @escaping (Data?) -> Void) {
        inner.endpoint.syncFileVault(username: username, oldPassword: oldPassword, newPassword: newPassword,
                                     transaction: transaction, withReply: reply)
    }

    func invalidate() {
        listener.invalidate()
        inner.listener.invalidate()
    }
}

final class DaemonRoundTripTests: XCTestCase {
    func testControlledRefreshKeepsIndependentCredentialsAndWipesBeforeReply() async throws {
        for repair in [true, false] {
            let fixture = VaultFixture(repair: repair)
            let server = AnonymousServer { name, guid, old, new in
                SystemFileVaultVerifier(runner: fixture, guid: { _ in fixture.guid },
                    gate: { .init(uid: 0, authorized: true, trustedDaemon: true) },
                    refresher: RequestRefresher(odGUID: guid, backend: fixture, old: old, new: new)).verifyAndPlan(username: name, expectedGUID: guid)
            }
            defer { server.listener.invalidate() }
            let id = UUID()
            try await change(server.client(), username: "alice", transaction: id)
            XCTAssertTrue(fixture.buffers.withLock { $0.isEmpty })
            do { try await change(server.client(), username: "alice", transaction: id, vault: true); XCTAssertTrue(repair) }
            catch { XCTAssertFalse(repair); XCTAssertEqual(error as? KeyBridgeXPCError, .fileVaultSyncFailed) }
            assertWiped(fixture.buffers.withLock { $0 })
            assertWiped(server.accounts.captured.withLock { $0 })
            let event = try XCTUnwrap(server.audit.recentEvents().last)
            XCTAssertEqual(event.outcome, repair ? .success : .degraded)
            XCTAssertEqual(event.errorCode, repair ? nil : .fileVaultRefreshFailed)
            XCTAssertFalse(String(decoding: try server.audit.diagnosticJSON(), as: UTF8.self).contains("alice"))
        }
    }

    func testDisabledAndUnknownAreNotRefreshSuccess() async throws {
        for status: FileVaultStatus in [.disabled, .statusUnknown] {
            let server = AnonymousServer { _, _, _, _ in status }
            defer { server.listener.invalidate() }
            let id = UUID()
            try await change(server.client(), username: "alice", transaction: id)
            do { try await change(server.client(), username: "alice", transaction: id, vault: true); XCTAssertEqual(status, .disabled) }
            catch { XCTAssertEqual(error as? KeyBridgeXPCError, .fileVaultSyncFailed); XCTAssertEqual(status, .statusUnknown) }
            XCTAssertEqual(server.audit.recentEvents().last?.errorCode, status == .disabled ? nil : .fileVaultVerificationFailed)
        }
    }

    func testMembershipRequiresOriginalGUIDAcrossConnections() async throws {
        for original in [nil, MockAccounts.guid] {
            let server = AnonymousServer { _, _, _, _ in XCTFail("身份变更不得进入成员资格快速路径"); return .membershipVerified }
            defer { server.listener.invalidate() }
            server.accounts.currentGUID.withLock { $0 = original }
            let id = UUID()
            try await change(server.client(), username: "alice", transaction: id)
            server.accounts.currentGUID.withLock { $0 = UUID() }
            do { try await change(server.client(), username: "alice", transaction: id, vault: true); XCTFail() }
            catch { XCTAssertEqual(error as? KeyBridgeXPCError, .fileVaultSyncFailed) }
            XCTAssertEqual(server.audit.recentEvents().last?.errorCode, .fileVaultVerificationFailed)
        }
    }

    func testVaultBindingIsTransactionSpecificAndSingleUse() async throws {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        let id = UUID(), client = server.client()
        try await change(client, username: "alice", transaction: id)
        for (transaction, allowed) in [(UUID(), false), (id, true), (id, false)] {
            do { try await change(client, username: "alice", transaction: transaction, vault: true); XCTAssertTrue(allowed) }
            catch { XCTAssertFalse(allowed); XCTAssertEqual(error as? KeyBridgeXPCError, .fileVaultSyncFailed) }
        }
    }

    func testInvalidHealthReportsDoNotPublish() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let aggregator = MDMHealthAggregator(clientVersion: "0.1.0", reporter: .init(destination: file))
        let endpoint = try DaemonEndpoint(version: "0.1.0", aggregator: aggregator)
        for payload in [Data(repeating: 32, count: 4097), Data("private-text".utf8),
                        Data(#"{"networkMode":"online","kerberosStatus":"healthy","password":"secret"}"#.utf8)] {
            endpoint.reportAgentHealth(payload) { failure in
                XCTAssertEqual(failure, try? JSONEncoder().encode(KeyBridgeXPCError.invalidHealthReport))
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }

    func testHealthRoundTripConcurrentAndCancelledReports() async throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let aggregator = MDMHealthAggregator(clientVersion: "0.1.0", reporter: .init(destination: file))
        let server = AnonymousServer(aggregator: aggregator)
        defer { server.listener.invalidate() }
        let client = server.client()
        let a = try AgentHealthReport(kerberosStatus: .expired, networkMode: .online, recentErrorCode: .authenticationFailed)
        let b = try AgentHealthReport(kerberosStatus: .unavailable, networkMode: .offline, recentErrorCode: .syncFailed)
        let cancelled = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            try await client.reportAgentHealth(a)
        }
        do { try await cancelled.value; XCTFail() } catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        async let first: Void = client.reportAgentHealth(a)
        async let second: Void = client.reportAgentHealth(b)
        _ = try await (first, second)
        let result = try MDMExtensionAttribute.read(from: file)
        XCTAssertEqual(Set(result.recentErrorCodes), [.authenticationFailed, .syncFailed])
    }
    func testInterruptionImmediatelyInvalidatesAndNeverReconnects() async {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        let endpoint = server.listener.endpoint
        let attempts = OSAllocatedUnfairLock(initialState: 0)
        let client = DaemonClient(timeout: 1) {
            attempts.withLock { $0 += 1 }
            return InterruptedConnection(listenerEndpoint: endpoint)
        }
        do { try await change(client, username: "alice"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .disconnected) }
        XCTAssertEqual(attempts.withLock { $0 }, 1)
        XCTAssertTrue(server.accounts.captured.withLock { $0.isEmpty })
    }

    func testAnonymousPingHealthAndSync() async throws {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        let client = server.client()
        let ping = try await client.ping(), health = try await client.health()
        XCTAssertEqual(ping, server.status)
        XCTAssertEqual(health, server.status)
        try await change(client, username: "alice")
        assertWiped(server.accounts.captured.withLock { $0 })
    }

    func testErrorsAndWipeBeforeReply() async {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        for (username, code) in [("blocked", KeyBridgeXPCError.rateLimited), ("other", .serviceUnavailable)] {
            do { try await change(server.client(), username: username); XCTFail() }
            catch { XCTAssertEqual(error as? KeyBridgeXPCError, code) }
            assertWiped(server.accounts.captured.withLock { $0 })
        }
    }

    func testUntrustedHealthStopsBeforeSecrets() async {
        let server = AnonymousServer(isRoot: false)
        defer { server.listener.invalidate() }
        do { try await change(server.client(), username: "alice"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .invalidReply) }
        XCTAssertTrue(server.accounts.captured.withLock { $0.isEmpty })
    }

    func testClientRequirementRejectsUnsignedTestService() async throws {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        let endpoint = server.listener.endpoint
        let rule = try XPCCodeSigningRequirement.daemon
        let client = DaemonClient(timeout: 1) {
            let connection = NSXPCConnection(listenerEndpoint: endpoint)
            connection.setCodeSigningRequirement(rule)
            return connection
        }
        do { try await change(client, username: "alice"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .disconnected) }
        XCTAssertTrue(server.accounts.captured.withLock { $0.isEmpty })
    }

    func testCancelledBeforeSend() async {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        let client = server.client()
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            try await change(client, username: "alice")
        }
        do { try await task.value; XCTFail() }
        catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertTrue(server.accounts.captured.withLock { $0.isEmpty })
    }

    func testRejectedConnection() async {
        let server = AnonymousServer(reject: true)
        defer { server.listener.invalidate() }
        do { try await change(server.client(), username: "alice"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .disconnected) }
    }

    func testTimeoutAndLateReturn() async throws {
        let server = AnonymousServer()
        defer { server.listener.invalidate() }
        do { try await change(server.client(timeout: 0.25), username: "slow"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .timedOut) }
        XCTAssertEqual(server.accounts.entered.wait(timeout: .now()), .success)
        server.accounts.release.signal()
        let deadline = ContinuousClock.now + .seconds(1)
        let buffers = server.accounts.captured.withLock { $0 }
        while buffers.contains(where: { $0.withUnsafeBytes { $0.contains(4) } }), ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        assertWiped(buffers)
    }

    func testSlowHandshakeGetsOwnBudgetWhilePasswordStepStaysStrict() async throws {
        let server = SlowHandshakeServer(delay: 0.6)
        defer { server.invalidate() }
        // 握手（ping/health，不含口令）超过改密预算但在握手预算内：应成功。
        let client = server.client(timeout: 0.3, handshakeTimeout: 3)
        let health = try await client.health()
        XCTAssertEqual(health, server.inner.status)
        try await change(client, username: "alice")
        assertWiped(server.inner.accounts.captured.withLock { $0 })

        // 握手预算耗尽：超时，且口令从未发出。
        let impatient = server.client(timeout: 0.3, handshakeTimeout: 0.3)
        do { try await change(impatient, username: "alice"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .timedOut) }

        // 口令步骤仍只给 timeout，不吃握手剩下的预算。
        server.inner.accounts.captured.withLock { $0 = [] }
        do { try await change(client, username: "slow"); XCTFail() }
        catch { XCTAssertEqual(error as? KeyBridgeXPCError, .timedOut) }
        server.inner.accounts.release.signal()
    }
}
