import Foundation
import XCTest
import os
@_spi(Daemon) @testable import KeyBridgeShared

private final class MockAccounts: LocalAccountService {
    let captured = OSAllocatedUnfairLock(initialState: [SecureBuffer]())
    let entered = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)

    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws {
        XCTAssertEqual(callerUID, geteuid())
        XCTAssertTrue(oldPassword.withUnsafeBytes { $0.elementsEqual([1, 2, 3]) })
        XCTAssertTrue(newPassword.withUnsafeBytes { $0.elementsEqual(repeatElement(UInt8(4), count: 128)) })
        captured.withLock { $0 = [oldPassword, newPassword] }
        entered.signal()
        switch username {
        case "alice": return
        case "blocked": throw KeyBridgeXPCError.rateLimited
        case "slow": _ = release.wait(timeout: .now() + 3)
        default: throw NSError(domain: "private-details", code: 42)
        }
    }
}

/// 只有测试 target 中的匿名 listener 导出未设置签名要求的连接。
private final class AnonymousServer: NSObject, NSXPCListenerDelegate {
    let accounts = MockAccounts()
    let listener = NSXPCListener.anonymous()
    let status: DaemonHealth
    let reject: Bool

    init(isRoot: Bool = true, reject: Bool = false) {
        status = DaemonHealth(version: "test", isRoot: isRoot)
        self.reject = reject
        super.init()
        listener.delegate = self
        listener.activate()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard !reject, let endpoint = try? DaemonEndpoint(health: status, accounts: accounts) else { return false }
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

private func change(_ client: DaemonClient, username: String) async throws {
    var a: [UInt8] = [1, 2, 3], b = [UInt8](repeating: 4, count: 128)
    let old = try SecureBuffer(consuming: &a), new = try SecureBuffer(consuming: &b)
    defer { assertWiped([old, new]) }
    try await client.syncLocalPassword(username: username, oldPassword: old, newPassword: new)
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

final class DaemonRoundTripTests: XCTestCase {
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
}
