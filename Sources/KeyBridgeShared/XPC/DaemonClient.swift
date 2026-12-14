import Foundation
import os

/// 每次调用独占一条连接。超时/断连时不能判定改密是否已经生效，不自动重试。
public struct DaemonClient: Sendable {
    private let connect: @Sendable () throws -> NSXPCConnection
    private let timeout: TimeInterval

    public init(timeout: TimeInterval = 5) {
        self.init(timeout: timeout) {
            let rule = try XPCCodeSigningRequirement.daemon
            let connection = NSXPCConnection(machServiceName: KeyBridgeIdentifiers.machService, options: .privileged)
            connection.setCodeSigningRequirement(rule)
            return connection
        }
    }

    // 仅供 @testable 注入匿名连接；公开初始化器始终绑定签名和系统 Mach 域。
    init(timeout: TimeInterval = 5, connect: @escaping @Sendable () throws -> NSXPCConnection) {
        self.timeout = timeout > 0 && timeout <= 5 ? timeout : 5
        self.connect = connect
    }

    public func ping() async throws -> DaemonHealth {
        try await request { proxy, finish in proxy.ping { finish($0) } }
    }

    public func health() async throws -> DaemonHealth {
        try await request { proxy, finish in proxy.health { finish($0) } }
    }

    public func reportAgentHealth(_ report: AgentHealthReport) async throws {
        let payload = try report.encoded()
        _ = try await request { proxy, finish in proxy.ping { finish($0) } } then: { proxy, finish in
            proxy.reportAgentHealth(payload, withReply: finish)
        }
    }

    /// 消耗两份独立的 UTF-8 缓冲区，包括失败和取消路径。
    public func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer) async throws {
        try await sendPasswords(oldPassword, newPassword) { proxy, old, new, finish in
            proxy.syncLocalPassword(username: username, oldPassword: old, newPassword: new, transaction: nil, withReply: finish)
        }
    }

    public func syncLocalPassword(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws {
        try await sendPasswords(oldPassword, newPassword) { proxy, old, new, finish in
            proxy.syncLocalPassword(username: username, oldPassword: old, newPassword: new, transaction: transaction, withReply: finish)
        }
    }

    public func syncFileVault(username: String, oldPassword: SecureBuffer, newPassword: SecureBuffer, transaction: UUID) async throws {
        try await sendPasswords(oldPassword, newPassword) { proxy, old, new, finish in
            proxy.syncFileVault(username: username, oldPassword: old, newPassword: new, transaction: transaction, withReply: finish)
        }
    }

    private func sendPasswords(_ oldPassword: SecureBuffer, _ newPassword: SecureBuffer,
                               send: @escaping (KeyBridgeDaemonXPC, Data, Data, @escaping @Sendable (Data?) -> Void) -> Void) async throws {
        defer { oldPassword.wipe(); newPassword.wipe() }
        guard oldPassword !== newPassword else { throw KeyBridgeXPCError.invalidPassword }
        // 签名要求用于收到的消息；在同一条连接上先验证无敏感内容的回复，再发送口令。
        _ = try await request { proxy, finish in proxy.ping { finish($0) } } then: { proxy, finish in
            PasswordTransport(consuming: oldPassword).withWireData { old in
                PasswordTransport(consuming: newPassword).withWireData { new in
                    send(proxy, old, new, finish)
                }
            }
        }
    }

    private typealias SendRequest = (KeyBridgeDaemonXPC, @escaping @Sendable (Data?) -> Void) -> Void

    private func request(_ probe: SendRequest, then change: SendRequest? = nil) async throws -> DaemonHealth {
        let deadline = DispatchTime.now() + timeout
        let connection = try connect()
        defer { connection.invalidate() }
        connection.remoteObjectInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        let session = ReplySlot(deadline: deadline)
        // 中断后 NSXPC 原可在下一条消息上重连；立即废弃，禁止预检后的口令发往新会话。
        connection.interruptionHandler = { [weak connection] in
            connection?.invalidate()
            session.disconnect()
        }
        connection.invalidationHandler = { session.disconnect() }
        connection.activate()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in session.disconnect() }) as? KeyBridgeDaemonXPC
        else { throw KeyBridgeXPCError.disconnected }
        guard let data = try await session.receive({ probe(proxy, $0) }),
              let health = try? JSONDecoder().decode(DaemonHealth.self, from: data),
              health.protocolVersion == DaemonHealth.currentProtocolVersion, health.isRoot else { throw KeyBridgeXPCError.invalidReply }
        if let change, let failure = try await session.receive({ change(proxy, $0) }) {
            throw (try? JSONDecoder().decode(KeyBridgeXPCError.self, from: failure)) ?? .invalidReply
        }
        return health
    }
}

/// 同一连接最多一个未决回复。取消、断连、看门狗和 XPC 回调竞争时只恢复一次。
private final class ReplySlot: Sendable {
    private struct State {
        var reply: CheckedContinuation<Data?, any Error>?
        var disconnected = false
    }
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let deadline: DispatchTime

    init(deadline: DispatchTime) { self.deadline = deadline }

    func disconnect() {
        let reply = state.withLock { state in
            state.disconnected = true
            defer { state.reply = nil }
            return state.reply
        }
        reply?.resume(throwing: KeyBridgeXPCError.disconnected)
    }

    private func finish(_ result: Result<Data?, any Error>) {
        let reply = state.withLock { state in
            defer { state.reply = nil }
            return state.reply
        }
        reply?.resume(with: DispatchTime.now() < deadline ? result : .failure(KeyBridgeXPCError.timedOut))
    }

    func receive(_ send: (@escaping @Sendable (Data?) -> Void) -> Void) async throws -> Data? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { reply in
                let disconnected = state.withLock { $0.reply = reply; return $0.disconnected }
                if disconnected { disconnect(); return }
                if Task.isCancelled { finish(.failure(CancellationError())); return }
                guard DispatchTime.now() < deadline else { finish(.failure(KeyBridgeXPCError.timedOut)); return }
                DispatchQueue.global().asyncAfter(deadline: deadline) { [weak self] in
                    self?.finish(.failure(KeyBridgeXPCError.timedOut))
                }
                send { self.finish(.success($0)) }
            }
        } onCancel: { self.finish(.failure(CancellationError())) }
    }
}
