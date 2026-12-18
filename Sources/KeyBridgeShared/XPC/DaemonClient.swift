import Foundation
import os

/// 每次调用独占一条连接。超时/断连时不能判定改密是否已经生效，不自动重试。
///
/// 预算分两段：首个不含口令的握手回复（ping/health）用 `handshakeTimeout`，之后的口令步骤仍只用 `timeout`。
/// 离线内网里 XPC 双向验签会等 trustd 联网查吊销超时（实验室实测单向约 3 秒），
/// 握手若和口令步骤共用 5 秒，一次正常的本机调用也会被误判为超时。
public struct DaemonClient: Sendable {
    public static let defaultHandshakeTimeout: TimeInterval = 15
    private let connect: @Sendable () throws -> NSXPCConnection
    private let timeout: TimeInterval
    private let handshakeTimeout: TimeInterval

    public init(timeout: TimeInterval = 5, handshakeTimeout: TimeInterval = DaemonClient.defaultHandshakeTimeout) {
        self.init(timeout: timeout, handshakeTimeout: handshakeTimeout) {
            let rule = try XPCCodeSigningRequirement.daemon
            let connection = NSXPCConnection(machServiceName: KeyBridgeIdentifiers.machService, options: .privileged)
            connection.setCodeSigningRequirement(rule)
            return connection
        }
    }

    // 仅供 @testable 注入匿名连接；公开初始化器始终绑定签名和系统 Mach 域。
    init(timeout: TimeInterval = 5, handshakeTimeout: TimeInterval = DaemonClient.defaultHandshakeTimeout,
         connect: @escaping @Sendable () throws -> NSXPCConnection) {
        let strict = timeout > 0 && timeout <= 5 ? timeout : 5
        self.timeout = strict
        self.handshakeTimeout = handshakeTimeout > 0 && handshakeTimeout <= 30 ? max(handshakeTimeout, strict)
            : Self.defaultHandshakeTimeout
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
        let handshakeDeadline = DispatchTime.now() + handshakeTimeout
        let connection = try connect()
        defer { connection.invalidate() }
        connection.remoteObjectInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        let session = ReplySlot()
        // 中断后 NSXPC 原可在下一条消息上重连；立即废弃，禁止预检后的口令发往新会话。
        connection.interruptionHandler = { [weak connection] in
            connection?.invalidate()
            session.disconnect()
        }
        connection.invalidationHandler = { session.disconnect() }
        connection.activate()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in session.disconnect() }) as? KeyBridgeDaemonXPC
        else { throw KeyBridgeXPCError.disconnected }
        guard let data = try await session.receive(until: handshakeDeadline, { probe(proxy, $0) }),
              let health = try? JSONDecoder().decode(DaemonHealth.self, from: data),
              health.protocolVersion == DaemonHealth.currentProtocolVersion, health.isRoot else { throw KeyBridgeXPCError.invalidReply }
        if let change, let failure = try await session.receive(until: .now() + timeout, { change(proxy, $0) }) {
            throw (try? JSONDecoder().decode(KeyBridgeXPCError.self, from: failure)) ?? .invalidReply
        }
        return health
    }
}

/// 同一连接最多一个未决回复。取消、断连、看门狗和 XPC 回调竞争时只恢复一次。
/// 每次 receive 有自己的截止时间与编号，上一段的看门狗不会误杀下一段。
private final class ReplySlot: Sendable {
    private struct State {
        var reply: CheckedContinuation<Data?, any Error>?
        var deadline = DispatchTime.distantFuture
        var round: UInt64 = 0
        var disconnected = false
    }
    private let state = OSAllocatedUnfairLock(initialState: State())

    func disconnect() {
        let reply = state.withLock { state in
            state.disconnected = true
            defer { state.reply = nil }
            return state.reply
        }
        reply?.resume(throwing: KeyBridgeXPCError.disconnected)
    }

    private func finish(_ result: Result<Data?, any Error>, round: UInt64? = nil) {
        let pending = state.withLock { state -> (CheckedContinuation<Data?, any Error>, DispatchTime)? in
            guard let reply = state.reply, round == nil || round == state.round else { return nil }
            state.reply = nil
            return (reply, state.deadline)
        }
        guard let (reply, deadline) = pending else { return }
        reply.resume(with: DispatchTime.now() < deadline ? result : .failure(KeyBridgeXPCError.timedOut))
    }

    func receive(until deadline: DispatchTime, _ send: (@escaping @Sendable (Data?) -> Void) -> Void) async throws -> Data? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { reply in
                let (disconnected, round) = state.withLock { state in
                    state.reply = reply
                    state.deadline = deadline
                    state.round += 1
                    return (state.disconnected, state.round)
                }
                if disconnected { disconnect(); return }
                if Task.isCancelled { finish(.failure(CancellationError())); return }
                guard DispatchTime.now() < deadline else { finish(.failure(KeyBridgeXPCError.timedOut)); return }
                DispatchQueue.global().asyncAfter(deadline: deadline) { [weak self] in
                    self?.finish(.failure(KeyBridgeXPCError.timedOut), round: round)
                }
                send { self.finish(.success($0), round: round) }
            }
        } onCancel: { self.finish(.failure(CancellationError())) }
    }
}
