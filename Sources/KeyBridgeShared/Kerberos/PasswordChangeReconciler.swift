import Foundation

public enum PasswordChangeResolution: Equatable, Sendable {
    public enum Reason: Equatable, Sendable {
        case bothRejected, timedOut, busy, unreachable, cancelled, invalidInput, probeFailed
    }
    case confirmedNewPassword, confirmedOldPassword, indeterminate(Reason)

    /// 这是本地口令 / 钥匙串同步的唯一放行条件；旧口令仍有效不代表可以重试改密。
    public var allowsLocalSync: Bool { self == .confirmedNewPassword }
}

public struct PasswordChangeReconciler: Sendable {
    private let client: any KerberosClient
    private let timeout: TimeInterval

    /// timeout 为两次探测共享的总预算（上限 5 秒），不含原先的改密调用。
    public init(client: any KerberosClient, timeout: TimeInterval) {
        self.client = client; self.timeout = networkBudget(timeout)
    }

    /// 消费两个缓冲区。只提交一次改密；明确的调用错误原样抛出。
    /// 超时/取消后原生请求可能仍在途；此后仅允许只读探测。
    public func changeAndReconcile(principal: String, old: SecureBuffer, new: SecureBuffer) async throws -> PasswordChangeResolution {
        defer { old.wipe(); new.wipe() }
        guard old !== new else { throw KerberosError.invalidPassword }
        try Task.checkCancellation()
        // 准备阶段不捕获超时/取消：尚未进入 client 的错误不能触发探测。
        do {
            let previous = try old.withUnsafeBytes(SecureBuffer.init(copying:))
            defer { previous.wipe() }
            let next = try new.withUnsafeBytes(SecureBuffer.init(copying:))
            defer { next.wipe() }
            try Task.checkCancellation()
            // 协议可观察的提交边界是进入 changePassword，而非底层 C 函数是否已发包。
            do {
                try await client.changePassword(principal: principal, old: previous, new: next)
                return .confirmedNewPassword
            } catch KerberosError.timedOut { /* 已提交，结果未知 */ }
              catch is CancellationError { /* 已提交，结果未知 */ }
        }
        // 到这里改密副本已清零；即使父任务已取消，也只启动有界的只读对账。
        return await Task.detached { await reconcile(principal: principal, old: old, new: new) }.value
    }

    /// 对已知结果不明的改密单独对账。传入的必须是仍可用的口令，而非已被改密调用消费的缓冲区。
    /// 新口令只有被明确拒绝才试旧口令；探测错误只返回固定 Reason，不透传底层错误文本或关联数据。
    public func reconcile(principal: String, old: SecureBuffer, new: SecureBuffer) async -> PasswordChangeResolution {
        defer { old.wipe(); new.wipe() }
        guard old !== new else { return .indeterminate(.invalidInput) }
        let deadline = DispatchTime.now() + timeout
        do {
            do {
                try await probe(principal, new, until: deadline)
                return .confirmedNewPassword
            } catch KerberosError.incorrectPassword {
                new.wipe()
                try await probe(principal, old, until: deadline)
                return .confirmedOldPassword
            }
        } catch KerberosError.incorrectPassword { return .indeterminate(.bothRejected) }
          catch KerberosError.timedOut { return .indeterminate(.timedOut) }
          catch KerberosError.busy { return .indeterminate(.busy) }
          catch KerberosError.kdcUnreachable { return .indeterminate(.unreachable) }
          catch is CancellationError { return .indeterminate(.cancelled) }
          catch { return .indeterminate(.probeFailed) }
    }

    private func probe(_ principal: String, _ buffer: SecureBuffer, until deadline: DispatchTime) async throws {
        try Task.checkCancellation()
        let reply = DeadlineReply<Void>(deadline: deadline)
        // 不用 task group：非协作客户端可能在取消后仍迟迟不返回。
        let worker = Task {
            do {
                try reply.check()
                try Task.checkCancellation()
                try await client.acquireTGT(principal: principal, password: buffer)
                reply.finish(.success(()))
            } catch { reply.finish(.failure(error)) }
        }
        defer { worker.cancel() }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard reply.install(continuation) else { return }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: deadline) { [weak reply] in
                    reply?.finish(.failure(KerberosError.timedOut))
                }
            }
        } onCancel: { reply.finish(.failure(CancellationError())) }
    }
}
