import Foundation
import os

/// GSS 是不可取消的同步 API：看门狗释放调用方，而不是等待结构化任务组里的阻塞线程。
/// 整个进程同时只允许一个原生请求；超时后也要等它真正返回才开放下一次操作。
final class GSSCallLane: Sendable {
    static let shared = GSSCallLane()
    private let inUse = OSAllocatedUnfairLock(initialState: false)
    private let worker = DispatchQueue(label: "com.keybridge.kerberos.gss", qos: .userInitiated)
    typealias Check = @Sendable () throws -> Void

    func run<T: Sendable>(until deadline: DispatchTime, _ operation: @escaping @Sendable (Check) throws -> T) async throws -> T {
        try Task.checkCancellation()
        let admitted = inUse.withLock { busy in
            guard !busy else { return false }
            busy = true; return true
        }
        guard admitted else { throw KerberosError.busy }
        let call = DeadlineReply<T>(deadline: deadline)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { reply in
                guard call.install(reply) else { inUse.withLock { $0 = false }; return }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: deadline) { [weak call] in
                    call?.finish(.failure(KerberosError.timedOut))
                }
                worker.async { [inUse] in
                    let result = Result {
                        try call.check()
                        return try operation { try call.check() }
                    }
                    inUse.withLock { $0 = false }
                    call.finish(result)
                }
            }
        } onCancel: { call.finish(.failure(CancellationError())) }
    }
}
