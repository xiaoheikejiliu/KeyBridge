import Foundation
import os

/// 完成回执即事务提交点。取消、超时和写线程在同一把锁内决定调用方唯一可见的结果。
final class JITWriteReply: Sendable {
    private enum State {
        case initial
        case waiting(CheckedContinuation<JITProvisionResult, Never>)
        case finished(JITProvisionResult)
    }
    private let state = OSAllocatedUnfairLock(initialState: State.initial)
    let deadline: DispatchTime

    init(deadline: DispatchTime) { self.deadline = deadline }

    func install(_ continuation: CheckedContinuation<JITProvisionResult, Never>) -> Bool {
        let prior = state.withLock { state -> JITProvisionResult? in
            if case .finished(let result) = state { return result }
            state = .waiting(continuation)
            return nil
        }
        if let prior { continuation.resume(returning: prior); return false }
        return true
    }

    func check() throws {
        try state.withLock { state in
            guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
            if case .finished = state { throw CancellationError() }
        }
    }

    /// 即使看门狗尚未被调度，越过截止时间的成功回执也不能提交。
    @discardableResult
    func finish(_ proposed: JITProvisionResult) -> Bool {
        let outcome = state.withLock { state -> (State, JITProvisionResult)? in
            if case .finished = state { return nil }
            let prior = state
            let result = DispatchTime.now() < deadline ? proposed : .timedOut
            state = .finished(result)
            return (prior, result)
        }
        guard let (prior, accepted) = outcome else { return false }
        if case .waiting(let continuation) = prior { continuation.resume(returning: accepted) }
        return accepted == proposed
    }
}

/// 取消只释放等待者；原生 OD 返回并完成必要的回滚前不允许另一个请求写入。
final class JITWriteLane: Sendable {
    private let occupied = OSAllocatedUnfairLock(initialState: false)
    private let worker = DispatchQueue(label: "com.keybridge.jit.write", qos: .userInitiated)

    func run(until deadline: DispatchTime, operation: @escaping @Sendable (JITWriteReply) -> Void) async -> JITProvisionResult {
        let admitted = occupied.withLock { busy in
            guard !busy else { return false }
            busy = true
            return true
        }
        guard admitted else { return .busy }
        let reply = JITWriteReply(deadline: deadline)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                guard reply.install(continuation) else { occupied.withLock { $0 = false }; return }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: deadline) { [weak reply] in
                    reply?.finish(.timedOut)
                }
                worker.async { [occupied] in
                    defer { occupied.withLock { $0 = false } }
                    operation(reply)
                }
            }
        } onCancel: { reply.finish(.cancelled) }
    }
}
