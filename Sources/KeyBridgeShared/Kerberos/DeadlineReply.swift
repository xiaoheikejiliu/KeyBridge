import Foundation

/// 取消可能先于 continuation 注册；到期、取消与原生返回只允许第一个结果通过。
final class DeadlineReply<T: Sendable>: @unchecked Sendable {
    private typealias ResultType = Result<T, any Error>
    private enum State { case initial, waiting(CheckedContinuation<T, any Error>), finished(ResultType) }
    private let lock = NSLock()
    private var state: State = .initial
    let deadline: DispatchTime

    init(deadline: DispatchTime) { self.deadline = deadline }

    func install(_ reply: CheckedContinuation<T, any Error>) -> Bool {
        lock.lock()
        if case let .finished(result) = state {
            lock.unlock(); reply.resume(with: result); return false
        }
        state = .waiting(reply)
        lock.unlock()
        return true
    }

    func check() throws {
        lock.lock(); defer { lock.unlock() }
        guard DispatchTime.now() < deadline else { throw KerberosError.timedOut }
        if case .finished = state { throw CancellationError() }
    }

    func finish(_ result: Result<T, any Error>) {
        lock.lock()
        let old = state
        if case .finished = old { lock.unlock(); return }
        let effective = DispatchTime.now() < deadline ? result : .failure(KerberosError.timedOut)
        state = .finished(effective)
        lock.unlock()
        if case let .waiting(reply) = old { reply.resume(with: effective) }
    }
}
