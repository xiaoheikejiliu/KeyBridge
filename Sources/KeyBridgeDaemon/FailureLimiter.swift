import Foundation
import KeyBridgeShared
import os

/// 全部连接共用。按本地 UID 的滑动窗口计数；同一账号最多一个在途操作，
/// 慢速目录调用不持有锁，不阻塞其他账号。仅在授权后创建条目。
final class FailureLimiter: Sendable {
    private struct State {
        var failures: [uid_t: [ContinuousClock.Instant]] = [:]
        var active: Set<uid_t> = []
    }
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let now: @Sendable () -> ContinuousClock.Instant
    private let limit: Int
    private let window: Duration

    init(limit: Int = 5, window: Duration = .seconds(60), now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.limit = limit
        self.window = window
        self.now = now
    }

    func attempt(uid: uid_t, _ operation: () throws -> Void) throws {
        try state.withLock { state in
            let cutoff = now() - window
            state.failures[uid]?.removeAll { $0 <= cutoff }
            guard (state.failures[uid]?.count ?? 0) < limit, state.active.insert(uid).inserted else {
                throw KeyBridgeXPCError.rateLimited
            }
        }
        var succeeded = false
        defer {
            state.withLock { [succeeded] state in
                state.active.remove(uid)
                if !succeeded { state.failures[uid, default: []].append(now()) }
                if state.failures[uid]?.isEmpty == true { state.failures[uid] = nil }
            }
        }
        try operation()
        succeeded = true
    }
}
