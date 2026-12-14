import Foundation
import os

/// 全部连接共用。每个 UID 最多一个在途操作，慢速目录调用不持有锁。
final class FailureLimiter: Sendable {
    private struct Entry {
        var failures: [ContinuousClock.Instant] = []
        var active = false
    }
    private let entries = OSAllocatedUnfairLock(initialState: [uid_t: Entry]())
    private let now: @Sendable () -> ContinuousClock.Instant
    private let limit: Int
    private let window: Duration
    private let capacity: Int

    init(limit: Int = 5, window: Duration = .seconds(60), capacity: Int = 1024,
         now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.limit = limit
        self.window = window
        self.capacity = capacity
        self.now = now
    }

    func attempt(uid: uid_t, _ operation: () throws -> Void) throws {
        try entries.withLock { table in
            let cutoff = now() - window
            // 同时回收其他 UID 的过期条目，保留在途请求。满表拒绝新 UID，不驱逐有效限流记录。
            for (key, entry) in table where !entry.active && (entry.failures.last ?? cutoff) <= cutoff {
                table.removeValue(forKey: key)
            }
            var entry = table[uid] ?? Entry()
            entry.failures.removeAll { $0 <= cutoff }
            guard !entry.active, entry.failures.count < limit, table[uid] != nil || table.count < capacity else {
                throw KeyBridgeXPCError.rateLimited
            }
            entry.active = true
            table[uid] = entry
        }
        var succeeded = false
        defer {
            entries.withLock { [succeeded] table in
                table[uid]?.active = false
                if !succeeded { table[uid]?.failures.append(now()) }
                if table[uid]?.failures.isEmpty == true { table[uid] = nil }
            }
        }
        try operation()
        succeeded = true
    }
}
