import Foundation

/// 只打断监视器的定时等待，不取消在途查询，不丢失其内部提醒历史或退避状态。
@MainActor
final class ExpiryRefreshClock: RenewalClock {
    private let base: any RenewalClock
    private var sleeper: Task<Void, Error>?
    private var refreshPending = false

    init(_ base: any RenewalClock) { self.base = base }
    nonisolated func now() -> Date { base.now() }

    func refresh() {
        refreshPending = true
        sleeper?.cancel()
    }

    func sleep(for delay: Duration) async throws {
        try Task.checkCancellation()
        defer { sleeper = nil; refreshPending = false }
        guard !refreshPending else { return }
        let wait = Task { [base] in try await base.sleep(for: delay) }
        sleeper = wait
        do {
            try await withTaskCancellationHandler {
                try await wait.value
            } onCancel: { wait.cancel() }
        } catch {
            guard refreshPending, !Task.isCancelled else { throw error }
        }
    }
}
