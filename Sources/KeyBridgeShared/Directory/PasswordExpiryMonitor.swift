import Foundation

/// 每个用户会话创建一个监视器。M05 持有并取消消费 updates() 的任务；
/// 按需拉取，不在订阅者退出后保留后台任务，也不缓存用户名以外的身份信息。
public actor PasswordExpiryMonitor {
    public struct Update: Equatable, Sendable {
        public let status: PasswordStatus
        public let reminder: ExpiryReminder?
        public let checkedAt: Date
        public let nextCheckAt: Date
    }

    private let username: String
    private let client: any LDAPClient
    private let clock: any RenewalClock
    private let interval: TimeInterval
    private var planner: ExpiryNotificationPlanner
    private var retryDelay: TimeInterval = 30
    private var checking = false
    public private(set) var current: Update?

    public init(username: String, config: KeyBridgeConfig, client: any LDAPClient,
                clock: any RenewalClock = SystemRenewalClock(), interval: TimeInterval = 3600) {
        self.username = username
        self.client = client
        self.clock = clock
        self.interval = interval.isFinite ? min(86_400, max(1, interval)) : 3600
        planner = ExpiryNotificationPlanner(thresholds: config.passwordExpiryWarningDays)
    }

    /// 单消费者状态流，首次立即检查。取消订阅不会被记为目录错误。
    public nonisolated func updates() -> AsyncStream<Update> {
        AsyncStream(unfolding: { await self.nextUpdate() })
    }

    /// 提醒没送达（比如用户还没允许通知）：撤销去重，下次检查或手动刷新时重新给出。
    public func deliveryFailed(_ reminder: ExpiryReminder) {
        planner.deliveryFailed(reminder)
    }

    private func nextUpdate() async -> Update? {
        guard !checking else { return nil }
        checking = true
        defer { checking = false }
        if let current {
            let delay = min(86_400, current.nextCheckAt.timeIntervalSince(clock.now()))
            if delay > 0 {
                do { try await clock.sleep(for: .seconds(delay)) } catch { return nil }
            }
        }
        guard !Task.isCancelled else { return nil }
        let attributes: ADPasswordAttributes?
        do {
            attributes = try await client.fetchPasswordAttributes(for: username)
        } catch is CancellationError {
            return nil
        } catch {
            attributes = nil
        }
        guard !Task.isCancelled else { return nil }
        let now = clock.now()
        let status = attributes.map { PasswordPolicyEvaluator.evaluate($0, now: now) } ?? .unknown
        let delay: TimeInterval
        if status == .unknown {
            // 读不到有效策略也走同一退避路径，避免把缺字段当成永不过期。
            delay = retryDelay
            retryDelay = min(1800, retryDelay * 2)
            KeyBridgeLog.record(.failed, category: .directory)
        } else {
            delay = interval
            retryDelay = 30
            KeyBridgeLog.record(.succeeded, category: .directory)
        }
        let update = Update(status: status, reminder: planner.reminder(for: status, now: now),
                            checkedAt: now, nextCheckAt: now.addingTimeInterval(delay))
        current = update
        return update
    }
}
