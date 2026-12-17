import Foundation

/// 仅生成提醒意图，通知展示由 M05 负责。
public enum ExpiryReminder: Equatable, Sendable {
    case threshold(days: Int)
    case daily(daysRemaining: Int)
    case expired
}

/// 每个账号使用独立实例。一次跨过多个阈值时只发送当前最紧急的一级。
public struct ExpiryNotificationPlanner: Sendable {
    private let thresholds: [Int]
    private let calendar: Calendar
    private var expiry: Date?
    private var lastThreshold: Int?
    private var lastDaily: (day: Date, expired: Bool)?
    /// 最近一次发出的提醒和发出前的去重记录，送达失败时据此撤销。
    private var issued: (reminder: ExpiryReminder, threshold: Int?, daily: (day: Date, expired: Bool)?)?

    public init(thresholds: [Int], calendar: Calendar = .autoupdatingCurrent) {
        self.thresholds = Set(thresholds.filter { $0 > 0 }).sorted()
        self.calendar = calendar
    }

    public mutating func reminder(for status: PasswordStatus, now: Date) -> ExpiryReminder? {
        if case let .valid(expiresAt, _) = status, expiry != expiresAt {
            expiry = expiresAt
            lastThreshold = nil
            lastDaily = nil
        }
        let before = (threshold: lastThreshold, daily: lastDaily)
        let next = plan(status, now: now)
        issued = next.map { ($0, before.threshold, before.daily) }
        return next
    }

    /// 系统没把提醒送到用户（比如用户还没允许通知）时调用：撤销这一次的去重记录，下次检查再发。
    /// 只撤销最近发出的那一条；之后又发过别的提醒就不再回退。
    public mutating func deliveryFailed(_ reminder: ExpiryReminder) {
        guard let issued, issued.reminder == reminder else { return }
        lastThreshold = issued.threshold
        lastDaily = issued.daily
        self.issued = nil
    }

    private mutating func plan(_ status: PasswordStatus, now: Date) -> ExpiryReminder? {
        guard let minimum = thresholds.first else { return nil }
        switch status {
        case let .valid(_, days):
            guard let level = thresholds.first(where: { days <= $0 }) else { return nil }
            if level > minimum {
                guard level < (lastThreshold ?? Int.max) else { return nil }
                lastThreshold = level
                return .threshold(days: level)
            }
            lastThreshold = minimum
            return oncePerDay(.daily(daysRemaining: days), now: now)
        case .expired:
            return oncePerDay(.expired, now: now)
        case .unknown, .locked, .disabled, .neverExpires:
            return nil
        }
    }

    private mutating func oncePerDay(_ reminder: ExpiryReminder, now: Date) -> ExpiryReminder? {
        let day = calendar.startOfDay(for: now)
        let expired = reminder == .expired
        if let lastDaily {
            guard day >= lastDaily.day else { return nil }
            // 同日仅允许从临期升级到已过期，不重复发送或降级。
            if day == lastDaily.day && (!expired || lastDaily.expired) { return nil }
        }
        lastDaily = (day, expired)
        return reminder
    }
}
