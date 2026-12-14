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

    public init(thresholds: [Int], calendar: Calendar = .autoupdatingCurrent) {
        self.thresholds = Set(thresholds.filter { $0 > 0 }).sorted()
        self.calendar = calendar
    }

    public mutating func reminder(for status: PasswordStatus, now: Date) -> ExpiryReminder? {
        guard let minimum = thresholds.first else { return nil }
        switch status {
        case let .valid(expiresAt, days):
            if expiry != expiresAt {
                expiry = expiresAt
                lastThreshold = nil
                lastDaily = nil
            }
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
