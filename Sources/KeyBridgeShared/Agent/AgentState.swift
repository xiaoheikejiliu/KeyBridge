import Foundation

public protocol NotificationDispatcher: Sendable {
    /// 返回提醒是否交给了系统通知中心；未获通知授权等情况返回 false，调用方会在下次检查时重发。
    func dispatch(_ reminder: ExpiryReminder) async -> Bool
}

public enum AgentAction: Sendable, CaseIterable { case login, changePassword, manualSync }
public enum AgentIcon: Sendable { case normal, warning, expired, unknown }

/// 跨账号保留已移交的写操作结果，不能用新账号的登录状态代替。
public enum WriteReview: Equatable, Sendable {
    case pending
    case completed(AgentPasswordResult)
}

/// 唯一对 UI 发布的快照，不包含主体、目录属性、底层错误或凭据。
public struct AgentState: Equatable, Sendable {
    public internal(set) var config = KeyBridgeConfig()
    public internal(set) var configurationWarning = false
    public internal(set) var daemonAvailable: Bool?
    public internal(set) var ticket: TicketStatus?
    public internal(set) var passwordStatus: PasswordStatus = .unknown
    public internal(set) var lastSyncAt: Date?
    public internal(set) var lastSyncResult: AgentPasswordResult?
    public internal(set) var lastResult: AgentPasswordResult?
    public internal(set) var isBusy = false
    public internal(set) var writeReview: WriteReview?

    public var daysRemaining: Int? {
        switch passwordStatus {
        case let .valid(_, days): days
        case .expired: 0
        default: nil
        }
    }

    public var icon: AgentIcon {
        switch passwordStatus {
        case .unknown, .locked, .disabled: .unknown
        case .expired: .expired
        case .neverExpires: .normal
        case let .valid(_, days): days <= (config.passwordExpiryWarningDays.max() ?? 0) ? .warning : .normal
        }
    }
}
