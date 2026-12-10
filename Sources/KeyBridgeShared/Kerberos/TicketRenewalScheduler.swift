import Foundation

public protocol RenewalClock: Sendable {
    func now() -> Date
    func sleep(for delay: Duration) async throws
}

public struct SystemRenewalClock: RenewalClock {
    public init() {}
    public func now() -> Date { Date() }
    public func sleep(for delay: Duration) async throws { try await Task.sleep(for: delay) }
}

public struct TicketRenewalScheduler: Sendable {
    public enum Action: Equatable, Sendable { case wait(TimeInterval), renew, awaitLogin }
    private let client: any KerberosClient
    private let clock: any RenewalClock

    public init(client: any KerberosClient, clock: any RenewalClock = SystemRenewalClock()) {
        self.client = client; self.clock = clock
    }

    public static func action(for ticket: TicketStatus, now: Date, threshold: TimeInterval) throws -> Action {
        guard threshold.isFinite, threshold > 0 else { throw KerberosError.invalidThreshold }
        let remaining = ticket.remainingLifetime(at: now)
        guard remaining > 0 else { return .awaitLogin }
        return remaining <= threshold ? .renew : .wait(remaining - threshold)
    }

    /// 调用方持有并取消此任务。变更策略时取消后重启；原生失败直接返回上层，不自动重试改密或登录。
    public func run(threshold: TimeInterval) async throws {
        while true {
            try Task.checkCancellation()
            let ticket = try await client.ticketStatus()
            let action = try Self.action(for: ticket, now: clock.now(), threshold: threshold)
            switch action {
            case .awaitLogin: try await clock.sleep(for: .seconds(60))
            case .wait(let seconds): try await clock.sleep(for: .seconds(min(300, seconds)))
            case .renew:
                try await client.renewIfNeeded(threshold: threshold)
                // 即便 KDC 签发短寿命票据也不紧密循环。
                try await clock.sleep(for: .seconds(60))
            }
        }
    }
}
