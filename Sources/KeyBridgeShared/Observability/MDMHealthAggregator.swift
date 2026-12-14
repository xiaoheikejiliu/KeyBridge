import Foundation

/// 同一 Daemon 的 XPC 和 Watchdog 共用此入口。锁覆盖整个读、合并、原子发布，
/// 不缓存未成功发布的状态；进程重启后仍能保留另一来源最近一次的字段。
@_spi(Daemon) public final class MDMHealthAggregator: @unchecked Sendable {
    // 所有可变字段均由 publication 保护；同一 Daemon 的连接共用一份 Agent 写入预算。
    private var windowStart: ContinuousClock.Instant?
    private var attempts = 0
    private var unconfirmedWrite = false
    private let now: @Sendable () -> ContinuousClock.Instant
    private static let publication = NSLock()
    private let clientVersion: String
    private let reporter: MDMHealthReporter

    public convenience init(clientVersion: String, reporter: MDMHealthReporter = .init()) {
        self.init(clientVersion: clientVersion, reporter: reporter, now: { .now })
    }

    init(clientVersion: String, reporter: MDMHealthReporter, now: @escaping @Sendable () -> ContinuousClock.Instant) {
        self.now = now
        self.clientVersion = clientVersion
        self.reporter = reporter
    }

    public func update(agent: AgentHealthReport) throws {
        try publish(agent: agent, error: agent.recentErrorCode) { previous, codes in
            try MDMHealthSnapshot(clientVersion: clientVersion, kerberosStatus: agent.kerberosStatus,
                passwordDaysRemaining: agent.passwordDaysRemaining, lastSyncAt: agent.lastSyncAt,
                lastSyncOutcome: agent.lastSyncOutcome, authDBStatus: previous?.authDBStatus ?? .unknown,
                lastSelfHealAt: previous?.lastSelfHealAt, networkMode: agent.networkMode, recentErrorCodes: codes)
        }
    }

    /// 可直接在 AuthDBWatchdog.run 的同步回调中调用。审计仍由 Watchdog 调用方负责。
    public func update(authDB event: AuthDBHealthSnapshot) throws {
        let status: MDMHealthSnapshot.AuthDBStatus
        let error: AuditErrorCode?
        switch event.status {
        case .cancelled: return
        case .healthy, .healed: (status, error) = (.healthy, nil)
        case .readFailed: (status, error) = (.unknown, .internalFailure)
        case .writeFailed, .backupFailed: (status, error) = (.drifted, .selfHealFailed)
        case .invalidRule, .signatureBlocked, .writeDenied: (status, error) = (.drifted, .authDBMismatch)
        }
        try publish(error: error) { previous, codes in
            try MDMHealthSnapshot(clientVersion: clientVersion, updatedAt: event.timestamp,
                kerberosStatus: previous?.kerberosStatus ?? .unknown,
                passwordDaysRemaining: previous?.passwordDaysRemaining, lastSyncAt: previous?.lastSyncAt,
                lastSyncOutcome: previous?.lastSyncOutcome, authDBStatus: status,
                lastSelfHealAt: event.status == .healed ? event.timestamp : previous?.lastSelfHealAt,
                networkMode: previous?.networkMode ?? .unknown, recentErrorCodes: codes)
        }
    }

    // 只限制需要落盘的 Agent 调用；不对 Watchdog 扣费，也不对未落盘的变化回成功。
    private func reserveAgentWrite() throws {
        let instant = now()
        if windowStart.map({ instant - $0 < .seconds(1) }) != true {
            windowStart = instant
            attempts = 0
        }
        guard attempts < 4 else { throw KeyBridgeXPCError.rateLimited }
        attempts += 1
    }

    private func publish(agent: AgentHealthReport? = nil, error: AuditErrorCode?,
                         merging: (MDMHealthSnapshot?, [AuditErrorCode]) throws -> MDMHealthSnapshot) throws {
        try Self.publication.withLock {
            let previous: MDMHealthSnapshot?
            do { previous = try MDMExtensionAttribute.read(from: reporter.destination) }
            catch MDMHealthFileError.ioFailure(.open) {
                // 仅允许首次创建；读取权限异常不能当作空快照覆盖。
                let exists = try MDMHealthFile.withParent(of: reporter.destination) {
                    try MDMHealthFile.inspect(in: $0, name: $1) != nil
                }
                guard !exists else { throw MDMHealthFileError.ioFailure(.open) }
                previous = nil
            }
            if let agent {
                if !unconfirmedWrite, let previous, previous.clientVersion == clientVersion,
                   previous.kerberosStatus == agent.kerberosStatus, previous.networkMode == agent.networkMode,
                   previous.passwordDaysRemaining == agent.passwordDaysRemaining, previous.lastSyncAt == agent.lastSyncAt,
                   previous.lastSyncOutcome == agent.lastSyncOutcome,
                   error.map(previous.recentErrorCodes.contains) != false { return }
                try reserveAgentWrite()
            }
            var codes = [error].compactMap { $0 }
            for code in previous?.recentErrorCodes ?? [] where !codes.contains(code) {
                if codes.count == MDMHealthSnapshot.maximumRecentErrorCodes { break }
                codes.append(code)
            }
            let snapshot = try merging(previous, codes)
            // rename 后目录同步仍可失败；此时可读不等于已确认，重复请求也必须重新发布。
            unconfirmedWrite = true
            try reporter.write(snapshot)
            unconfirmedWrite = false
        }
    }
}
