import Foundation

public enum TicketStatus: Equatable, Sendable {
    case missing, expired, valid(expiresAt: Date)

    public func remainingLifetime(at now: Date = Date()) -> TimeInterval {
        guard case let .valid(expiry) = self else { return 0 }
        return max(0, expiry.timeIntervalSince(now))
    }
}

/// 每个客户端绑定一个用户会话中的主体；带密码的操作会消费并清零传入的 SecureBuffer。
public protocol KerberosClient: Sendable {
    func acquireTGT(principal: String, password: SecureBuffer) async throws
    func ticketStatus() async throws -> TicketStatus
    @discardableResult func renewIfNeeded(threshold: TimeInterval) async throws -> Bool
    func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws
}

protocol GSSOperating: Sendable {
    /// 准备句柄后可能已超时。每次提交会改变状态的原生请求前，必须检查剩余预算。
    func acquire(_ principal: String, password: GSSPassword, beforeSubmit: () throws -> Void) throws
    func remainingLifetime(_ principal: String) throws -> UInt32?
    func renew(_ principal: String, beforeSubmit: () throws -> Void) throws
    func change(_ principal: String, old: GSSPassword, new: GSSPassword, beforeSubmit: () throws -> Void) throws
}

public struct GSSKerberosClient: KerberosClient {
    private let principal: String
    private let realm: String
    private let timeout: TimeInterval
    private let backend: any GSSOperating
    private let lane: GSSCallLane
    private let clock: any RenewalClock

    private let config: KeyBridgeConfig
    private let routingVerifier: KerberosRoutingVerifier

    public init(principal: String, config: KeyBridgeConfig, routingVerifier: KerberosRoutingVerifier = .init()) throws {
        try self.init(principal: principal, config: config, backend: AppleGSS(), lane: .shared,
                      clock: SystemRenewalClock(), routingVerifier: routingVerifier)
    }

    init(principal: String, config: KeyBridgeConfig, backend: any GSSOperating, lane: GSSCallLane, clock: any RenewalClock,
         routingVerifier: KerberosRoutingVerifier = .init()) throws {
        guard let realm = config.kerberosRealm else { throw KerberosError.notConfigured }
        // 普通 AD realm 的原生 GSS 由系统 Kerberos 定位 KDC；LKDCHostname 不是通用主机覆盖项。
        // 禁止将管理员指定的主机列表静默降级为另一条系统路由。
        try routingVerifier.verify(config: config)
        self.routingVerifier = routingVerifier; self.config = config
        self.realm = realm
        self.principal = try Self.normalized(principal, realm: realm)
        self.timeout = networkBudget(config.networkTimeout)
        self.backend = backend; self.lane = lane; self.clock = clock
    }

    public func acquireTGT(principal: String, password: SecureBuffer) async throws {
        let deadline = DispatchTime.now() + timeout
        defer { password.wipe() }
        guard try Self.normalized(principal, realm: realm) == self.principal else { throw KerberosError.invalidPrincipal }
        let secret = try GSSPassword(consuming: password)
        try await lane.run(until: deadline) { check in
            try routingVerifier.verify(config: config)
            try backend.acquire(self.principal, password: secret, beforeSubmit: check)
        }
    }

    public func changePassword(principal: String, old: SecureBuffer, new: SecureBuffer) async throws {
        let deadline = DispatchTime.now() + timeout
        defer { old.wipe(); new.wipe() }
        guard try Self.normalized(principal, realm: realm) == self.principal else { throw KerberosError.invalidPrincipal }
        guard old !== new else { throw KerberosError.invalidPassword }
        let previous = try GSSPassword(consuming: old), next = try GSSPassword(consuming: new)
        try await lane.run(until: deadline) { check in
            try routingVerifier.verify(config: config)
            try backend.change(self.principal, old: previous, new: next, beforeSubmit: check)
        }
    }

    public func ticketStatus() async throws -> TicketStatus {
        try await lane.run(until: .now() + timeout) { check in
            try routingVerifier.verify(config: config)
            try check()
            guard let seconds = try backend.remainingLifetime(principal) else { return .missing }
            return seconds == 0 ? .expired : .valid(expiresAt: clock.now().addingTimeInterval(TimeInterval(seconds)))
        }
    }

    /// 查询和续期共用一份超时预算、同一条执行通道。不使用任何保存的密码重新申请票据。
    @discardableResult public func renewIfNeeded(threshold: TimeInterval) async throws -> Bool {
        guard threshold.isFinite, threshold > 0 else { throw KerberosError.invalidThreshold }
        return try await lane.run(until: .now() + timeout) { check in
            try routingVerifier.verify(config: config)
            try check()
            guard let seconds = try backend.remainingLifetime(principal), seconds > 0, TimeInterval(seconds) <= threshold else { return false }
            try check()
            try backend.renew(principal, beforeSubmit: check)
            return true
        }
    }

    private static func normalized(_ principal: String, realm: String) throws -> String {
        let parts = principal.split(separator: "@", omittingEmptySubsequences: false)
        guard principal.utf8.count <= 1_024, parts.count == 2, !parts[0].isEmpty,
              !parts[0].contains("/"), !parts[0].contains("\\"),
              !parts[0].unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              DNSName.normalized(String(parts[1]))?.uppercased() == realm else { throw KerberosError.invalidPrincipal }
        return "\(parts[0])@\(realm)"
    }
}
