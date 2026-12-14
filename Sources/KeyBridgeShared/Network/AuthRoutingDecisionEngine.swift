import Foundation
import os

public enum LocalFallbackReason: String, Sendable {
    case offline, dnsUnavailable, kdcUnreachable, timedOut, notConfigured, invalidConfiguration, invalidIdentity, bootStateUnknown
}

/// 只选择认证提供者；两个本地分支都必须继续系统密码认证，绝不是授权成功。
public enum AuthRoutingDecision: Equatable, Sendable {
    case authenticateWithAD(endpoint: IntranetEndpoint, budget: LoginBudget)
    case localEscape(reason: EscapeReason)
    case fallbackToLocal(reason: LocalFallbackReason)
}

/// completed 透传认证器的实际结果（包括拒绝）；不是授权成功标记。
public enum ADAuthenticationOutcome<Value: Sendable>: Sendable {
    case completed(Value)
    case fallbackToLocal(reason: LocalFallbackReason)
}

public struct AuthRoutingDecisionEngine: Sendable {
    private static func canStartAuthentication(_ budget: LoginBudget, at now: DispatchTime) -> Bool {
        budget.deadline > now + .milliseconds(50)
    }
    private let network: IntranetReachabilityProbe
    private let boot: any BootArgumentsReading
    public init(network: IntranetReachabilityProbe = .init(), boot: any BootArgumentsReading = SystemBootArguments()) {
        self.network = network; self.boot = boot
    }

    /// 返回 nil 才允许启动探测。nil policy 表示策略加载失败（与合法的 .disabled 不同）。
    private static func preflight(username: String, config: KeyBridgeConfig, issues: [ConfigIssue],
                                  policy: EmergencyEscapePolicy?, request: EscapeRequest, safeMode: Bool?) -> AuthRoutingDecision? {
        guard let safeMode else { return .fallbackToLocal(reason: .bootStateUnknown) }
        if let reason = EscapeEvaluator.evaluate(username: username, policy: policy ?? .disabled, request: request, safeMode: safeMode) {
            return .localEscape(reason: reason)
        }
        guard policy != nil, issues.isEmpty, !config.invalidKDCOverrides,
              config.kdcOverrides.allSatisfy({ pin in KDCEndpoint(pin).map { $0.port == 88 || $0.port == 636 } == true }) else {
            return .fallbackToLocal(reason: .invalidConfiguration)
        }
        guard config.kerberosRealm != nil else { return .fallbackToLocal(reason: .notConfigured) }
        guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .fallbackToLocal(reason: .invalidIdentity) }
        return nil
    }

    private static func fromNetwork(_ state: IntranetState, budget: LoginBudget, at now: DispatchTime) -> AuthRoutingDecision {
        switch state {
        case let .reachable(endpoint, _): canStartAuthentication(budget, at: now)
            ? .authenticateWithAD(endpoint: endpoint, budget: budget) : .fallbackToLocal(reason: .timedOut)
        case .offline: .fallbackToLocal(reason: .offline)
        case .dnsUnavailable: .fallbackToLocal(reason: .dnsUnavailable)
        case .kdcUnreachable: .fallbackToLocal(reason: .kdcUnreachable)
        case .timedOut: .fallbackToLocal(reason: .timedOut)
        case .notConfigured: .fallbackToLocal(reason: .notConfigured)
        }
    }

    /// 无副作用的决策表；生产调用 route 以包含看门狗和审计。
    public static func decide(username: String, config: KeyBridgeConfig, issues: [ConfigIssue], policy: EmergencyEscapePolicy?,
                              request: EscapeRequest, safeMode: Bool?, network: IntranetState,
                              budget: LoginBudget, at now: DispatchTime) -> AuthRoutingDecision {
        guard now < budget.deadline else { return .fallbackToLocal(reason: .timedOut) }
        return preflight(username: username, config: config, issues: issues, policy: policy, request: request, safeMode: safeMode)
            ?? fromNetwork(network, budget: budget, at: now)
    }

    /// 传入 ConfigStore.current（保留解析 issues），以及预加载的 MDM 策略快照。
    public func route(username: String, snapshot: ConfigSnapshot, policy: EmergencyEscapePolicy?, request: EscapeRequest = .init()) async -> AuthRoutingDecision {
        let config = snapshot.config
        let budget = LoginBudget(config.networkTimeout)
        let decision: AuthRoutingDecision = await budget.run(onTimeout: .fallbackToLocal(reason: .timedOut)) {
            let safeMode = (try? boot.bootArguments()).map(EscapeEvaluator.isSafeMode)
            if let local = Self.preflight(username: username, config: config, issues: snapshot.issues, policy: policy,
                                          request: request, safeMode: safeMode) { return local }
            guard !budget.expired else { return .fallbackToLocal(reason: .timedOut) }
            let state = await network.probe(config: config, budget: budget)
            return Self.fromNetwork(state, budget: budget, at: .now())
        }
        Self.audit(decision)
        return decision
    }

    /// M07 须使用 AD 路由所携的 budget，不能重置 networkTimeout。闭包须响应取消；
    /// 其返回值（如 Result<Void, KerberosError>）原样透传，仅看门狗/取消会在此处触发本地降级。
    public static func executeWithFallback<Value: Sendable>(budget: LoginBudget,
        authenticate: @escaping @Sendable (_ remainingSeconds: TimeInterval) async -> Value
    ) async -> ADAuthenticationOutcome<Value> {
        let result: ADAuthenticationOutcome<Value> = await budget.run(onTimeout: .fallbackToLocal(reason: .timedOut)) {
            let now = DispatchTime.now()
            guard canStartAuthentication(budget, at: now) else { return .fallbackToLocal(reason: .timedOut) }
            return .completed(await authenticate(budget.remaining(at: now)))
        }
        if case let .fallbackToLocal(reason) = result { audit(.fallbackToLocal(reason: reason)) }
        return result
    }

    private static func audit(_ decision: AuthRoutingDecision) {
        let event: KeyBridgeLog.Event, route: String, reason: String
        switch decision {
        case .authenticateWithAD: (event, route, reason) = (.succeeded, "ad", "reachable")
        case .localEscape(let why): (event, route, reason) = (.updated, "localEscape", why.rawValue)
        case .fallbackToLocal(let why): (event, route, reason) = (why == .timedOut ? .timedOut : .failed, "fallback", why.rawValue)
        }
        KeyBridgeLog.record(event, category: .network)
        KeyBridgeLog.logger(.network).notice("路由=\(route, privacy: .public) 原因=\(reason, privacy: .public)")
    }
}
