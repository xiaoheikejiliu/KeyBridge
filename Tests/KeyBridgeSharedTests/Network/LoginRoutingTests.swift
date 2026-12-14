import Foundation
import os
import XCTest
@testable import KeyBridgeShared

private struct Path: NetworkPathObserver {
    let snapshot: NetworkSnapshot?
    func updates() -> AsyncStream<NetworkSnapshot> { AsyncStream { $0.finish() } }
    func cancel() {}
}
private struct Boot: BootArgumentsReading {
    var args: String? = ""
    func bootArguments() throws -> String {
        guard let args else { throw POSIXError(.EIO) }; return args
    }
}
struct MockSRVQuery: SRVQuerying {
    var query: @Sendable (TimeInterval) async throws -> [SRVRecord] = { _ in XCTFail("不应查询 DNS"); return [] }
    func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] { try await query(timeout) }
}
struct MockTCPProbe: TCPProbing {
    var handshake: @Sendable (IntranetEndpoint, DispatchTime) async -> Bool = { _, _ in XCTFail("不应打开 TCP"); return false }
    func connect(to endpoint: IntranetEndpoint, deadline: DispatchTime) async -> Bool { await handshake(endpoint, deadline) }
}
private func config(pins: [String] = ["dc.example"], timeout: Double = 0.15) -> ConfigSnapshot {
    let parsed = KeyBridgeConfig.parse(["kerberosRealm": "EXAMPLE", "kdcOverrides": pins, "networkTimeout": timeout])
    return .init(config: parsed.config, forcedKeys: [], issues: parsed.issues)
}
private func probe(online: Bool = true, dns: MockSRVQuery = .init(), tcp: MockTCPProbe = .init()) -> IntranetReachabilityProbe {
    .init(observer: Path(snapshot: .init(isSatisfied: online)), dns: dns, tcp: tcp)
}

final class LoginRoutingTests: XCTestCase {
    func testOfflineSnapshotSkipsDiscoveryAndHandshake() async {
        let network = probe(online: false), snapshot = config(pins: [])
        let state = await network.probe(config: snapshot.config)
        XCTAssertEqual(state, .offline)
        let engine = AuthRoutingDecisionEngine(network: network, boot: Boot())
        let start = ContinuousClock.now
        let result = await engine.route(username: "sample", snapshot: snapshot, policy: .disabled)
        XCTAssertEqual(result, .fallbackToLocal(reason: .offline))
        XCTAssertLessThan(start.duration(to: .now), .milliseconds(40))
    }

    func testRefusedEndpointsAndDNSFailure() async {
        let failed = probe(dns: MockSRVQuery { _ in throw KerberosError.malformedSRV })
        let engine = AuthRoutingDecisionEngine(network: failed, boot: Boot())
        let result = await engine.route(username: "u", snapshot: config(pins: []), policy: .disabled)
        XCTAssertEqual(result, .fallbackToLocal(reason: .dnsUnavailable))
        let refused = AuthRoutingDecisionEngine(network: probe(tcp: MockTCPProbe { _, _ in false }), boot: Boot())
        let route = await refused.route(username: "u", snapshot: config(), policy: .disabled)
        XCTAssertEqual(route, .fallbackToLocal(reason: .kdcUnreachable))
    }

    func testFixedEndpointsUseOneAbsoluteDeadlineAndFailOver() async {
        let attempts = OSAllocatedUnfairLock(initialState: [(IntranetEndpoint, DispatchTime)]())
        let network = probe(tcp: MockTCPProbe { endpoint, deadline in
            attempts.withLock { $0.append((endpoint, deadline)) }
            if endpoint.port == 88 { try? await Task.sleep(for: .milliseconds(12)); return false }
            return true
        })
        let result = await AuthRoutingDecisionEngine(network: network, boot: Boot()).route(username: "u",
            snapshot: config(pins: ["first.example", "[::1]:636"]), policy: .disabled)
        guard case let .authenticateWithAD(endpoint, budget) = result else { return XCTFail("应路由到备用端点") }
        XCTAssertEqual(endpoint, IntranetEndpoint(host: "::1", port: 636))
        let seen = attempts.withLock { $0 }
        XCTAssertEqual(seen.map { $0.0.host }, ["first.example", "::1"])
        XCTAssertEqual(seen.first?.1, seen.last?.1)
        XCTAssertEqual(budget.deadline, seen.first?.1)
    }

    func testHangingDNSAndTCPMeetEndToEndBudgetAndCancelWork() async throws {
        for dnsHangs in [true, false] {
            let active = OSAllocatedUnfairLock(initialState: 0), attempts = OSAllocatedUnfairLock(initialState: 0)
            @Sendable func stall() async throws {
                active.withLock { $0 += 1 }; defer { active.withLock { $0 -= 1 } }
                // 有界的异步挂起；不阻塞线程，调用方必须在定时结束前取消。
                try await Task.sleep(for: .milliseconds(320))
                XCTFail("未取消过期操作")
            }
            let network = probe(dns: MockSRVQuery { remaining in
                XCTAssertLessThan(remaining, 0.12)
                if dnsHangs { try await stall(); return [] }
                try await Task.sleep(for: .milliseconds(35))
                return [SRVRecord(priority: 0, weight: 0, port: 1234, target: "forbidden.example"),
                        SRVRecord(priority: 1, weight: 0, port: 88, target: "first.example"),
                        SRVRecord(priority: 2, weight: 0, port: 88, target: "next.example")]
            }, tcp: MockTCPProbe { endpoint, _ in
                XCTAssertEqual(endpoint.port, 88); attempts.withLock { $0 += 1 }
                try? await stall(); return true // 即使取消后误报成功也不得路由至 AD
            })
            let engine = AuthRoutingDecisionEngine(network: network, boot: Boot())
            let snapshot = config(pins: [], timeout: 0.12), start = ContinuousClock.now
            let decision = await engine.route(username: "u", snapshot: snapshot, policy: .disabled)
            XCTAssertLessThanOrEqual(start.duration(to: .now), .milliseconds(120))
            XCTAssertEqual(decision, .fallbackToLocal(reason: .timedOut))
            let until = ContinuousClock.now + .milliseconds(60)
            while active.withLock({ $0 }) != 0 && ContinuousClock.now < until { try await Task.sleep(for: .milliseconds(1)) }
            XCTAssertEqual(active.withLock { $0 }, 0)
            XCTAssertEqual(attempts.withLock { $0 }, dnsHangs ? 0 : 1)
        }
    }

    func testCallerCancellationReleasesActiveHandshake() async throws {
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let network = probe(tcp: MockTCPProbe { _, _ in
            calls.withLock { $0 += 1 }; defer { calls.withLock { $0 += 1 } }
            try? await Task.sleep(for: .milliseconds(300))
            return true
        })
        let task = Task { await network.probe(config: config(timeout: 1).config) }
        let until = ContinuousClock.now + .milliseconds(100)
        while calls.withLock({ $0 }) == 0 && ContinuousClock.now < until { try await Task.sleep(for: .milliseconds(1)) }
        XCTAssertEqual(calls.withLock { $0 }, 1)
        task.cancel()
        let state = await task.value; XCTAssertEqual(state, .timedOut)
        let cleanup = ContinuousClock.now + .milliseconds(60)
        while calls.withLock({ $0 }) != 2 && ContinuousClock.now < cleanup { try await Task.sleep(for: .milliseconds(1)) }
        XCTAssertEqual(calls.withLock { $0 }, 2)
    }

    func testAuthenticationSharesProbeDeadlineAndRejectsLateSuccess() async {
        let network = probe(tcp: MockTCPProbe { _, _ in
            try? await Task.sleep(for: .milliseconds(35)); return true
        })
        let engine = AuthRoutingDecisionEngine(network: network, boot: Boot())
        let snapshot = config(timeout: 0.18), start = ContinuousClock.now
        let route = await engine.route(username: "u", snapshot: snapshot, policy: .disabled)
        guard case let .authenticateWithAD(_, budget) = route else { return XCTFail("探测应成功") }
        let called = OSAllocatedUnfairLock(initialState: false)
        let result = await AuthRoutingDecisionEngine.executeWithFallback(budget: budget) { remaining in
            called.withLock { $0 = true }
            XCTAssertLessThan(remaining, 0.15)
            try? await Task.sleep(for: .milliseconds(300))
            return true // 超时后返回的“成功”也必须丢弃。
        }
        XCTAssertTrue(called.withLock { $0 })
        XCTAssertLessThanOrEqual(start.duration(to: .now), .milliseconds(180))
        guard case .fallbackToLocal(reason: .timedOut) = result else { return XCTFail("超时必须选择本地认证") }
    }

    func testMinimumAuthenticationBudgetBoundary() async {
        let budget = LoginBudget(0.2), endpoint = IntranetEndpoint(host: "dc.example", port: 88)!
        func decision(remainingMs: Int) -> AuthRoutingDecision {
            AuthRoutingDecisionEngine.decide(username: "u", config: config().config, issues: [], policy: .disabled,
                request: .init(), safeMode: false, network: .reachable(endpoint: endpoint, latencyMs: 0),
                budget: budget, at: budget.deadline - .milliseconds(remainingMs))
        }
        XCTAssertEqual(decision(remainingMs: 51), .authenticateWithAD(endpoint: endpoint, budget: budget))
        XCTAssertEqual(decision(remainingMs: 50), .fallbackToLocal(reason: .timedOut))
        let result = await AuthRoutingDecisionEngine.executeWithFallback(budget: LoginBudget(0.045)) { _ in XCTFail("预算不足，不得开始认证") }
        guard case .fallbackToLocal(reason: .timedOut) = result else { return XCTFail() }
    }

    func testAuthenticationResultDoesNotConvertDenialToLocalFallback() async {
        let result = await AuthRoutingDecisionEngine.executeWithFallback(budget: LoginBudget(0.2)) { _ in false }
        guard case .completed(false) = result else { return XCTFail("应保留认证拒绝") }
    }

    func testInvalidConfigurationCannotAuthenticateEvenWithPositiveProbe() {
        let budget = LoginBudget(1)
        let reachable = IntranetState.reachable(endpoint: IntranetEndpoint(host: "dc.example", port: 88)!, latencyMs: 1)
        for snapshot in [config(timeout: 6), config(pins: ["bad url"]), config(pins: ["dc.example:123"])] {
            XCTAssertEqual(AuthRoutingDecisionEngine.decide(username: "u", config: snapshot.config, issues: snapshot.issues,
                            policy: .disabled, request: .init(), safeMode: false, network: reachable, budget: budget, at: .now()),
                           .fallbackToLocal(reason: .invalidConfiguration))
        }
        XCTAssertEqual(AuthRoutingDecisionEngine.decide(username: "u", config: config().config, issues: [], policy: .disabled,
                        request: .init(), safeMode: false, network: reachable, budget: budget, at: budget.deadline), .fallbackToLocal(reason: .timedOut))
        XCTAssertEqual(AuthRoutingDecisionEngine.decide(username: "u", config: .init(), issues: [], policy: .disabled,
                        request: .init(), safeMode: false, network: reachable, budget: budget, at: .now()), .fallbackToLocal(reason: .notConfigured))
    }

    func testSafeModeAndUnreadableBootStateSkipNetwork() async {
        for (args, expected): (String?, AuthRoutingDecision) in [("other\t-x -v", .localEscape(reason: .safeMode)), (nil, .fallbackToLocal(reason: .bootStateUnknown))] {
            let engine = AuthRoutingDecisionEngine(network: probe(), boot: Boot(args: args))
            let result = await engine.route(username: "", snapshot: config(), policy: nil)
            XCTAssertEqual(result, expected)
        }
        XCTAssertFalse(EscapeEvaluator.isSafeMode("-xx option=-x"))
    }

    func testSafeModeOnlyAcceptsASCIITokenDelimiters() {
        for sep in [" ", "\t", "\r", "\n"] { XCTAssertTrue(EscapeEvaluator.isSafeMode("arg\(sep)-x\(sep)-v")) }
        for sep in ["\u{00A0}", "\u{2003}", "\u{000B}"] {
            XCTAssertFalse(EscapeEvaluator.isSafeMode("arg\(sep)-x"))
            XCTAssertFalse(EscapeEvaluator.isSafeMode("-x\(sep)-v"))
        }
    }

    func testEscapeNeedsExactTrustedLocalAdminAndConfiguredTrigger() async throws {
        let enabled = try EmergencyEscapePolicy(enabled: true, adminAccounts: ["Desk_Admin"])
        let engine = AuthRoutingDecisionEngine(network: probe(online: false), boot: Boot())
        let admin = EscapeRequest(isLocalAdministrator: true)
        let route = await engine.route(username: "Desk_Admin", snapshot: config(), policy: enabled, request: admin)
        XCTAssertEqual(route, .localEscape(reason: .adminBypassAccount))
        let keyed = try EmergencyEscapePolicy(enabled: true, adminAccounts: ["Desk_Admin"], trigger: "local-key")
        func why(_ name: String, _ policy: EmergencyEscapePolicy, _ request: EscapeRequest) -> EscapeReason? {
            EscapeEvaluator.evaluate(username: name, policy: policy, request: request, safeMode: false)
        }
        XCTAssertNil(why("desk_admin", enabled, admin)); XCTAssertNil(why("Desk_Admin", enabled, .init()))
        XCTAssertNil(why("Desk_Admin", try .init(enabled: false, adminAccounts: ["Desk_Admin"]), admin))
        let key = EscapeRequest(isLocalAdministrator: true, localTrigger: "local-key")
        XCTAssertNil(why("Desk_Admin", keyed, admin)); XCTAssertNil(why("another", keyed, key))
        XCTAssertEqual(why("Desk_Admin", keyed, key), .adminLocalTrigger)
    }

    func testRejectsMalformedPolicyAsAWhole() throws {
        XCTAssertEqual(try EmergencyEscapePolicy.parseManaged([:]), .disabled)
        for name in ["", "*", "ad*", "a/b", " user", "user@EXAMPLE", "Ａdmin", "a\u{0}b"] {
            XCTAssertThrowsError(try EmergencyEscapePolicy(enabled: true, adminAccounts: ["good", name]))
        }
        XCTAssertThrowsError(try EmergencyEscapePolicy.parseManaged(["emergencyEscapeEnabled": 1]))
        XCTAssertThrowsError(try EmergencyEscapePolicy.parseManaged(["emergencyEscapeAccounts": "*"]))
        XCTAssertThrowsError(try EmergencyEscapePolicy.parseManaged(["emergencyEscapeTrigger": "*"]))
    }
}
