import Foundation

public struct AuthDBHealthSnapshot: Codable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable {
        case healthy, healed, signatureBlocked, writeFailed
        case readFailed, invalidRule, writeDenied, backupFailed, cancelled
    }

    public let status: Status
    public let timestamp: Date
    public let snapshotPath: String?
    public let drift: Set<AuthDBRepairPlan.Drift>
}

/// Daemon 持有一个实例。单轮检查没有 actor 让出点，避免定时巡检与手动检查交错写入。
public actor AuthDBWatchdog {
    private let policy: AuthDBPolicy
    private let runner: any AuthDBRunning
    private let store: AuthDBSnapshotStore
    private let clock: any RenewalClock
    private let interval: Duration
    private var running = false

    public init(policy: AuthDBPolicy = .standard, authorization: AuthDBWriteAuthorization? = nil,
                clock: any RenewalClock = SystemRenewalClock(), interval: Duration = .seconds(60)) {
        self.init(policy: policy, runner: AuthDBCommandRunner(authorization: authorization),
                  directory: URL(fileURLWithPath: "/private/var/backups/KeyBridgeAuthDB", isDirectory: true),
                  clock: clock, interval: interval)
    }

    @_spi(Daemon) public init(managedGate: AuthDBRepairGate) {
        self.init(runner: AuthDBCommandRunner(authorization: nil, managedGate: managedGate),
                  directory: URL(fileURLWithPath: "/private/var/backups/KeyBridgeAuthDB", isDirectory: true))
    }

    init(policy: AuthDBPolicy = .standard, runner: any AuthDBRunning,
         directory: URL, clock: any RenewalClock = SystemRenewalClock(), interval: Duration = .seconds(60)) {
        self.policy = policy
        self.runner = runner
        store = AuthDBSnapshotStore(directory: directory)
        self.clock = clock
        self.interval = interval > .zero ? interval : .seconds(60)
    }

    /// 调用方持有 Task 并在退出或管理策略变更时 cancel，等待其结束后可重新启动。
    public func run(checkImmediately: Bool = true, onEvent: @Sendable (AuthDBHealthSnapshot) -> Void) async {
        guard !running else { return }
        running = true
        defer { running = false }
        var wait = !checkImmediately
        while !Task.isCancelled {
            if wait {
                do { try await clock.sleep(for: interval) } catch { return }
            }
            guard !Task.isCancelled else { return }
            let result = checkNow()
            guard !Task.isCancelled else { return }
            onEvent(result)
            wait = true
        }
    }

    public func checkNow() -> AuthDBHealthSnapshot {
        var drift: Set<AuthDBRepairPlan.Drift> = []
        var snapshot: URL?
        func finish(_ status: AuthDBHealthSnapshot.Status) -> AuthDBHealthSnapshot {
            switch status {
            case .healthy: KeyBridgeLog.record(.succeeded, category: .authDB)
            case .healed: KeyBridgeLog.record(.updated, category: .authDB)
            default: KeyBridgeLog.record(.failed, category: .authDB)
            }
            return AuthDBHealthSnapshot(status: status, timestamp: clock.now(), snapshotPath: snapshot?.path, drift: drift)
        }

        guard !Task.isCancelled else { return finish(.cancelled) }
        let original: Data
        do { original = try runner.read() } catch { return finish(.readFailed) }
        let current: AuthDBRule
        let plan: AuthDBRepairPlan
        do {
            current = try AuthDBRuleParser.parse(original)
            plan = try AuthDBPlanner.planRepair(current: current, expected: policy)
            drift = plan.drift
        } catch { return finish(.invalidRule) }

        // 链未变也要发现插件被替换的情况。签名失败不创建快照，更不能写规则。
        do { try runner.verifier.verify() } catch { return finish(.signatureBlocked) }
        if plan.isHealthy { return finish(.healthy) }
        do { try runner.requireWriteAccess() } catch { return finish(.writeDenied) }
        guard !Task.isCancelled else { return finish(.cancelled) }
        do { snapshot = try store.save(original) } catch { return finish(.backupFailed) }

        do {
            let target = try AuthDBRuleParser.parse(plan.target.xml)
            guard target == plan.target, try AuthDBPlanner.planRepair(current: target, expected: policy).isHealthy else {
                return finish(.writeFailed)
            }
            try Task.checkCancellation()
            // 复验签名 → 末次全规则比对 → 提交。命令超时或异常退出不能证明写入未生效。
            do { try runner.write(target, replacing: current) }
            catch AuthDBCommandRunner.Failure.uncertainWrite { KeyBridgeLog.record(.failed, category: .authDB) }
            // 不重试写入；即使此时取消也回读整个规则，以最终状态为准。
            guard try AuthDBRuleParser.parse(runner.read()).matchesWritten(target) else { return finish(.writeFailed) }
            return finish(.healed)
        } catch AuthDBCommandRunner.Failure.signatureBlocked {
            return finish(.signatureBlocked)
        } catch AuthDBCommandRunner.Failure.unauthorized {
            return finish(.writeDenied)
        } catch is CancellationError {
            return finish(.cancelled)
        } catch {
            return finish(.writeFailed)
        }
    }
}
