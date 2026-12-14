import Darwin
import Foundation

public enum JITStep: String, Sendable {
    case preflight, createAccount, initializeHome, addAdmin, publishHome, setPassword
    case removeAdmin, removeHome, deleteAccount
}

public struct JITRollback: Equatable, Sendable {
    public let step: JITStep
    public let succeeded: Bool
}

public enum JITProvisionResult: Equatable, Sendable {
    case created(uid: uid_t)
    case denied, busy, invalidPassword
    case failed(step: JITStep, timedOut: Bool, rollback: [JITRollback])
    /// 原生调用不可强制取消。不得按成功处理或立即重试，写通道保留至原生返回及补偿结束。
    case timedOut, cancelled
}

protocol JITDirectory: Sendable {
    func preflight(_ auth: JITWriteAuthorization) throws
    func create(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func prepareHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func captureHome(_ auth: JITWriteAuthorization) throws
    func setAdmin(_ enabled: Bool, auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func publishHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func setPassword(_ value: CFString, auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func removeHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws
    func deleteAccount(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws
}

public struct JITProvisioner: Sendable {
    private static let systemLane = JITWriteLane()
    private let lane: JITWriteLane
    private let runner: any JITCommandRunner
    private let directory: any JITDirectory
    private let effectiveUID: @Sendable () -> uid_t
    private let budget: TimeInterval
    private let stepLimit: TimeInterval

    public init() {
        self.init(runner: SystemJITCommandRunner(), directory: JITOpenDirectory(), effectiveUID: { geteuid() },
                  lane: Self.systemLane)
    }

    init(runner: any JITCommandRunner, directory: any JITDirectory, effectiveUID: @escaping @Sendable () -> uid_t,
         lane: JITWriteLane = JITWriteLane(), budget: TimeInterval = 10, stepLimit: TimeInterval = 2) {
        self.runner = runner
        self.directory = directory
        self.effectiveUID = effectiveUID
        self.lane = lane
        self.budget = min(10, budget)
        self.stepLimit = min(2, stepLimit)
    }

    /// 消费口令。调用者只能传入 planner 的 .create 结果，不提供直接指定 UID/角色的写接口。
    public func provision(_ plan: JITAccountPlan, password: SecureBuffer,
                          authorization: JITWriteAuthorization?) async -> JITProvisionResult {
        let deadline = DispatchTime.now() + budget
        defer { password.wipe() }
        KeyBridgeLog.record(.started, category: .jit)
        guard effectiveUID() == 0, let auth = authorization, auth.claim(for: plan) else {
            KeyBridgeLog.record(.failed, category: .jit)
            return .denied
        }
        // 转移到独立锁页区。调用方和超时路径均不必等待同步 OD 借用的 UTF-16 区。
        let pending: SecureBuffer
        do {
            pending = try password.consume { bytes in
                guard !bytes.contains(0), !transcode(bytes.makeIterator(), from: UTF8.self, to: UTF16.self,
                                                    stoppingOnError: true, into: { _ in }) else { throw JITWriteError.failed }
                return try SecureBuffer(copying: bytes)
            }
        } catch {
            KeyBridgeLog.record(.failed, category: .jit)
            return .invalidPassword
        }
        defer { pending.wipe() }
        let result = await lane.run(until: deadline) { reply in
            execute(auth, pending, reply: reply)
        }
        switch result {
        case .busy, .cancelled: KeyBridgeLog.record(.failed, category: .jit)
        case .timedOut: KeyBridgeLog.record(.timedOut, category: .jit)
        default: break
        }
        return result
    }

    private func execute(_ auth: JITWriteAuthorization, _ pending: SecureBuffer, reply: JITWriteReply) {
        // 正向操作最多占用 7.5s；原生阻塞超时后禁止继续正向写入。
        defer { auth.homeState.withLock { $0 = JITHome.State() } }
        let forward = reply.deadline - budget * 0.25
        var current = JITStep.preflight
        var undo = [JITStep]()
        func step(_ step: JITStep, _ body: (DispatchTime) throws -> Void) throws {
            current = step
            let limit = min(forward, .now() + stepLimit)
            try reply.check()
            try authorize(until: limit)
            try body(limit)
            try authorize(until: limit)
        }
        do {
            try step(.preflight) { _ in try directory.preflight(auth) }
            try step(.createAccount) { limit in
                undo.append(.deleteAccount)
                try directory.create(auth, until: limit)
            }
            try step(.initializeHome) { limit in
                undo.append(.removeHome)
                try directory.prepareHome(auth, until: limit)
                try reply.check()
                try authorize(until: limit)
                // 非零退出也可能留有半成品；在检查取消和超时之前绑定目录身份。
                let command = Result { try runner.run(.initializeHome, authorization: auth, until: limit) }
                try directory.captureHome(auth)
                try command.get()
            }
            if auth.plan.role == .admin {
                try step(.addAdmin) { limit in
                    undo.append(.removeAdmin)
                    try directory.setAdmin(true, auth: auth, until: limit)
                }
            }
            try step(.publishHome) { try directory.publishHome(auth, until: $0) }
            // 最后才设置口令，未完成的账号不能用于登录。
            try step(.setPassword) { limit in
                try pending.withConsumedPassword { try directory.setPassword($0, auth: auth, until: limit) }
            }
            // 不能先检查取消再返回成功：取消可能在二者之间抢到回执。
            guard reply.finish(.created(uid: auth.plan.uid)) else { throw CancellationError() }
            KeyBridgeLog.record(.succeeded, category: .jit)
        } catch {
            pending.wipe()
            let timeout = error as? JITWriteError == .timedOut || DispatchTime.now() >= forward
            KeyBridgeLog.record(timeout ? .timedOut : .failed, category: .jit)
            // 从实际开始补偿的时刻独立计时，不延长调用方的 10s 等待预算。
            let rollbackDeadline = DispatchTime.now() + 5
            let results = undo.reversed().map { compensate($0, auth: auth, until: rollbackDeadline) }
            reply.finish(.failed(step: current, timedOut: timeout, rollback: results))
        }
    }

    private func authorize(until deadline: DispatchTime) throws {
        guard effectiveUID() == 0 else { throw JITWriteError.denied }
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
    }

    private func compensate(_ step: JITStep, auth: JITWriteAuthorization, until deadline: DispatchTime) -> JITRollback {
        // 如 OD 在看门狗释放调用方后才返回，仍在独占通道中补偿；不得与新建号并行。
        let limit = min(deadline, DispatchTime.now() + 2)
        func attempt() throws {
            try authorize(until: limit)
            switch step {
            case .removeAdmin: try directory.setAdmin(false, auth: auth, until: limit)
            case .removeHome: try directory.removeHome(auth, until: limit)
            case .deleteAccount: try directory.deleteAccount(auth, until: limit)
            default: throw JITWriteError.denied
            }
        }
        // 临时目录故障不应留下半成品；重试共用原截止时间，且仍需逐次复核 GUID/归属。
        let succeeded: Bool
        do {
            try attempt()
            succeeded = true
        } catch JITWriteError.conflict {
            succeeded = false
        } catch {
            succeeded = (try? attempt()) != nil
        }
        KeyBridgeLog.record(succeeded ? .updated : .failed, category: .jit)
        KeyBridgeLog.logger(.jit).notice("回滚步骤=\(step.rawValue, privacy: .public) 成功=\(succeeded, privacy: .public)")
        return JITRollback(step: step, succeeded: succeeded)
    }
}
