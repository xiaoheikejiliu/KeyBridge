import Foundation

struct DetachStatus: Encodable {
    enum Stage: String, Encodable {
        case beforeSnapshot, launchRequested, launchFailed, exit, signal, timeout, outputLimit, verificationOnly
    }

    let stage: Stage
    let code: Int32?

    init(stage: Stage, code: Int32? = nil) {
        self.stage = stage
        self.code = code
    }

    init(_ status: CommandResult.Status) {
        switch status {
        case .exit(let code): self.init(stage: .exit, code: code)
        case .signal(let signal): self.init(stage: .signal, code: signal)
        case .launchFailed: self.init(stage: .launchFailed)
        case .timeout: self.init(stage: .timeout)
        case .outputLimit: self.init(stage: .outputLimit)
        }
    }
}

struct MigrationReport: Encodable {
    let schemaVersion = 1
    var operationID = UUID()
    var mode = "usage"
    var dryRun = true
    var exitCode: Int32 = 0
    var phase = Phase.preflight
    var reason: String?
    var binding = "unknown"
    var candidates: Int?
    var steps: [String] = []
    var blockers: [Block] = []
    var rollback = "notStarted"
    var verified: [String] = []
    var detach: DetachStatus?
    var recovery: String?
    let prerequisites = ["qualifiedBuild", "hostApproval", "maintenanceWindow", "homeAudit", "emergencyAdmin", "recoveryIfEncrypted"]
    let manualChecks = ["offlineLogin", "loginKeychain", "homeAccess", "emergencyAdmin", "coldUnlockIfEncrypted", "directoryComputerObject"]

    mutating func finish(_ result: Phase, detach: DetachStatus? = nil) {
        self.detach = detach
        phase = result
        switch result {
        case .machineVerified:
            binding = "unbound"
            rollback = "notApplicable"
            verified = ["uid", "generatedUID", "recordNames", "home", "primaryGroup", "admin", "shadowHash",
                        "authority", "secureToken", "fileVault", "noGUI", "unbound"]
        case .rolledBack:
            binding = "bound"
            rollback = "verified"
            exitCode = 13
            reason = "migrationRolledBack"
        default:
            binding = "unknown"
            rollback = "notConfirmed"
            exitCode = 14
            reason = "manualIntervention"
            recovery = "停止写入，保留独立管理员会话、操作编号及原检查点。先查绑定和域侧对象，按 docs/TUTORIAL.md 第 7.2 节恢复。退域意图落盘后，--resume 只复验，不重试退域或回滚。"
        }
    }

    func render(json: Bool) -> String {
        if json {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            // Report contains only closed enums, strings, integers and UUIDs.
            return String(decoding: try! encoder.encode(self), as: UTF8.self)
        }
        var lines = ["KeyBridgeMigrator \(mode) dryRun=\(dryRun) binding=\(binding) phase=\(phase.rawValue) exit=\(exitCode)"]
        if let candidates { lines.append("移动账号候选数: \(candidates)") }
        if let reason { lines.append("原因: " + reason) }
        if !blockers.isEmpty { lines.append("阻断: " + blockers.map(\.rawValue).joined(separator: ", ")) }
        if !dryRun { lines.append("operationID=\(operationID) rollback=\(rollback)") }
        if let detach {
            lines.append("dsconfigad stage=\(detach.stage.rawValue)" + (detach.code.map { " code=\($0)" } ?? ""))
        }
        if let recovery { lines.append(recovery) }
        if !steps.isEmpty {
            lines.append("计划: " + steps.joined(separator: " → "))
            lines.append("前置要求: " + prerequisites.joined(separator: ", "))
        }
        if !verified.isEmpty { lines.append("机器核验: " + verified.joined(separator: ", ")) }
        if mode != "scan" && mode != "usage" { lines.append("待人工核验: " + manualChecks.joined(separator: ", ")) }
        if mode == "usage" { lines.append(MigrationCLI.usage) }
        return lines.joined(separator: "\n")
    }
}

public enum MigrationCLI {
    static let usage = """
    KeyBridgeMigrator scan [--user SHORTNAME] [--json]
    KeyBridgeMigrator plan --user SHORTNAME [--preserve-effective-admin] [--json]
    KeyBridgeMigrator run --user SHORTNAME [--preserve-effective-admin] [--execute] [--json]
    KeyBridgeMigrator run --resume UUID --execute [--json]
    scan 退出 0 仅表示扫描完成。请检查 blockers 和 reason，存在阻断或证据不全时不得执行迁移。
    shadowUnavailable 表示字段不可见或缺失，shadowMalformed 表示结构校验失败。
    shadowTextRecord 表示完整记录返回文本，shadowTextFallback 表示单字段补查返回文本。
    shadowReadFailed 表示读取失败，shadowInvalidReply 表示返回格式无法解析。
    退出码: 0 成功/只读预览，2 参数，10 前置阻断，11 授权拒绝，12 读取/锁/备份失败，13 已回滚，14 人工介入
    """

    public static func run(_ arguments: [String]) -> Int32 {
        let report = evaluate(arguments, probe: SystemProbe(runner: ProcessCommandRunner())) { request in
            let auth = try WriteAuthorization.acquire(for: request)
            return { id, plan in
                try auth.check(plan)
                return try LocalTransaction(id: id, authorization: auth)
            }
        }
        if !report.dryRun {
            KeyBridgeLog.record(report.exitCode == 0 ? .succeeded : .failed, category: .migration)
        }
        print(report.render(json: arguments.contains("--json")))
        return report.exitCode
    }

    typealias OpenTransaction = (UUID, Plan?) throws -> MigrationTransaction

    static func evaluate(_ args: [String], probe: MigrationProbe,
                         authorize: (MigrationRequest) throws -> OpenTransaction) -> MigrationReport {
        var report = MigrationReport()
        if args == ["--help"] || args == ["-h"] { return report }
        guard let request = try? MigrationRequest(args) else {
            report.exitCode = 2
            report.reason = "invalidArguments"
            return report
        }
        report.mode = request.mode.rawValue
        report.dryRun = !request.execute
        do {
            let open = try request.execute ? authorize(request) : nil
            if let id = request.resume, let open {
                report.operationID = id
                let transaction = try open(id, nil)
                do {
                    let result = try MigrationExecutor(transaction: transaction).resume()
                    report.finish(result, detach: transaction.detach)
                }
                catch MigrationFailure.authorization { throw MigrationFailure.authorization }
                catch { report.finish(.manualIntervention, detach: transaction.detach) }
                return report
            }
            let binding = try probe.binding()
            report.binding = binding.label
            let policy = MigrationPolicy(preserveEffectiveAdmin: request.preserve)
            if request.mode == .scan {
                let users = try probe.inventory().filter(\.dependent)
                report.candidates = users.count
                if binding == .unknown { report.blockers.append(.binding) }
                let targets = request.user.map { [$0] } ?? users.compactMap { $0.names.first }
                for target in targets {
                    do {
                        let sample = try probe.snapshot(target)
                        if case .blocked(let reason) = MigrationPlanner.plan(snapshot: sample, policy: policy) {
                            report.blockers.append(reason)
                        }
                    } catch let reason as Block { report.blockers.append(reason) }
                    catch { report.reason = "incompleteEvidence" }
                }
                return report
            }
            guard case .bound = binding, let user = request.user else { throw Block.binding }
            let snapshot = try probe.snapshot(user)
            guard snapshot.binding == binding else { throw Block.drift }
            switch MigrationPlanner.plan(snapshot: snapshot, policy: policy) {
            case .blocked(let reason): throw reason
            case .ready(let plan):
                report.steps = plan.steps.map(\.label) + ["unbind"]
                if let open {
                    let transaction = try open(report.operationID, plan)
                    let result = try MigrationExecutor(transaction: transaction).run(plan)
                    report.finish(result, detach: transaction.detach)
                }
            }
        } catch let reason as Block {
            switch reason {
            case .shadowReadFailed, .shadowInvalidReply:
                report.exitCode = 12
                report.reason = "readOrStorageFailure"
            default:
                report.exitCode = 10
            }
            report.blockers.append(reason)
        } catch MigrationFailure.authorization {
            report.exitCode = 11
            report.reason = "authorizationDenied"
        } catch {
            report.exitCode = 12
            report.reason = "readOrStorageFailure"
        }
        return report
    }
}
