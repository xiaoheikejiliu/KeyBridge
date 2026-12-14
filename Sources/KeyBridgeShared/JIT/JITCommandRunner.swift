import Darwin
import Foundation

enum JITCommand: Sendable, Equatable {
    case initializeHome, addAdmin, removeAdmin

    // 不指定节点时 createhomedir 默认搜索所有域。写入及补偿均限定到本地目录。
    func argv(for plan: JITAccountPlan) -> [String] {
        let node = LocalAccountPolicy.localNode
        switch self {
        case .initializeHome:
            return ["/usr/sbin/createhomedir", "-c", "-u", plan.shortName, "-n", node]
        case .addAdmin, .removeAdmin:
            return ["/usr/sbin/dseditgroup", "-o", "edit", self == .addAdmin ? "-a" : "-d",
                    plan.shortName, "-t", "user", "-n", node, "admin"]
        }
    }
}

protocol JITCommandRunner: Sendable {
    func run(_ command: JITCommand, authorization: JITWriteAuthorization, until deadline: DispatchTime) throws
}

struct SystemJITCommandRunner: JITCommandRunner {
    func run(_ command: JITCommand, authorization: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try authorization.requireSystemWrite()
        guard command == .initializeHome || authorization.plan.role == .admin else { throw JITWriteError.denied }
        let argv = command.argv(for: authorization.plan)
        let task = Process()
        task.executableURL = URL(fileURLWithPath: argv[0])
        task.arguments = Array(argv.dropFirst())
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in exited.signal() }
        try authorization.requireSystemWrite()
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
        do { try task.run() } catch { throw JITWriteError.failed }
        guard exited.wait(timeout: deadline) == .success else {
            if task.isRunning { kill(task.processIdentifier, SIGKILL) }
            // 由外层看门狗释放调用者；确认子进程已退出后才能开始回滚。
            task.waitUntilExit()
            throw JITWriteError.timedOut
        }
        guard task.terminationReason == .exit, task.terminationStatus == 0 else { throw JITWriteError.failed }
    }
}
