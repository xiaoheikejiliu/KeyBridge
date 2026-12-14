import Darwin
import Foundation

/// 没有任意 argv、stdin、口令或写命令入口。
enum FileVaultRead: Sendable, Equatable {
    case status, token(String), cryptoUsers

    var invocation: (path: String, args: [String]) {
        switch self {
        case .status: ("/usr/bin/fdesetup", ["status"])
        case .token(let name): ("/usr/sbin/sysadminctl", ["-secureTokenStatus", name])
        case .cryptoUsers: ("/usr/sbin/diskutil", ["apfs", "listUsers", "/"])
        }
    }
}

protocol FileVaultReading: Sendable {
    func read(_ command: FileVaultRead) -> String?
}

struct FileVaultCommandRunner: FileVaultReading {
    func read(_ command: FileVaultRead) -> String? {
        if case .token(let user) = command {
            do { try LocalAccountPolicy.validate(username: user) } catch { return nil }
        }
        let task = Process(), pipe = Pipe()
        let invocation = command.invocation
        task.executableURL = URL(fileURLWithPath: invocation.path)
        task.arguments = invocation.args
        task.environment = ["LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = FileHandle.nullDevice
        // sysadminctl 常将成功结果写入 stderr。
        task.standardOutput = pipe
        task.standardError = pipe
        let fd = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) != -1 else { return nil }
        do { try task.run() } catch { return nil }
        defer {
            if task.isRunning { kill(task.processIdentifier, SIGKILL) }
            task.waitUntilExit()
        }
        let deadline = ContinuousClock.now + .milliseconds(1200)
        var bytes = Data(), chunk = [UInt8](repeating: 0, count: 8192)
        while ContinuousClock.now < deadline && !Task.isCancelled {
            let count = Darwin.read(fd, &chunk, chunk.count)
            if count > 0 {
                guard bytes.count + count <= 1024 * 1024 else { return nil }
                bytes.append(contentsOf: chunk.prefix(count))
            } else if count == 0 && !task.isRunning {
                guard task.terminationReason == .exit, task.terminationStatus == 0 else { return nil }
                return String(data: bytes, encoding: .utf8)
            } else {
                if count < 0 && errno != EAGAIN && errno != EINTR { return nil }
                usleep(5000)
            }
        }
        return nil
    }
}
