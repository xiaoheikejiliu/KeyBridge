import Darwin
import Foundation

/// 启动工作进程：只认 root 所有、他人不可写的可执行文件；stdin 走管道，其余描述符一律不继承，环境变量清空。
struct KeychainWorkerCommandRunner: Sendable {
    static let installed = KeychainWorkerCommandRunner(executable: "/Library/PrivilegedHelperTools/com.keybridge.daemon",
                                                       arguments: [KeychainWorker.flag], timeout: .seconds(30))
    let executable: String
    let arguments: [String]
    let timeout: Duration

    /// 返回退出码；无法启动、被信号终止或超时返回 nil。
    func run(input: SecureBuffer) -> Int32? {
        guard Self.trusted(executable) else { return nil }
        var fds: [Int32] = [-1, -1]
        guard pipe(&fds) == 0 else { return nil }
        let readEnd = fds[0], writeEnd = fds[1]
        // 子进程提前退出时写管道不能给宿主进程（authorizationhosthelper）发 SIGPIPE。
        guard fcntl(writeEnd, F_SETNOSIGPIPE, 1) == 0 else { close(readEnd); close(writeEnd); return nil }

        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attributes)
        defer { posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes) }
        posix_spawn_file_actions_adddup2(&actions, readEnd, STDIN_FILENO)
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)
        var defaults = sigset_t(), mask = sigset_t()
        sigfillset(&defaults)
        sigemptyset(&mask)
        posix_spawnattr_setsigdefault(&attributes, &defaults)
        posix_spawnattr_setsigmask(&attributes, &mask)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))

        let argv: [UnsafeMutablePointer<CChar>?] = ([executable] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let environment: [UnsafeMutablePointer<CChar>?] = [nil]
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, executable, &actions, &attributes, argv, environment)
        close(readEnd)
        guard spawned == 0 else { close(writeEnd); return nil }

        let delivered = input.withUnsafeBytes { Self.writeAll(writeEnd, $0) }
        close(writeEnd)
        let status = Self.wait(pid, until: ContinuousClock.now + timeout)
        guard delivered, let status, status & 0x7F == 0 else { return nil }
        return (status >> 8) & 0xFF
    }

    static func trusted(_ path: String) -> Bool {
        var file = stat(), folder = stat()
        let parent = (path as NSString).deletingLastPathComponent
        guard path.hasPrefix("/"), lstat(path, &file) == 0, file.st_mode & S_IFMT == S_IFREG,
              file.st_uid == 0, file.st_mode & 0o022 == 0, file.st_nlink == 1,
              lstat(parent, &folder) == 0, folder.st_mode & S_IFMT == S_IFDIR,
              folder.st_uid == 0, folder.st_mode & 0o022 == 0 else { return false }
        return true
    }

    private static func writeAll(_ fd: Int32, _ bytes: UnsafeRawBufferPointer) -> Bool {
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
            if count > 0 { offset += count } else if count < 0 && errno == EINTR { continue } else { return false }
        }
        return true
    }

    /// 超时就 SIGKILL 并回收，不留僵尸进程。
    private static func wait(_ pid: pid_t, until deadline: ContinuousClock.Instant) -> Int32? {
        var status: Int32 = 0
        while true {
            let reaped = waitpid(pid, &status, WNOHANG)
            if reaped == pid { return status }
            if reaped < 0 && errno != EINTR { return nil }
            if ContinuousClock.now >= deadline {
                kill(pid, SIGKILL)
                while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
                return nil
            }
            usleep(10_000)
        }
    }
}
