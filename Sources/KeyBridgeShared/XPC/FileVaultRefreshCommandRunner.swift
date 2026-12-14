import Darwin
import Foundation

/// 仅凭本次请求的原 FileVault 凭据尝试为同一 OD 用户恢复成员资格。
/// 没有可用的解锁凭据时由系统拒绝，不尝试其他管理员、恢复密钥或重置口令。
@_spi(Daemon) public struct PrivilegedFileVaultRefresher: CredentialedFileVaultRefresher {
    public init() {}

    public func refresh(authorization: consuming FileVaultWriteAuthorization, old: SecureBuffer, new: SecureBuffer) -> Bool {
        let name = authorization.username
        guard let account = try? SyncAccount.lookup(name), account.guid == authorization.guid,
              old.validSyncInput, new.validSyncInput, !Task.isCancelled else { return false }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/fdesetup")
        task.arguments = ["add", "-inputplist"]
        task.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice

        // 使用短寿命匿名 socket 传输 plist；不创建文件、口令 String 或不可擦除的 plist Data。
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { return false }
        let writer = pair[0], input = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        defer { close(writer) }
        var yes: Int32 = 1
        guard fcntl(writer, F_SETFD, FD_CLOEXEC) == 0, fcntl(pair[1], F_SETFD, FD_CLOEXEC) == 0,
              fcntl(writer, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(writer, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes))) == 0 else { return false }
        task.standardInput = input
        do { try task.run() } catch { return false }
        defer {
            if task.isRunning { kill(task.processIdentifier, SIGKILL) }
            task.waitUntilExit()
        }
        let deadline = ContinuousClock.now + .seconds(2)
        func writeBytes(_ bytes: UnsafeRawBufferPointer) -> Bool {
            var offset = 0
            while offset < bytes.count {
                guard !Task.isCancelled, ContinuousClock.now < deadline else { return false }
                let n = Darwin.write(writer, bytes.baseAddress! + offset, bytes.count - offset)
                if n > 0 { offset += n }
                else if n < 0 && [EAGAIN, EINTR].contains(errno) { usleep(1000) }
                else { return false }
            }
            return true
        }
        guard Self.writeRequest(name: name, old: old, new: new, write: writeBytes),
              shutdown(writer, SHUT_WR) == 0 else { return false }
        while task.isRunning {
            guard ContinuousClock.now < deadline, !Task.isCancelled else { return false }
            usleep(5000)
        }
        return task.terminationReason == .exit && task.terminationStatus == 0
    }

    static func writeRequest(name: String, old: SecureBuffer, new: SecureBuffer,
                             write: (UnsafeRawBufferPointer) -> Bool) -> Bool {
        guard (try? LocalAccountPolicy.validate(username: name)) != nil else { return false }
        func text(_ value: String) -> Bool { Array(value.utf8).withUnsafeBytes(write) }
        func escaped(_ buffer: SecureBuffer) -> Bool {
            buffer.withUnsafeBytes { bytes in
                var start = 0
                for i in bytes.indices {
                    let replacement: String
                    switch bytes[i] {
                    case 38: replacement = "&amp;"
                    case 60: replacement = "&lt;"
                    case 62: replacement = "&gt;"
                    case 13: replacement = "&#13;"
                    case 0..<9, 11, 12, 14..<32: return false
                    default: continue
                    }
                    guard write(.init(rebasing: bytes[start..<i])), text(replacement) else { return false }
                    start = i + 1
                }
                return write(.init(rebasing: bytes[start...]))
            }
        }
        return text("<plist version=\"1.0\"><dict><key>Username</key><string>\(name)</string><key>Password</key><string>")
            && escaped(old) && text("</string><key>AdditionalUsers</key><array><dict><key>Username</key><string>\(name)</string><key>Password</key><string>")
            && escaped(new) && text("</string></dict></array></dict></plist>")
    }
}
