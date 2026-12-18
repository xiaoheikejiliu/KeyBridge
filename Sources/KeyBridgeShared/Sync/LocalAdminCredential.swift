import Darwin
import Foundation
import OpenDirectory

/// MDM 下发的本机管理员凭据。员工忘了旧密码时，特权阶段用它把本地密码重置成新的域密码：
/// 开了 FileVault 的账号有 SecureToken，没有旧密码时 root 也改不了，必须由有 SecureToken 的管理员授权
/// （2026-12-18 虚拟机实测：不带管理员凭据时 OpenDirectory 返回 4001）。
public struct LocalAdminCredential: Sendable {
    public let username: String
    public let password: SecureBuffer
}

public enum LocalAdminCredentialError: Error, Equatable {
    case missing, unsafeLocation, malformed, writeFailed
}

/// 凭据只存在 root 独占的文件里（属主 root、权限 0600、所在目录不可被他人写）。目录本身任何人都能列出，
/// 登录阶段（以 _securityagent 运行）只凭文件是否存在决定要不要提供「忘了旧密码」，读不到内容。
public struct LocalAdminCredentialStore: Sendable {
    public static let systemPath = "/Library/Application Support/KeyBridge/local-admin"
    public static let system = LocalAdminCredentialStore(path: systemPath)
    static let header = Array("KBLA1\n".utf8)
    static let maxSize = 4096

    let path: String
    let owner: uid_t

    init(path: String, owner: uid_t = 0) {
        self.path = path
        self.owner = owner
    }

    public func isConfigured() -> Bool {
        var info = stat()
        return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG
    }

    public func load() throws(LocalAdminCredentialError) -> LocalAdminCredential {
        guard directoryIsSafe() else { throw .unsafeLocation }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw errno == ENOENT ? .missing : .unsafeLocation }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == owner,
              info.st_mode & 0o077 == 0, info.st_size > 0, info.st_size <= Self.maxSize else { throw .unsafeLocation }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
        defer { Self.wipe(&bytes) }
        var filled = 0
        while filled < bytes.count {
            let n = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress! + filled, $0.count - filled) }
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw .malformed }
            filled += n
        }
        return try Self.decode(bytes)
    }

    public func save(username: String, password: SecureBuffer) throws(LocalAdminCredentialError) {
        guard (try? LocalAccountPolicy.validate(username: username)) != nil, password.validSyncInput else { throw .malformed }
        guard directoryIsSafe() else { throw .unsafeLocation }
        var bytes = Self.header + Array(username.utf8) + [10]
        password.withUnsafeBytes { bytes.append(contentsOf: $0) }
        defer { Self.wipe(&bytes) }
        let temp = path + ".tmp-\(getpid())"
        unlink(temp)
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw .writeFailed }
        var ok = fchmod(fd, 0o600) == 0
        var written = 0
        while ok && written < bytes.count {
            let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + written, $0.count - written) }
            if n < 0 && errno == EINTR { continue }
            ok = n > 0
            if ok { written += n }
        }
        ok = ok && fsync(fd) == 0
        close(fd)
        guard ok, rename(temp, path) == 0 else {
            unlink(temp)
            throw .writeFailed
        }
    }

    public func clear() throws(LocalAdminCredentialError) {
        guard unlink(path) == 0 || errno == ENOENT else { throw .writeFailed }
    }

    private func directoryIsSafe() -> Bool {
        var info = stat()
        let directory = (path as NSString).deletingLastPathComponent
        return lstat(directory, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR &&
            info.st_uid == owner && info.st_mode & 0o022 == 0
    }

    static func decode(_ bytes: [UInt8]) throws(LocalAdminCredentialError) -> LocalAdminCredential {
        guard bytes.starts(with: header) else { throw .malformed }
        let body = bytes[header.count...]
        guard let newline = body.firstIndex(of: 10),
              let username = String(bytes: body[..<newline], encoding: .utf8),
              (try? LocalAccountPolicy.validate(username: username)) != nil else { throw .malformed }
        let secret = body[(newline + 1)...]
        guard !secret.isEmpty, !secret.contains(0) else { throw .malformed }
        let password: SecureBuffer
        do { password = try secret.withUnsafeBytes { try SecureBuffer(copying: $0) } } catch { throw .malformed }
        return LocalAdminCredential(username: username, password: password)
    }

    private static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }
}

/// 核对一份管理员凭据能不能用来重置别人的密码：本机账号、在 admin 组、有 SecureToken、密码正确。
public enum LocalAdminCredentialCheck: Equatable, Sendable {
    case usable, notFound, notAdmin, noSecureToken, wrongPassword, unknown

    public static func check(_ credential: LocalAdminCredential) -> LocalAdminCredentialCheck {
        let name = credential.username
        guard (try? LocalAccountPolicy.validate(username: name)) != nil,
              let account = try? SyncAccount.lookup(name, requireCallerMatch: false) else { return .notFound }
        guard LocalDirectoryInspector.isLocalAdministrator(username: name) else { return .notAdmin }
        guard let copy = try? credential.password.withUnsafeBytes({ try SecureBuffer(copying: $0) }) else { return .unknown }
        var verified = false
        var failed = false
        do {
            try copy.withConsumedPassword { value in
                var failure: Unmanaged<CFError>?
                verified = ODRecordVerifyPassword(account.record, value, &failure)
                if let failure { failed = true; failure.release() }
            }
        } catch { return .unknown }
        guard verified else { return failed ? .wrongPassword : .unknown }
        switch SystemFileVaultVerifier().tokenEnabled(name) {
        case true?: return .usable
        case false?: return .noSecureToken
        case nil: return .unknown
        }
    }
}
