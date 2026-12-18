import Darwin
import Foundation
import os

/// 登录窗口阶段代目标用户改登录钥匙串口令的独立进程。
///
/// macOS 用 AKS 用户钥匙包保护登录钥匙串（Security 日志里的 `dp_login`）。改口令时 securityd
/// 按**调用进程的审计会话**选钥匙包，而不是按线程凭据。authorizationhosthelper 在登录窗口的会话
/// 属于 uid -1，只切线程身份（pthread_setugid_np）会拿错钥匙包，校验失败；loginwindow 随后
/// 打不开旧钥匙串，就悄悄把它挪到一边并新建空钥匙串。所以改口令必须放进一个新进程：root 启动，
/// 先建立审计用户为目标用户的新会话，再彻底降权为该用户，最后改口令。
///
/// 守护进程可执行文件以 `--keychain-worker` 启动时进入本模式。口令只经 stdin 传入，不进 argv 和环境变量。
@_spi(Daemon) public enum KeychainWorker {
    public static let flag = "--keychain-worker"
    static let maxRequest = 9 * 1024
    private static let magic: [UInt8] = [0x4B, 0x42, 0x4B, 0x31] // "KBK1"
    private static let maxField = 4096
    private static let log = Logger(subsystem: "com.keybridge.client", category: "sync")

    enum Action: UInt8, Sendable {
        case reencrypt = 1, archive = 2
    }

    struct Request {
        let action: Action
        let username: String
        let oldPassword: SecureBuffer?
        let newPassword: SecureBuffer

        func wipe() { oldPassword?.wipe(); newPassword.wipe() }
    }

    // MARK: 请求编码（父进程）

    /// 结果放在锁页内存里；调用方用完须 wipe。
    static func encode(action: Action, username: String, oldPassword: SecureBuffer?,
                       newPassword: SecureBuffer) throws(KeychainSyncError) -> SecureBuffer {
        guard (try? LocalAccountPolicy.validate(username: username)) != nil,
              (action == .reencrypt) == (oldPassword != nil) else { throw .invalidInput }
        let name = Array(username.utf8)
        let oldCount = oldPassword?.count ?? 0
        guard name.count <= 255, oldCount <= maxField, newPassword.count <= maxField else { throw .invalidInput }
        let total = magic.count + 1 + 3 * 2 + name.count + oldCount + newPassword.count
        // 一次预留到位，追加时不会重新分配，避免口令副本残留在释放掉的旧存储里。
        var bytes = [UInt8]()
        bytes.reserveCapacity(total)
        func field(_ raw: UnsafeRawBufferPointer) {
            bytes.append(UInt8(raw.count >> 8))
            bytes.append(UInt8(raw.count & 0xFF))
            bytes.append(contentsOf: raw)
        }
        bytes.append(contentsOf: magic)
        bytes.append(action.rawValue)
        name.withUnsafeBytes { field($0) }
        if let oldPassword { oldPassword.withUnsafeBytes { field($0) } } else { field(UnsafeRawBufferPointer(start: nil, count: 0)) }
        newPassword.withUnsafeBytes { field($0) }
        guard bytes.count == total else { throw .invalidInput }
        do { return try SecureBuffer(consuming: &bytes) } catch { throw .unavailable }
    }

    // MARK: 请求解码（工作进程）

    static func decode(_ raw: UnsafeRawBufferPointer) throws(KeychainSyncError) -> Request {
        var offset = 0
        func take(_ count: Int) throws(KeychainSyncError) -> UnsafeRawBufferPointer {
            guard count >= 0, raw.count - offset >= count else { throw .invalidInput }
            defer { offset += count }
            return UnsafeRawBufferPointer(rebasing: raw[offset..<offset + count])
        }
        func field() throws(KeychainSyncError) -> UnsafeRawBufferPointer {
            let length = try take(2)
            let count = Int(length[0]) << 8 | Int(length[1])
            guard count <= maxField else { throw .invalidInput }
            return try take(count)
        }
        guard raw.count <= maxRequest, Array(try take(magic.count)) == magic,
              let action = Action(rawValue: try take(1)[0]) else { throw .invalidInput }
        let nameBytes = try field(), oldBytes = try field(), newBytes = try field()
        guard offset == raw.count, !nameBytes.isEmpty, !newBytes.isEmpty,
              oldBytes.isEmpty == (action == .archive),
              let username = String(bytes: nameBytes, encoding: .utf8),
              (try? LocalAccountPolicy.validate(username: username)) != nil else { throw .invalidInput }
        do {
            let old = oldBytes.isEmpty ? nil : try SecureBuffer(copying: oldBytes)
            let new = try SecureBuffer(copying: newBytes)
            return Request(action: action, username: username, oldPassword: old, newPassword: new)
        } catch { throw .unavailable }
    }

    // MARK: 退出码

    private static let codes: [(KeychainSyncError, Int32)] = [
        (.wrongUserContext, 10), (.unsafePath, 11), (.invalidInput, 12), (.unavailable, 13), (.changeFailed, 14),
        (.archiveFailed, 15), (.rebuildFailedOriginalRestored, 16), (.rebuildFailedArchiveRetained, 17),
    ]

    static func exitCode(for error: KeychainSyncError) -> Int32 {
        codes.first { $0.0 == error }?.1 ?? 13
    }

    /// nil 表示成功。工作进程被杀、超时或退出码无法识别时一律视为不可用，不猜测结果。
    static func outcome(_ status: Int32?) -> KeychainSyncError? {
        guard let status else { return .unavailable }
        if status == 0 { return nil }
        return codes.first { $0.1 == status }?.0 ?? .unavailable
    }

    // MARK: 工作进程入口

    /// 守护进程可执行文件的 `--keychain-worker` 入口。返回进程退出码。
    public static func main() -> Int32 {
        run(isRoot: { getuid() == 0 && geteuid() == 0 }, readInput: readStandardInput, perform: performAsTargetUser)
    }

    static func run(isRoot: () -> Bool, readInput: () -> [UInt8]?,
                    perform: (Request) throws(KeychainSyncError) -> Void) -> Int32 {
        let code = runCode(isRoot: isRoot, readInput: readInput, perform: perform)
        log.notice("keychain worker finished: \(code, privacy: .public)")
        return code
    }

    private static func runCode(isRoot: () -> Bool, readInput: () -> [UInt8]?,
                                perform: (Request) throws(KeychainSyncError) -> Void) -> Int32 {
        guard isRoot() else { return exitCode(for: .wrongUserContext) }
        guard var raw = readInput() else { return exitCode(for: .invalidInput) }
        defer { raw.withUnsafeMutableBytes { if let base = $0.baseAddress, !$0.isEmpty { _ = memset_s(base, $0.count, 0, $0.count) } } }
        let decoded = raw.withUnsafeBytes { bytes in Result { () throws(KeychainSyncError) in try decode(bytes) } }
        let request: Request
        switch decoded {
        case .success(let value): request = value
        case .failure(let error): return exitCode(for: error)
        }
        defer { request.wipe() }
        do {
            try perform(request)
            return 0
        } catch {
            return exitCode(for: error)
        }
    }

    private static func readStandardInput() -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: maxRequest + 1)
        var total = 0
        while total < buffer.count {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(STDIN_FILENO, $0.baseAddress!.advanced(by: total), $0.count - total) }
            if count > 0 { total += count } else if count == 0 { break } else if errno != EINTR {
                _ = buffer.withUnsafeMutableBytes { memset_s($0.baseAddress!, $0.count, 0, $0.count) }
                return nil
            }
        }
        guard total <= maxRequest else {
            _ = buffer.withUnsafeMutableBytes { memset_s($0.baseAddress!, $0.count, 0, $0.count) }
            return nil
        }
        let result = Array(buffer.prefix(total))
        _ = buffer.withUnsafeMutableBytes { memset_s($0.baseAddress!, $0.count, 0, $0.count) }
        return result
    }

    /// 以 root 查账号、固定钥匙串目录，然后进入目标用户的新审计会话并永久降权，最后才碰钥匙串。
    private static func performAsTargetUser(_ request: Request) throws(KeychainSyncError) {
        guard let account = try? SyncAccount.lookup(request.username), account.uid >= 501, account.gid > 0 else {
            throw .wrongUserContext
        }
        let directory = try KeychainDirectory.openHome(account.home, owner: account.uid)
        let parent = account.home + "/Library/Keychains"
        guard directory.matches(parent), let original = directory.file(KeychainDirectory.login) else { throw .unsafePath }
        let localItems = KeychainDirectory.localItemsName()
        try becomeUser(name: request.username, uid: account.uid, gid: account.gid, home: account.home)
        switch request.action {
        case .reencrypt:
            guard let old = request.oldPassword else { throw .invalidInput }
            try LoginKeychainAdapter.reencryptOpened(directory: directory, parent: parent, original: original,
                                                     oldPassword: old, newPassword: request.newPassword)
        case .archive:
            try LoginKeychainAdapter.archiveAndRebuildOpened(directory: directory, parent: parent, original: original,
                                                             newPassword: request.newPassword, localItems: localItems)
        }
    }

    private static func becomeUser(name: String, uid: uid_t, gid: gid_t, home: String) throws(KeychainSyncError) {
        var session = auditinfo_addr()
        session.ai_auid = uid
        session.ai_asid = AU_ASSIGN_ASID
        session.ai_termid.at_type = UInt32(AU_IPv4)
        guard setaudit_addr(&session, Int32(MemoryLayout<auditinfo_addr>.size)) == 0,
              setgid(gid) == 0, initgroups(name, Int32(bitPattern: gid)) == 0, setuid(uid) == 0,
              getuid() == uid, geteuid() == uid, getgid() == gid, getegid() == gid,
              setuid(0) != 0 else { throw .wrongUserContext }
        var check = auditinfo_addr()
        guard getaudit_addr(&check, Int32(MemoryLayout<auditinfo_addr>.size)) == 0, check.ai_auid == uid else {
            throw .wrongUserContext
        }
        setenv("HOME", home, 1)
        setenv("USER", name, 1)
        setenv("LOGNAME", name, 1)
    }
}
