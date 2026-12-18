import Darwin
import Foundation
import IOKit

/// 固定目录描述符；归档和恢复只在该目录内操作，不重新解析绝对路径。
final class KeychainDirectory {
    static let login = "login.keychain-db"
    private static let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    private let fd: Int32
    private let owner: uid_t

    private init(fd: Int32, owner: uid_t) throws(KeychainSyncError) {
        var info = stat()
        guard fd >= 0, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == owner, info.st_mode & 0o022 == 0 else {
            if fd >= 0 { close(fd) }
            throw .unsafePath
        }
        self.fd = fd
        self.owner = owner
    }

    static func openHome(_ home: String, owner: uid_t) throws(KeychainSyncError) -> KeychainDirectory {
        let parts = home.split(separator: "/")
        guard !parts.isEmpty, home == "/" + parts.joined(separator: "/") else { throw .unsafePath }
        var directory = try KeychainDirectory(fd: open("/", flags), owner: 0)
        for (index, name) in parts.enumerated() {
            directory = try directory.openChild(String(name), owner: index == parts.count - 1 ? owner : 0)
        }
        for name in ["Library", "Keychains"] {
            directory = try directory.openChild(name, owner: owner)
        }
        return directory
    }

    private func openChild(_ name: String, owner: uid_t) throws(KeychainSyncError) -> KeychainDirectory {
        defer { _fixLifetime(self) }
        return try Self.child(of: fd, name: name, owner: owner)
    }

    static func child(of parent: Int32, name: String, owner: uid_t) throws(KeychainSyncError) -> KeychainDirectory {
        guard valid(name) else { throw .unsafePath }
        return try KeychainDirectory(fd: openat(parent, name, flags), owner: owner)
    }

    private static func valid(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.contains("/") && !name.contains("\0")
    }

    deinit { close(fd) }

    func file(_ name: String) -> stat? {
        var info = stat()
        guard Self.valid(name), fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == owner,
              info.st_nlink == 1, info.st_mode & 0o022 == 0 else { return nil }
        return info
    }

    func subdirectory(_ name: String) -> stat? {
        var info = stat()
        guard Self.valid(name), fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
              info.st_mode & S_IFMT == S_IFDIR, info.st_uid == owner, info.st_mode & 0o022 == 0 else { return nil }
        return info
    }

    func moveSubdirectory(_ source: String, _ destination: String, original: stat) -> Bool {
        guard Self.valid(destination), let before = subdirectory(source), Self.same(before, original),
              renameatx_np(fd, source, fd, destination, UInt32(RENAME_EXCL)) == 0,
              let after = subdirectory(destination) else { return false }
        return Self.same(after, original)
    }

    /// 本机钥匙串（Local Items）目录以本机硬件 UUID 命名，里面的 user.kb 是用户的数据保护钥匙包。
    static func localItemsName() -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != IO_OBJECT_NULL else { return nil }
        defer { IOObjectRelease(service) }
        guard let uuid = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, nil, 0)?
            .takeRetainedValue() as? String, UUID(uuidString: uuid) != nil else { return nil }
        return uuid
    }

    func move(_ source: String, _ destination: String, original: stat) -> Bool {
        guard Self.valid(destination), let before = file(source), Self.same(before, original),
              renameatx_np(fd, source, fd, destination, UInt32(RENAME_EXCL)) == 0,
              let after = file(destination) else { return false }
        return Self.same(after, original)
    }

    /// Security.framework 仅接受路径；调用前后再核对路径是否仍指向固定目录。
    func matches(_ path: String) -> Bool {
        var current = stat(), pinned = stat()
        return lstat(path, &current) == 0 && fstat(fd, &pinned) == 0 && Self.same(current, pinned)
    }

    static func same(_ lhs: stat, _ rhs: stat) -> Bool {
        lhs.st_dev == rhs.st_dev && lhs.st_ino == rhs.st_ino
    }
}
