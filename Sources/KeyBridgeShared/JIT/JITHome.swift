import Darwin
import Foundation

/// 让 createhomedir 填充本次 GUID 独占的暂存路径；绝不通过用户名猜测要清理的目录。
final class JITHome {
    private let auth: JITWriteAuthorization
    private let parent: Int32
    private let device: dev_t
    private var staging: String { String(auth.stagingPath.dropFirst("/Users/".count)) }

    init(_ auth: JITWriteAuthorization) throws {
        self.auth = auth
        let fd = open("/Users", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw JITWriteError.failed }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_mode & 0o022 == 0 else {
            close(fd)
            throw JITWriteError.conflict
        }
        parent = fd
        device = info.st_dev
    }

    deinit { close(parent) }

    private func entry(_ name: String) throws -> stat? {
        var info = stat()
        if fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return nil }
            throw JITWriteError.failed
        }
        guard info.st_dev == device, info.st_mode & S_IFMT == S_IFDIR else { throw JITWriteError.conflict }
        return info
    }

    func checkVacant() throws {
        guard try entry(staging) == nil, try entry(auth.plan.shortName) == nil else { throw JITWriteError.conflict }
    }

    func publish(until deadline: DispatchTime) throws {
        guard let info = try entry(staging), info.st_uid == auth.plan.uid else { throw JITWriteError.conflict }
        try auth.requireSystemWrite()
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
        guard renameatx_np(parent, staging, parent, auth.plan.shortName, UInt32(RENAME_EXCL)) == 0 else { throw JITWriteError.conflict }
        auth.publishedInode.withLock { $0 = info.st_ino }
    }

    func remove(until deadline: DispatchTime) throws {
        if let inode = auth.publishedInode.withLock({ $0 }) {
            guard let info = try entry(auth.plan.shortName), info.st_ino == inode, info.st_uid == auth.plan.uid else {
                throw JITWriteError.conflict
            }
            try auth.requireSystemWrite()
            guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
            guard renameatx_np(parent, auth.plan.shortName, parent, staging, UInt32(RENAME_EXCL)) == 0 else { throw JITWriteError.failed }
            auth.publishedInode.withLock { $0 = nil }
        }
        guard let info = try entry(staging) else { return }
        guard info.st_uid == auth.plan.uid || info.st_uid == 0 else { throw JITWriteError.conflict }
        try auth.requireSystemWrite()
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
        guard removefileat(parent, staging, nil, UInt32(REMOVEFILE_RECURSIVE)) == 0 else { throw JITWriteError.failed }
    }
}
