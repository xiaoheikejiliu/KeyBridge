import Darwin
import Foundation

/// 不仅检查路径和属主，还在事务期间保留打开的目录描述符，避免 inode 被回收复用。
struct JITDirectoryID: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t

    init(_ info: stat) {
        device = info.st_dev
        inode = info.st_ino
    }

    func validate(descriptor: stat, path: stat) throws {
        guard descriptor.st_mode & S_IFMT == S_IFDIR, path.st_mode & S_IFMT == S_IFDIR,
              Self(descriptor) == self, Self(path) == self else { throw JITWriteError.conflict }
    }
}

/// root 独占的暂存目录内留一个不存在的 home 路径供 createhomedir 填充。
/// 只递归清理已绑定身份的 home，外层目录仅允许 rmdir（必须为空）。
final class JITHome {
    final class Pin: Sendable {
        let fd: Int32
        let id: JITDirectoryID

        init(at parent: Int32, name: String, device: dev_t) throws {
            let opened = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard opened >= 0 else { throw JITWriteError.conflict }
            var info = stat()
            guard fstat(opened, &info) == 0, info.st_dev == device else {
                close(opened)
                throw JITWriteError.conflict
            }
            fd = opened
            id = JITDirectoryID(info)
        }

        deinit { close(fd) }

        func verify(at parent: Int32, name: String, owner: uid_t) throws {
            var descriptor = stat(), path = stat()
            guard fstat(fd, &descriptor) == 0, fstatat(parent, name, &path, AT_SYMLINK_NOFOLLOW) == 0,
                  descriptor.st_uid == owner, path.st_uid == owner else { throw JITWriteError.conflict }
            try id.validate(descriptor: descriptor, path: path)
        }
    }

    struct State: Sendable {
        var staging: Pin?
        var home: Pin?
        var published = false
    }

    private let auth: JITWriteAuthorization
    private let parent: Int32
    private let device: dev_t
    private var state: State { auth.homeState.withLock { $0 } }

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

    private func checkWrite(_ deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
    }

    func checkVacant() throws {
        var info = stat()
        for name in [auth.stagingName, auth.plan.shortName] {
            guard fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else { throw JITWriteError.conflict }
        }
    }

    func prepare(until deadline: DispatchTime) throws {
        try checkVacant()
        try checkWrite(deadline)
        guard mkdirat(parent, auth.stagingName, 0o700) == 0 else { throw JITWriteError.conflict }
        let staging = try Pin(at: parent, name: auth.stagingName, device: device)
        try staging.verify(at: parent, name: auth.stagingName, owner: 0)
        auth.homeState.withLock { $0.staging = staging }
    }

    func capture() throws {
        guard let staging = state.staging else { throw JITWriteError.conflict }
        try staging.verify(at: parent, name: auth.stagingName, owner: 0)
        var info = stat()
        guard fstatat(staging.fd, "home", &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return }
            throw JITWriteError.failed
        }
        let home = try Pin(at: staging.fd, name: "home", device: device)
        guard info.st_uid == auth.plan.uid || info.st_uid == 0 else { throw JITWriteError.conflict }
        try home.verify(at: staging.fd, name: "home", owner: info.st_uid)
        guard home.id == JITDirectoryID(info) else { throw JITWriteError.conflict }
        auth.homeState.withLock { $0.home = home }
    }

    func publish(until deadline: DispatchTime) throws {
        guard let staging = state.staging, let home = state.home else { throw JITWriteError.conflict }
        try staging.verify(at: parent, name: auth.stagingName, owner: 0)
        try home.verify(at: staging.fd, name: "home", owner: auth.plan.uid)
        try checkWrite(deadline)
        guard renameatx_np(staging.fd, "home", parent, auth.plan.shortName, UInt32(RENAME_EXCL)) == 0 else { throw JITWriteError.conflict }
        auth.homeState.withLock { $0.published = true }
        try home.verify(at: parent, name: auth.plan.shortName, owner: auth.plan.uid)
        try removeStaging(staging, until: deadline)
    }

    private func removeStaging(_ staging: Pin, until deadline: DispatchTime) throws {
        try staging.verify(at: parent, name: auth.stagingName, owner: 0)
        try checkWrite(deadline)
        guard unlinkat(parent, auth.stagingName, AT_REMOVEDIR) == 0 else { throw JITWriteError.failed }
        auth.homeState.withLock { $0.staging = nil }
    }

    func remove(until deadline: DispatchTime) throws {
        let snapshot = state
        if let home = snapshot.home {
            let base: Int32, name: String
            if snapshot.published {
                base = parent
                name = auth.plan.shortName
            } else {
                guard let staging = snapshot.staging else { throw JITWriteError.conflict }
                try staging.verify(at: parent, name: auth.stagingName, owner: 0)
                base = staging.fd
                name = "home"
            }
            var info = stat()
            guard fstat(home.fd, &info) == 0, info.st_uid == auth.plan.uid || (!snapshot.published && info.st_uid == 0)
            else { throw JITWriteError.conflict }
            try home.verify(at: base, name: name, owner: info.st_uid)
            try checkWrite(deadline)
            guard removefileat(base, name, nil, UInt32(REMOVEFILE_RECURSIVE)) == 0 else { throw JITWriteError.failed }
            auth.homeState.withLock { $0.home = nil }
        }
        if let staging = snapshot.staging { try removeStaging(staging, until: deadline) }
    }
}
