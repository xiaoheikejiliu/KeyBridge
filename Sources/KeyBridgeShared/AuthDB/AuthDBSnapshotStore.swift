import Darwin
import Foundation

struct AuthDBSnapshotStore: Sendable {
    enum Failure: Error { case unsafeDirectory, cannotSave }
    let directory: URL
    private let syncDirectory: @Sendable (Int32) -> Int32

    init(directory: URL, syncDirectory: @escaping @Sendable (Int32) -> Int32 = { fsync($0) }) {
        self.directory = directory
        self.syncDirectory = syncDirectory
    }

    /// 父目录须已存在。所有新建、清理、发布操作均相对已校验的目录描述符执行。
    func save(_ xml: Data) throws -> URL {
        let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY
        let parent = open(directory.deletingLastPathComponent().path, flags)
        guard parent >= 0 else { throw Failure.unsafeDirectory }
        defer { close(parent) }
        var info = stat()
        let name = directory.lastPathComponent
        guard !["", ".", "..", "/"].contains(name), fstat(parent, &info) == 0,
              info.st_uid == geteuid(), info.st_mode & 0o022 == 0,
              mkdirat(parent, name, 0o700) == 0 || errno == EEXIST else { throw Failure.unsafeDirectory }
        let dir = openat(parent, name, flags)
        guard dir >= 0 else { throw Failure.unsafeDirectory }
        defer { close(dir) }
        guard fstat(dir, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o7777 == 0o700 else {
            throw Failure.unsafeDirectory
        }

        let id = UUID().uuidString
        let temporary = ".\(id).tmp"
        let final = "system.login.console-\(id).plist"
        let fd = openat(dir, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Failure.cannotSave }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { unlinkat(dir, temporary, 0) }
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o7777 == 0o600 else {
            throw Failure.cannotSave
        }
        try file.write(contentsOf: xml)
        try file.synchronize()
        try file.close()
        guard renameatx_np(dir, temporary, dir, final, UInt32(RENAME_EXCL)) == 0 else { throw Failure.cannotSave }
        // 文件数据已同步；rename 产生的目录项也必须落盘才能继续修复。
        guard syncDirectory(dir) == 0 else { throw Failure.cannotSave }
        return directory.appendingPathComponent(final)
    }
}
