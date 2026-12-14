import Darwin
import Foundation

// Descriptor-relative access only. /var is itself a symlink on macOS.
final class SecureDirectory {
    private let fd: Int32
    private let auth: WriteAuthorization?
    private static let flags = O_CLOEXEC | O_NOFOLLOW | O_RDONLY
    private static let limit = 16 * 1024 * 1024

    private init(_ descriptor: Int32, auth: WriteAuthorization?, privateMode: Bool) throws {
        guard descriptor >= 0 else { throw MigrationFailure.storage }
        fd = descriptor
        self.auth = auth
        try Self.validate(fd, directory: true, privateMode: privateMode)
    }
    deinit { close(fd) }

    static func validateMode(_ mode: mode_t, directory: Bool, privateMode: Bool, aclAbsent: Bool) throws {
        let required: mode_t = directory ? 0o700 : 0o600
        guard aclAbsent, mode & 0o022 == 0, mode & required == required,
              mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
              !privateMode || mode & 0o7777 == required else { throw MigrationFailure.storage }
    }

    private static func validate(_ fd: Int32, directory: Bool, privateMode: Bool) throws {
        var s = stat()
        guard fstat(fd, &s) == 0, s.st_uid == 0, s.st_gid == 0,
              directory || s.st_nlink == 1 else { throw MigrationFailure.storage }
        // Reject both delegated rights and inconclusive ACL reads at every
        // level, including the ancestors outside the private subtree.
        let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED)
        let absent = acl == nil && errno == ENOENT
        if let acl { acl_free(UnsafeMutableRawPointer(acl)) }
        try validateMode(s.st_mode, directory: directory, privateMode: privateMode, aclAbsent: absent)
        // The system root may be sealed; only private directories receive writes.
        if directory && privateMode {
            var fs = statfs()
            guard fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_RDONLY) == 0 else { throw MigrationFailure.storage }
        }
    }

    private static func base(_ auth: WriteAuthorization?) throws -> SecureDirectory {
        var dir = try SecureDirectory(open("/", flags | O_DIRECTORY), auth: auth, privateMode: false)
        for part in ["private", "var", "db", KeyBridgeIdentifiers.preferencesDomain] {
            dir = try SecureDirectory(openat(dir.fd, part, flags | O_DIRECTORY), auth: auth,
                                      privateMode: part == KeyBridgeIdentifiers.preferencesDomain)
        }
        return dir
    }

    static func approval() throws -> HostApproval {
        try PropertyListDecoder().decode(HostApproval.self, from: base(nil).read("approval.plist"))
    }

    static func locked(_ auth: WriteAuthorization) throws -> SecureDirectory {
        try auth.check()
        let root = try base(auth).child("migration", create: true, exclusive: false)
        try auth.check()
        guard flock(root.fd, LOCK_EX | LOCK_NB) == 0 else { throw MigrationFailure.storage }
        return root
    }

    func operation(_ id: UUID, create: Bool) throws -> SecureDirectory {
        try child(id.uuidString, create: create, exclusive: true)
    }

    private func child(_ name: String, create: Bool, exclusive: Bool) throws -> SecureDirectory {
        guard let auth else { throw MigrationFailure.authorization }
        try auth.check()
        if create {
            let result = mkdirat(fd, name, 0o700)
            guard result == 0 || (!exclusive && errno == EEXIST), fsync(fd) == 0 else { throw MigrationFailure.storage }
        }
        return try SecureDirectory(openat(fd, name, Self.flags | O_DIRECTORY), auth: auth, privateMode: true)
    }

    func read(_ name: String) throws -> Data {
        let file = openat(fd, name, Self.flags | O_NONBLOCK)
        guard file >= 0 else { throw MigrationFailure.storage }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        defer { try? handle.close() }
        try Self.validate(file, directory: false, privateMode: true)
        guard let bytes = try handle.read(upToCount: Self.limit + 1), bytes.count <= Self.limit else {
            throw MigrationFailure.storage
        }
        return bytes
    }

    // Scope starts only after exclusive creation and ends at successful
    // rename, not after the subsequent directory sync or read-back.
    static func publishTemporary(_ publish: () throws -> Void, discard: () throws -> Void) throws {
        do { try publish() }
        catch {
            try discard()
            throw error
        }
    }

    func commit(_ name: String, data: Data) throws {
        guard let auth, data.count <= Self.limit else { throw MigrationFailure.authorization }
        try auth.check()
        let temp = UUID().uuidString + ".tmp"
        let file = openat(fd, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw MigrationFailure.storage }
        try Self.publishTemporary {
            let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
            defer { try? handle.close() }
            try Self.validate(file, directory: false, privateMode: true)
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
            try auth.check()
            guard renameat(fd, temp, fd, name) == 0 else { throw MigrationFailure.storage }
        } discard: {
            // Cleanup of this already-authorized exclusive creation must also
            // run when approval expired during the write.
            while unlinkat(fd, temp, 0) != 0 {
                if errno == ENOENT { break }
                guard errno == EINTR else { throw MigrationFailure.storage }
            }
            guard fsync(fd) == 0 else { throw MigrationFailure.storage }
        }
        guard fsync(fd) == 0, try read(name) == data else { throw MigrationFailure.storage }
    }
}
