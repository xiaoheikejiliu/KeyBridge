import Darwin
import Foundation

public struct MDMHealthReporter: Sendable {
    public static let defaultURL = URL(fileURLWithPath: "/Library/Application Support/KeyBridge/health.json")

    public let destination: URL
    private let synchronizeDirectory: @Sendable (Int32) throws -> Void
    private let replace: @Sendable (Int32, String, String) throws -> Void

    public init(destination: URL = Self.defaultURL) {
        self.init(destination: destination, synchronizeDirectory: Self.syncDirectory, replace: Self.rename)
    }

    // Inject failures in publication or the subsequent directory sync.
    init(
        destination: URL,
        synchronizeDirectory: @escaping @Sendable (Int32) throws -> Void = Self.syncDirectory,
        replace: @escaping @Sendable (Int32, String, String) throws -> Void = Self.rename
    ) {
        self.destination = destination
        self.synchronizeDirectory = synchronizeDirectory
        self.replace = replace
    }

    /// Publishes JSON by default. The installer must provision the parent directory; this
    /// writer never creates directories. Only trusted writers may modify that directory.
    /// `.ioFailure(.synchronizeDirectory)` means the replacement is visible, but its
    /// durability could not be confirmed.
    public func write(_ snapshot: MDMHealthSnapshot, as format: MDMHealthFormat = .json) throws {
        let data = try snapshot.encoded(as: format)
        try MDMHealthFile.withParent(of: destination) { dir, name in
            try Self.checkDestination(in: dir, name: name)
            let temporaryName = ".kb-health-\(UUID().uuidString).tmp"
            let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC
            let file = openat(dir, temporaryName, flags, mode_t(0o600))
            guard file >= 0 else { throw MDMHealthFileError.ioFailure(.create) }
            var published = false
            defer {
                _ = close(file)
                if !published { _ = unlinkat(dir, temporaryName, 0) }
            }

            try data.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    let n = Darwin.write(file, buffer.baseAddress?.advanced(by: offset), buffer.count - offset)
                    if n > 0 {
                        offset += n
                    } else if n == 0 || errno != EINTR {
                        throw MDMHealthFileError.ioFailure(.write)
                    }
                }
            }
            // Explicit permissions, independent of umask. Only the owner can write.
            guard fchmod(file, 0o644) == 0 else { throw MDMHealthFileError.ioFailure(.permissions) }
            try Self.sync(file, operation: .synchronize)

            try Self.checkDestination(in: dir, name: name)
            // renameat replaces the directory entry; it cannot follow a symlink target,
            // even if the name changes between the last check and the rename.
            try replace(dir, temporaryName, name)
            published = true
            try synchronizeDirectory(dir)
        }
    }

    private static func syncDirectory(_ dir: Int32) throws {
        try sync(dir, operation: .synchronizeDirectory)
    }

    private static func sync(_ fd: Int32, operation: MDMHealthFileError.Operation) throws {
        while fsync(fd) != 0 {
            if errno != EINTR { throw MDMHealthFileError.ioFailure(operation) }
        }
    }

    private static func checkDestination(in dir: Int32, name: String) throws {
        if let info = try MDMHealthFile.inspect(in: dir, name: name) {
            try MDMHealthFile.requireRegular(info)
        }
    }

    private static func rename(in dir: Int32, from: String, to: String) throws {
        guard renameat(dir, from, dir, to) == 0 else { throw MDMHealthFileError.ioFailure(.replace) }
    }
}
