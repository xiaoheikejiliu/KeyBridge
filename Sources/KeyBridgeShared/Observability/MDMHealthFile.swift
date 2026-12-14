import Darwin
import Foundation

public enum MDMHealthFileError: Error, Equatable, Sendable {
    public enum Operation: Equatable, Sendable {
        case openDirectory, inspect, open, create, write, permissions, synchronize, replace, synchronizeDirectory, read
    }

    case invalidPath, symbolicLink, notRegularFile, tooLarge
    case ioFailure(Operation)
}

/// All entries are opened relative to a pinned directory, not by resolving the path again.
enum MDMHealthFile {
    static let maximumBytes = 8_192

    static func withParent<T>(of url: URL, _ body: (Int32, String) throws -> T) throws -> T {
        let path = url.path.utf8
        let slash = UInt8(ascii: "/")
        guard url.isFileURL, url.host == nil || url.host == "localhost", path.first == slash,
              !url.hasDirectoryPath else {
            throw MDMHealthFileError.invalidPath
        }
        // POSIX recognizes slash by byte, even when Swift groups it with a combining mark.
        var components = try path.split(separator: slash).map { bytes in
            let name = String(decoding: bytes, as: UTF8.self)
            guard !bytes.contains(0), !bytes.contains(slash), name != ".", name != ".." else {
                throw MDMHealthFileError.invalidPath
            }
            return name
        }
        guard !components.isEmpty else { throw MDMHealthFileError.invalidPath }
        // macOS exposes these system aliases (including in temporaryDirectory). Open their
        // canonical locations directly; never follow arbitrary symlinks below them.
        if components.count > 1, components.first == "var" || components.first == "tmp" {
            components.insert("private", at: 0)
        }

        let name = components.removeLast()
        let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        var dir = open("/", flags)
        guard dir >= 0 else { throw MDMHealthFileError.ioFailure(.openDirectory) }
        defer { _ = close(dir) }
        for component in components {
            let child = openat(dir, component, flags)
            guard child >= 0 else {
                let failure = errno
                if failure == ELOOP || failure == ENOTDIR {
                    // Some Darwin filesystems report ENOTDIR for O_DIRECTORY | O_NOFOLLOW.
                    _ = try inspect(in: dir, name: component)
                }
                throw MDMHealthFileError.ioFailure(.openDirectory)
            }
            _ = close(dir)
            dir = child
        }
        return try body(dir, name)
    }

    /// Does not open or follow the entry. An absent leaf is valid for first publication.
    static func inspect(in dir: Int32, name: String) throws -> stat? {
        var info = stat()
        if fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) == 0 {
            guard info.st_mode & S_IFMT != S_IFLNK else { throw MDMHealthFileError.symbolicLink }
            return info
        }
        if errno == ENOENT { return nil }
        throw MDMHealthFileError.ioFailure(.inspect)
    }

    static func requireRegular(_ info: stat) throws {
        guard info.st_mode & S_IFMT == S_IFREG else { throw MDMHealthFileError.notRegularFile }
    }

    static func readSnapshot(from url: URL) throws -> Data {
        try withParent(of: url) { dir, name in
            // Nonblocking prevents a replaced FIFO from stalling the read-only client.
            let file = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
            guard file >= 0 else {
                if errno == ELOOP { throw MDMHealthFileError.symbolicLink }
                throw MDMHealthFileError.ioFailure(.open)
            }
            defer { _ = close(file) }
            var info = stat()
            guard fstat(file, &info) == 0 else { throw MDMHealthFileError.ioFailure(.inspect) }
            try requireRegular(info)
            guard info.st_size <= maximumBytes else { throw MDMHealthFileError.tooLarge }

            var bytes = [UInt8](repeating: 0, count: maximumBytes + 1)
            let count = try bytes.withUnsafeMutableBytes { buffer in
                var offset = 0
                while offset <= maximumBytes {
                    let n = Darwin.read(file, buffer.baseAddress?.advanced(by: offset), buffer.count - offset)
                    if n == 0 { return offset }
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw MDMHealthFileError.ioFailure(.read)
                    }
                    offset += n
                }
                throw MDMHealthFileError.tooLarge
            }
            return Data(bytes.prefix(count))
        }
    }
}
