import Darwin
import Foundation

enum MigrationCommand: Equatable {
    case binding, user(String), shadow(String), staff, admin, token(String)
    case uid(String), gid(String), membership(UInt32), gui(UInt32)
    case volume, volumeList, apfs
    case setAdmin(String, add: Bool), primary(String, from: UInt32), remove(String, Attribute)
    case unbind(networkUser: String)

    var writes: Bool {
        switch self {
        case .setAdmin, .primary, .remove, .unbind: true
        case .binding, .user, .shadow, .staff, .admin, .token, .uid, .gid, .membership, .gui,
             .volume, .volumeList, .apfs: false
        }
    }

    var valid: Bool {
        switch self {
        case .user(let user), .shadow(let user), .token(let user), .uid(let user), .gid(let user),
             .setAdmin(let user, _), .unbind(let user):
            return Identity.valid(user)
        case .primary(let user, let gid): return Identity.valid(user) && gid > 500
        case .remove(let user, let key): return Identity.valid(user) && key != .authority && key != .group
        default: return true
        }
    }

    var argv: [String] {
        let read = ["/usr/bin/dscl", "-plist", "/Local/Default", "-read"]
        switch self {
        case .binding: return ["/usr/sbin/dsconfigad", "-show"]
        case .user(let u): return read + ["/Users/" + u]
        case .shadow(let u): return read + ["/Users/" + u, "dsAttrTypeNative:ShadowHashData"]
        case .staff: return read + ["/Groups/staff"]
        case .admin: return read + ["/Groups/admin"]
        case .token(let u): return ["/usr/sbin/sysadminctl", "-secureTokenStatus", u]
        case .uid(let u): return ["/usr/bin/id", "-u", u]
        case .gid(let u): return ["/usr/bin/id", "-g", u]
        case .membership(let uid): return ["/usr/bin/dsmemberutil", "checkmembership", "-u", String(uid), "-g", "80"]
        case .gui(let uid): return ["/bin/launchctl", "print", "gui/\(uid)"]
        case .volume: return ["/usr/bin/fdesetup", "status"]
        case .volumeList: return ["/usr/bin/fdesetup", "list"]
        case .apfs: return ["/usr/sbin/diskutil", "apfs", "listUsers", "/"]
        case .setAdmin(let u, let add):
            return ["/usr/sbin/dseditgroup", "-o", "edit", "-n", "/Local/Default", add ? "-a" : "-d", u, "-t", "user", "admin"]
        case .primary(let u, let gid):
            return ["/usr/bin/dscl", "/Local/Default", "-change", "/Users/" + u, "PrimaryGroupID", String(gid), "20"]
        case .remove(let u, let key): return ["/usr/bin/dscl", "/Local/Default", "-delete", "/Users/" + u, key.rawValue]
        case .unbind(let user): return ["/usr/sbin/dsconfigad", "-force", "-remove", "-username", user]
        }
    }
}

struct CommandResult {
    enum Status: Equatable { case exit(Int32), signal(Int32), launchFailed, timeout, outputLimit }
    let status: Status
    let stdout: Data
    let stderr: Data
    var success: Bool { status == .exit(0) }
    var text: String { String(decoding: stdout, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
    var messages: String { text + "\n" + String(decoding: stderr, as: UTF8.self) }
}

protocol CommandRunner {
    func run(_ command: MigrationCommand, authorization: WriteAuthorization?) throws -> CommandResult
}

extension CommandRunner {
    func read(_ command: MigrationCommand) throws -> CommandResult {
        guard !command.writes else { throw MigrationFailure.authorization }
        return try run(command, authorization: nil)
    }

    func checked(_ command: MigrationCommand) throws -> CommandResult {
        let result = try read(command)
        guard result.success else { throw MigrationFailure.read }
        return result
    }
}

struct ProcessCommandRunner: CommandRunner {
    func run(_ command: MigrationCommand, authorization: WriteAuthorization?) throws -> CommandResult {
        guard command.valid else { throw Block.invalidRecord }
        if command.writes {
            guard let authorization else { throw MigrationFailure.authorization }
            try authorization.check()
        }
        let task = Process()
        let argv = command.argv
        task.executableURL = URL(fileURLWithPath: argv[0])
        task.arguments = Array(argv.dropFirst())
        task.environment = ["LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = FileHandle.nullDevice
        let out = Pipe(), err = Pipe()
        task.standardOutput = out
        task.standardError = err
        let handles = [out.fileHandleForReading, err.fileHandleForReading]
        for handle in handles {
            guard fcntl(handle.fileDescriptor, F_SETFL, O_NONBLOCK) != -1 else { throw MigrationFailure.read }
        }
        do { try task.run() } catch {
            return CommandResult(status: .launchFailed, stdout: Data(), stderr: Data())
        }
        let deadline = ContinuousClock.now + .seconds(command.writes ? 60 : 10)
        var buffers = [Data(), Data()]
        var buffer = [UInt8](repeating: 0, count: 16384)
        var failure: CommandResult.Status?
        // Drain both streams fairly. Never wait for an inherited pipe to close
        // indefinitely, or return control to compensation before reaping.
        while failure == nil {
            var progress = false
            var closed = 0
            for (i, handle) in handles.enumerated() {
                let count = Darwin.read(handle.fileDescriptor, &buffer, buffer.count)
                if count > 0 {
                    if buffers[i].count + count > 4 * 1024 * 1024 { failure = .outputLimit; break }
                    buffers[i].append(contentsOf: buffer.prefix(count))
                    progress = true
                } else if count == 0 { closed += 1 }
                else if errno != EAGAIN && errno != EINTR { failure = .launchFailed; break }
            }
            if closed == 2 && !task.isRunning { break }
            if ContinuousClock.now >= deadline { failure = .timeout; break }
            if !progress { usleep(5000) }
        }
        if failure != nil && task.isRunning { kill(task.processIdentifier, SIGKILL) }
        task.waitUntilExit()
        let code = task.terminationStatus
        let status = failure ?? (task.terminationReason == .exit ? .exit(code) : .signal(code))
        return CommandResult(status: status, stdout: buffers[0], stderr: buffers[1])
    }
}
