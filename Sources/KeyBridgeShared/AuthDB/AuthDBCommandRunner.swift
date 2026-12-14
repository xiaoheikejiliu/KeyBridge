import Darwin
import Foundation

/// Daemon 仅在管理策略明确允许自愈时传入；nil 为只读（包括管理员应急模式）。
public enum AuthDBWriteAuthorization: Sendable { case repairConsoleRule }

protocol AuthDBRunning: Sendable {
    func read() throws -> Data
    func requireWriteAccess() throws
    func write(_ rule: AuthDBRule) throws
}

/// 不向模块外暴露原始写接口或可替换的执行器。
struct AuthDBCommandRunner: AuthDBRunning {
    enum Failure: Error { case unauthorized, signatureBlocked, commandFailed }
    private enum Command { case read, write(Data) }
    let authorization: AuthDBWriteAuthorization?

    static func requireWriteAccess(euid: uid_t, authorization: AuthDBWriteAuthorization?) throws {
        guard euid == 0, authorization == .repairConsoleRule else { throw Failure.unauthorized }
    }

    func requireWriteAccess() throws {
        try Self.requireWriteAccess(euid: geteuid(), authorization: authorization)
    }

    func read() throws -> Data { try run(.read) }

    func write(_ rule: AuthDBRule) throws {
        _ = try run(.write(rule.xml))
    }

    private func run(_ command: Command) throws -> Data {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        process.environment = [:]
        process.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        switch command {
        case .read:
            process.arguments = ["authorizationdb", "read", "system.login.console"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = pipe
        case .write(let xml):
            try requireWriteAccess()
            _ = try AuthDBRuleParser.parse(xml)
            // 即使模块内部直接调用，也不能绕过签名检查。
            do { try SystemPluginSignatureVerifier().verify() } catch { throw Failure.signatureBlocked }
            try Task.checkCancellation()
            process.arguments = ["authorizationdb", "write", "system.login.console"]
            process.standardInput = pipe
            process.standardOutput = FileHandle.nullDevice
            guard fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
                throw Failure.commandFailed
            }
        }

        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: timeout)
        defer { timeout.cancel() }
        let output: Data
        do {
            switch command {
            case .read:
                output = try pipe.fileHandleForReading.readToEnd() ?? Data()
            case .write(let xml):
                try pipe.fileHandleForWriting.write(contentsOf: xml)
                try pipe.fileHandleForWriting.close()
                output = Data()
            }
        } catch {
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            throw Failure.commandFailed
        }
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw Failure.commandFailed }
        return output
    }
}
