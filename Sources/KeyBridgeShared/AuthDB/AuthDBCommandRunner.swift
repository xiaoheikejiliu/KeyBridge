import Darwin
import Foundation

/// 仅 root Daemon 在 MDM 明确强制开启时可取得；不接受调用方提供的策略值。
public struct AuthDBWriteAuthorization: Sendable {
    private init() {}

    public static func fromManagedPolicy() -> Self? {
        guard geteuid() == 0 else { return nil }
        let domain = KeyBridgeIdentifiers.preferencesDomain as CFString
        let key = "authDBRepairEnabled" as CFString
        guard CFPreferencesAppSynchronize(domain),
              permits(euid: geteuid(), forced: CFPreferencesAppValueIsForced(key, domain),
                      value: CFPreferencesCopyAppValue(key, domain)) else { return nil }
        return Self()
    }

    // 纯判定不签发令牌。拒绝本地偏好、字符串及可桥接为 Bool 的数字 1。
    static func permits(euid: uid_t, forced: Bool, value: CFPropertyList?) -> Bool {
        guard euid == 0, forced, let value, CFGetTypeID(value) == CFBooleanGetTypeID() else { return false }
        return CFEqual(value, kCFBooleanTrue)
    }
}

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

    func requireWriteAccess() throws {
        // 已签发令牌不能延长被撤销的管理授权。
        guard authorization != nil, geteuid() == 0, AuthDBWriteAuthorization.fromManagedPolicy() != nil else {
            throw Failure.unauthorized
        }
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
