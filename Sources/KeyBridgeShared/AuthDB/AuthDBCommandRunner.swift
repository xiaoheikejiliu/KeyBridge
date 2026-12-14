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
    var verifier: any PluginSignatureVerifier { get }
    func read() throws -> Data
    func requireWriteAccess() throws
    func commit(_ request: AuthDBVerifiedWrite<Self>) throws
}

/// 只由下方写前检查构造，不提供接收任意 XML 的提交入口。
struct AuthDBVerifiedWrite<Runner: AuthDBRunning> {
    let target: AuthDBRule
    fileprivate init(target: AuthDBRule) { self.target = target }
}

extension AuthDBRunning {
    func write(_ target: AuthDBRule, replacing original: AuthDBRule) throws {
        try requireWriteAccess()
        do { try verifier.verify() } catch { throw AuthDBCommandRunner.Failure.signatureBlocked }
        // authorizationdb 没有 CAS。签名复验等慢操作必须位于末次全规则比对之前。
        guard try AuthDBRuleParser.parse(read()) == original else { throw AuthDBCommandRunner.Failure.conflict }
        try Task.checkCancellation()
        do { try commit(AuthDBVerifiedWrite(target: target)) }
        catch AuthDBCommandRunner.Failure.unauthorized { throw AuthDBCommandRunner.Failure.unauthorized }
        catch is CancellationError { throw CancellationError() }
        catch { throw AuthDBCommandRunner.Failure.uncertainWrite }
    }
}

/// 不向模块外暴露原始写接口或可替换的执行器。
struct AuthDBCommandRunner: AuthDBRunning {
    enum Failure: Error { case unauthorized, signatureBlocked, conflict, commandFailed, uncertainWrite }
    private enum Command { case read, write(Data) }
    let authorization: AuthDBWriteAuthorization?
    var managedGate: AuthDBRepairGate? = nil
    var verifier: any PluginSignatureVerifier { SystemPluginSignatureVerifier() }

    func requireWriteAccess() throws {
        // 已签发令牌不能延长被撤销的管理授权。
        if let managedGate { return try managedGate.withAuthorization {} }
        guard authorization != nil, geteuid() == 0, AuthDBWriteAuthorization.fromManagedPolicy() != nil else {
            throw Failure.unauthorized
        }
    }

    func read() throws -> Data { try run(.read) }

    func commit(_ request: AuthDBVerifiedWrite<Self>) throws {
        _ = try run(.write(request.target.xml))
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
        case .write:
            try Task.checkCancellation()
            process.arguments = ["authorizationdb", "write", "system.login.console"]
            process.standardInput = pipe
            process.standardOutput = FileHandle.nullDevice
            guard fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
                throw Failure.commandFailed
            }
        }

        @Sendable func launch() throws {
            do { try process.run() } catch { throw Failure.commandFailed }
        }
        switch command {
        case .read: try launch()
        case .write:
            if let managedGate { try managedGate.withAuthorization(launch) }
            else { try requireWriteAccess(); try launch() }
        }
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
