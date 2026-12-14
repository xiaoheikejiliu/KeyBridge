import Foundation
@_spi(Daemon) import KeyBridgeShared

private final class DaemonListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let endpoint: DaemonEndpoint
    private let requirement: String

    init(version: String) throws {
        endpoint = try DaemonEndpoint(version: version)
        // 验签对象是发起连接的可执行文件。即使插件宿主是 root/特权进程，也不信任
        // com.apple.SecurityAgent；独立 Helper 也须单独审查标识符并强验 TeamID HX9QCZ9RCK。
        requirement = try XPCCodeSigningRequirement.clients
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // 系统按每条入站消息的 audit token 检查签名，不缓存 PID 或自行查找进程。
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        connection.exportedObject = endpoint
        connection.activate()
        return true
    }
}

/// 只读巡检。未授予修复权限时，发现漂移只上报，不改动系统认证链。
private func startHealthMonitoring(version: String) -> Task<Void, Never> {
    Task.detached(priority: .utility) {
        let reporter = MDMHealthReporter()
        let watchdog = AuthDBWatchdog(authorization: nil)
        await watchdog.run { event in
            guard event.status != .cancelled else { return }
            let previous = try? MDMExtensionAttribute.read(from: reporter.destination)
            let status: MDMHealthSnapshot.AuthDBStatus
            switch event.status {
            case .healthy, .healed: status = .healthy
            case .readFailed: status = .unknown
            default: status = .drifted
            }
            let failure: AuditErrorCode? = switch event.status {
            case .healthy, .healed: nil
            case .writeFailed, .backupFailed: .selfHealFailed
            case .readFailed: .internalFailure
            default: .authDBMismatch
            }
            if event.status != .healthy {
                AuditCollector.shared.record(.init(kind: .authDBSelfHeal,
                    outcome: failure == nil ? .success : .degraded, errorCode: failure,
                    timestamp: event.timestamp))
            }
            do {
                let snapshot = try MDMHealthSnapshot(
                    clientVersion: version, updatedAt: event.timestamp,
                    kerberosStatus: previous?.kerberosStatus ?? .unknown,
                    passwordDaysRemaining: previous?.passwordDaysRemaining,
                    lastSyncAt: previous?.lastSyncAt, lastSyncOutcome: previous?.lastSyncOutcome,
                    authDBStatus: status,
                    lastSelfHealAt: event.status == .healed ? event.timestamp : previous?.lastSelfHealAt,
                    networkMode: previous?.networkMode ?? .unknown,
                    recentErrorCodes: [failure].compactMap { $0 } + (previous?.recentErrorCodes ?? []))
                try reporter.write(snapshot)
            } catch {
                // 缺少受信安装目录或写入失败不应影响 XPC，也不输出文件路径或错误原文。
                KeyBridgeLog.record(.failed, category: .observability)
            }
        }
    }
}

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(EXIT_FAILURE)
}

let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
do {
    if CommandLine.arguments.dropFirst() == ["--self-test"] {
        print("KeyBridgeDaemon \(version)")
        print("clients: \(try XPCCodeSigningRequirement.clients)")
        print("daemon: \(try XPCCodeSigningRequirement.daemon)")
        exit(EXIT_SUCCESS)
    }
    guard geteuid() == 0 else { fail("KeyBridgeDaemon 必须以 root 身份运行") }
    guard CommandLine.arguments.count == 1 else { fail("用法: KeyBridgeDaemon [--self-test]") }
    let delegate = try DaemonListenerDelegate(version: version)
    let listener = NSXPCListener(machServiceName: KeyBridgeIdentifiers.machService)
    listener.delegate = delegate
    listener.activate()
    KeyBridgeLog.record(.started, category: .xpc)
    let monitoring = startHealthMonitoring(version: version)
    withExtendedLifetime((listener, delegate, monitoring)) { dispatchMain() }
} catch {
    fail("KeyBridgeDaemon 初始化失败")
}
