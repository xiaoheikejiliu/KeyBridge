import Foundation
@_spi(Daemon) import KeyBridgeShared

private final class DaemonListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let endpoint: DaemonEndpoint
    private let requirement: String

    init(version: String, aggregator: MDMHealthAggregator) throws {
        endpoint = try DaemonEndpoint(version: version, aggregator: aggregator)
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

/// 共用巡检器，不因配置切换而并行启动第二个写者。
private func startHealthMonitoring(aggregator: MDMHealthAggregator, gate: AuthDBRepairGate) -> Task<Void, Never> {
    Task.detached(priority: .utility) {
        let watchdog = AuthDBWatchdog(managedGate: gate)
        await watchdog.run { event in
            guard event.status != .cancelled else { return }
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
                try aggregator.update(authDB: event)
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
    // 登录窗口改钥匙串口令的一次性工作进程：由授权插件启动，口令走 stdin，做完即退出。
    if CommandLine.arguments.dropFirst() == [KeychainWorker.flag] { exit(KeychainWorker.main()) }
    guard geteuid() == 0 else { fail("KeyBridgeDaemon 必须以 root 身份运行") }
    guard CommandLine.arguments.count == 1 else { fail("用法: KeyBridgeDaemon [--self-test]") }
    let aggregator = MDMHealthAggregator(clientVersion: version)
    let delegate = try DaemonListenerDelegate(version: version, aggregator: aggregator)
    let listener = NSXPCListener(machServiceName: KeyBridgeIdentifiers.machService)
    listener.delegate = delegate
    listener.activate()
    KeyBridgeLog.record(.started, category: .xpc)
    let store = ConfigStore(managedOnly: true)
    let gate = AuthDBRepairGate()
    store.start { gate.update($0) }
    let monitoring = startHealthMonitoring(aggregator: aggregator, gate: gate)
    withExtendedLifetime((listener, delegate, store, monitoring)) { dispatchMain() }
} catch {
    fail("KeyBridgeDaemon 初始化失败")
}
