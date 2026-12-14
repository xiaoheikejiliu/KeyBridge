import Foundation
import KeyBridgeShared

private final class DaemonListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let accounts = OpenDirectoryLocalAccountService()
    private let health: DaemonHealth
    private let requirement: String

    init(version: String) throws {
        health = DaemonHealth(version: version, isRoot: geteuid() == 0)
        requirement = try XPCCodeSigningRequirement.clients
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // 系统按每条入站消息的 audit token 检查签名，不缓存 PID 或自行查找进程。
        connection.setCodeSigningRequirement(requirement)
        guard let endpoint = try? DaemonEndpoint(health: health, accounts: accounts) else { return false }
        connection.exportedInterface = NSXPCInterface(with: KeyBridgeDaemonXPC.self)
        connection.exportedObject = endpoint
        connection.activate()
        return true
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
    withExtendedLifetime((listener, delegate)) { dispatchMain() }
} catch {
    fail("KeyBridgeDaemon 签名需求无效")
}
