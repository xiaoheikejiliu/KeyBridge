import os

public enum KeyBridgeLog {
    public enum Category: String, Sendable {
        case config, kerberos, directory, xpc, migration
        case agent, authPlugin, jit, sync, authDB, network, observability
    }
    public enum Event: String, Sendable { case started, succeeded, failed, timedOut, updated }

    static func logger(_ category: Category) -> Logger {
        Logger(subsystem: "com.keybridge.client", category: category.rawValue)
    }

    /// 只接受固定事件；即便开启私有日志，用户名也不会传给系统日志后端。
    public static func record(_ event: Event, category: Category, username: String? = nil) {
        let identity = username == nil ? "未指定" : "已隐藏"
        logger(category).notice("事件=\(event.rawValue, privacy: .public) 用户=\(identity, privacy: .public)")
    }
}
