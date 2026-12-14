import CLDAPShim
import Foundation

public protocol LDAPClient: Sendable {
    /// 当前票据所属用户的 UPN 或 sAMAccountName，不接受密码。
    func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes
}

public enum LDAPClientError: Error, Equatable, Sendable {
    case notConfigured, invalidUsername, missingBaseDN, invalidAttributes, timedOut, busy
    case directory(code: Int32, description: String)
}

public struct SystemLDAPClient: LDAPClient {
    // 复用 M03 的阻塞调用隔离和截止时间机制，独立实例避免慢目录查询占用续票通道。
    private static let lane = GSSCallLane()
    private let uri: String
    private let domain: String?
    private let timeout: TimeInterval

    public init(config: KeyBridgeConfig) throws {
        guard let host = config.ldapsHost else { throw LDAPClientError.notConfigured }
        uri = "ldaps://\(host):\(config.ldapsPort)"
        domain = config.adDomain
        timeout = networkBudget(config.networkTimeout)
    }

    public func fetchPasswordAttributes(for username: String) async throws -> ADPasswordAttributes {
        let deadline = DispatchTime.now() + timeout
        let filter = try LDAPQuery.userFilter(username)
        do {
            return try await Self.lane.run(until: deadline) { check in
                func remaining() throws -> Int32 {
                    try check()
                    return try Self.remainingMilliseconds(until: deadline)
                }
                var handle: OpaquePointer?
                try Self.checkResult(kb_ldap_open(uri, remaining(), &handle))
                guard let handle else { throw LDAPClientError.notConfigured }
                defer { kb_ldap_close(handle) }
                try Self.checkResult(kb_ldap_bind_gssapi(handle, remaining()))
                let rootCode = try kb_ldap_read_root(handle, remaining())
                // RootDSE 不可见时可推导 DN；连接、TLS 或本地错误不得继续查询。
                if !kb_ldap_root_unavailable(rootCode) { try Self.checkResult(rootCode) }
                let context = rootCode == 0 ? try Self.value(handle, "defaultNamingContext", 0) : nil
                guard let base = LDAPQuery.baseDN(defaultNamingContext: context, domain: domain) else {
                    try Self.checkResult(rootCode)
                    throw LDAPClientError.missingBaseDN
                }
                try Self.checkResult(kb_ldap_read_user(handle, base, filter, remaining()))
                return try Self.decode { try Self.value(handle, $0, $1) }
            }
        } catch KerberosError.timedOut {
            throw LDAPClientError.timedOut
        } catch KerberosError.busy {
            throw LDAPClientError.busy
        }
    }

    // 向下取整；不足一毫秒时直接结束，避免给库传入可能表示无限等待的零超时。
    static func remainingMilliseconds(until deadline: DispatchTime, now: DispatchTime = .now()) throws -> Int32 {
        guard now < deadline else { throw LDAPClientError.timedOut }
        let ms = (deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000
        guard ms > 0 else { throw LDAPClientError.timedOut }
        return Int32(min(ms, 5000))
    }

    private static func checkResult(_ code: Int32) throws {
        guard code != 0 else { return }
        if kb_ldap_is_timeout(code) { throw LDAPClientError.timedOut }
        let description = kb_ldap_error_string(code).map { String(cString: $0) } ?? "LDAP error"
        throw LDAPClientError.directory(code: code, description: description)
    }

    private static func value(_ session: OpaquePointer, _ key: String, _ index: Int) throws -> String? {
        var length = 0
        guard let bytes = kb_ldap_value(session, key, index, &length) else { return nil }
        let buffer = UnsafeRawBufferPointer(start: bytes, count: length)
        guard !buffer.contains(0), let string = String(bytes: buffer, encoding: .utf8) else {
            throw LDAPClientError.invalidAttributes
        }
        return string
    }

    static func decode(value: (String, Int) throws -> String?) throws -> ADPasswordAttributes {
        func number<T: FixedWidthInteger>(_ key: String) throws -> T? {
            guard let text = try value(key, 0) else { return nil }
            guard let n = T(text), n >= 0 else { throw LDAPClientError.invalidAttributes }
            return n
        }
        guard let uac: UInt32 = try number("userAccountControl") else { throw LDAPClientError.invalidAttributes }
        var groups: [String] = []
        while let group = try value("memberOf", groups.count) { groups.append(group) }
        return try ADPasswordAttributes(
            userAccountControl: uac,
            computedAccountControl: number("msDS-User-Account-Control-Computed"),
            lockoutTime: number("lockoutTime"),
            pwdLastSet: number("pwdLastSet"),
            passwordExpiryTime: number("msDS-UserPasswordExpiryTimeComputed"),
            memberOf: groups
        )
    }
}
