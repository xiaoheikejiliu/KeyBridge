import Foundation

/// 对比无序的端点集合（忽略重复、大小写和默认端口）。read 必须返回系统实际使用的配置，
/// 不能把尚未部署的 MDM 模板当成有效配置。每个片段均为带节标题的独立文档。
public struct KerberosRoutingVerifier: Sendable {
    private let read: @Sendable () throws -> [String]

    public init(read: @escaping @Sendable () throws -> [String]) { self.read = read }

    /// 片段必须是部署方确认由系统加载的本地文件。默认不推测 include 搜索路径。
    public init(managedFragments: [URL] = []) {
        self.init {
            try ([URL(fileURLWithPath: "/etc/krb5.conf")] + managedFragments).map { url in
                guard url.isFileURL else { throw ParseError.unsupported }
                return try String(contentsOf: url, encoding: .utf8)
            }
        }
    }

    public func verify(config: KeyBridgeConfig) throws {
        guard !config.invalidKDCOverrides else { throw KerberosError.invalidKDCOverrides }
        let expected = Set(config.kdcOverrides).sorted()
        guard !expected.isEmpty else { return }
        guard let realm = config.kerberosRealm else { throw KerberosError.notConfigured }
        var routes: Routes?
        do {
            for document in try read() {
                if let parsed = try Self.parse(document, realm: realm) {
                    // 跨文件或文件内重复定义目标 Realm 时无法证明合并/覆盖语义。
                    guard routes == nil else { throw ParseError.unsupported }
                    routes = parsed
                }
            }
        } catch { throw KerberosError.unverifiableKDCRoute(expected: expected) }
        let actual = routes?.kdcs.sorted() ?? []
        guard expected == actual else { throw KerberosError.kdcRouteMismatch(expected: expected, actual: actual) }
        let allowed = Set(expected.compactMap { KDCEndpoint($0)?.address })
        for (service, hosts) in (routes?.auxiliaryHosts ?? [:]).sorted(by: { $0.key < $1.key }) {
            guard hosts.isSubset(of: allowed) else {
                throw KerberosError.auxiliaryRouteMismatch(service: service, expectedHosts: allowed.sorted(), actualHosts: hosts.sorted())
            }
        }
    }

    private enum ParseError: Error { case unsupported }
    private static let spaces = CharacterSet(charactersIn: " \t\r")
    private struct Routes {
        var kdcs = Set<String>()
        var auxiliaryHosts: [String: Set<String>] = [:]
    }

    private static func parse(_ document: String, realm: String) throws -> Routes? {
        let text = document.replacingOccurrences(of: "\r\n", with: "\n")
        guard !text.utf8.contains(where: { $0 < 32 && $0 != 9 && $0 != 10 }) else { throw ParseError.unsupported }
        var section: String?, block: String?, result: Routes?
        for raw in text.split(separator: "\n") {
            var line = raw.trimmingCharacters(in: spaces)
            if let mark = line.firstIndex(where: { $0 == "#" || $0 == ";" }) {
                // 注释须在行首或空白之后；不把端点内嵌的标点当作截断符。
                guard mark == line.startIndex || " \t".contains(line[line.index(before: mark)]) else { throw ParseError.unsupported }
                line = line[..<mark].trimmingCharacters(in: spaces)
            }
            if line.isEmpty { continue }
            let token = line.prefix { !$0.isWhitespace && $0 != "=" }.lowercased()
            guard !["include", "includedir", "module"].contains(token) else { throw ParseError.unsupported }
            if line.hasPrefix("[") {
                guard block == nil, line.hasSuffix("]") else { throw ParseError.unsupported }
                let name = String(line.dropFirst().dropLast())
                guard !name.isEmpty, !name.contains(where: { $0.isWhitespace || "[]*".contains($0) }),
                      name.lowercased() != "realms" || name == "realms" else { throw ParseError.unsupported }
                section = name; continue
            }
            if line == "}" {
                guard block != nil else { throw ParseError.unsupported }
                block = nil; continue
            }
            guard section != nil, let equals = line.firstIndex(of: "=") else { throw ParseError.unsupported }
            let key = line[..<equals].trimmingCharacters(in: spaces)
            let value = line[line.index(after: equals)...].trimmingCharacters(in: spaces)
            guard !key.isEmpty, !key.contains(where: { $0.isWhitespace || "*{}[]".contains($0) }) else {
                throw ParseError.unsupported
            }
            if value == "{" {
                guard block == nil else { throw ParseError.unsupported }
                block = key
                if section == "realms", key.uppercased() == realm {
                    // Realm 不同于 DNS 主机名，原生主体按精确拼写路由。
                    guard key == realm, result == nil else { throw ParseError.unsupported }
                    result = Routes()
                }
            } else {
                guard !value.contains(where: { "{}\\\"".contains($0) }), section != "realms" || block != nil else {
                    throw ParseError.unsupported
                }
                if section == "realms", block == realm,
                   ["kdc", "kpasswd_server", "master_kdc", "admin_server"].contains(key.lowercased()) {
                    guard key == key.lowercased(), let endpoint = KDCEndpoint(value) else { throw ParseError.unsupported }
                    if key == "kdc" { result?.kdcs.insert(endpoint.normalized) }
                    else { result?.auxiliaryHosts[key, default: []].insert(endpoint.address) }
                }
            }
        }
        guard block == nil else { throw ParseError.unsupported }
        return result
    }
}

/// 仅生成配置文本；不安装片段、不修改系统文件。
public enum KerberosConfigRenderer {
    public static func render(config: KeyBridgeConfig) throws -> String {
        guard !config.invalidKDCOverrides else { throw KerberosError.invalidKDCOverrides }
        guard let realm = config.kerberosRealm, !config.kdcOverrides.isEmpty else { throw KerberosError.notConfigured }
        var entries = config.kdcOverrides.map { "        kdc = \($0)\n" }.joined()
        var seen = Set<String>()
        for pin in config.kdcOverrides {
            guard let address = KDCEndpoint(pin)?.address else { throw KerberosError.invalidKDCOverrides }
            if seen.insert(address).inserted { entries += "        kpasswd_server = \(address):464\n" }
        }
        return "[realms]\n    \(realm) = {\n\(entries)    }\n"
    }
}
