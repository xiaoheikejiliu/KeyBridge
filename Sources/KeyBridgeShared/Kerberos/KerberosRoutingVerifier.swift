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
        var actual = Set<String>()
        do {
            var found = false
            for document in try read() {
                if let endpoints = try Self.parse(document, realm: realm) {
                    // 跨文件或文件内重复定义目标 Realm 时无法证明合并/覆盖语义。
                    guard !found else { throw ParseError.unsupported }
                    found = true; actual = endpoints
                }
            }
        } catch { throw KerberosError.unverifiableKDCRoute(expected: expected) }
        guard expected == actual.sorted() else {
            throw KerberosError.kdcRouteMismatch(expected: expected, actual: actual.sorted())
        }
    }

    private enum ParseError: Error { case unsupported }
    private static let spaces = CharacterSet(charactersIn: " \t\r")
    private static func lines(_ text: String) -> [String] {
        text.components(separatedBy: "\n").map { line in
            String(line.prefix { $0 != "#" && $0 != ";" }).trimmingCharacters(in: spaces)
        }
    }

    private static func parse(_ document: String, realm: String) throws -> Set<String>? {
        guard !document.utf8.contains(0) else { throw ParseError.unsupported }
        var section: String?, block: String?, result: Set<String>?
        for line in lines(document) where !line.isEmpty {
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
                    result = []
                }
            } else {
                guard !value.contains(where: { "{}\\\"".contains($0) }), section != "realms" || block != nil else {
                    throw ParseError.unsupported
                }
                if section == "realms", block == realm, key.lowercased() == "kdc" {
                    guard key == "kdc", let endpoint = KDCEndpoint(value) else { throw ParseError.unsupported }
                    result?.insert(endpoint.normalized)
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
        let entries = config.kdcOverrides.map { "        kdc = \($0)\n" }.joined()
        return "[realms]\n    \(realm) = {\n\(entries)    }\n"
    }
}
