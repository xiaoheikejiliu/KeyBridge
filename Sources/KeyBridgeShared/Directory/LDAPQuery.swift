import Foundation

public enum LDAPQuery {
    /// RFC 4515 assertion value。遍历 Unicode 标量，避免组合字符吞掉待转义的 ASCII。
    public static func escapeFilterValue(_ input: String) -> String {
        var result = ""
        for scalar in input.unicodeScalars {
            switch scalar {
            case "\0": result += "\\00"
            case "(": result += "\\28"
            case ")": result += "\\29"
            case "*": result += "\\2a"
            case "\\": result += "\\5c"
            default: result.unicodeScalars.append(scalar)
            }
        }
        return result
    }

    static func userFilter(_ username: String) throws -> String {
        guard !username.isEmpty, username.utf8.count <= 1024 else { throw LDAPClientError.invalidUsername }
        let key = username.utf8.contains(0x40) ? "userPrincipalName" : "sAMAccountName"
        return "(&(objectCategory=person)(objectClass=user)(\(key)=\(escapeFilterValue(username))))"
    }

    /// 不把域名拼为任意 DN：DNSName 只接受 ASCII 标签，无需 DN 特殊字符转义。
    public static func baseDN(defaultNamingContext: String?, domain: String?) -> String? {
        if let context = defaultNamingContext?.trimmingCharacters(in: .whitespacesAndNewlines),
           !context.isEmpty, !context.utf8.contains(0) { return context }
        guard let domain = domain.flatMap(DNSName.normalized) else { return nil }
        return domain.split(separator: ".").map { "DC=\($0)" }.joined(separator: ",")
    }
}
