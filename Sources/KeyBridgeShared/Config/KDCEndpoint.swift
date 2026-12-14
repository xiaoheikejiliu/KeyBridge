import Foundation
import Darwin

/// DNS 或方括号 IPv6；省略端口与显式 :88 等价。不接受 URL、协议前缀或服务名。
struct KDCEndpoint {
    let host: String
    let port: UInt16
    var address: String { host.contains(":") ? "[\(host)]" : host }
    var normalized: String {
        return port == 88 ? address : "\(address):\(port)"
    }

    init?(_ text: String) {
        let suffix: Substring
        if text.first == "[", let end = text.firstIndex(of: "]") {
            let literal = text[text.index(after: text.startIndex)..<end]
            var ip = in6_addr(), buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard !literal.utf8.contains(0), inet_pton(AF_INET6, String(literal), &ip) == 1,
                  inet_ntop(AF_INET6, &ip, &buffer, socklen_t(buffer.count)) != nil else { return nil }
            host = String(decoding: buffer.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
            suffix = text[text.index(after: end)...]
        } else {
            let end = text.firstIndex(of: ":") ?? text.endIndex
            guard let dns = DNSName.normalized(String(text[..<end])) else { return nil }
            // DNSName 校验标签；固定路由必须保留绝对名的根标签，不能与搜索域名称混用。
            host = text[..<end].hasSuffix(".") ? dns + "." : dns
            suffix = text[end...]
        }
        if suffix.isEmpty { port = 88 } else {
            let digits = suffix.dropFirst()
            guard suffix.first == ":", !digits.isEmpty, digits.utf8.allSatisfy({ (48...57).contains($0) }),
                  let number = UInt16(digits), number > 0 else { return nil }
            port = number
        }
    }
}
