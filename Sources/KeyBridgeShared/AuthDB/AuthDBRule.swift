import CryptoKit
import Foundation

public enum AuthDBRuleError: Error, Equatable {
    case invalidRule, invalidPolicy, unsafeAnchor
}

/// 保留整个字典的规范 XML，而不是只编码已知字段。原始字节由巡检器另存作快照。
public struct AuthDBRule: Sendable, Equatable {
    public let xml: Data
    public let mechanisms: [String]

    public var fingerprint: String {
        // 长度前缀避免分隔符歧义；按原始 UTF-8 和顺序计算。
        var hash = SHA256()
        for item in mechanisms {
            withUnsafeBytes(of: UInt64(item.utf8.count).bigEndian) { hash.update(bufferPointer: $0) }
            hash.update(data: Data(item.utf8))
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    fileprivate init(fields: [String: Any]) throws {
        guard fields["class"] as? String == "evaluate-mechanisms",
              let chain = fields["mechanisms"] as? [String], !chain.isEmpty,
              chain.allSatisfy({ !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
                  $0.rangeOfCharacter(from: .controlCharacters) == nil }) else {
            throw AuthDBRuleError.invalidRule
        }
        mechanisms = chain
        xml = try PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
    }

    /// `security authorizationdb write` 会把 `modified` 改成写入时刻。写后回读只豁免这一个系统时间戳，
    /// 机制链与其余字段（含未知键）仍须与写入目标逐字节一致。
    private static let systemStampedKeys = ["modified"]

    func matchesWritten(_ target: AuthDBRule) -> Bool {
        func unstamped(_ rule: AuthDBRule) -> Data? {
            guard var fields = try? AuthDBRuleParser.dictionary(rule.xml) else { return nil }
            for key in Self.systemStampedKeys { fields[key] = nil }
            return try? PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
        }
        guard mechanisms == target.mechanisms, let mine = unstamped(self) else { return false }
        return mine == unstamped(target)
    }

    func replacingMechanisms(_ chain: [String]) throws -> AuthDBRule {
        var fields = try AuthDBRuleParser.dictionary(xml)
        fields["mechanisms"] = chain
        return try AuthDBRule(fields: fields)
    }
}

public enum AuthDBRuleParser {
    public static func parse(_ xml: Data) throws -> AuthDBRule {
        // PropertyListSerialization 单独使用会静默吞掉重复键和根元素后的垃圾。
        let parser = XMLParser(data: xml)
        let keys = UniqueKeys()
        parser.delegate = keys
        parser.externalEntityResolvingPolicy = .never
        guard parser.parse(), parser.parserError == nil, keys.valid else { throw AuthDBRuleError.invalidRule }
        return try AuthDBRule(fields: dictionary(xml))
    }

    fileprivate static func dictionary(_ xml: Data) throws -> [String: Any] {
        var format = PropertyListSerialization.PropertyListFormat.xml
        guard let fields = try? PropertyListSerialization.propertyList(from: xml, format: &format) as? [String: Any],
              format == .xml else { throw AuthDBRuleError.invalidRule }
        return fields
    }

    private final class UniqueKeys: NSObject, XMLParserDelegate {
        var valid = true
        private var dictionaries: [Set<String>] = []
        private var key: String?

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?,
                    qualifiedName: String?, attributes: [String: String]) {
            if name == "dict" { dictionaries.append([]) }
            if name == "key" { key = "" }
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) { key?.append(string) }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            if name == "dict" { dictionaries.removeLast() }
            if name == "key", let key {
                guard !dictionaries.isEmpty, dictionaries[dictionaries.count - 1].insert(key).inserted else {
                    valid = false
                    parser.abortParsing()
                    return
                }
                self.key = nil
            }
        }
    }
}
