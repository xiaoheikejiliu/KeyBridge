import CryptoKit
import Foundation

enum BindingInspector {
    static func inspect(_ result: CommandResult, noADNodes: Bool = false) -> Binding {
        guard result.success, result.stderr.isEmpty, String(data: result.stdout, encoding: .utf8) != nil else { return .unknown }
        let text = result.text
        // dsconfigad on an unconfigured Mac can exit successfully with no
        // output. Require independent OD evidence in that case.
        if text.isEmpty { return noADNodes ? .unbound : .unknown }
        if ["Not bound to Active Directory", "Not bound to Active Directory."].contains(text) { return .unbound }
        var values = [String: String]()
        let sections = ["Advanced Options - User Experience", "Advanced Options - Mappings", "Advanced Options - Administrative"]
        for line in text.split(whereSeparator: \.isNewline) {
            if sections.contains(line.trimmingCharacters(in: .whitespaces)) { continue }
            let parts = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return .unknown }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            guard values[key] == nil else { return .unknown }
            values[key] = parts[1].trimmingCharacters(in: .whitespaces)
        }
        guard let domain = values["Active Directory Domain"]?.lowercased(),
              domain.range(of: #"\A[a-z0-9-]+(\.[a-z0-9-]+)+\z"#, options: .regularExpression) != nil,
              let computer = values["Computer Account"], !computer.isEmpty else { return .unknown }
        return .bound(BindingIdentity(domain: domain, computer: computer, forest: values["Active Directory Forest"]))
    }
}

struct Record {
    private var raw: [String: Any]
    static let proofKey = "dsAttrTypeNative:ShadowHashData"
    init(_ data: Data) throws {
        guard let dictionary = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw MigrationFailure.read
        }
        raw = dictionary
    }

    func list(_ name: String) throws -> [String]? {
        let key = "dsAttrTypeStandard:" + name
        guard raw[key] != nil else { return nil }
        guard let values = raw[key] as? [String], !values.contains("") else { throw Block.invalidRecord }
        return values
    }

    func one(_ name: String) throws -> String {
        guard let values = try list(name), values.count == 1 else { throw Block.invalidRecord }
        return values[0]
    }

    func identity(_ user: String) throws -> Identity {
        guard Identity.valid(user), let names = try list("RecordName"), names.first == user,
              Set(names.map { $0.lowercased() }).count == names.count,
              let uid = try UInt32(one("UniqueID")), uid >= 501, uid < Int32.max,
              let guid = try UUID(uuidString: one("GeneratedUID")),
              try one("NFSHomeDirectory") == "/Users/" + user else { throw Block.invalidRecord }
        return Identity(names: names, uid: uid, guid: guid, home: "/Users/" + user)
    }

    // The directory tool renders some binary attributes as grouped text. Match
    // against the typed value, never infer a binary value from untrusted text.
    static func matchesPresentation(_ text: String, of data: Data) -> Bool {
        guard !data.isEmpty, data.count <= 4 * 1024 * 1024,
              text.utf8.count == 2 * data.count + (data.count - 1) / 4 else { return false }
        let digits = Array("0123456789abcdef".utf8)
        var input = text.utf8.makeIterator()
        var matches = true
        for (index, byte) in data.enumerated() {
            if index > 0 && index.isMultiple(of: 4) && input.next() != 32 { matches = false }
            let high = input.next(), low = input.next()
            if high != digits[Int(byte >> 4)] || low != digits[Int(byte & 15)] { matches = false }
        }
        return matches && input.next() == nil
    }

    func checkedRepresentation(for id: Identity,
                               details: ([String]) throws -> [AnyHashable: Any]) throws -> Self {
        let candidates = [Self.proofKey, Attribute.groups.rawValue, Attribute.policy.rawValue]
        let keys = candidates.filter { raw[$0] is [String] }
        guard !keys.isEmpty else { return self }
        let identityKeys = ["dsAttrTypeStandard:RecordName", "dsAttrTypeStandard:UniqueID",
                            "dsAttrTypeStandard:GeneratedUID", "dsAttrTypeStandard:NFSHomeDirectory"]
        let typed = try details(identityKeys + keys)
        var checked = self
        guard let names = typed[identityKeys[0]] as? [String], names == id.names,
              (typed[identityKeys[1]] as? [String]) == [String(id.uid)],
              (typed[identityKeys[2]] as? [String])?.map({ $0.uppercased() }) == [id.guid.uuidString],
              (typed[identityKeys[3]] as? [String]) == [id.home] else { throw Block.drift }
        for key in keys {
            guard let strings = raw[key] as? [String], strings.count == 1, !strings[0].isEmpty
            else { throw Block.invalidRecord }
            if key != Self.proofKey, let same = typed[key] as? [String], same.count == 1,
               same[0].utf8.elementsEqual(strings[0].utf8) { continue }
            guard let values = typed[key] as? [Data], values.count == 1,
                  Self.matchesPresentation(strings[0], of: values[0]) else {
                throw key == Self.proofKey ? Block.shadowTextRecord : Block.invalidRecord
            }
            checked.raw[key] = values
        }
        return checked
    }

    func projection() throws -> Attributes {
        var result = Attributes()
        for key in Attribute.allCases {
            let suffix = key.rawValue.split(separator: ":").last!
            guard !raw.keys.contains(where: {
                $0 != key.rawValue && $0.split(separator: ":").last?.lowercased() == suffix.lowercased()
            }) else { throw Block.ambiguous }
            guard let value = raw[key.rawValue] else { continue }
            guard let array = value as? [Any], !array.isEmpty else { throw Block.invalidRecord }
            result[key] = try array.map {
                if let text = $0 as? String, !text.isEmpty { return .string(text) }
                if let data = $0 as? Data, [.groups, .policy, .timestamp].contains(key) { return .data(data) }
                throw Block.invalidRecord
            }
        }
        return result
    }

    func requiredShadow(for user: String, runner: CommandRunner) throws -> Data {
        if let digest = try shadow() { return digest }
        let response: CommandResult
        do { response = try runner.checked(.shadow(user)) }
        catch MigrationFailure.read { throw Block.shadowReadFailed }

        guard let record = try? Record(response.stdout) else { throw Block.shadowInvalidReply }
        // A directory can omit protected attributes even when the read succeeds.
        guard let digest = try record.shadow(fromFallback: true) else { throw Block.shadowUnavailable }
        return digest
    }

    func shadow(fromFallback: Bool = false) throws -> Data? {
        let key = Self.proofKey
        guard let value = raw[key] else { return nil }
        // A text response is not evidence of a usable binary record.
        if let strings = value as? [String], strings.count == 1, !strings[0].isEmpty {
            throw fromFallback ? Block.shadowTextFallback : Block.shadowTextRecord
        }
        guard let array = value as? [Data], array.count == 1,
              let hashes = try? PropertyListSerialization.propertyList(from: array[0], format: nil) as? [String: Any],
              let pbkdf = hashes["SALTED-SHA512-PBKDF2"] as? [String: Any],
              let iterations = pbkdf["iterations"] as? Int, iterations > 0,
              let entropy = pbkdf["entropy"] as? Data, !entropy.isEmpty,
              let salt = pbkdf["salt"] as? Data, !salt.isEmpty else { throw Block.shadowMalformed }
        return Data(SHA256.hash(data: array[0]))
    }
}

enum SecurityInspector {
    static func token(_ result: CommandResult, user: String, displayName: String? = nil) throws -> Bool {
        let lines = result.messages.split(whereSeparator: \.isNewline).filter { $0.contains("Secure token") }
        guard result.success, lines.count == 1,
              let start = lines[0].range(of: "Secure token is ") else { throw Block.secureToken }
        let value = lines[0][start.upperBound...].trimmingCharacters(in: .whitespaces)
        for state in ["ENABLED", "DISABLED"] {
            for label in [user, displayName].compactMap({ $0 }) {
                let expected = "\(state) for user \(label)"
                if value.utf8.elementsEqual(expected.utf8) || value.utf8.elementsEqual((expected + ".").utf8) {
                    return state == "ENABLED"
                }
            }
        }
        throw Block.secureToken
    }

    static func volume(_ runner: CommandRunner, id: Identity) throws -> Volume {
        let status = try runner.checked(.volume).text
        if status == "FileVault is Off." { return .off }
        guard status == "FileVault is On." else { throw Block.fileVault }
        var ids = Set<UUID>()
        for row in try runner.checked(.volumeList).text.split(whereSeparator: \.isNewline) {
            let fields = row.components(separatedBy: ",")
            guard fields.count == 2, !fields[0].isEmpty, let uuid = UUID(uuidString: fields[1]),
                  ids.insert(uuid).inserted, (fields[0] == id.user) == (uuid == id.guid) else { throw Block.fileVault }
        }
        let rows = try runner.checked(.apfs).text.split(whereSeparator: \.isNewline)
        var apfs = Set<UUID>()
        for row in rows where row.contains("+--") {
            guard let tail = row.split(separator: " ").last, let uuid = UUID(uuidString: String(tail)) else {
                throw Block.fileVault
            }
            apfs.insert(uuid)
        }
        guard !ids.isEmpty, ids.isSubset(of: apfs), ids.contains(id.guid) == apfs.contains(id.guid) else {
            throw Block.fileVault
        }
        return ids.contains(id.guid) ? .member : .nonMember
    }

    static func session(_ result: CommandResult, uid: UInt32, console: UInt32?) throws -> Bool {
        if console == uid || result.success { return true }
        guard console != nil, case .exit = result.status,
              result.messages.split(whereSeparator: \.isNewline).contains("Could not find domain for user gui: \(uid)") else {
            throw Block.guiSession
        }
        return false
    }
}
