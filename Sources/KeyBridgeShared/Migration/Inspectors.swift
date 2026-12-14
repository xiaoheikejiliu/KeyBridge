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
    private let raw: [String: Any]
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

    func shadow() throws -> Data? {
        let key = "dsAttrTypeNative:ShadowHashData"
        guard raw[key] != nil else { return nil }
        guard let array = raw[key] as? [Data], array.count == 1,
              let hashes = try? PropertyListSerialization.propertyList(from: array[0], format: nil) as? [String: Any],
              let pbkdf = hashes["SALTED-SHA512-PBKDF2"] as? [String: Any],
              let iterations = pbkdf["iterations"] as? Int, iterations > 0,
              let entropy = pbkdf["entropy"] as? Data, !entropy.isEmpty,
              let salt = pbkdf["salt"] as? Data, !salt.isEmpty else { throw Block.shadowHash }
        return Data(SHA256.hash(data: array[0]))
    }
}

enum SecurityInspector {
    static func token(_ result: CommandResult, user: String) throws -> Bool {
        let lines = result.messages.split(whereSeparator: \.isNewline).filter { $0.contains("Secure token") }
        guard result.success, lines.count == 1,
              let start = lines[0].range(of: "Secure token is ") else { throw Block.secureToken }
        let value = lines[0][start.upperBound...].trimmingCharacters(in: .whitespaces)
        for state in ["ENABLED", "DISABLED"] {
            let expected = "\(state) for user \(user)"
            if value == expected || value == expected + "." { return state == "ENABLED" }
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
