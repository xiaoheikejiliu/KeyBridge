import CryptoKit
import Foundation

enum MobileAccountDetector {
    enum Kind { case mobile, local, ambiguous }

    static func detect(_ fields: Attributes, binding: Binding, identity: Identity? = nil) -> Kind {
        guard let authorities = try? fields.strings(.authority), !authorities.isEmpty else { return .ambiguous }
        let cached = authorities.filter { $0.hasPrefix(";LocalCachedUser;") }
        if cached.isEmpty, fields[.node] == nil, fields[.original] == nil { return .local }
        guard cached.count == 1, case .bound(let ad) = binding,
              let nodes = try? fields.strings(.node), nodes.count == 1 else { return .ambiguous }
        let path = nodes[0].components(separatedBy: "/")
        guard let forest = ad.forest?.lowercased(),
              forest.range(of: #"\A[a-z0-9-]+(\.[a-z0-9-]+)+\z"#, options: .regularExpression) != nil,
              path.count == 4, path[0].isEmpty, path[1] == "Active Directory",
              path[2].lowercased() == forest || path[2].lowercased() == forest.components(separatedBy: ".")[0],
              path[3].lowercased() == ad.domain else { return .ambiguous }
        let expected = ";LocalCachedUser;" + nodes[0]
        if cached[0].utf8.elementsEqual(expected.utf8) { return .mobile }
        let parts = cached[0].components(separatedBy: ":")
        guard let identity, parts.count == 3, parts[0].utf8.elementsEqual(expected.utf8),
              parts[1].utf8.elementsEqual(identity.user.utf8), UUID(uuidString: parts[2]) == identity.guid
        else { return .ambiguous }
        return .mobile
    }
}

struct MigrationPolicy {
    var preserveEffectiveAdmin = false
}

enum MigrationPlanner {
    static func plan(snapshot s: UserRecordSnapshot, policy: MigrationPolicy) -> PlanDecision {
        do { return .ready(try build(s, policy)) }
        catch let reason as Block { return .blocked(reason) }
        catch { return .blocked(.invalidRecord) }
    }

    private static func build(_ s: UserRecordSnapshot, _ policy: MigrationPolicy) throws -> Plan {
        guard case .bound(let binding) = s.binding else { throw Block.binding }
        switch MobileAccountDetector.detect(s.attributes, binding: s.binding, identity: s.id) {
        case .local: throw Block.notMobile
        case .ambiguous: throw Block.ambiguous
        case .mobile: break
        }
        let e = s.evidence
        guard !e.otherDependentAccount else { throw Block.otherAccount }
        guard !e.gui else { throw Block.guiSession }
        guard e.home.owner == s.id.uid else { throw Block.home }
        guard !e.shadowDigest.isEmpty else { throw Block.shadowHash }
        guard e.volume != .member || e.token else { throw Block.fileVault }
        let filtered = try localAttributes(s, binding)
        var steps = [Change]()
        var states = [s]
        var current = s
        func record(_ change: Change) {
            steps.append(change)
            states.append(current)
        }
        let direct = try s.admin.contains(s.id)
        if direct && !e.effectiveAdmin { throw Block.admin }
        if e.effectiveAdmin && !direct {
            guard policy.preserveEffectiveAdmin else { throw Block.admin }
            current.admin.names = (s.admin.names ?? []) + [s.id.user]
            current.admin.ids = (s.admin.ids ?? []) + [s.id.guid.uuidString]
            record(.addAdmin)
        }
        if !e.localPrimary {
            // Approval must also attest a recursive permissions audit. Never
            // attempt to repair ownership or traverse user-controlled links.
            guard try preservesHome(s) else { throw Block.home }
            current.evidence.groups.primary = e.groups.staff
            current.attributes[.group] = [.string("20")]
            record(.set(.group))
        }
        for key in Attribute.allCases where key != .group && s.attributes[key] != filtered[key] {
            current.attributes[key] = filtered[key]
            record(.set(key))
        }
        return Plan(steps: steps, states: states)
    }

    // Home stays on its original inode. The transaction compares its full
    // metadata, including ACL, before and after every record change.
    private static func preservesHome(_ s: UserRecordSnapshot) throws -> Bool {
        let home = s.evidence.home
        if home.group == 20 { return home.acl.isEmpty }
        let sids = try s.attributes.strings(.sid)
        let groups = try s.attributes.strings(.groupSID)
        let rids = try s.attributes.strings(.rid)
        guard home.group > 500, home.mode & 0o022 == 0,
              try s.attributes.strings(.group) == [String(home.group)],
              sids.count == 1, let sid = sids.first, groups.count == 1, let group = groups.first,
              rids.count == 1, let rid = rids.first,
              let number = UInt32(rid), number > 0, String(number) == rid,
              sid.range(of: #"\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z"#, options: .regularExpression) != nil,
              sid != group, group == sid.split(separator: "-").dropLast().joined(separator: "-") + "-" + rid
        else { return false }
        let systemACL = "!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete\n"
        return home.acl.isEmpty || home.acl == Data(SHA256.hash(data: Data(systemACL.utf8)))
    }

    private static func principal(_ value: String) throws -> (name: String, realm: String) {
        let fields = value.components(separatedBy: ";")
        guard fields.count == 5 || (fields.count == 6 && fields[5].isEmpty),
              fields[0].isEmpty, fields[1] == "Kerberosv5", fields[2].isEmpty else { throw Block.authority }
        let parts = fields[3].components(separatedBy: "@")
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty,
              fields[4].isEmpty || fields[4] == parts[1] else { throw Block.authority }
        return (parts[0], parts[1])
    }

    private static func localAttributes(_ s: UserRecordSnapshot, _ ad: BindingIdentity) throws -> Attributes {
        var result = s.attributes
        let original = try result.strings(.original)
        let user = s.id.user.lowercased()
        let shortDomain = ad.forest?.lowercased().components(separatedBy: ".").first
        var netlogon = false
        for value in original {
            if value.hasPrefix(";NetLogon;") {
                let parts = value.components(separatedBy: ";")
                guard !netlogon, parts.count == 4, parts[2].lowercased() == user,
                      parts[3].lowercased() == shortDomain, ad.forest?.lowercased() == ad.domain,
                      try result.strings(.node).map({ $0.lowercased() }) ==
                          ["/active directory/" + parts[3].lowercased() + "/" + ad.domain]
                else { throw Block.authority }
                netlogon = true
                continue
            }
            let entry = try principal(value)
            guard entry.realm.lowercased() == ad.domain, entry.name.lowercased() == user else { throw Block.authority }
        }
        if netlogon {
            guard original.count == 2, let kerberos = original.first(where: { $0.hasPrefix(";Kerberosv5;") }),
                  try result.strings(.authority).contains(kerberos) else { throw Block.authority }
        }
        var kept = [Field]()
        var hashes = 0, tokens = 0
        for value in try result.strings(.authority) {
            let parts = value.components(separatedBy: ";")
            guard parts.count >= 3, parts[0].isEmpty else { throw Block.authority }
            switch parts[1] {
            case "LocalCachedUser": continue
            case "Kerberosv5":
                let entry = try principal(value)
                if entry.realm.lowercased() == ad.domain {
                    guard entry.name.lowercased() == user, original.contains(value) else { throw Block.authority }
                    continue
                }
                guard entry.realm.range(of: #"\ALKDC:SHA1\.[0-9a-fA-F]{40}\z"#, options: .regularExpression) != nil else {
                    throw Block.authority
                }
            case "ShadowHash":
                let supported = ["", "HASHLIST:<SALTED-SHA512-PBKDF2>", "HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>"]
                guard parts.count == 3, supported.contains(parts[2]) else { throw Block.authority }
                hashes += 1
            case "SecureToken":
                guard parts.count == 3, parts[2].isEmpty else { throw Block.authority }
                tokens += 1
            default: throw Block.authority
            }
            kept.append(.string(value))
        }
        guard hashes == 1 else { throw Block.shadowHash }
        guard tokens == (s.evidence.token ? 1 : 0) else { throw Block.secureToken }
        result[.authority] = kept
        for key in [Attribute.node, .original, .groups, .policy, .timestamp] { result[key] = nil }

        // Do not infer SMB provenance from the presence of a SID alone.
        let smb: [Attribute] = [.domain, .sid, .groupSID, .script, .lastSet, .rid]
        if smb.contains(where: { result[$0] != nil }) {
            let domains = try result.strings(.domain).map { $0.lowercased() }
            guard !original.isEmpty, domains == [ad.domain] || (netlogon && domains.count == 1 && domains.first == shortDomain) else {
                throw Block.ambiguous
            }
            for key in smb where result[key] != nil {
                guard try result.strings(key).count == 1 else { throw Block.ambiguous }
                result[key] = nil
            }
        }
        if result[.alternate] != nil {
            let remaining = try result.strings(.alternate).filter { value in
                if value.hasPrefix("X509:") { return true }
                guard value.lowercased() == "kerberos:\(user)@\(ad.domain)", !original.isEmpty else {
                    throw Block.authority
                }
                return false
            }
            result[.alternate] = remaining.isEmpty ? nil : remaining.map(Field.string)
        }
        return result
    }
}
