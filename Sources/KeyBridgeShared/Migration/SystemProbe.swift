import CryptoKit
import Darwin
import Foundation
import OpenDirectory
import SystemConfiguration

struct DirectoryEntry {
    let names: [String]
    let uid: UInt32?
    let guid: UUID?
    let dependent: Bool
    var displayNames: [String] = []

    static func tokenLabel(_ all: [Self], id: Identity, observed: [String]?) -> String? {
        guard let observed, observed.count == 1, let name = observed.first,
              !name.isEmpty, name.utf8.count <= 255,
              name == name.trimmingCharacters(in: .whitespacesAndNewlines),
              name.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil,
              !name.hasSuffix(".") else { return nil }
        let matches = all.filter { entry in
            (entry.names + entry.displayNames).contains {
                $0.compare(name, options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive]) == .orderedSame
            }
        }
        guard matches.count == 1, let entry = matches.first, entry.uid == id.uid, entry.guid == id.guid,
              entry.names.first == id.user, entry.displayNames.count == 1,
              entry.displayNames[0].utf8.elementsEqual(name.utf8) else { return nil }
        return name
    }

    static func validate(_ all: [Self], _ id: Identity) throws -> Bool {
        let aliases = Set(id.names.map { $0.lowercased() })
        let hits = all.filter {
            $0.uid == id.uid || $0.guid == id.guid || !aliases.isDisjoint(with: $0.names.map { $0.lowercased() })
        }
        guard hits.count == 1, hits[0].uid == id.uid, hits[0].guid == id.guid,
              hits[0].names.first == id.user, Set(hits[0].names) == Set(id.names) else { throw Block.ambiguous }
        return all.contains { $0.guid != id.guid && $0.dependent }
    }
}

protocol MigrationProbe {
    func binding() throws -> Binding
    func inventory() throws -> [DirectoryEntry]
    func snapshot(_ user: String) throws -> UserRecordSnapshot
}

struct SystemProbe: MigrationProbe {
    static let matchAny = ODMatchType(kODMatchAny)
    let runner: CommandRunner

    func binding() throws -> Binding {
        let result = try runner.read(.binding)
        let names = try? ODSession.default().nodeNames() as? [String]
        let absent = names?.contains("/Local/Default") == true && names?.contains { $0.hasPrefix("/Active Directory") } == false
        return BindingInspector.inspect(result, noADNodes: absent)
    }

    private func records(_ type: String, keys: [String]) throws -> [ODRecord] {
        let node = try ODNode(session: ODSession.default(), name: "/Local/Default")
        let query = try ODQuery(node: node, forRecordTypes: type, attribute: nil, matchType: Self.matchAny,
                                queryValues: nil, returnAttributes: keys, maximumResults: 0)
        guard let result = try query.resultsAllowingPartial(false) as? [ODRecord], !result.isEmpty else {
            throw MigrationFailure.read
        }
        return result
    }

    func inventory() throws -> [DirectoryEntry] {
        let keys = [kODAttributeTypeRecordName, kODAttributeTypeUniqueID, kODAttributeTypeGUID,
                    Attribute.node.rawValue, Attribute.original.rawValue, Attribute.authority.rawValue,
                    kODAttributeTypeFullName]
        return try records(kODRecordTypeUsers, keys: keys).map { record in
            let details = try record.recordDetails(forAttributes: keys)
            func values(_ key: String) throws -> [String] {
                guard let value = details[key] else { return [] }
                guard let result = value as? [String] else { throw MigrationFailure.read }
                return result
            }
            let names = try values(keys[0])
            guard !names.isEmpty else { throw MigrationFailure.read }
            let uid = try values(keys[1]), guid = try values(keys[2])
            guard uid.count <= 1, guid.count <= 1 else { throw Block.ambiguous }
            let dependent = try !values(keys[3]).isEmpty || !values(keys[4]).isEmpty || values(keys[5]).contains {
                $0.contains(";LocalCachedUser;") || ($0.contains(";Kerberosv5;") && !$0.contains("@LKDC:SHA1."))
            }
            return DirectoryEntry(names: names, uid: uid.first.flatMap(UInt32.init),
                                  guid: guid.first.flatMap(UUID.init(uuidString:)), dependent: dependent,
                                  displayNames: try values(keys[6]))
        }
    }

    private func groups(_ gid: UInt32, admin: Record, fields: Attributes) throws -> GroupEvidence {
        let staff = try Record(runner.checked(.staff).stdout)
        let keys = [kODAttributeTypePrimaryGroupID, kODAttributeTypeGUID]
        var local = [UInt32: UUID]()
        for group in try records(kODRecordTypeGroups, keys: keys) {
            let detail = try group.recordDetails(forAttributes: keys)
            guard let ids = detail[keys[0]] as? [String], ids.count == 1, let number = UInt32(ids[0]),
                  [20, 80, gid].contains(number) else { continue }
            guard local[number] == nil, let guids = detail[keys[1]] as? [String], guids.count == 1,
                  let uuid = UUID(uuidString: guids[0]) else { throw Block.primaryGroup }
            local[number] = uuid
        }
        guard try staff.one("PrimaryGroupID") == "20", try staff.list("RecordName")?.first == "staff",
              let staffID = local[20], let adminID = local[80],
              try UUID(uuidString: staff.one("GeneratedUID")) == staffID,
              try UUID(uuidString: admin.one("GeneratedUID")) == adminID else { throw Block.primaryGroup }
        let sid = try fields.strings(.groupSID)
        if local[gid] == nil {
            guard gid > 500, sid.count == 1, sid[0].hasPrefix("S-1-5-21-") else { throw Block.primaryGroup }
        } else if gid != 20 && !sid.isEmpty {
            // A matching number alone cannot disambiguate an AD/local collision.
            throw Block.primaryGroup
        }
        return GroupEvidence(staff: staffID, admin: adminID, primary: local[gid])
    }

    private func home(_ id: Identity) throws -> Home {
        let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        let users = open("/Users", flags)
        guard users >= 0 else { throw Block.home }
        defer { close(users) }
        let fd = openat(users, id.user, flags)
        guard fd >= 0 else { throw Block.home }
        defer { close(fd) }
        var info = stat(), fs = statfs()
        guard fstat(fd, &info) == 0, fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0 else { throw Block.home }
        var aclDigest = Data()
        if let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) {
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            var size = 0
            guard let text = acl_to_text(acl, &size), size >= 0 else { throw Block.home }
            defer { acl_free(text) }
            aclDigest = Data(SHA256.hash(data: Data(bytes: text, count: size)))
        } else if errno != ENOENT { throw Block.home }
        return Home(device: info.st_dev, inode: info.st_ino, owner: info.st_uid, group: info.st_gid,
                    mode: info.st_mode, acl: aclDigest)
    }

    func snapshot(_ user: String) throws -> UserRecordSnapshot {
        guard Identity.valid(user) else { throw Block.invalidRecord }
        let input = try Record(runner.checked(.user(user)).stdout)
        let id = try input.identity(user)
        let record = try input.checkedRepresentation(for: id) { keys in
            let node = try ODNode(session: ODSession.default(), name: "/Local/Default")
            let local = try node.record(withRecordType: kODRecordTypeUsers, name: user, attributes: keys)
            guard local.recordName == user else { throw Block.drift }
            return try local.recordDetails(forAttributes: keys)
        }
        let fields = try record.projection()
        let entries = try inventory()
        let others = try DirectoryEntry.validate(entries, id)
        let tokenLabel = try DirectoryEntry.tokenLabel(entries, id: id, observed: record.list("RealName"))
        guard try runner.checked(.uid(user)).text == String(id.uid),
              let gid = try UInt32(record.one("PrimaryGroupID")), try runner.checked(.gid(user)).text == String(gid) else {
            throw Block.ambiguous
        }
        let digest = try record.requiredShadow(for: user, runner: runner)
        let admin = try Record(runner.checked(.admin).stdout)
        guard try admin.one("PrimaryGroupID") == "80", try admin.list("RecordName")?.first == "admin" else { throw Block.admin }
        let membership = try runner.checked(.membership(id.uid)).text
        guard ["user is a member of the group", "user is not a member of the group"].contains(membership) else { throw Block.admin }
        var console: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &console, nil) != nil else { throw Block.guiSession }
        let evidence = try Evidence(groups: groups(gid, admin: admin, fields: fields), home: home(id), shadowDigest: digest,
                                    token: SecurityInspector.token(runner.read(.token(user)), user: user, displayName: tokenLabel),
                                    volume: SecurityInspector.volume(runner, id: id),
                                    effectiveAdmin: membership == "user is a member of the group",
                                    gui: SecurityInspector.session(runner.read(.gui(id.uid)), uid: id.uid, console: console),
                                    otherDependentAccount: others)
        let members = try AdminMembers(names: admin.list("GroupMembership"), ids: admin.list("GroupMembers"))
        return try UserRecordSnapshot(id: id, attributes: fields, admin: members, evidence: evidence, binding: binding())
    }
}
