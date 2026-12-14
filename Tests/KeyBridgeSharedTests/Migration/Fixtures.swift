import Foundation
@testable import KeyBridgeShared

enum Fixture {
    static let user = "fixtureuser"
    static let guid = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    static let other = "22222222-2222-4222-8222-222222222222"
    static let domain = "lab.example"
    static let show = """
    Active Directory Forest          = lab.example
    Active Directory Domain          = lab.example
    Computer Account                 = fixture-mac$
    Advanced Options - User Experience
        Create mobile account at login = Enabled
    """
    static let kerberos = ";Kerberosv5;;fixtureuser@LAB.EXAMPLE;LAB.EXAMPLE;"
    static let lkdc = "LKDC:SHA1." + String(repeating: "aB12", count: 10)
    static let local = ";Kerberosv5;;fixtureuser@\(lkdc);\(lkdc);"
    static let hash = ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"
    static let token = ";SecureToken;"
    static let cached = ";LocalCachedUser;/Active Directory/LAB/lab.example"
    static let volumeList = "fixtureuser,\(guid.uuidString)\nbackup,\(other)\n"
    static let apfs = """
    Cryptographic users for disk (2 found)
    +-- \(guid.uuidString)
    |   Type: Local Open Directory User
    +-- \(other)
        Type: Local Open Directory User
    """
    static let tokenStatus = "sysadminctl[42] Secure token is ENABLED for user fixtureuser\n"

    static func result(_ out: String = "", err: String = "", status: CommandResult.Status = .exit(0)) -> CommandResult {
        CommandResult(status: status, stdout: Data(out.utf8), stderr: Data(err.utf8))
    }

    static func plist(_ entries: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: entries, format: .xml, options: 0)
    }

    static var entries: [String: Any] {
        let hashData = try! plist(["SALTED-SHA512-PBKDF2": ["iterations": 1, "entropy": Data([1]), "salt": Data([2])]])
        return ["dsAttrTypeStandard:RecordName": [user], "dsAttrTypeStandard:UniqueID": ["701"],
                "dsAttrTypeStandard:GeneratedUID": [guid.uuidString], "dsAttrTypeStandard:NFSHomeDirectory": ["/Users/" + user],
                "dsAttrTypeStandard:Password": ["not-for-backup"], "dsAttrTypeNative:ShadowHashData": [hashData],
                Attribute.group.rawValue: ["20"], Attribute.authority.rawValue: [local, cached, hash, kerberos, token],
                Attribute.node.rawValue: ["/Active Directory/LAB/lab.example"], Attribute.original.rawValue: [kerberos],
                Attribute.groups.rawValue: [Data([0, 1, 8])], Attribute.timestamp.rawValue: ["1234"],
                Attribute.alternate.rawValue: ["Kerberos:fixtureuser@LAB.EXAMPLE", "X509:synthetic"]]
    }

    static func snapshot(admin: Bool = false, switchGroup: Bool = false) throws -> UserRecordSnapshot {
        let record = try Record(plist(entries))
        let home = Home(device: 1, inode: 2, owner: 701, group: 20, mode: 0o700, acl: Data())
        let staffID = UUID()
        let groups = GroupEvidence(staff: staffID, admin: UUID(), primary: switchGroup ? nil : staffID)
        let evidence = try Evidence(groups: groups, home: home, shadowDigest: record.shadow()!, token: true, volume: .member,
                                    effectiveAdmin: admin, gui: false, otherDependentAccount: false)
        var attributes = try record.projection()
        if switchGroup {
            attributes[.group] = [.string("600")]
            attributes[.groupSID] = [.string("S-1-5-21-1-2-3-600")]
            attributes[.domain] = [.string(domain)]
        }
        return try UserRecordSnapshot(id: record.identity(user), attributes: attributes,
                                      admin: AdminMembers(names: ["backup"], ids: [other]),
                                      evidence: evidence, binding: BindingInspector.inspect(result(show)))
    }

    static func plan(_ snapshot: UserRecordSnapshot? = nil, preserve: Bool = true) throws -> Plan {
        let policy = MigrationPolicy(preserveEffectiveAdmin: preserve)
        switch MigrationPlanner.plan(snapshot: try snapshot ?? self.snapshot(), policy: policy) {
        case .ready(let plan): return plan
        case .blocked(let block): throw block
        }
    }
}

final class FixtureRunner: CommandRunner {
    var status = "FileVault is On."
    var list = Fixture.volumeList
    var apfs = Fixture.apfs
    var commands = [MigrationCommand]()
    func run(_ command: MigrationCommand, authorization: WriteAuthorization?) throws -> CommandResult {
        commands.append(command)
        switch command {
        case .volume: return Fixture.result(status)
        case .volumeList: return Fixture.result(list)
        case .apfs: return Fixture.result(apfs)
        default: throw MigrationFailure.read
        }
    }
}
