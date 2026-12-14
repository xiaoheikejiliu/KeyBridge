import XCTest
@testable import KeyBridgeShared

final class ADGroupPrivilegeMapperTests: XCTestCase {
    private let group = "CN=Mac Admins,OU=Groups,DC=corp,DC=test"

    func testDNRequiresFullMatchWhileCNOnlyMatchesLeaf() {
        for rule in ["cn=MAC admins, ou=Groups,dc=CORP,dc=test", " CN = Mac ADMINS ", "mac admins"] {
            let mapper = ADGroupPrivilegeMapper(adminGroups: [rule])
            XCTAssertEqual(mapper.role(memberOf: ["CN=Other", group]), .admin)
            for fake in ["CN=Not Mac Admins", "CN=Mac Admins2", "CN=Other,CN=Mac Admins", "CN=Mac Admins+OU=Other",
                         #"CN=Mac Admins\,OU=Groups,DC=corp,DC=test"#, "OU=Mac Admins", "CN=Mac Admins,broken",
                         #"CN=Mac Admins\20,OU=Groups,DC=corp,DC=test"#, #"CN=\ Mac Admins,OU=Groups,DC=corp,DC=test"#] {
                XCTAssertEqual(mapper.role(memberOf: [fake]), .standard, fake)
            }
        }
        let exact = ADGroupPrivilegeMapper(adminGroups: [group])
        XCTAssertEqual(exact.role(memberOf: ["CN=Mac Admins,OU=Other,DC=corp,DC=test"]), .standard)
        XCTAssertEqual(exact.role(memberOf: ["CN=Mac Admins"]), .standard)
        XCTAssertEqual(ADGroupPrivilegeMapper(adminGroups: [#"CN=Mac\, Admins"#]).role(memberOf: [#"CN=Mac\2C Admins,DC=test"#]), .admin)
    }

    func testFailClosedAndDenyPrecedence() {
        for rules in [[], [""], ["CN="], [group, "CN=Bad,"], [group, "CN=A,DC="], [group, "OU=Mac Admins"]] {
            XCTAssertEqual(ADGroupPrivilegeMapper(adminGroups: rules).role(memberOf: [group]), .standard)
        }
        let mapper = ADGroupPrivilegeMapper(adminGroups: [group], blockedGroups: ["Suspended"], deniedNames: ["Jack"])
        let both = [group, "CN=SUSPENDED,DC=corp"]
        XCTAssertEqual(mapper.role(memberOf: both), .standard)
        XCTAssertTrue(mapper.isBlocked(username: "amy", memberOf: both))
        XCTAssertTrue(mapper.isBlocked(username: "jack", memberOf: [group]))
        XCTAssertTrue(mapper.isBlocked(username: "amy", memberOf: ["CN=broken\\"]))
        XCTAssertTrue(ADGroupPrivilegeMapper(blockedGroups: ["CN="]).isBlocked(username: "amy", memberOf: []))
    }

    func testDirectAndConfiguredMappersEnforceSamePolicyLimits() {
        for key: ConfigKey in [.blockedGroups, .deniedNames, .adminGroups] {
            let token = key == .adminGroups ? group : "Reserved"
            let invalid = key == .deniedNames ? "not/a/shortname" : "CN="
            let cases: [([String], Bool)] = [([token, invalid], false), ([token, " "], false),
                                             ([token, ""], false), ([token, "abc\n"], false),
                                             (Array(repeating: token, count: 256), true),
                                             (Array(repeating: token, count: 257), false)]
            for (entries, valid) in cases {
                let admins = key == .adminGroups ? entries : [group]
                let blocked = key == .blockedGroups ? entries : []
                let denied = key == .deniedNames ? entries : []
                let direct = ADGroupPrivilegeMapper(adminGroups: admins, blockedGroups: blocked, deniedNames: denied)
                let (config, issues) = KeyBridgeConfig.parse(["allowJITAdminElevation": true, "adminGroups": admins,
                                                             "blockedGroups": blocked, "deniedNames": denied])
                XCTAssertEqual(issues.map(\.key), valid ? [] : [key])
                for mapper in [direct, config.makeJITPrivilegeMapper()] {
                    XCTAssertEqual(mapper.role(memberOf: [group]), valid ? .admin : .standard)
                    XCTAssertEqual(mapper.isBlocked(username: "worker", memberOf: [group]), !valid && key != .adminGroups)
                    if key == .deniedNames { XCTAssertTrue(mapper.isBlocked(username: "reserved", memberOf: [])) }
                    if key == .blockedGroups { XCTAssertTrue(mapper.isBlocked(username: "worker", memberOf: ["CN=Reserved"])) }
                }
            }
        }
    }

    func testShortNames() {
        for bad in ["", "Root", "admin", "Shared", "daemon", "Guest", "nobody", "_www", "..", "a..b", "a/b",
                    "a.", "-x", "a\0", "a b", "a@corp", "K", String(repeating: "a", count: 65)] {
            XCTAssertFalse(ADGroupPrivilegeMapper.isValidShortName(bad), bad)
        }
        XCTAssertTrue(ADGroupPrivilegeMapper.isValidShortName("Amy.L-1_2"))
    }
}
