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

    func testShortNames() {
        for bad in ["", "Root", "admin", "Shared", "daemon", "Guest", "nobody", "_www", "..", "a..b", "a/b",
                    "a.", "-x", "a\0", "a b", "a@corp", "K", String(repeating: "a", count: 65)] {
            XCTAssertFalse(ADGroupPrivilegeMapper.isValidShortName(bad), bad)
        }
        XCTAssertTrue(ADGroupPrivilegeMapper.isValidShortName("Amy.L-1_2"))
    }
}
