import XCTest
@testable import KeyBridgeShared

final class JITProvisionPlannerTests: XCTestCase {
    private let identity = JITIdentity(username: "AMY", displayName: "李明", memberOf: ["CN=IT,DC=corp"])

    private func plan(users: [String: uid_t] = [:], uids: Set<uid_t> = [], homes: Set<String> = [],
                      policy: ADGroupPrivilegeMapper = .init()) -> JITProvisionPlan {
        JITProvisionPlanner.plan(identity: identity, snapshot: .init(users: users, usedUIDs: uids, homes: homes), policy: policy)
    }

    func testExistingAccountShortCircuits() {
        XCTAssertEqual(plan(users: ["Amy": 602], homes: ["/Users/amy"], policy: .init(blockedGroups: ["IT"])), .alreadyExists(uid: 602))
        XCTAssertEqual(plan(users: ["Amy": 602, "amy": 603]), .blocked(.ambiguousName))
    }

    func testFirstAvailableUIDAndMapping() {
        guard case .create(let standard) = plan(),
              case .create(let admin) = plan(users: ["bob": 501], uids: [500, 502, 503, 505], policy: .init(adminGroups: ["IT"])) else {
            return XCTFail("expected create")
        }
        XCTAssertEqual(standard.uid, 501)
        XCTAssertEqual(standard.role, .standard)
        XCTAssertEqual(admin.uid, 504)
        XCTAssertEqual(admin.shortName, "amy")
        XCTAssertEqual(admin.displayName, "李明")
        XCTAssertEqual(admin.home, "/Users/amy")
        XCTAssertEqual(admin.role, .admin)
    }

    func testConflictAndBlocked() {
        XCTAssertEqual(plan(homes: ["/Users//Amy/"]), .blocked(.homeConflict))
        XCTAssertEqual(plan(policy: .init(adminGroups: ["IT"], blockedGroups: ["it"])), .blocked(.denied))
        XCTAssertEqual(plan(policy: .init(deniedNames: ["amy"])), .blocked(.denied))
        XCTAssertEqual(JITProvisionPlanner.plan(identity: .init(username: "../amy", displayName: "", memberOf: []),
            snapshot: .init(users: [:], usedUIDs: [], homes: []), policy: .init()), .blocked(.invalidName))
    }
}
