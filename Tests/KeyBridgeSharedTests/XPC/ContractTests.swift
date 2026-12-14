import Foundation
import Security
import XCTest
@testable import KeyBridgeShared

final class ContractTests: XCTestCase {
    func testSigningRequirementsAreValidAndGroupAlternatives() throws {
        let multiple = try XPCCodeSigningRequirement.build(identifiers: ["org.test.a-1", "org.test.b"])
        XCTAssertEqual(multiple, "anchor apple generic and certificate leaf[subject.OU] = \"HX9QCZ9RCK\" and (identifier \"org.test.a-1\" or identifier \"org.test.b\")")
        let clients = try XPCCodeSigningRequirement.clients
        let daemon = try XPCCodeSigningRequirement.daemon
        XCTAssertTrue(clients.contains("\"com.keybridge.agent\""))
        XCTAssertTrue(daemon.contains("\"com.keybridge.daemon\""))
        for rule in [clients, daemon, multiple] {
            var requirement: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(rule as CFString, [], &requirement), errSecSuccess)
            XCTAssertNotNil(requirement)
        }
    }

    func testRejectsInjectionAndEmptyAllowlist() {
        XCTAssertThrowsError(try XPCCodeSigningRequirement.build(identifiers: []))
        for id in ["", "a", ".x.y", "x.y.", "x..y", "com.a\" or true", "com.a\n", "a.b\0", "a.\\b", "a.é", "a.(b)", "a.*"] {
            XCTAssertThrowsError(try XPCCodeSigningRequirement.build(identifiers: ["org.good", id]))
        }
        for team in ["", "HX9QCZ9RC\"", "hx9qcz9rck", "HX9QCZ9RCK\n", "HX9QCZ9RCK\" or true"] {
            XCTAssertThrowsError(try XPCCodeSigningRequirement.build(teamID: team, identifiers: ["org.good"]))
        }
    }

    func testHealthAndErrorJSON() throws {
        let health = DaemonHealth(version: "0.1.0", isRoot: true)
        let encoder = JSONEncoder(), decoder = JSONDecoder()
        XCTAssertEqual(try decoder.decode(DaemonHealth.self, from: encoder.encode(health)), health)
        for error in KeyBridgeXPCError.allCases {
            XCTAssertEqual(try decoder.decode(KeyBridgeXPCError.self, from: encoder.encode(error)), error)
        }
        XCTAssertThrowsError(try decoder.decode(KeyBridgeXPCError.self, from: Data("\"unknown\"".utf8)))
    }
}
