import Foundation
import XCTest
import KeyBridgeShared

enum ConsoleFixture {
    static let plugin = "KeyBridgeAuth:login"
    static let native = ["builtin:policy-banner", "loginwindow:login", "builtin:authenticate,privileged",
                         "KeyBridgeAuthOther:login", "loginwindow:done"]
    static let apply = "KeyBridgeAuth:apply,privileged"
    static let healthy = Array(native.prefix(2)) + [plugin, apply] + native.dropFirst(2)

    static let ruleClass = "<key>class</key><string>evaluate-mechanisms</string>"
    static let invalidClasses = ["", "<key>class</key><string>allow</string>", "<key>class</key><true/>"]

    static func xml(_ mechanisms: [String] = native, classField: String = ruleClass) -> Data {
        Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          \(classField)
          <key>mechanisms</key><array>\(mechanisms.map { "<string>\($0)</string>" }.joined())</array>
          <key>shared</key><true/><key>version</key><integer>5</integer>
          <key>future</key><dict><key>version</key><data>QUJD</data>
            <key>other</key><array><false/><string>保留 &amp; XML</string></array></dict>
        </dict></plist>
        """.utf8)
    }
}

final class AuthDBRuleTests: XCTestCase {
    private typealias F = ConsoleFixture

    func testRoundTripAndOTACorrectionPreserveUnknownKeys() throws {
        let current = try AuthDBRuleParser.parse(F.xml())
        XCTAssertEqual(current.mechanisms, F.native)
        XCTAssertEqual(try AuthDBRuleParser.parse(current.xml), current)
        let plan = try AuthDBPlanner.planRepair(current: current, expected: .standard)
        XCTAssertEqual(plan.drift, [.missing])
        XCTAssertNotEqual(plan.target.fingerprint, current.fingerprint)
        XCTAssertEqual(plan.target.mechanisms, F.healthy)
        func fields(_ data: Data) throws -> NSDictionary {
            try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary)
        }
        XCTAssertEqual(try fields(current.xml), try fields(F.xml()))
        XCTAssertEqual(try fields(plan.target.xml), try fields(F.xml(F.healthy)))
        let second = try AuthDBPlanner.planRepair(current: AuthDBRuleParser.parse(plan.target.xml), expected: .standard)
        XCTAssertTrue(second.isHealthy)
        XCTAssertEqual(second.target, plan.target)
    }

    func testLegacyMissingReversedDuplicateAndResidualPairs() throws {
        let cases: [([String], Set<AuthDBRepairPlan.Drift>)] = [
            ([F.native[0], F.plugin] + F.native.dropFirst(), [.misplaced, .missing]),
            (F.healthy.filter { $0 != F.plugin }, [.missing]),
            (F.healthy.filter { $0 != F.apply }, [.missing]),
            (F.native.prefix(2) + [F.apply, F.plugin] + F.native.dropFirst(2), [.misplaced]),
            (F.native.prefix(2) + [F.plugin, F.plugin, F.apply] + F.native.dropFirst(2), [.duplicate]),
            (["KeyBridgeAuth:old,privileged", "KeyBridgeAuth", "keybridgeauth:broken"] + F.healthy, [.residual]),
            ([F.plugin] + F.healthy, [.misplaced, .duplicate])
        ]
        for (chain, drift) in cases {
            let plan = try AuthDBPlanner.planRepair(current: AuthDBRuleParser.parse(F.xml(chain)), expected: .standard)
            XCTAssertEqual(plan.drift, drift)
            XCTAssertEqual(plan.target.mechanisms, F.healthy)
        }
        XCTAssertNoThrow(try AuthDBPolicy(mechanisms: [F.plugin, F.apply]))
        XCTAssertThrowsError(try AuthDBPolicy(mechanisms: [F.apply, F.plugin]))
    }

    func testInvalidPolicyAndUnsafeAnchors() throws {
        for value in ["", "other:login", "KeyBridgeAuth:", "KeyBridgeAuth:x,privileged", "KeyBridgeAuth:x:y",
                      "KeyBridgeAuth:login,privileged", "KeyBridgeAuth:apply", "KeyBridgeAuth:verify"] {
            XCTAssertThrowsError(try AuthDBPolicy(mechanisms: [F.plugin, value]))
        }
        let unsafe = [[F.plugin], F.native + ["loginwindow:login"], F.native + ["builtin:authenticate"],
                      ["loginwindow:login"], ["builtin:authenticate"], Array(F.native.reversed()),
                      F.native + ["builtin:authenticate,other"], F.native + ["loginwindow:login,privileged"]]
        for chain in unsafe {
            let rule = try AuthDBRuleParser.parse(F.xml(chain))
            XCTAssertThrowsError(try AuthDBPlanner.planRepair(current: rule, expected: .standard)) {
                XCTAssertEqual($0 as? AuthDBRuleError, .unsafeAnchor)
            }
        }
    }

    func testRejectsMissingWrongAndNonStringClass() {
        for field in F.invalidClasses {
            XCTAssertThrowsError(try AuthDBRuleParser.parse(F.xml(classField: field))) {
                XCTAssertEqual($0 as? AuthDBRuleError, .invalidRule)
            }
        }
    }

    func testCorruptRuleIsNotRebuiltFromDefaults() throws {
        let duplicate = "<key>mechanisms</key><array><string>x</string></array>"
        let invalid = ["", "<array/>", "<dict/>", "<dict>\(F.ruleClass)<key>mechanisms</key><array><integer>1</integer></array></dict>",
                       "<dict>\(F.ruleClass)\(duplicate)\(duplicate)</dict>"]
        for body in invalid {
            XCTAssertThrowsError(try AuthDBRuleParser.parse(Data("<plist>\(body)</plist>".utf8)))
        }
        for data in [F.xml([]), F.xml(["  "]), F.xml() + Data("garbage".utf8), F.xml().dropLast(12)] {
            XCTAssertThrowsError(try AuthDBRuleParser.parse(data))
        }
    }
}
