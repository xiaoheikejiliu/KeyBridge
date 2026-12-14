import XCTest
@testable import KeyBridgeShared

final class ManagedPolicyConfigTests: XCTestCase {
    private final class Reader: PreferencesReading {
        var raw: PreferenceValues
        init(_ values: [String: Any]) { raw = .init(values: values) }
        func read() -> PreferenceValues { raw }
    }

    private let adminDN = "CN=Operators,OU=IT,DC=example"
    private var policy: [String: Any] { [
        "allowJITAdminElevation": true, "adminGroups": [adminDN], "blockedGroups": ["Suspended"],
        "deniedNames": ["Reserved"], "authDBRepairEnabled": true, "emergencyEscapeEnabled": true,
        "emergencyEscapeAccounts": ["_Recovery"], "emergencyEscapeTrigger": "Desk-1",
    ] }

    func testAbsentPolicyDefaults() {
        let (config, issues) = KeyBridgeConfig.parse([:])
        XCTAssertTrue(issues.isEmpty)
        XCTAssertFalse(config.allowJITAdminElevation)
        XCTAssertTrue(config.adminGroups.isEmpty)
        XCTAssertTrue(config.blockedGroups.isEmpty)
        XCTAssertTrue(config.deniedNames.isEmpty)
        XCTAssertFalse(config.authDBRepairEnabled)
        XCTAssertFalse(config.emergencyEscapeEnabled)
        XCTAssertTrue(config.emergencyEscapeAccounts.isEmpty)
        XCTAssertNil(config.emergencyEscapeTrigger)
        XCTAssertEqual(config.makeEmergencyEscapePolicy(), .disabled)
        XCTAssertEqual(config.makeJITPrivilegeMapper().role(memberOf: [adminDN]), .standard)
    }

    @MainActor func testOnlyForcedSecurityKeysApplyEvenInDevelopmentMode() throws {
        let reader = Reader(policy)
        for managedOnly in [true, false] {
            let store = ConfigStore(source: reader, managedOnly: managedOnly)
            XCTAssertEqual(store.current.config, KeyBridgeConfig())
        }
        reader.raw.forcedKeys = Set(policy.keys.compactMap(ConfigKey.init(rawValue:)))
        let snapshot = ConfigStore(source: reader).current
        XCTAssertTrue(snapshot.issues.isEmpty)
        let c = snapshot.config
        XCTAssertTrue(c.allowJITAdminElevation)
        XCTAssertTrue(c.authDBRepairEnabled)
        XCTAssertTrue(c.emergencyEscapeEnabled)
        XCTAssertEqual(c.adminGroups, [adminDN])
        XCTAssertEqual(c.blockedGroups, ["Suspended"])
        XCTAssertEqual(c.deniedNames, ["Reserved"])
        XCTAssertEqual(c.emergencyEscapeAccounts, ["_Recovery"])
        XCTAssertEqual(c.emergencyEscapeTrigger, "Desk-1")
        XCTAssertEqual(c.makeEmergencyEscapePolicy(), try EmergencyEscapePolicy(enabled: true, adminAccounts: ["_Recovery"], trigger: "Desk-1"))
        let mapper = c.makeJITPrivilegeMapper()
        XCTAssertEqual(mapper.role(memberOf: [adminDN]), .admin)
        XCTAssertTrue(mapper.isBlocked(username: "reserved", memberOf: [adminDN]))
        XCTAssertTrue(mapper.isBlocked(username: "worker", memberOf: [adminDN, "CN=Suspended"]))
        XCTAssertFalse(mapper.isBlocked(username: "worker", memberOf: [adminDN]))
    }

    func testMissingOrDisabledJITSwitchNeverElevates() {
        for flag: Bool? in [nil, false] {
            var values = policy
            values["allowJITAdminElevation"] = flag
            let mapper = KeyBridgeConfig.parse(values).config.makeJITPrivilegeMapper()
            XCTAssertEqual(mapper.role(memberOf: [adminDN]), .standard)
            XCTAssertFalse(mapper.isBlocked(username: "worker", memberOf: [adminDN]))
            XCTAssertTrue(mapper.isBlocked(username: "reserved", memberOf: [adminDN]))
        }
    }

    func testSwitchesRejectNumbersAndStrings() {
        for key: ConfigKey in [.allowJITAdminElevation, .authDBRepairEnabled, .emergencyEscapeEnabled] {
            for raw: Any in [NSNumber(value: 1), NSNumber(value: 0), "true", "false"] as [Any] {
                var values = policy
                values[key.rawValue] = raw
                let (c, issues) = KeyBridgeConfig.parse(values)
                XCTAssertEqual(issues, [.init(key: key, reason: "须为布尔值")])
                switch key {
                case .allowJITAdminElevation: XCTAssertEqual(c.makeJITPrivilegeMapper().role(memberOf: [adminDN]), .standard)
                case .authDBRepairEnabled: XCTAssertFalse(c.authDBRepairEnabled)
                case .emergencyEscapeEnabled: XCTAssertNil(c.makeEmergencyEscapePolicy())
                default: XCTFail("未覆盖开关")
                }
            }
        }
    }

    func testInvalidListRejectsWholePolicyWithoutEchoingValues() {
        let malformed: [Any] = ["private-marker", ["private-marker", 1] as [Any], ["private-marker", " "],
                                Array(repeating: "private-marker", count: 257)]
        for key: ConfigKey in [.adminGroups, .blockedGroups, .deniedNames, .emergencyEscapeAccounts] {
            let badToken = key == .adminGroups || key == .blockedGroups ? "OU=private-marker" : "private-marker/path"
            for raw in malformed + [[badToken], [String(repeating: "a", count: 4097)]] {
                var values = policy
                values[key.rawValue] = raw
                let (c, issues) = KeyBridgeConfig.parse(values)
                XCTAssertEqual(issues.map(\.key), [key])
                XCTAssertFalse(issues.contains { $0.reason.contains("private-marker") })
                let mapper = c.makeJITPrivilegeMapper()
                switch key {
                case .adminGroups:
                    XCTAssertTrue(c.adminGroups.isEmpty)
                    XCTAssertEqual(mapper.role(memberOf: [adminDN]), .standard)
                case .blockedGroups, .deniedNames:
                    XCTAssertTrue(mapper.isBlocked(username: "worker", memberOf: []))
                    XCTAssertTrue(mapper.isBlocked(username: "worker", memberOf: [adminDN]))
                    XCTAssertEqual(mapper.role(memberOf: [adminDN]), .standard)
                case .emergencyEscapeAccounts:
                    XCTAssertTrue(c.emergencyEscapeAccounts.isEmpty)
                    XCTAssertFalse(c.emergencyEscapeEnabled)
                    XCTAssertNil(c.makeEmergencyEscapePolicy())
                default: XCTFail("未覆盖列表")
                }
            }
        }
    }

    func testInvalidEscapeTriggerCannotFallBackToAccountOnlyBypass() {
        for raw: Any in [42, "", " private-marker", "*", "1token", String(repeating: "x", count: 65)] as [Any] {
            var values = policy
            values["emergencyEscapeTrigger"] = raw
            let (c, issues) = KeyBridgeConfig.parse(values)
            XCTAssertEqual(issues.map(\.key), [.emergencyEscapeTrigger])
            XCTAssertFalse(c.emergencyEscapeEnabled)
            XCTAssertNil(c.makeEmergencyEscapePolicy())
        }
    }

    @MainActor func testReloadRevokesAndRestoresFactoryPolicies() {
        let reader = Reader(policy)
        reader.raw.forcedKeys = Set(policy.keys.compactMap(ConfigKey.init(rawValue:)))
        let store = ConfigStore(source: reader)
        var changes: [ConfigSnapshot] = []
        store.start { changes.append($0) }
        defer { store.stop() }
        reader.raw.values["blockedGroups"] = ["CN="]
        reader.raw.forcedKeys.subtract([.allowJITAdminElevation, .authDBRepairEnabled, .emergencyEscapeEnabled])
        store.reload()
        let c = store.current.config
        XCTAssertTrue(c.makeJITPrivilegeMapper().isBlocked(username: "worker", memberOf: [adminDN]))
        XCTAssertEqual(c.makeEmergencyEscapePolicy()?.enabled, false)
        XCTAssertFalse(c.authDBRepairEnabled)
        store.reload()
        XCTAssertEqual(changes.count, 2)
        reader.raw.values = policy
        reader.raw.forcedKeys = changes[0].forcedKeys
        store.reload()
        XCTAssertEqual(changes.count, 3)
        XCTAssertEqual(store.current, changes[0])
        XCTAssertEqual(store.current.config.makeJITPrivilegeMapper().role(memberOf: [adminDN]), .admin)
    }
}
