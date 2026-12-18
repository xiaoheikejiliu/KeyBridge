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
        "allowKeychainReset": true,
    ] }

    private var policyWithManualSync: [String: Any] {
        policy.merging(["allowManualSync": true]) { _, new in new }
    }

    private func assertReadFailure(_ snapshot: ConfigSnapshot, keys: Set<ConfigKey>,
                                   file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(snapshot.issues, ConfigKey.allCases.filter(keys.contains).map {
            .init(key: $0, reason: "无法可靠读取强制策略")
        }, file: file, line: line)
        let config = snapshot.config
        XCTAssertFalse(config.allowManualSync, file: file, line: line)
        XCTAssertFalse(config.allowJITAdminElevation, file: file, line: line)
        XCTAssertFalse(config.authDBRepairEnabled, file: file, line: line)
        XCTAssertEqual(config.keychainResetPolicy, .deny, file: file, line: line)
        XCTAssertFalse(config.emergencyEscapeEnabled, file: file, line: line)
        XCTAssertNil(config.makeEmergencyEscapePolicy(), file: file, line: line)
        XCTAssertEqual(config.invalidKDCOverrides, keys.contains(.kdcOverrides), file: file, line: line)
        let mapper = config.makeJITPrivilegeMapper()
        XCTAssertEqual(mapper.role(memberOf: [adminDN]), .standard, file: file, line: line)
        XCTAssertTrue(mapper.isBlocked(username: "worker", memberOf: [adminDN]), file: file, line: line)
    }

    @MainActor func testSynchronizationFailureRevokesPolicyUntilSuccessfulReload() {
        var pass = 0, failingPass = 0
        let values = policyWithManualSync
        let reader = SystemPreferencesReader(synchronize: { pass += 1; return pass != failingPass },
                                             isForced: { values[$0.rawValue] != nil }, copyValue: { values[$0.rawValue] })
        let store = ConfigStore(source: reader)
        let good = store.current
        XCTAssertTrue(good.config.authDBRepairEnabled)
        XCTAssertTrue(good.config.allowManualSync)
        for failure in [1, 2] {
            pass = 0; failingPass = failure
            store.reload()
            assertReadFailure(store.current, keys: Set(ConfigKey.allCases))
            failingPass = 0
            store.reload()
            XCTAssertEqual(store.current, good)
        }
    }

    @MainActor func testPartialForcedReadFailureRevokesAllSecurityPolicies() {
        let values = policyWithManualSync
        for key in ConfigKey.allCases {
            let reader = SystemPreferencesReader(synchronize: { true }, isForced: { $0 == key || values[$0.rawValue] != nil },
                                                 copyValue: { $0 == key ? nil : values[$0.rawValue] })
            assertReadFailure(ConfigStore(source: reader).current, keys: [key])
        }
    }

    @MainActor func testForcedStateChangeAcrossCopyFailsClosedInBothDirections() {
        let values = policy
        for initiallyForced in [true, false] {
            var forced = initiallyForced
            let reader = SystemPreferencesReader(synchronize: { forced = initiallyForced; return true }, isForced: {
                $0 == .kdcOverrides ? forced : values[$0.rawValue] != nil
            }, copyValue: { key in
                if key == .kdcOverrides { forced.toggle(); return ["dc.example.test"] }
                return values[key.rawValue]
            })
            assertReadFailure(ConfigStore(source: reader, managedOnly: false).current, keys: [.kdcOverrides])
        }
    }

    @MainActor func testMissingForcedPinInSnapshotBlocksDiscoveryUntilReload() async throws {
        struct NoDiscovery: SRVQuerying {
            func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] {
                XCTFail("强制端点不可读时不应查询 DNS")
                return []
            }
        }
        let source = Reader(policy)
        source.raw.values["kerberosRealm"] = "example.test"
        source.raw.values["kdcOverrides"] = ["dc.example.test"]
        source.raw.forcedKeys = Set(source.raw.values.keys.compactMap(ConfigKey.init(rawValue:)))
        let store = ConfigStore(source: source)
        let good = store.current
        source.raw.values.removeValue(forKey: "kdcOverrides")
        store.reload()
        assertReadFailure(store.current, keys: [.kdcOverrides])
        let resolver = SRVResolver(query: NoDiscovery())
        do {
            _ = try await resolver.resolve(.kdc, config: store.current.config)
            XCTFail("应拒绝解析")
        } catch { XCTAssertEqual(error as? KerberosError, .invalidKDCOverrides) }
        XCTAssertThrowsError(try KerberosRoutingVerifier { XCTFail("不应读取路由"); return [] }.verify(config: store.current.config)) {
            XCTAssertEqual($0 as? KerberosError, .invalidKDCOverrides)
        }
        source.raw.values["kdcOverrides"] = ["dc.example.test"]
        store.reload()
        XCTAssertEqual(store.current, good)
        let endpoints = try await resolver.resolve(.kdc, config: store.current.config)
        XCTAssertEqual(endpoints.map(\.target), ["dc.example.test"])
    }

    @MainActor func testPolicySwitchBetweenPassesRejectsWholeSnapshotAndManagedEscape() {
        let first = policy
        // 分别只改来源、移除触发器、只改值、只改 plist 类型（1 不是布尔 true）。
        for change in ["source", "remove", "value", "type"] {
            var second = first
            switch change {
            case "remove": second.removeValue(forKey: "emergencyEscapeTrigger")
            case "value": second["emergencyEscapeTrigger"] = "Desk-2"
            case "type": second["emergencyEscapeEnabled"] = NSNumber(value: 1)
            default: break
            }
            var secondPass = true
            let reader = SystemPreferencesReader(synchronize: { secondPass.toggle(); return true }, isForced: { key in
                if secondPass && change == "source" && key == .emergencyEscapeTrigger { return false }
                return (secondPass ? second : first)[key.rawValue] != nil
            }, copyValue: { (secondPass ? second : first)[$0.rawValue] })
            assertReadFailure(ConfigStore(source: reader).current, keys: Set(ConfigKey.allCases))
            XCTAssertThrowsError(try EmergencyEscapePolicy.loadManaged(from: reader))
        }
    }

    func testEscapeAccountLimitAgreesAcrossEntryPointsBeforeDeduplication() throws {
        for count in [256, 257] {
            let accounts = Array(repeating: "Recovery", count: count)
            let values: [String: Any] = ["emergencyEscapeEnabled": true, "emergencyEscapeAccounts": accounts]
            let (config, issues) = KeyBridgeConfig.parse(values)
            if count == 256 {
                let expected = try EmergencyEscapePolicy(enabled: true, adminAccounts: accounts)
                XCTAssertTrue(issues.isEmpty)
                XCTAssertEqual(config.makeEmergencyEscapePolicy(), expected)
                XCTAssertEqual(try EmergencyEscapePolicy.parseManaged(values), expected)
            } else {
                XCTAssertThrowsError(try EmergencyEscapePolicy(enabled: true, adminAccounts: accounts))
                XCTAssertThrowsError(try EmergencyEscapePolicy.parseManaged(values))
                XCTAssertEqual(issues.map(\.key), [.emergencyEscapeAccounts])
                XCTAssertNil(config.makeEmergencyEscapePolicy())
            }
        }
    }

    func testAbsentPolicyDefaults() {
        let (config, issues) = KeyBridgeConfig.parse([:])
        XCTAssertTrue(issues.isEmpty)
        XCTAssertFalse(config.allowJITAdminElevation)
        XCTAssertTrue(config.adminGroups.isEmpty)
        XCTAssertTrue(config.blockedGroups.isEmpty)
        XCTAssertTrue(config.deniedNames.isEmpty)
        XCTAssertFalse(config.authDBRepairEnabled)
        XCTAssertEqual(config.keychainResetPolicy, .deny)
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
        XCTAssertEqual(c.keychainResetPolicy, .allowArchiveAndRebuild)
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

    /// 「忘了旧密码：归档旧钥匙串并新建」会让旧钥匙串里的内容在本机不可用，只能由 MDM 显式打开，且只认布尔值。
    func testKeychainResetIsOffUnlessExplicitlyEnabled() {
        for raw: Any in [1, "true", "YES", [true]] {
            let parsed = KeyBridgeConfig.parse(["allowKeychainReset": raw])
            XCTAssertEqual(parsed.issues.map(\.key), [.allowKeychainReset])
            XCTAssertEqual(parsed.config.keychainResetPolicy, .deny)
        }
        XCTAssertEqual(KeyBridgeConfig.parse(["allowKeychainReset": false]).config.keychainResetPolicy, .deny)
        XCTAssertEqual(KeyBridgeConfig.parse(["allowKeychainReset": true]).config.keychainResetPolicy, .allowArchiveAndRebuild)
        XCTAssertTrue(ConfigKey.allowKeychainReset.requiresManagement)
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
