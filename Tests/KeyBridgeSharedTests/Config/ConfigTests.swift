import XCTest
@testable import KeyBridgeShared

final class ConfigTests: XCTestCase {
    private final class Reader: PreferencesReading {
        var raw = PreferenceValues(values: [:])
        func read() -> PreferenceValues { raw }
    }

    func testAbsentValuesAreOfflineSafe() {
        let (config, issues) = KeyBridgeConfig.parse([:])
        XCTAssertEqual(config, KeyBridgeConfig())
        XCTAssertNil(config.kerberosRealm)
        XCTAssertNil(config.ldapsHost)
        XCTAssertFalse(config.allowManualSync)
        XCTAssertTrue(issues.isEmpty)
    }

    func testNormalizesHostsThresholdsAndExplicitOptions() {
        let (c, issues) = KeyBridgeConfig.parse([
            "adDomain": "AD.Example.Test.", "kerberosRealm": "other.example.test",
            "kdcOverrides": ["KDC.EXAMPLE.TEST."], "ldapsHost": "dir.example.test", "ldapsPort": 1636,
            "ticketRenewThreshold": 60, "passwordExpiryWarningDays": [3, 7, 3],
            "networkTimeout": 0.25, "allowManualSync": true,
        ])
        XCTAssertTrue(issues.isEmpty)
        XCTAssertEqual(c.adDomain, "ad.example.test")
        XCTAssertEqual(c.kerberosRealm, "OTHER.EXAMPLE.TEST")
        XCTAssertEqual(c.kdcOverrides, ["kdc.example.test."])
        XCTAssertEqual(c.ldapsPort, 1636)
        XCTAssertEqual(c.passwordExpiryWarningDays, [7, 3])
        XCTAssertEqual(c.ticketRenewThreshold, 60)
        XCTAssertEqual(c.networkTimeout, 0.25)
        XCTAssertTrue(c.allowManualSync)
    }

    func testInvalidFieldsFallBackWithoutEchoingValues() {
        let (c, issues) = KeyBridgeConfig.parse([
            "adDomain": "ad.example.test", "kerberosRealm": "do-not-log@invalid",
            "ldapsHost": "ldaps://dc.test", "ldapsPort": 389, "kdcOverrides": ["dc.test", "b..d"],
            "passwordExpiryWarningDays": [1, true] as [Any], "ticketRenewThreshold": -5,
            "networkTimeout": 5.01, "allowManualSync": 1,
        ])
        XCTAssertEqual(Set(issues.map(\.key)), [.kerberosRealm, .ldapsHost, .ldapsPort, .kdcOverrides,
                                               .passwordExpiryWarningDays, .ticketRenewThreshold, .networkTimeout, .allowManualSync])
        XCTAssertFalse(issues.contains { $0.reason.contains("do-not-log") })
        XCTAssertEqual(c.kerberosRealm, "AD.EXAMPLE.TEST")
        XCTAssertNil(c.ldapsHost)
        XCTAssertEqual(c.ldapsPort, 636)
        XCTAssertTrue(c.kdcOverrides.isEmpty)
        XCTAssertEqual(c.passwordExpiryWarningDays, [14, 7, 3])
        XCTAssertEqual(c.ticketRenewThreshold, 1_800)
        XCTAssertEqual(c.networkTimeout, 5)
        XCTAssertFalse(c.allowManualSync)
    }

    func testMalformedOrOverflowingNumbersCannotBecomePortsOrDeadlines() {
        for raw: Any in [true as Any, 65_536, -1, 1.5, "636", Double.greatestFiniteMagnitude, Double.nan] {
            XCTAssertEqual(KeyBridgeConfig.parse(["ldapsPort": raw]).issues.map(\.key), [.ldapsPort])
        }
        for raw: Any in [0 as Any, -0.1, Double.infinity, "1", false] {
            XCTAssertEqual(KeyBridgeConfig.parse(["networkTimeout": raw]).issues.map(\.key), [.networkTimeout])
        }
    }

    func testExampleProfileMatchesParser() throws {
        let moduleDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let root = moduleDir.appendingPathComponent("../../..").standardizedFileURL
        typealias Dict = [String: Any]
        let url = root.appendingPathComponent("Profiles/com.keybridge.client.example.mobileconfig")
        let profile = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? Dict)
        let payload = (profile["PayloadContent"] as? [Dict])?.first?["PayloadContent"] as? Dict
        let domain = payload?[KeyBridgeIdentifiers.preferencesDomain] as? Dict
        var fields: Dict = [:]
        for entry in try XCTUnwrap(domain?["Forced"] as? [Dict]) {
            for (key, value) in try XCTUnwrap(entry["mcx_preference_settings"] as? Dict) {
                XCTAssertNil(fields.updateValue(value, forKey: key))
            }
        }
        XCTAssertEqual(Set(fields.keys).union([ConfigKey.emergencyEscapeTrigger.rawValue]), Set(ConfigKey.allCases.map(\.rawValue)))
        let elevation = try XCTUnwrap(fields[ConfigKey.allowJITAdminElevation.rawValue] as? NSNumber)
        XCTAssertEqual(CFGetTypeID(elevation), CFBooleanGetTypeID())
        XCTAssertFalse(elevation.boolValue)
        XCTAssertTrue(KeyBridgeConfig.parse(fields).issues.isEmpty)
    }

    /// 开了 FileVault 时，开机解锁后默认直接进桌面，登录插件拿不到新密码。模板必须一并关掉这个自动登录。
    func testExampleProfileKeepsLoginWindowAfterFileVaultUnlock() throws {
        let moduleDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let url = moduleDir.appendingPathComponent("../../../Profiles/com.keybridge.client.example.mobileconfig").standardizedFileURL
        let profile = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? [String: Any])
        let payloads = try XCTUnwrap(profile["PayloadContent"] as? [[String: Any]])
        let loginWindow = try XCTUnwrap(payloads.first { $0["PayloadType"] as? String == "com.apple.loginwindow" })
        let flag = try XCTUnwrap(loginWindow["DisableFDEAutoLogin"] as? NSNumber)
        XCTAssertEqual(CFGetTypeID(flag), CFBooleanGetTypeID())
        XCTAssertTrue(flag.boolValue)
        XCTAssertEqual(Set(payloads.compactMap { $0["PayloadUUID"] as? String }).count, payloads.count)
    }

    @MainActor func testReloadAppliesRemovalAndProvenanceWithoutDuplicateCallbacks() {
        let source = Reader()
        source.raw.values = ["allowManualSync": true]
        let store = ConfigStore(source: source)
        var history: [ConfigSnapshot] = []
        store.start { history.append($0) }
        store.reload()
        XCTAssertEqual(history.count, 1)
        XCTAssertFalse(store.current.config.allowManualSync)
        XCTAssertTrue(ConfigStore(source: source, managedOnly: false).current.config.allowManualSync)
        source.raw.forcedKeys = [.allowManualSync]
        store.reload()
        XCTAssertTrue(store.current.config.allowManualSync)
        XCTAssertEqual(store.current.forcedKeys, [.allowManualSync])
        source.raw = PreferenceValues(values: [:])
        store.reload()
        store.stop()
        XCTAssertFalse(store.current.config.allowManualSync)
        XCTAssertEqual(history.count, 3)
    }

    @MainActor func testPollPublishesChangedSourceWithoutExplicitReload() async throws {
        let source = Reader()
        let store = ConfigStore(source: source)
        store.start(pollInterval: .milliseconds(10)) { snapshot in
            if snapshot.config.allowManualSync { store.stop() }
        }
        source.raw = .init(values: ["allowManualSync": true], forcedKeys: [.allowManualSync])
        let clock = ContinuousClock()
        let limit = clock.now + .seconds(1)
        while !store.current.config.allowManualSync && clock.now < limit { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(store.current.config.allowManualSync)
    }
}
