import XCTest
@testable import KeyBridgeShared

final class KerberosRoutingTests: XCTestCase {
    private func config(_ pins: [String]) -> KeyBridgeConfig {
        KeyBridgeConfig.parse(["kerberosRealm": "example.test", "kdcOverrides": pins]).config
    }

    func testMultipleRealmsAndManagedFragmentCompareAsEndpointSets() throws {
        let fragment = """
        [realms]
        OTHER.TEST = {
          kdc = unrelated
        }
        ; managed realm
        EXAMPLE.TEST = {
          kdc = [2001:DB8::0001]:750
          kdc = KDC.EXAMPLE.TEST.:88 # same default
          kdc = kdc.example.test
          admin_server = separate.example.test
        }
        """
        let v = KerberosRoutingVerifier { ["[libdefaults]\n default_realm = OTHER.TEST", fragment] }
        try v.verify(config: config(["KDC.example.test", "[2001:db8::1]:750"]))
        XCTAssertThrowsError(try v.verify(config: config(["kdc.example.test:750"]))) {
            XCTAssertEqual($0 as? KerberosError, .kdcRouteMismatch(expected: ["kdc.example.test:750"],
                                                                   actual: ["[2001:db8::1]:750", "kdc.example.test"]))
        }
    }

    func testUnreadableMissingRealmAmbiguousOrMalformedConfigFailsClosed() throws {
        let c = config(["dc"])
        let missing = KerberosRoutingVerifier { throw CocoaError(.fileReadNoSuchFile) }
        XCTAssertThrowsError(try missing.verify(config: c)) {
            XCTAssertEqual($0 as? KerberosError, .unverifiableKDCRoute(expected: ["dc"]))
        }
        XCTAssertThrowsError(try KerberosRoutingVerifier { ["[realms]\nOTHER = {\nkdc = dc\n}"] }.verify(config: c)) {
            XCTAssertEqual($0 as? KerberosError, .kdcRouteMismatch(expected: ["dc"], actual: []))
        }
        let good = try KerberosConfigRenderer.render(config: c)
        for bad in [[good, good], [good + "include /unverified"], [good + "[realms]\nEXAMPLE.TEST = {"],
                    [good.replacingOccurrences(of: "= dc", with: "= dc:0")]] {
            XCTAssertThrowsError(try KerberosRoutingVerifier { bad }.verify(config: c))
        }
    }

    func testRendererRoundTripAndSRVOverridePorts() async throws {
        let c = config(["One.Test.:88", "DC:464", "[::1]:88", "[2001:db8::1]:1234"])
        let text = try KerberosConfigRenderer.render(config: c)
        try KerberosRoutingVerifier { [text] }.verify(config: c)
        let endpoints = try await SRVResolver().resolve(.kdc, config: c)
        XCTAssertEqual(endpoints.map(\.target), ["one.test", "dc", "::1", "2001:db8::1"])
        XCTAssertEqual(endpoints.map(\.port), [88, 464, 88, 1234])
    }

    func testEmptyPolicySkipsReadButInvalidPolicyNeverFallsBack() throws {
        let v = KerberosRoutingVerifier { XCTFail("不应读取任何文件"); return [] }
        try v.verify(config: config([]))
        for pin in ["a:65536", "a:+1", "[bad]:88", "a\nkdc=x", "[::1]junk"] {
            let c = config([pin])
            XCTAssertThrowsError(try v.verify(config: c)) { XCTAssertEqual($0 as? KerberosError, .invalidKDCOverrides) }
            XCTAssertThrowsError(try KerberosConfigRenderer.render(config: c))
        }
    }
}
