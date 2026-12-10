import XCTest
@testable import KeyBridgeShared

final class SRVTests: XCTestCase {
    private func record(_ p: UInt16, _ w: UInt16, _ target: String) -> SRVRecord {
        .init(priority: p, weight: w, port: 88, target: target)
    }
    func testPriorityAndWeightedDrawWithoutReplacement() {
        let input = [record(9, 0, "last"), record(1, 3, "three"), record(1, 0, "zero"), record(1, 1, "one")]
        var draws = [4, 0, 3, 0].makeIterator()
        let output = SRVResolver.ordered(input) { range in let n = draws.next()!; XCTAssertTrue(range.contains(n)); return n }
        XCTAssertEqual(output.map(\.target), ["one", "zero", "three", "last"])
    }
    func testAllZeroGroupCanSelectAnyMember() {
        XCTAssertEqual(SRVResolver.ordered([record(1, 0, "a"), record(1, 0, "b")]) { $0.upperBound }.map(\.target), ["b", "a"])
        XCTAssertTrue(SRVResolver.ordered([]) { _ in XCTFail(); return 0 }.isEmpty)
    }
    func testWireFormatIncludesPortAndRejectsCompressionTruncationAndMalformedLabels() throws {
        let prefix: [UInt8] = [0, 2, 0, 1, 1, 208]
        let valid = prefix + [3, 75, 68, 67, 4, 116, 101, 115, 116, 0]
        XCTAssertEqual(try valid.withUnsafeBytes(SRVRecord.decode), .init(priority: 2, weight: 1, port: 464, target: "kdc.test"))
        XCTAssertEqual(try (prefix + [0]).withUnsafeBytes(SRVRecord.decode).target, ".")
        for suffix: [UInt8] in [[], [4, 1], [0xc0, 0], [0, 88], [1, 46, 0], [1, 255, 0], [1, 65]] {
            XCTAssertThrowsError(try (prefix + suffix).withUnsafeBytes(SRVRecord.decode))
        }
    }

    private struct FakeQuery: SRVQuerying {
        let name: String, timeout: TimeInterval, result: [SRVRecord]
        func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] {
            XCTAssertEqual(absoluteName, name); XCTAssertEqual(timeout, self.timeout); return result
        }
    }
    func testBothServiceNamesAndOverrides() async throws {
        let c = KeyBridgeConfig.parse(["adDomain": "ad.example.test", "networkTimeout": 1.5]).config
        for service: KerberosService in [.kdc, .passwordChange] {
            let answer = record(1, 2, "one.ad.example.test")
            let query = FakeQuery(name: "\(service.rawValue)._tcp.ad.example.test.", timeout: 1.5, result: [answer])
            let records = try await SRVResolver(query: query).resolve(service, config: c)
            XCTAssertEqual(records, [answer])
        }
        let pinned = KeyBridgeConfig.parse(["kdcOverrides": ["first.test", "second.test"]]).config
        let noDNS = FakeQuery(name: "不应查询", timeout: 0, result: [])
        let hosts = try await SRVResolver(query: noDNS).resolve(.kdc, config: pinned)
        XCTAssertEqual(hosts.map(\.target), ["first.test", "second.test"])
    }
    func testRootTargetMeansServiceUnavailable() async {
        let c = KeyBridgeConfig.parse(["adDomain": "example.test"]).config
        let fake = FakeQuery(name: "_kerberos._tcp.example.test.", timeout: 5, result: [record(0, 0, ".")])
        do { _ = try await SRVResolver(query: fake).resolve(.kdc, config: c); XCTFail() }
        catch { XCTAssertEqual(error as? KerberosError, .kdcUnreachable) }
    }
}
