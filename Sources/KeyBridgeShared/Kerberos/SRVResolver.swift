import Foundation

public enum KerberosService: String, Sendable { case kdc = "_kerberos", passwordChange = "_kpasswd" }

public struct SRVRecord: Hashable, Sendable {
    public let priority: UInt16
    public let weight: UInt16
    public let port: UInt16
    public let target: String

    public init(priority: UInt16, weight: UInt16, port: UInt16, target: String) {
        self.priority = priority; self.weight = weight; self.port = port; self.target = target
    }

    /// RFC 2782 的 Target 是未压缩的标签序列；根标签单独出现表示服务不存在。
    static func decode(_ bytes: UnsafeRawBufferPointer) throws -> Self {
        guard (7...261).contains(bytes.count) else { throw KerberosError.malformedSRV }
        func uint16(_ i: Int) -> UInt16 { UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1]) }
        var labels: [String] = [], i = 6
        while i < bytes.count {
            let n = Int(bytes[i]); i += 1
            if n == 0 {
                guard i == bytes.count, labels.isEmpty || uint16(4) != 0 else { throw KerberosError.malformedSRV }
                return .init(priority: uint16(0), weight: uint16(2), port: uint16(4),
                             target: labels.isEmpty ? "." : labels.joined(separator: "."))
            }
            guard n <= 63, i + n <= bytes.count,
                  let label = String(bytes: bytes[i..<(i + n)], encoding: .ascii), !label.contains("."),
                  let normalized = DNSName.normalized(label) else { throw KerberosError.malformedSRV }
            labels.append(normalized); i += n
        }
        throw KerberosError.malformedSRV
    }
}

public protocol SRVQuerying: Sendable {
    func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord]
}

public struct SRVResolver: Sendable {
    private let query: any SRVQuerying
    public init(query: any SRVQuerying = DNSServiceSRVQuery()) { self.query = query }

    public func resolve(_ service: KerberosService, config: KeyBridgeConfig) async throws -> [SRVRecord] {
        guard !config.invalidKDCOverrides else { throw KerberosError.invalidKDCOverrides }
        if service == .kdc, !config.kdcOverrides.isEmpty {
            return try config.kdcOverrides.map {
                guard let endpoint = KDCEndpoint($0) else { throw KerberosError.invalidKDCOverrides }
                return .init(priority: 0, weight: 0, port: endpoint.port, target: endpoint.host)
            }
        }
        guard let realm = config.kerberosRealm else { throw KerberosError.notConfigured }
        let name = "\(service.rawValue)._tcp.\(realm.lowercased())."
        guard name.utf8.count <= 254 else { throw KerberosError.malformedSRV }
        let records = try await query.records(for: name, timeout: config.networkTimeout)
        guard !records.isEmpty, !records.contains(where: { $0.target == "." }) else { throw KerberosError.kdcUnreachable }
        return Self.ordered(records) { Int.random(in: $0) }
    }

    /// RFC 2782：优先级小的先用；组内不放回抽取，零权重排在累计区间的起点。
    static func ordered(_ input: [SRVRecord], draw: (ClosedRange<Int>) -> Int) -> [SRVRecord] {
        let groups = Dictionary(grouping: input, by: \.priority)
        var result: [SRVRecord] = []
        for priority in groups.keys.sorted() {
            let group = groups[priority]!
            var pool = group.filter { $0.weight == 0 } + group.filter { $0.weight > 0 }
            while !pool.isEmpty {
                let sum = pool.reduce(0) { $0 + Int($1.weight) }
                let index: Int
                if sum == 0 {
                    index = draw(0...(pool.count - 1))
                } else {
                    let chosen = draw(0...sum)
                    var cumulative = 0
                    index = pool.firstIndex { cumulative += Int($0.weight); return cumulative >= chosen }!
                }
                result.append(pool.remove(at: index))
            }
        }
        return result
    }
}
