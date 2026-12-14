import Foundation

struct MigrationRequest: Equatable {
    enum Mode: String { case scan, plan, run }
    enum Usage: Error { case invalid }
    let mode: Mode
    private(set) var user: String?
    private(set) var resume: UUID?
    private(set) var execute = false
    private(set) var preserve = false
    private(set) var json = false

    init(_ arguments: [String]) throws {
        guard let first = arguments.first, let mode = Mode(rawValue: first) else { throw Usage.invalid }
        self.mode = mode
        var iterator = arguments.dropFirst().makeIterator()
        var seen = Set<String>()
        while let option = iterator.next() {
            guard seen.insert(option).inserted else { throw Usage.invalid }
            switch option {
            case "--user":
                guard let name = iterator.next(), Identity.valid(name) else { throw Usage.invalid }
                user = name
            case "--resume" where mode == .run:
                guard let value = iterator.next(), let id = UUID(uuidString: value) else { throw Usage.invalid }
                resume = id
            case "--execute" where mode == .run: execute = true
            case "--preserve-effective-admin" where mode != .scan: preserve = true
            case "--json": json = true
            default: throw Usage.invalid
            }
        }
        if resume != nil {
            guard execute, !preserve, user == nil else { throw Usage.invalid }
        } else if mode != .scan && user == nil { throw Usage.invalid }
    }
}
