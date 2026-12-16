import CryptoKit
import Foundation
import OpenDirectory

struct UserBackup: Codable {
    let id: Identity
    let attributes: Attributes
}

private struct Journal: Codable {
    let version: Int
    let operationID: UUID
    let binding: BindingIdentity
    let evidence: Evidence
    let userDigest: Data
    let adminDigest: Data
    let steps: [Change]
    var point: Checkpoint
}

final class LocalTransaction: MigrationTransaction {
    private(set) var detach: DetachStatus?
    private let id: UUID
    private let auth: WriteAuthorization
    private let lock: SecureDirectory
    private let runner = ProcessCommandRunner()
    private var directory: SecureDirectory?
    private var journal: Journal?
    private var plan: Plan?

    init(id: UUID, authorization: WriteAuthorization) throws {
        self.id = id
        auth = authorization
        lock = try SecureDirectory.locked(authorization)
    }

    func sample(_ user: String) throws -> UserRecordSnapshot {
        try SystemProbe(runner: runner).snapshot(user)
    }

    func begin(_ plan: Plan) throws {
        try auth.check(plan)
        let before = plan.before
        guard case .bound(let binding) = before.binding else { throw Block.binding }
        let encoder = PropertyListEncoder()
        let user = try encoder.encode(UserBackup(id: before.id, attributes: before.attributes))
        let admin = try encoder.encode(before.admin)
        let dir = try lock.operation(id, create: true)
        try dir.commit("user-before.plist", data: user)
        try dir.commit("admin-before.plist", data: admin)
        directory = dir
        self.plan = plan
        journal = Journal(version: 1, operationID: id, binding: binding, evidence: before.evidence,
                          userDigest: Data(SHA256.hash(data: user)), adminDigest: Data(SHA256.hash(data: admin)),
                          steps: plan.steps, point: Checkpoint())
        try save(Checkpoint())
    }

    func save(_ point: Checkpoint) throws {
        guard let directory, let plan, var entry = journal else { throw MigrationFailure.storage }
        try auth.check(plan)
        entry.point = point
        try directory.commit("journal.plist", data: PropertyListEncoder().encode(entry))
        journal = entry
    }

    func load() throws -> (Plan, Checkpoint) {
        let dir = try lock.operation(id, create: false)
        let decoder = PropertyListDecoder()
        let entry = try decoder.decode(Journal.self, from: dir.read("journal.plist"))
        let user = try dir.read("user-before.plist"), admin = try dir.read("admin-before.plist")
        guard entry.operationID == id, entry.version == 1,
              Data(SHA256.hash(data: user)) == entry.userDigest, Data(SHA256.hash(data: admin)) == entry.adminDigest else {
            throw MigrationFailure.conflict
        }
        let backup = try decoder.decode(UserBackup.self, from: user)
        let before = try UserRecordSnapshot(id: backup.id, attributes: backup.attributes,
                                            admin: decoder.decode(AdminMembers.self, from: admin),
                                            evidence: entry.evidence, binding: .bound(entry.binding))
        let policy = MigrationPolicy(preserveEffectiveAdmin: entry.steps.contains(.addAdmin))
        guard let name = before.id.names.first, Identity.valid(name),
              case .ready(let restored) = MigrationPlanner.plan(snapshot: before, policy: policy),
              restored.steps == entry.steps, restored.states.indices.contains(entry.point.confirmed) else {
            throw MigrationFailure.conflict
        }
        if let pending = entry.point.pending {
            guard entry.point.phase == .backedUp, restored.states.indices.contains(pending),
                  abs(pending - entry.point.confirmed) == 1 else { throw MigrationFailure.conflict }
        }
        try auth.check(restored)
        if entry.point.phase == .unbindIntent || entry.point.phase == .machineVerified {
            detach = DetachStatus(stage: .verificationOnly)
        }
        directory = dir
        journal = entry
        plan = restored
        return (restored, entry.point)
    }

    private func perform(_ command: MigrationCommand) throws {
        guard try runner.run(command, authorization: auth).success else { throw MigrationFailure.command }
    }

    func change(_ step: Change, from: UserRecordSnapshot, to: UserRecordSnapshot, undo: Bool) throws {
        guard let plan, let point = journal?.point, point.phase == .backedUp, let pending = point.pending,
              pending == point.confirmed + (undo ? -1 : 1), plan.states.indices.contains(pending),
              plan.steps[min(pending, point.confirmed)] == step,
              plan.states[point.confirmed] == from, plan.states[pending] == to else { throw MigrationFailure.conflict }
        try auth.check(plan)
        let user = from.id.user
        switch step {
        case .addAdmin: try perform(.setAdmin(user, add: !undo))
        case .set(let key):
            if key == .group && !undo {
                guard let text = from.attributes[key]?.first?.text, let gid = UInt32(text) else { throw Block.primaryGroup }
                try perform(.primary(user, from: gid))
            } else if to.attributes[key] == nil && !undo && key != .authority {
                try perform(.remove(user, key))
            } else {
                guard let values = to.attributes[key], !values.isEmpty else { throw MigrationFailure.conflict }
                try LocalRecordWriter.replace(key, expected: from.attributes[key], with: values, id: from.id, auth: auth)
            }
        }
    }

    func unbind() throws {
        guard let plan, journal?.point.phase == .unbindIntent else { throw MigrationFailure.conflict }
        detach = DetachStatus(stage: .beforeSnapshot)
        try auth.check(plan)
        guard try sample(plan.before.id.user) == plan.converted else { throw Block.drift }
        // The account name comes from the approved, revalidated AD snapshot.
        let command = MigrationCommand.unbind(networkUser: plan.before.id.user)
        detach = DetachStatus(stage: .launchRequested)
        let result = try runner.run(command, authorization: auth)
        detach = DetachStatus(result.status)
        guard result.success else { throw MigrationFailure.command }
    }
}

enum LocalRecordWriter {
    static func checkPrevious(_ raw: Any?, expected: [Field]?) throws {
        guard let raw else {
            guard expected == nil else { throw Block.drift }
            return
        }
        guard let items = raw as? [Any], let expected, items.count == expected.count else { throw Block.drift }
        for (item, old) in zip(items, expected) {
            if let text = item as? String, old == .string(text) { continue }
            if let bytes = item as? Data, old == .data(bytes) { continue }
            throw Block.drift
        }
    }

    static func replace(_ key: Attribute, expected: [Field]?, with values: [Field], id: Identity, auth: WriteAuthorization) throws {
        let payload: [Any] = values.map {
            switch $0 {
            case .string(let value): return value
            case .data(let data): return data
            }
        }
        try auth.check()
        let node = try ODNode(session: ODSession.default(), name: "/Local/Default")
        let keys = [kODAttributeTypeGUID, kODAttributeTypeRecordName, key.rawValue]
        let record = try node.record(withRecordType: kODRecordTypeUsers, name: id.user, attributes: keys)
        let details = try record.recordDetails(forAttributes: keys)
        guard let ids = details[kODAttributeTypeGUID] as? [String], ids.count == 1,
              UUID(uuidString: ids[0]) == id.guid, record.recordName == id.user else { throw Block.drift }
        try checkPrevious(details[key.rawValue], expected: expected)
        try record.setValue(payload, forAttribute: key.rawValue)
        try record.synchronize()
    }
}
