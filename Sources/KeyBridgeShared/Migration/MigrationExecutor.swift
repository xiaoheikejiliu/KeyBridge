import Foundation

enum Phase: String, Codable {
    case preflight, backedUp, localVerified, unbindIntent, machineVerified, rolledBack, manualIntervention
}

struct Checkpoint: Codable, Equatable {
    var phase = Phase.backedUp
    var confirmed = 0
    // A persisted intent allows exactly two states after interruption.
    var pending: Int?

    func accepts(_ index: Int) -> Bool { index == confirmed || index == pending }
}

protocol MigrationTransaction: AnyObject {
    var detach: DetachStatus? { get }
    func begin(_ plan: Plan) throws
    func load() throws -> (Plan, Checkpoint)
    func save(_ point: Checkpoint) throws
    func sample(_ user: String) throws -> UserRecordSnapshot
    func change(_ step: Change, from: UserRecordSnapshot, to: UserRecordSnapshot, undo: Bool) throws
    func unbind() throws
}

extension MigrationTransaction {
    var detach: DetachStatus? { nil }
}

struct MigrationExecutor {
    let transaction: MigrationTransaction

    func run(_ plan: Plan) throws -> Phase {
        guard try transaction.sample(plan.before.id.user) == plan.before else { throw Block.drift }
        try transaction.begin(plan)
        var point = Checkpoint()
        do {
            for (index, step) in plan.steps.enumerated() {
                let before = plan.states[index], after = plan.states[index + 1]
                // An external edit must never acquire our pending intent. Check
                // before saving, then again in case the durable sync took time.
                guard try transaction.sample(before.id.user) == before else { throw Block.drift }
                try transaction.save(Checkpoint(confirmed: index, pending: index + 1))
                guard try transaction.sample(before.id.user) == before else { throw Block.drift }
                point.pending = index + 1
                try transaction.change(step, from: before, to: after, undo: false)
                guard try transaction.sample(after.id.user) == after else { throw Block.drift }
                point.confirmed += 1
                point.pending = nil
                try transaction.save(point)
            }
            guard try transaction.sample(plan.before.id.user) == plan.converted else { throw Block.drift }
            point.phase = .localVerified
            try transaction.save(point)
            guard try transaction.sample(plan.before.id.user) == plan.converted else { throw Block.drift }
        } catch Block.drift {
            return stopForDrift(confirmed: point.confirmed)
        } catch {
            return compensate(plan, point)
        }

        // Even a failed sync could leave the new journal visible. Never
        // compensate after attempting to commit this boundary.
        do {
            point.phase = .unbindIntent
            try transaction.save(point)
            try transaction.unbind()
            return verifyFinal(plan, point)
        } catch { return .manualIntervention }
    }

    func resume() throws -> Phase {
        let (plan, point) = try transaction.load()
        switch point.phase {
        case .unbindIntent, .machineVerified: return verifyFinal(plan, point)
        case .backedUp, .localVerified, .rolledBack: return compensate(plan, point)
        case .preflight, .manualIntervention: return .manualIntervention
        }
    }

    private func verifyFinal(_ plan: Plan, _ point: Checkpoint) -> Phase {
        do {
            guard try transaction.sample(plan.before.id.user) == plan.final else { return .manualIntervention }
            if point.phase != .machineVerified {
                try transaction.save(Checkpoint(phase: .machineVerified, confirmed: plan.steps.count))
            }
            return .machineVerified
        } catch { return .manualIntervention }
    }

    private func stopForDrift(confirmed: Int) -> Phase {
        // Revoke any intent if the second sample or OD precondition failed.
        // Resume must not take credit for another writer's matching value.
        try? transaction.save(Checkpoint(phase: .manualIntervention, confirmed: confirmed))
        return .manualIntervention
    }

    private func compensate(_ plan: Plan, _ point: Checkpoint) -> Phase {
        do {
            let user = plan.before.id.user
            let actual = try transaction.sample(user)
            guard var index = plan.states.firstIndex(of: actual), point.accepts(index) else { return .manualIntervention }
            while index > 0 {
                let before = plan.states[index], after = plan.states[index - 1]
                guard try transaction.sample(user) == before else { return stopForDrift(confirmed: index) }
                try transaction.save(Checkpoint(confirmed: index, pending: index - 1))
                guard try transaction.sample(user) == before else { return stopForDrift(confirmed: index) }
                do { try transaction.change(plan.steps[index - 1], from: before, to: after, undo: true) }
                catch Block.drift { return stopForDrift(confirmed: index) }
                catch { /* A command error is not proof that the record is unchanged. */ }
                guard try transaction.sample(user) == after else { return .manualIntervention }
                index -= 1
                try transaction.save(Checkpoint(confirmed: index))
            }
            guard try transaction.sample(user) == plan.before else { return .manualIntervention }
            if point.phase != .rolledBack { try transaction.save(Checkpoint(phase: .rolledBack)) }
            return .rolledBack
        } catch { return .manualIntervention }
    }
}
