import Foundation
@testable import KeyBridgeShared

enum DetachCases {
    enum Failure: Error { case unexpected(String) }
    static func check(_ condition: Bool, _ label: String) throws {
        if !condition { throw Failure.unexpected(label) }
    }

    static func contract() throws {
        let user = Fixture.user
        let command = MigrationCommand.unbind(networkUser: user)
        try check(command.valid && command.writes, "valid write")
        try check(command.argv == ["/usr/sbin/dsconfigad", "-force", "-remove", "-username", user], "approved account")
        for value in ["", "-bad", "../user", "bad name", "test\n", "a;id", String(repeating:"a", count:65)] {
            try check(!MigrationCommand.unbind(networkUser: value).valid, "bad identifier")
        }
        let runner = FixtureRunner()
        do {
            _ = try runner.read(command)
            throw Failure.unexpected("launched write during inspection")
        } catch MigrationFailure.authorization {}
        try check(runner.commands.isEmpty, "runner invoked")
        for (status, expected, code): (CommandResult.Status, DetachStatus.Stage, Int32?) in [
            (.exit(64), .exit, 64), (.exit(0), .exit, 0), (.signal(15), .signal, 15),
            (.timeout, .timeout, nil), (.outputLimit, .outputLimit, nil), (.launchFailed, .launchFailed, nil)
        ] {
            let info = DetachStatus(status)
            try check(info.stage == expected && info.code == code, "status mapping")
            var report = MigrationReport()
            report.dryRun = false
            report.mode = "run"
            report.finish(.manualIntervention, detach: info)
            let rendered = report.render(json: false)
            try check(report.exitCode == 14 && report.verified.isEmpty && report.rollback == "notConfirmed", "unsafe conclusion")
            try check(rendered.contains("docs/TUTORIAL.md") && rendered.contains(report.operationID.uuidString), "guide")
            try check(report.render(json: true).contains("manualIntervention"), "machine report")
        }
    }

    static func resumeBoundary() throws {
        let plan = try Fixture.plan()
        let machine = CheckpointCase(plan)
        let executor = MigrationExecutor(transaction: machine)
        try check(try executor.resume() == .manualIntervention, "bound partial conversion")
        try check(machine.writes == 0, "unexpected mutation")
        machine.state = plan.final
        machine.state.evidence.token.toggle()
        try check(try executor.resume() == .manualIntervention && machine.writes == 0, "postcondition failure")
        machine.state = plan.final
        try check(try executor.resume() == .machineVerified && machine.writes == 1, "confirmed final state")
        try check(try executor.resume() == .machineVerified && machine.writes == 1, "idempotent verify")
    }
}

private final class CheckpointCase: MigrationTransaction {
    let plan: Plan
    var state: UserRecordSnapshot
    var point: Checkpoint
    var writes = 0
    init(_ p: Plan) {
        plan = p
        state = p.converted
        point = Checkpoint(phase: .unbindIntent, confirmed: p.steps.count)
    }
    func load() throws -> (Plan, Checkpoint) { (plan, point) }
    func sample(_ user: String) throws -> UserRecordSnapshot { state }
    func save(_ entry: Checkpoint) throws {
        writes += 1
        guard entry.phase == .machineVerified else { throw MigrationFailure.conflict }
        point = entry
    }
    func begin(_ plan: Plan) throws { writes += 1; throw MigrationFailure.conflict }
    func unbind() throws { writes += 1; throw MigrationFailure.conflict }
    func change(_ step: Change, from: UserRecordSnapshot, to: UserRecordSnapshot, undo: Bool) throws {
        writes += 1
        throw MigrationFailure.conflict
    }
}
