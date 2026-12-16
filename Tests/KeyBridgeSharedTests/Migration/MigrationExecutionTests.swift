import XCTest
@testable import KeyBridgeShared

private final class Machine: MigrationTransaction, MigrationProbe {
    enum Fault { case before, after, readBack, drift }
    let plan: Plan
    var current: UserRecordSnapshot
    var journal: Checkpoint?
    var events: [String] = []
    var fault: (Change, Fault)?
    var failRead = false
    var failBackup = false
    var unbindFails = false
    var loseToken = false
    var undoFails = false
    var editAfterBackup = false
    var concurrentEdit = false
    var intents = [Int]()
    var failedPhase: Phase?

    init(_ plan: Plan) {
        self.plan = plan
        current = plan.before
    }
    func binding() throws -> Binding { current.binding }
    func inventory() throws -> [DirectoryEntry] {
        [DirectoryEntry(names: current.id.names, uid: current.id.uid, guid: current.id.guid, dependent: true)]
    }
    func snapshot(_ user: String) throws -> UserRecordSnapshot { try sample(user) }
    func sample(_ user: String) throws -> UserRecordSnapshot {
        XCTAssertEqual(user, current.id.user)
        if failRead { failRead = false; throw MigrationFailure.read }
        return current
    }
    func begin(_ plan: Plan) throws {
        XCTAssertEqual(current, plan.before)
        if failBackup { throw MigrationFailure.storage }
        journal = Checkpoint()
        events.append("backup")
        if editAfterBackup { current = plan.states[1] }
    }
    func save(_ point: Checkpoint) throws {
        journal = point
        events.append(point.phase.rawValue)
        if let pending = point.pending { intents.append(pending) }
        if concurrentEdit && point.pending == 1 { current = plan.states[1] }
        if failedPhase == point.phase { throw MigrationFailure.storage }
    }
    func load() throws -> (Plan, Checkpoint) { (plan, try XCTUnwrap(journal)) }
    func change(_ step: Change, from: UserRecordSnapshot, to: UserRecordSnapshot, undo: Bool) throws {
        XCTAssertEqual(current, from)
        XCTAssertNotNil(journal?.pending)
        XCTAssertEqual(journal?.phase, .backedUp)
        events.append((undo ? "undo:" : "write:") + step.label)
        let failure = fault?.0 == step && !undo ? fault?.1 : nil
        if failure == .before || (undo && undoFails) { throw MigrationFailure.command }
        current = to
        if failure == .after { throw MigrationFailure.command }
        if failure == .readBack { failRead = true }
        if failure == .drift { current.evidence.shadowDigest = Data([0]) }
    }
    func unbind() throws {
        XCTAssertEqual(journal?.phase, .unbindIntent)
        XCTAssertEqual(current, plan.converted)
        events.append("unbind")
        if unbindFails { throw MigrationFailure.command }
        current.binding = .unbound
        if loseToken { current.evidence.token = false }
    }
}

final class MigrationExecutionTests: XCTestCase {
    private let args = ["run", "--execute", "--user", Fixture.user, "--json"]

    private func evaluate(_ machine: Machine) -> MigrationReport {
        MigrationCLI.evaluate(args, probe: machine) { _ in { _, _ in machine } }
    }

    func testNormalMigrationAndResume() throws {
        let machine = Machine(try Fixture.plan())
        let report = evaluate(machine)
        XCTAssertEqual(report.exitCode, 0)
        XCTAssertEqual(report.phase, .machineVerified)
        XCTAssertEqual(machine.events.first, "backup")
        XCTAssertEqual(Array(machine.events.suffix(4)), ["localVerified", "unbindIntent", "unbind", "machineVerified"])
        XCTAssertEqual(machine.current, machine.plan.final)
        let count = machine.events.count
        let resume = ["run", "--execute", "--resume", report.operationID.uuidString]
        let recovered = MigrationCLI.evaluate(resume, probe: machine) { _ in { _, _ in machine } }
        XCTAssertEqual(recovered.phase, .machineVerified)
        XCTAssertEqual(machine.events.count, count)
    }

    func testAllReversibleStepsBeforeAfterAndReadBack() throws {
        let plan = try Fixture.plan(Fixture.snapshot(admin: true, switchGroup: true))
        for (index, step) in plan.steps.enumerated() {
            for fault in [Machine.Fault.before, .after, .readBack] {
                let machine = Machine(plan)
                machine.fault = (step, fault)
                XCTAssertEqual(try MigrationExecutor(transaction: machine).run(plan), .rolledBack)
                XCTAssertEqual(machine.current, plan.before)
                XCTAssertFalse(machine.events.contains("unbind"))
                let expected = plan.steps.prefix(index + (fault == .before ? 0 : 1)).reversed().map { "undo:" + $0.label }
                XCTAssertEqual(machine.events.filter { $0.hasPrefix("undo:") }, expected)
            }
        }
    }

    func testInterruptionAroundEveryIntentOnlyRollsBack() throws {
        let plan = try Fixture.plan(Fixture.snapshot(admin: true, switchGroup: true))
        for i in plan.steps.indices {
            for applied in [false, true] {
                let machine = Machine(plan)
                machine.journal = Checkpoint(confirmed: i, pending: i + 1)
                machine.current = plan.states[i + (applied ? 1 : 0)]
                XCTAssertEqual(try MigrationExecutor(transaction: machine).resume(), .rolledBack)
                XCTAssertEqual(machine.current, plan.before)
                XCTAssertFalse(machine.events.contains { $0.hasPrefix("write:") || $0 == "unbind" })
            }
        }
    }

    func testDriftAndCompensationFailureStopWrites() throws {
        let plan = try Fixture.plan()
        let machine = Machine(plan)
        machine.fault = (plan.steps[1], .drift)
        XCTAssertEqual(evaluate(machine).exitCode, 14)
        XCTAssertFalse(machine.events.contains { $0.hasPrefix("undo:") })
        let broken = Machine(plan)
        broken.fault = (plan.steps[1], .after)
        broken.undoFails = true
        XCTAssertEqual(evaluate(broken).exitCode, 14)
        let drift = Machine(plan)
        drift.current.evidence.gui = true
        XCTAssertThrowsError(try MigrationExecutor(transaction: drift).run(plan))
        XCTAssertTrue(drift.events.isEmpty)
    }

    func testDriftThenImmediateCLIResumeNeverRevertsExternalChange() throws {
        for beforeIntent in [true, false] {
            let machine = Machine(try Fixture.plan())
            machine.editAfterBackup = beforeIntent
            machine.concurrentEdit = !beforeIntent
            let report = evaluate(machine)
            XCTAssertEqual(report.exitCode, 14)
            if beforeIntent { XCTAssertTrue(machine.intents.isEmpty) }
            XCTAssertNil(machine.journal?.pending)
            let args = ["run", "--resume", report.operationID.uuidString, "--execute"]
            let resumed = MigrationCLI.evaluate(args, probe: machine) { _ in { _, _ in machine } }
            XCTAssertEqual(resumed.exitCode, 14)
            XCTAssertEqual(machine.current, machine.plan.states[1])
            XCTAssertFalse(machine.events.contains { $0.hasPrefix("undo:") || $0.hasPrefix("write:") })
        }
    }

    func testODPreviousValuesRequireExactPresenceTypeOrderAndBytes() throws {
        let values = [Fixture.hash, Fixture.token]
        let fields = values.map(Field.string)
        try LocalRecordWriter.checkPrevious(values, expected: fields)
        try LocalRecordWriter.checkPrevious(nil, expected: nil)
        try LocalRecordWriter.checkPrevious([Data([1])], expected: [.data(Data([1]))])
        for invalid: Any? in [nil, [], Array(values.reversed()), values + ["extra"], [42, Fixture.token]] {
            XCTAssertThrowsError(try LocalRecordWriter.checkPrevious(invalid, expected: fields))
        }
        XCTAssertThrowsError(try LocalRecordWriter.checkPrevious(["restored externally"], expected: nil))
        XCTAssertThrowsError(try LocalRecordWriter.checkPrevious([Data([2])], expected: [.data(Data([1]))]))
        XCTAssertThrowsError(try LocalRecordWriter.checkPrevious(["e\u{301}"], expected: [.string("é")]))
    }

    func testConcurrentEditAndBoundarySyncFailure() throws {
        let plan = try Fixture.plan()
        let external = Machine(plan)
        external.concurrentEdit = true
        XCTAssertEqual(evaluate(external).exitCode, 14)
        XCTAssertFalse(external.events.contains { $0.hasPrefix("undo:") || $0.hasPrefix("write:") })
        let interrupted = Machine(plan)
        interrupted.failedPhase = .unbindIntent
        XCTAssertEqual(evaluate(interrupted).exitCode, 14)
        XCTAssertEqual(interrupted.current, plan.converted)
        XCTAssertEqual(try MigrationExecutor(transaction: interrupted).resume(), .manualIntervention)
        XCTAssertFalse(interrupted.events.contains("unbind"))
    }

    func testUnbindBoundaryTimeoutAndPostconditionFailure() throws {
        for timeout in [true, false] {
            let machine = Machine(try Fixture.plan())
            machine.unbindFails = timeout
            machine.loseToken = !timeout
            XCTAssertEqual(evaluate(machine).exitCode, 14)
            XCTAssertEqual(machine.events.last, "unbind")
            let executor = MigrationExecutor(transaction: machine)
            XCTAssertEqual(try executor.resume(), .manualIntervention)
            XCTAssertEqual(machine.events.last, "unbind")
            machine.current = machine.plan.final
            XCTAssertEqual(try executor.resume(), .machineVerified)
            XCTAssertEqual(machine.events.filter { $0 == "unbind" }.count, 1)
            XCTAssertFalse(machine.events.contains { $0.hasPrefix("undo:") })
        }
    }

    func testCLIErrorCodesAndNoMutationOnPreflightFailure() throws {
        let machine = Machine(try Fixture.plan())
        machine.current.evidence.shadowDigest = Data()
        XCTAssertEqual(evaluate(machine).exitCode, 10)
        machine.current = machine.plan.before
        machine.failBackup = true
        XCTAssertEqual(evaluate(machine).exitCode, 12)
        XCTAssertTrue(machine.events.isEmpty)
        machine.failBackup = false
        machine.fault = (.set(.authority), .after)
        XCTAssertEqual(evaluate(machine).exitCode, 13)
    }

    func testInvalidOptionsAndRedactedJSON() throws {
        let machine = Machine(try Fixture.plan())
        for invalid in [["plan"], ["run", "--resume", UUID().uuidString], ["plan", "--execute"],
                        ["scan", "--user", "../bad"], args + ["--json"], args + ["--resume", UUID().uuidString],
                        args + ["--password", "sensitive"], ["scan", "--user", "-x"], ["run", "--user"]] {
            let report = MigrationCLI.evaluate(invalid, probe: machine) { _ in XCTFail(); throw MigrationFailure.authorization }
            XCTAssertEqual(report.exitCode, 2)
            XCTAssertFalse(report.render(json: true).contains("sensitive"))
        }
        let report = evaluate(machine)
        let json = report.render(json: true)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        XCTAssertEqual(object["schemaVersion"] as? Int, 1)
        for value in [Fixture.user, Fixture.domain, Fixture.guid.uuidString, Fixture.hash, Fixture.token, Fixture.cached, Fixture.kerberos] {
            XCTAssertFalse(json.contains(value))
            XCTAssertFalse(report.render(json: false).contains(value))
        }
    }

    func testWriteGateTruthTableAndReadOnlyCLI() throws {
        let machine = Machine(try Fixture.plan())
        for uid: UInt32 in [0, 501] {
            for flag: String? in [nil, "", "0", "1", "true", "1 "] {
                for release in [true, false] {
                    for arguments in [args, ["run", "--user", Fixture.user], ["plan", "--user", Fixture.user], ["scan"]] {
                        let request = try MigrationRequest(arguments)
                        let gate = WriteGate(uid: uid, execute: request.execute, flag: flag, release: release)
                        let eligible = uid == 0 && flag == "1" && release && arguments == args
                        XCTAssertEqual(gate.eligible, eligible)
                        var authorizations = 0
                        let report = MigrationCLI.evaluate(arguments, probe: machine) { _ in
                            authorizations += 1
                            throw MigrationFailure.authorization
                        }
                        XCTAssertEqual(authorizations, request.execute ? 1 : 0)
                        XCTAssertEqual(report.exitCode, request.execute ? 11 : 0)
                        XCTAssertTrue(machine.events.isEmpty)
                        XCTAssertNil(machine.journal)
                    }
                }
            }
        }
    }

    func testHostApprovalAndCommandContract() throws {
        let plan = try Fixture.plan()
        guard case .bound(let binding) = plan.before.binding else { return XCTFail() }
        let approval = HostApproval(host: "mac", qualifiedBuild: "fixture", expires: .distantFuture, binding: binding,
                                    user: Fixture.user, guid: Fixture.guid, actions: plan.steps.map(\.label) + ["unbind"],
                                    emergencyAdminVerified: true, recoveryVerified: true, homePermissionsAudited: true, adPrimaryGroup: nil)
        XCTAssertTrue(approval.covers(plan))
        XCTAssertFalse(approval.covers(try Fixture.plan(Fixture.snapshot(admin: true))))
        XCTAssertFalse(approval.matches(host: "other", build: "fixture", now: Date()))
        XCTAssertFalse(approval.matches(host: "mac", build: "other", now: Date()))
        XCTAssertFalse(approval.matches(host: "mac", build: "fixture", now: .distantFuture))
        XCTAssertFalse(MigrationCommand.remove(Fixture.user, .authority).valid)
        XCTAssertFalse(MigrationCommand.token("-invalid").valid)
        let detach = MigrationCommand.unbind(networkUser: Fixture.user)
        XCTAssertEqual(detach.argv, ["/usr/sbin/dsconfigad", "-force", "-remove", "-username", Fixture.user])
        XCTAssertFalse(MigrationCommand.unbind(networkUser: "-option").valid)
        for command in [detach, .primary(Fixture.user, from: 600), .remove(Fixture.user, .node),
                        .setAdmin(Fixture.user, add: true), .setAdmin(Fixture.user, add: false)] {
            XCTAssertTrue(command.writes)
            XCTAssertTrue(command.argv[0].hasPrefix("/usr/"))
            XCTAssertFalse(command.argv.contains { $0.contains(";") })
            // Never launch a system process, even in tests.
            let runner = FixtureRunner()
            XCTAssertThrowsError(try runner.read(command))
            XCTAssertTrue(runner.commands.isEmpty)
        }
    }

    func testDetachDiagnosticsAndApprovedName() throws { try DetachCases.contract() }
    func testResumeDoesNotRepeatUnbind() throws { try DetachCases.resumeBoundary() }
}
