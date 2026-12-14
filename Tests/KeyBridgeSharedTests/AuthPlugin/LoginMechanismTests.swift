import XCTest
@testable import KeyBridgeShared

@MainActor
final class LoginMechanismTests: XCTestCase {
    func testMechanismNameAndClientTrustBoundary() throws {
        XCTAssertEqual(LoginMechanism(rawValue: "login"), .login)
        XCTAssertEqual(LoginMechanism(rawValue: "apply"), .apply)
        for other in ["", "apply,privileged", "login,privileged", "Apply"] {
            XCTAssertNil(LoginMechanism(rawValue: other))
        }
        XCTAssertEqual([LoginMechanism.login.policyName, LoginMechanism.apply.policyName], AuthDBPolicy.standard.mechanisms)
        let requirement = try XPCCodeSigningRequirement.clients
        XCTAssertTrue(requirement.contains("HX9QCZ9RCK"))
        XCTAssertFalse(requirement.contains("com.apple.SecurityAgent"))
    }

    func testDriftAfterDomainChangeSyncOrderAndRedaction() async throws {
        let f = LoginFixture(.drift)
        try await f.run()
        XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "prompt", "verify", "od", "keychain", "vault", "forward"])
        XCTAssertEqual(f.delivered, [.allow])
        let event = try XCTUnwrap(f.audit.recentEvents().first)
        XCTAssertEqual(event.kind, .passwordSync)
        XCTAssertEqual(event.outcome, .success)
        let json = String(decoding: try f.audit.diagnosticJSON(), as: UTF8.self)
        for forbidden in [f.username, "synthetic-domain", "synthetic-local", "EXAMPLE.TEST"] {
            XCTAssertFalse(json.contains(forbidden))
        }
    }

    func testLocalFallbackBeforeNetwork() async throws {
        for scenario in [LoginFixture.Scenario.offline, .safeMode, .escape, .unconfigured] {
            let f = LoginFixture(scenario)
            try await f.run()
            XCTAssertEqual(f.steps, [])
            XCTAssertEqual(f.delivered, [.allow])
            let escape = scenario == .safeMode || scenario == .escape
            XCTAssertEqual(f.audit.recentEvents().first?.kind, escape ? .emergencyEscape : .offlineFallback)
        }
    }

    func testTimeoutDoesNotRenewBudgetOrAcceptLateResult() async throws {
        for scenario in [LoginFixture.Scenario.probeTimeout, .kdcTimeout, .lateSuccess] {
            let f = LoginFixture(scenario)
            try await f.run()
            if scenario == .lateSuccess {
                let deadline = try XCTUnwrap(f.probeDeadline)
                XCTAssertLessThan(DispatchTime.now(), deadline + .milliseconds(100))
                try await Task.sleep(for: .milliseconds(250))
            }
            XCTAssertEqual(f.steps, scenario == .probeTimeout ? ["probe"] : ["probe", "tgt"])
            XCTAssertEqual(f.delivered, [.allow])
            XCTAssertEqual(f.audit.recentEvents().first?.errorCode, .timedOut)
            f.checkWiped()
        }
    }

    func testFirstLoginUsesMemberOfAndStandardJIT() async throws {
        let f = LoginFixture(.missing)
        try await f.run()
        XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "ldap", "create", "home", "publish", "set", "forward"])
        XCTAssertEqual(f.delivered, [.allow])
        XCTAssertEqual(f.audit.recentEvents().first?.kind, .jitProvision)
        let blocked = LoginFixture(.missing)
        try await blocked.run(groups: .init(blockedGroups: ["Staff"]))
        XCTAssertEqual(blocked.steps, ["probe", "tgt", "verify", "ldap"])
        XCTAssertEqual(blocked.audit.recentEvents().first?.errorCode, .policyRejected)
    }

    func testOnlyDefinitiveRejectionDenies() async throws {
        let f = LoginFixture(.wrongPassword)
        try await f.run()
        XCTAssertEqual(f.steps, ["probe", "tgt"])
        XCTAssertEqual(f.delivered, [.deny])
        XCTAssertEqual(f.audit.recentEvents().first?.errorCode, .authenticationFailed)
    }

    func testInSyncAndForwardFailure() async throws {
        let f = LoginFixture(.inSync)
        try await f.run()
        XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "forward"])
        XCTAssertEqual(f.delivered, [.allow])
        let failure = LoginFixture(.forwardFailure)
        try await failure.run()
        XCTAssertEqual(failure.delivered, [.allow])
        XCTAssertEqual(failure.audit.recentEvents().first?.errorCode, .internalFailure)
    }

    func testCancellationAndPartialFailureDoNotReplay() async throws {
        let cancel = LoginFixture(.cancelled)
        try await cancel.run()
        XCTAssertEqual(cancel.delivered, [.userCanceled])
        XCTAssertEqual(cancel.steps, ["probe", "tgt", "verify", "prompt"])
        let failure = LoginFixture(.syncFailure)
        try await failure.run()
        XCTAssertEqual(failure.delivered, [.allow])
        XCTAssertEqual(failure.steps, ["probe", "tgt", "verify", "prompt", "verify", "od"])
        XCTAssertEqual(failure.audit.recentEvents().first?.errorCode, .syncFailed)
    }

    func testPromptDeadlineAndExternalCancellationFallBackOnce() async throws {
        for scenario in [LoginFixture.Scenario.promptTimeout, .deactivated] {
            let f = LoginFixture(scenario)
            let invocation = Task { try await f.run() }
            if scenario == .deactivated {
                let stop = ContinuousClock.now + .milliseconds(500)
                while !f.steps.contains("prompt"), ContinuousClock.now < stop {
                    try await Task.sleep(for: .milliseconds(2))
                }
                invocation.cancel()
            }
            try await invocation.value
            XCTAssertEqual(f.delivered, [.allow])
            XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "prompt"])
            XCTAssertEqual(f.audit.recentEvents().first?.errorCode, .timedOut)
        }
    }

    func testSuspendedODCopiesWipedBeforeResumeAndLateCommitRejected() async throws {
        for scenario in [LoginFixture.Scenario.stalledUpdate, .cancelledUpdate] {
            let f = LoginFixture(scenario)
            defer { f.resumeUpdate() }
            let task = Task { try await f.run() }
            if scenario == .cancelledUpdate {
                await waitUntil { f.updateSuspended }
                task.cancel()
            }
            try await task.value
            XCTAssertTrue(f.updateSuspended)
            f.checkWiped()
            XCTAssertEqual(f.delivered, [.allow])
            XCTAssertEqual(f.audit.recentEvents().first?.errorCode, .timedOut)
            f.resumeUpdate()
            await waitUntil { f.steps.contains("expired") }
            XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "prompt", "verify", "resumed", "expired"])
            XCTAssertEqual(f.delivered, [.allow])
        }
    }

    func testJITCannotStartCreationAfterLatePreflight() async throws {
        let f = LoginFixture(.stalledJIT)
        defer { f.releaseJIT.signal() }
        try await f.run()
        XCTAssertEqual(f.delivered, [.allow])
        XCTAssertEqual(f.steps.last, "preflight")
        f.checkWiped()
        f.releaseJIT.signal()
        await waitUntil { f.steps.contains("resumed") }
        XCTAssertEqual(f.steps, ["probe", "tgt", "verify", "ldap", "preflight", "resumed"])
    }

    func testSessionRevocationCoversAllCopiesAndRejectsNewOnes() throws {
        var bytes: [UInt8] = [65, 66, 67]
        let source = try SecureBuffer(consuming: &bytes)
        defer { source.wipe() }
        let registry = LoginSessionBuffers()
        let copies = try (0..<4).map { _ in try registry.copy(source) }
        registry.invalidate()
        for copy in copies { XCTAssertTrue(copy.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }) }
        XCTAssertThrowsError(try registry.copy(source))
        XCTAssertThrowsError(try registry.consume(copies) { XCTFail("不可借用已失效副本") })
        XCTAssertThrowsError(try registry.register(source))
        XCTAssertTrue(source.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
    }

    private func waitUntil(_ condition: () -> Bool) async {
        let end = ContinuousClock.now + .milliseconds(500)
        while !condition(), ContinuousClock.now < end { await Task.yield() }
        XCTAssertTrue(condition())
    }

    func testArchiveRequiresExplicitPolicyAndChoice() async throws {
        let denied = LoginFixture(.archive)
        try await denied.run()
        XCTAssertEqual(denied.steps, ["probe", "tgt", "verify", "prompt"])
        XCTAssertEqual(denied.audit.recentEvents().first?.errorCode, .policyRejected)
        let allowed = LoginFixture(.archive)
        try await allowed.run(resetPolicy: .allowArchiveAndRebuild)
        XCTAssertEqual(allowed.steps, ["probe", "tgt", "verify", "prompt", "verify", "od", "archive", "vault", "forward"])
        XCTAssertEqual(allowed.delivered, [.allow])
    }
}
