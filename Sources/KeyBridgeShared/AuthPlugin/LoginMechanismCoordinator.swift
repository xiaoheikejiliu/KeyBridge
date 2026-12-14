import Foundation

/// 与 SecurityAgent 无关。只有调用方可以发布结果；工作任务即使晚到，也拿不到授权上下文。
public struct LoginMechanismCoordinator: Sendable {
    private let routing: AuthRoutingDecisionEngine
    private let directory: any LDAPClient
    private let groups: ADGroupPrivilegeMapper
    private let resetPolicy: KeychainResetPolicy
    private let audit: AuditCollector

    public init(routing: AuthRoutingDecisionEngine, directory: any LDAPClient,
                groups: ADGroupPrivilegeMapper = .init(), resetPolicy: KeychainResetPolicy = .deny,
                audit: AuditCollector = .shared) {
        self.routing = routing
        self.directory = directory
        self.groups = groups
        self.resetPolicy = resetPolicy
        self.audit = audit
    }

    private struct Decision: Sendable {
        let result: LoginResult
        let event: AuditEvent
        var verified: Bool { event.outcome == .success }

        static func local(_ code: AuditErrorCode, kind: AuditEventKind = .offlineFallback) -> Self {
            .init(result: .allow, event: .init(kind: kind, outcome: .degraded, errorCode: code))
        }

        static func success(_ kind: AuditEventKind) -> Self {
            .init(result: .allow, event: .init(kind: kind, outcome: .success))
        }
    }

    public func invoke(context: any LoginAuthorizationContext, session: any LoginAccountSession,
                       snapshot: ConfigSnapshot, policy: EmergencyEscapePolicy?,
                       request: EscapeRequest = .init(), prompt: any OldPasswordPrompting) async {
        var decision = Decision.local(.internalFailure)
        defer {
            session.invalidate()
            if Task.isCancelled { decision = .local(.timedOut) }
            if decision.verified {
                do { try context.forwardVerifiedIdentity() }
                catch { decision = .local(.internalFailure) }
            }
            context.setResult(decision.result)
            audit.record(decision.event)
        }
        guard let name = context.username, session.username == name else { return }
        let route = await routing.route(username: name, snapshot: snapshot, policy: policy, request: request)
        switch route {
        case .localEscape:
            decision = .init(result: .allow, event: .init(kind: .emergencyEscape, outcome: .degraded))
        case .fallbackToLocal(let reason):
            switch reason {
            case .timedOut: decision = .local(.timedOut)
            case .notConfigured, .invalidConfiguration: decision = .local(.invalidConfiguration)
            case .offline, .dnsUnavailable, .kdcUnreachable: decision = .local(.networkUnavailable)
            case .bootStateUnknown, .invalidIdentity: decision = .local(.internalFailure)
            }
        case let .authenticateWithAD(_, budget):
            guard let realm = snapshot.config.kerberosRealm,
                  (try? LocalAccountPolicy.validate(username: name)) != nil else { return }
            // 路由返回的绝对截止时间包含此前的探测开销，后面任何一步都不重开计时器。
            let outcome = await AuthRoutingDecisionEngine.executeWithFallback(budget: budget) { remaining in
                await evaluate(name: name, principal: name + "@" + realm, session: session,
                               prompt: prompt, budget: budget, remaining: remaining)
            }
            switch outcome {
            case .fallbackToLocal: decision = .local(.timedOut)
            case .completed(let value): decision = budget.expired ? .local(.timedOut) : value
            }
        }
    }

    private func evaluate(name: String, principal: String, session: any LoginAccountSession,
                          prompt: any OldPasswordPrompting, budget: LoginBudget, remaining: TimeInterval) async -> Decision {
        do {
            try await session.authenticate(principal: principal, remainingBudget: remaining)
        } catch KerberosError.incorrectPassword, KerberosError.passwordExpired {
            return .init(result: .deny, event: .init(kind: .authentication, outcome: .blocked,
                                                     errorCode: .authenticationFailed))
        } catch KerberosError.timedOut { return .local(.timedOut) }
          catch KerberosError.kdcUnreachable { return .local(.networkUnavailable) }
          catch { return .local(.internalFailure) }

        do {
            guard !budget.expired else { return .local(.timedOut) }
            let drift = try session.detectDrift()
            guard !budget.expired else { return .local(.timedOut) }
            switch drift {
            case .inSync: return .success(.authentication)
            case .indeterminate: return .local(.localAccountFailed)
            case .localAccountMissing:
                return try await provision(name: name, session: session, budget: budget)
            case .drifted:
                return try await synchronize(session: session, prompt: prompt, budget: budget)
            }
        } catch LDAPClientError.timedOut { return .local(.timedOut) }
          catch is LDAPClientError { return .local(.directoryUnavailable) }
          catch { return .local(.internalFailure) }
    }

    private func provision(name: String, session: any LoginAccountSession, budget: LoginBudget) async throws -> Decision {
        let attributes = try await directory.fetchPasswordAttributes(for: name)
        guard !budget.expired else { return .local(.timedOut) }
        switch PasswordPolicyEvaluator.evaluate(attributes, now: Date()) {
        case .neverExpires, .valid: break
        case .unknown: return .local(.directoryUnavailable)
        case .disabled, .locked, .expired:
            return .init(result: .deny, event: .init(kind: .jitProvision, outcome: .blocked, errorCode: .policyRejected))
        }
        let identity = JITIdentity(username: name, displayName: name, memberOf: attributes.memberOf)
        let plan = try JITProvisionPlanner.plan(identity: identity, snapshot: session.localSnapshot(), policy: groups)
        guard case let .create(account) = plan, account.role == .standard else {
            return .local(.policyRejected, kind: .jitProvision)
        }
        guard !budget.expired else { return .local(.timedOut) }
        let result = try await session.provision(account, deadline: budget.deadline)
        guard result == .created(uid: account.uid) else {
            return .local(result == .timedOut ? .timedOut : .localAccountFailed, kind: .jitProvision)
        }
        return .success(.jitProvision)
    }

    private func synchronize(session: any LoginAccountSession, prompt: any OldPasswordPrompting,
                             budget: LoginBudget) async throws -> Decision {
        let canArchive = resetPolicy == .allowArchiveAndRebuild
        let choice = try await prompt.choose(allowArchive: canArchive, deadline: budget.deadline)
        guard !budget.expired else { return .local(.timedOut) }
        switch choice {
        case .cancelled:
            return .init(result: .userCanceled, event: .init(kind: .passwordSync, outcome: .blocked))
        case .archiveAndRebuild where !canArchive: return .local(.policyRejected, kind: .passwordSync)
        default: break
        }
        let result = try await session.synchronize(archive: choice == .archiveAndRebuild, deadline: budget.deadline)
        if result.odStatus == .inSync { return .success(.authentication) }
        guard result.odStatus == .updated,
              result.keychainStatus == (choice == .confirmed ? .reencrypted : .archivedAndRebuilt),
              [.disabled, .membershipVerified, .refreshedAndVerified].contains(result.fileVaultStatus) else {
            return .local(.syncFailed, kind: .passwordSync)
        }
        return .success(.passwordSync)
    }
}
