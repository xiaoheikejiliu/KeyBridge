import Darwin
import Foundation
import Security
import os

/// 不可序列化、绑定单个计划、一次性。只在 Daemon 内完成 XPC 调用方校验、AD 认证和策略计算后申请。
public final class JITWriteAuthorization: Sendable {
    let plan: JITAccountPlan
    let guid = UUID()
    var stagingName: String { ".keybridge-" + guid.uuidString }
    var stagingPath: String { "/Users/" + stagingName + "/home" }
    let homeState = OSAllocatedUnfairLock(initialState: JITHome.State())
    private let issued = DispatchTime.now()
    private let claimed = OSAllocatedUnfairLock(initialState: false)
    private let simulation: Bool

    private init(plan: JITAccountPlan, simulation: Bool) {
        self.plan = plan
        self.simulation = simulation
    }

    public static func acquire(for plan: JITAccountPlan) -> JITWriteAuthorization? {
        #if DEBUG
        return nil
        #else
        var code: SecCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags()
        guard geteuid() == 0, let rule = try? XPCCodeSigningRequirement.daemon,
              SecCodeCopySelf(flags, &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(rule as CFString, flags, &requirement) == errSecSuccess, let requirement,
              SecCodeCheckValidity(code, flags, requirement) == errSecSuccess else { return nil }
        return JITWriteAuthorization(plan: plan, simulation: false)
        #endif
    }

    /// 特权机制的宿主：authorizationhost 本身，或它按架构拉起的 XPC 子进程 authorizationhosthelper.<arch>
    /// （macOS 27 Apple 芯片实测插件就加载在 helper 里）。非特权的 SecurityAgent 及其 helper 不在其列。
    static let authPluginHostRequirement = "anchor apple and (identifier \"com.apple.authorizationhost\""
        + " or identifier \"com.apple.authorizationhosthelper.arm64\""
        + " or identifier \"com.apple.authorizationhosthelper.x86_64\")"

    /// 供运行在 Apple 签名 authorizationhost（root）中的已验签 KeyBridgeAuth.bundle 申请一次性建号令牌。
    public static func acquireForAuthPlugin(for plan: JITAccountPlan) -> JITWriteAuthorization? {
        #if DEBUG
        return nil
        #else
        var code: SecCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags()
        let hostRule = authPluginHostRequirement
        guard geteuid() == 0,
              SecCodeCopySelf(flags, &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(hostRule as CFString, flags, &requirement) == errSecSuccess, let requirement,
              SecCodeCheckValidity(code, flags, requirement) == errSecSuccess,
              (try? SystemPluginSignatureVerifier().verify()) != nil else { return nil }
        return JITWriteAuthorization(plan: plan, simulation: false)
        #endif
    }

    // 仅供模块内的协议替身；真实后端不接受模拟令牌，即便测试进程以 root 运行。
    static func simulated(for plan: JITAccountPlan) -> JITWriteAuthorization {
        JITWriteAuthorization(plan: plan, simulation: true)
    }

    func claim(for target: JITAccountPlan) -> Bool {
        guard target == plan, DispatchTime.now() < issued + 10,
              ADGroupPrivilegeMapper.isValidShortName(target.shortName),
              target.uid >= 501, target.uid <= Int32.max else { return false }
        return claimed.withLock { used in
            guard !used else { return false }
            used = true
            return true
        }
    }

    func requireSystemWrite() throws {
        guard !simulation, geteuid() == 0, claimed.withLock({ $0 }) else { throw JITWriteError.denied }
    }
}

enum JITWriteError: Error { case denied, conflict, failed, timedOut }
