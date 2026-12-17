import Foundation
import OpenDirectory

public enum PasswordDrift: Sendable, Equatable {
    case inSync, drifted, localAccountMissing, indeterminate
}

public protocol LocalPasswordVerifier: Sendable {
    /// 只在本地目录明确拒绝口令时报告 drifted；锁定、策略和服务故障均不是漂移。
    func verify(username: String, password: SecureBuffer) throws -> PasswordDrift
}

public struct PasswordDriftDetector: Sendable {
    private let verifier: any LocalPasswordVerifier

    public init(verifier: any LocalPasswordVerifier = OpenDirectoryPasswordVerifier()) {
        self.verifier = verifier
    }

    /// 消耗已通过 AD 验证的口令。需要继续同步时由协调器传入独立副本。
    public func detect(username: String, newPassword: SecureBuffer) -> PasswordDrift {
        defer { newPassword.wipe() }
        do {
            try LocalAccountPolicy.validate(username: username)
            return try verifier.verify(username: username, password: newPassword)
        } catch { return .indeterminate }
    }
}

/// 与守护进程使用相同的本地账号准入规则，不能通过搜索路径回落到 AD。
struct SyncAccount {
    let record: ODRecordRef
    let uid: uid_t
    let gid: gid_t
    let home: String
    let guid: UUID?
    /// 全名（RealName）。`sysadminctl -secureTokenStatus` 按全名报告用户；多值、空值或含换行时为 nil。
    var fullName: String? = nil

    static func lookup(_ username: String) throws -> SyncAccount? {
        try lookup(username, requireCallerMatch: true)
    }

    static func lookup(_ username: String, requireCallerMatch: Bool) throws -> SyncAccount? {
        try LocalAccountPolicy.validate(username: username)
        let path = LocalAccountPolicy.localNode
        let keys = [kODAttributeTypeMetaNodeLocation, kODAttributeTypeOriginalNodeName,
                    kODAttributeTypeAuthenticationAuthority, kODAttributeTypeUniqueID,
                    kODAttributeTypePrimaryGroupID, kODAttributeTypeUserShell,
                    kODAttributeTypeNFSHomeDirectory, kODAttributeTypeGUID, kODAttributeTypeFullName] as CFArray
        guard let session = ODSessionCreate(nil, nil, nil)?.takeRetainedValue(),
              let node = ODNodeCreateWithName(nil, session, path as CFString, nil)?.takeRetainedValue(),
              ODNodeGetName(node)?.takeUnretainedValue() as String? == path else {
            throw KeyBridgeXPCError.serviceUnavailable
        }
        var failure: Unmanaged<CFError>?
        let result = ODNodeCopyRecord(node, kODRecordTypeUsers, username as CFString, keys, &failure)
        // CFODNode.h: 只有 NULL 记录 + NULL 错误才代表未找到。
        if let failure { failure.release(); throw KeyBridgeXPCError.serviceUnavailable }
        guard let record = result?.takeRetainedValue() else { return nil }
        guard ODRecordGetRecordType(record)?.takeUnretainedValue() as String? == kODRecordTypeUsers,
              let name = ODRecordGetRecordName(record)?.takeUnretainedValue(),
              let details = ODRecordCopyDetails(record, keys, nil)?.takeRetainedValue() as NSDictionary?,
              let home = (details[kODAttributeTypeNFSHomeDirectory] as? [String])?.first,
              let gids = details[kODAttributeTypePrimaryGroupID] as? [String], gids.count == 1,
              let gid = gid_t(gids[0]), String(gid) == gids[0], gid > 0, gid <= Int32.max else {
            throw KeyBridgeXPCError.accountNotAllowed
        }
        // 只读漂移验证可能运行在 _securityagent（UID 92），读不到认证权威；写路径始终保持调用者 UID 一致性与完整校验。
        let caller = requireCallerMatch ? geteuid() : 0
        let uid = try LocalAccountPolicy.authorize(username: username, recordName: name as String,
                                                   attributes: details, callerUID: caller,
                                                   authorityHiddenFromCaller: !requireCallerMatch && geteuid() != 0)
        let ids = details[kODAttributeTypeGUID] as? [String]
        let names = details[kODAttributeTypeFullName] as? [String]
        let fullName = names?.count == 1 ? names?.first.flatMap { name in
            name.isEmpty || name.contains(where: \.isNewline) ? nil : name
        } : nil
        return SyncAccount(record: record, uid: uid, gid: gid, home: home,
                           guid: ids?.count == 1 ? ids?.first.flatMap(UUID.init(uuidString:)) : nil,
                           fullName: fullName)
    }
}

public struct OpenDirectoryPasswordVerifier: LocalPasswordVerifier {
    public init() {}

    public func verify(username: String, password: SecureBuffer) throws -> PasswordDrift {
        defer { password.wipe() }
        guard let account = try SyncAccount.lookup(username, requireCallerMatch: false) else { return .localAccountMissing }
        var status = PasswordDrift.indeterminate
        try password.withConsumedPassword { value in
            var failure: Unmanaged<CFError>?
            let verified = ODRecordVerifyPassword(account.record, value, &failure)
            status = Self.classify(verified: verified, error: failure?.takeRetainedValue())
        }
        return status
    }

    static func classify(verified: Bool, error: CFError?) -> PasswordDrift {
        guard let error else { return verified ? .inSync : .indeterminate }
        guard !verified, CFEqual(CFErrorGetDomain(error), kODErrorDomainFramework),
              CFErrorGetCode(error) == Int(kODErrorCredentialsInvalid.rawValue) else { return .indeterminate }
        return .drifted
    }
}
