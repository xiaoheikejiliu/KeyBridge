import Foundation
import OpenDirectory

protocol LocalAccountService: Sendable {
    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer,
                        afterChange: (UUID?) -> Void) throws
    func withAuthorizedGUID(username: String, callerUID: uid_t, perform: (UUID?) throws -> Void) throws
}

enum LocalAccountPolicy {
    static let localNode = "/Local/Default"

    static func validate(username: String) throws {
        let bytes = username.utf8
        guard (1...64).contains(bytes.count), let first = bytes.first,
              isAlphanumeric(first), bytes.allSatisfy({ isAlphanumeric($0) || [45, 46, 95].contains($0) }),
              !username.contains(".."), !username.hasSuffix(".") else { throw KeyBridgeXPCError.invalidUsername }
        guard !["root", "daemon", "nobody", "guest", "unknown", "system", "setupuser", "shared", "loginwindow"]
            .contains(username.lowercased()) else { throw KeyBridgeXPCError.accountNotAllowed }
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte)
    }

    private static func accountPath(_ attribute: Any?) -> String? {
        guard let values = attribute as? [String], values.count == 1 else { return nil }
        let path = values[0].lowercased()
        guard path.hasPrefix("/"), !path.contains("\0"), !path.hasSuffix(" ") else { return nil }
        let parts = path.split(separator: "/")
        guard !parts.isEmpty, !parts.contains("."), !parts.contains("..") else { return nil }
        return "/" + parts.joined(separator: "/")
    }

    private static func authoritiesAllowed(_ value: Any?, hiddenFromCaller: Bool) -> Bool {
        guard let authorities = value as? [String] else { return hiddenFromCaller && value == nil }
        return authorities.contains(where: { $0.lowercased().hasPrefix(";shadowhash;") })
            && !authorities.contains(where: { $0.lowercased().contains(";localcacheduser;") })
    }

    /// OpenDirectory 不向非 root 返回 AuthenticationAuthority。只读漂移验证（登录窗口里跑在 _securityagent）
    /// 可声明 `authorityHiddenFromCaller`：仅当该属性确实缺失时跳过这一项，看得到就照常完整校验；
    /// 所有写路径都以 root 身份调用且不传此参数，移动账号缓存仍在特权 apply 阶段被拒。
    static func authorize(username: String, recordName: String, attributes: NSDictionary, callerUID: uid_t,
                          authorityHiddenFromCaller: Bool = false) throws -> uid_t {
        // 拒绝别名、移动账号缓存、缺失或有歧义的属性；root 只能豁免调用者 UID 一致性。
        guard username == recordName,
              attributes[kODAttributeTypeMetaNodeLocation] as? [String] == [localNode],
              attributes[kODAttributeTypeOriginalNodeName] == nil,
              let shell = accountPath(attributes[kODAttributeTypeUserShell]),
              !shell.hasSuffix("/false"), !shell.hasSuffix("/nologin"),
              let home = accountPath(attributes[kODAttributeTypeNFSHomeDirectory]),
              !["/var/empty", "/private/var/empty", "/dev/null"].contains(home),
              authoritiesAllowed(attributes[kODAttributeTypeAuthenticationAuthority], hiddenFromCaller: authorityHiddenFromCaller),
              let ids = attributes[kODAttributeTypeUniqueID] as? [String], ids.count == 1,
              let uid = uid_t(ids[0]), String(uid) == ids[0], uid >= 501, uid <= Int32.max else { throw KeyBridgeXPCError.accountNotAllowed }
        guard callerUID == 0 || callerUID == uid else { throw KeyBridgeXPCError.permissionDenied }
        return uid
    }
}

struct OpenDirectoryLocalAccountService: LocalAccountService {
    typealias Lookup = @Sendable (String, uid_t) throws -> (record: ODRecordRef, uid: uid_t)
    private let limiter: FailureLimiter
    private let lookup: Lookup

    init(limiter: FailureLimiter = FailureLimiter(), lookup: @escaping Lookup = authorizedRecord) {
        self.limiter = limiter
        self.lookup = lookup
    }

    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer,
                        afterChange: (UUID?) -> Void = { _ in }) throws {
        try withAuthorizedRecord(username: username, callerUID: callerUID) { record in
            let guid = Self.guid(record)
            try change(record, oldPassword, newPassword)
            afterChange(guid)
        }
    }

    func withAuthorizedGUID(username: String, callerUID: uid_t, perform: (UUID?) throws -> Void) throws {
        try withAuthorizedRecord(username: username, callerUID: callerUID) { try perform(Self.guid($0)) }
    }

    private static func guid(_ record: ODRecordRef) -> UUID? {
        let values = ODRecordCopyValues(record, kODAttributeTypeGUID, nil)?.takeRetainedValue() as? [String]
        return values?.count == 1 ? values?.first.flatMap(UUID.init(uuidString:)) : nil
    }

    private func withAuthorizedRecord(username: String, callerUID: uid_t, perform: (ODRecordRef) throws -> Void) throws {
        try LocalAccountPolicy.validate(username: username)
        if callerUID == 0 {
            // root 可以代表不同用户；只有查询并授权后才知道应计入哪个 UID。
            let target = try lookup(username, callerUID)
            try limiter.attempt(uid: target.uid) {
                try perform(target.record)
            }
        } else {
            // 非 root 只允许操作本人，目录查询之前就能按内核提供的 UID 占位并限流。
            try limiter.attempt(uid: callerUID) {
                let target = try lookup(username, callerUID)
                try perform(target.record)
            }
        }
    }

    private static func authorizedRecord(_ username: String, _ callerUID: uid_t) throws -> (ODRecordRef, uid_t) {
        let path = LocalAccountPolicy.localNode
        let keys = [kODAttributeTypeMetaNodeLocation, kODAttributeTypeOriginalNodeName,
                    kODAttributeTypeAuthenticationAuthority, kODAttributeTypeUniqueID,
                    kODAttributeTypeUserShell, kODAttributeTypeNFSHomeDirectory, kODAttributeTypeGUID] as CFArray
        guard let session = ODSessionCreate(nil, nil, nil)?.takeRetainedValue(),
              let node = ODNodeCreateWithName(nil, session, path as CFString, nil)?.takeRetainedValue(),
              ODNodeGetName(node)?.takeUnretainedValue() as String? == path else {
            throw KeyBridgeXPCError.serviceUnavailable
        }
        guard let record = ODNodeCopyRecord(node, kODRecordTypeUsers, username as CFString, keys, nil)?.takeRetainedValue(),
              ODRecordGetRecordType(record)?.takeUnretainedValue() as String? == kODRecordTypeUsers,
              let name = ODRecordGetRecordName(record)?.takeUnretainedValue(),
              let details = ODRecordCopyDetails(record, keys, nil)?.takeRetainedValue() else {
            throw KeyBridgeXPCError.accountNotAllowed
        }
        let uid = try LocalAccountPolicy.authorize(username: username, recordName: name as String,
                                                   attributes: details as NSDictionary, callerUID: callerUID)
        return (record, uid)
    }

    private func change(_ record: ODRecordRef, _ oldPassword: SecureBuffer, _ newPassword: SecureBuffer) throws {
        try oldPassword.withConsumedPassword { old in
            try newPassword.withConsumedPassword { new in
                // 不传 nil 旧口令，不走管理员重置路径。同步 OD 调用无法强行取消；
                // 即使客户端超时，也保留该 UID 的占位和借用缓冲区直到原生调用返回。
                guard ODRecordChangePassword(record, old, new, nil) else {
                    throw KeyBridgeXPCError.passwordChangeFailed
                }
            }
        }
    }
}
