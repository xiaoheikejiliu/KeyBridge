import Foundation
import OpenDirectory

protocol LocalAccountService: Sendable {
    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws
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

    static func authorize(username: String, recordName: String, attributes: NSDictionary, callerUID: uid_t) throws -> uid_t {
        // 拒绝别名、移动账号缓存、缺失或有歧义的属性；root 只能豁免调用者 UID 一致性。
        guard username == recordName,
              attributes[kODAttributeTypeMetaNodeLocation] as? [String] == [localNode],
              attributes[kODAttributeTypeOriginalNodeName] == nil,
              let shell = accountPath(attributes[kODAttributeTypeUserShell]),
              !shell.hasSuffix("/false"), !shell.hasSuffix("/nologin"),
              let home = accountPath(attributes[kODAttributeTypeNFSHomeDirectory]),
              !["/var/empty", "/private/var/empty", "/dev/null"].contains(home),
              let authorities = attributes[kODAttributeTypeAuthenticationAuthority] as? [String],
              authorities.contains(where: { $0.lowercased().hasPrefix(";shadowhash;") }),
              !authorities.contains(where: { $0.lowercased().contains(";localcacheduser;") }),
              let ids = attributes[kODAttributeTypeUniqueID] as? [String], ids.count == 1,
              let uid = uid_t(ids[0]), String(uid) == ids[0], uid >= 501, uid <= Int32.max else { throw KeyBridgeXPCError.accountNotAllowed }
        guard callerUID == 0 || callerUID == uid else { throw KeyBridgeXPCError.permissionDenied }
        return uid
    }
}

struct OpenDirectoryLocalAccountService: LocalAccountService {
    private let limiter = FailureLimiter()

    func changePassword(username: String, callerUID: uid_t, oldPassword: SecureBuffer, newPassword: SecureBuffer) throws {
        try LocalAccountPolicy.validate(username: username)
        let path = LocalAccountPolicy.localNode
        let keys = [kODAttributeTypeMetaNodeLocation, kODAttributeTypeOriginalNodeName,
                    kODAttributeTypeAuthenticationAuthority, kODAttributeTypeUniqueID,
                    kODAttributeTypeUserShell, kODAttributeTypeNFSHomeDirectory] as CFArray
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
        try limiter.attempt(uid: uid) {
            try oldPassword.withConsumedPassword { old in
                try newPassword.withConsumedPassword { new in
                    // CFOpenDirectory 等价于 ODRecord.changePassword；不传 nil 旧口令，不走管理员重置路径。
                    guard ODRecordChangePassword(record, old, new, nil) else {
                        throw KeyBridgeXPCError.passwordChangeFailed
                    }
                }
            }
        }
    }
}
