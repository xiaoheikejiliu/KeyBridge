import Darwin
import Foundation
import OpenDirectory

/// 使用 /Local/Default，不通过 /Search 修改移动账号。每次写入前重新检查授权及记录归属。
struct JITOpenDirectory: JITDirectory {
    private func node() throws -> ODNodeRef {
        let path = LocalAccountPolicy.localNode
        guard let session = ODSessionCreate(nil, nil, nil)?.takeRetainedValue(),
              let node = ODNodeCreateWithName(nil, session, path as CFString, nil)?.takeRetainedValue(),
              ODNodeGetName(node)?.takeUnretainedValue() as String? == path else { throw JITWriteError.failed }
        return node
    }

    private func checkWrite(_ auth: JITWriteAuthorization, _ deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        guard DispatchTime.now() < deadline else { throw JITWriteError.timedOut }
    }

    func preflight(_ auth: JITWriteAuthorization) throws {
        try auth.requireSystemWrite()
        let plan = auth.plan
        let keys = [kODAttributeTypeRecordName, kODAttributeTypeUniqueID, kODAttributeTypeNFSHomeDirectory]
        let local = try ODNode(session: ODSession.default(), name: LocalAccountPolicy.localNode)
        let query = try ODQuery(node: local, forRecordTypes: kODRecordTypeUsers, attribute: nil,
                                matchType: ODMatchType(kODMatchAny), queryValues: nil, returnAttributes: keys, maximumResults: 0)
        guard let users = try query.resultsAllowingPartial(false) as? [ODRecord], !users.isEmpty else { throw JITWriteError.failed }
        for user in users {
            let details = try user.recordDetails(forAttributes: keys)
            guard let names = details[keys[0]] as? [String], !names.isEmpty,
                  !names.contains(where: { $0.lowercased() == plan.shortName }),
                  let ids = details[keys[1]] as? [String], ids.count == 1, let uid = Int(ids[0]), uid != plan.uid else {
                throw JITWriteError.conflict
            }
            if let paths = details[keys[2]] {
                guard let homes = paths as? [String], !homes.contains(where: { JITProvisionPlanner.conflicts($0, with: plan.shortName) })
                else { throw JITWriteError.conflict }
            }
        }
        guard try !adminGroup(auth).containsUser else { throw JITWriteError.conflict }
        try JITHome(auth).checkVacant()
    }

    func create(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        let local = try node()
        let plan = auth.plan
        let attributes = [kODAttributeTypeGUID: [auth.guid.uuidString],
                          kODAttributeTypeUniqueID: [String(plan.uid)],
                          kODAttributeTypePrimaryGroupID: ["20"],
                          kODAttributeTypeUserShell: ["/bin/zsh"],
                          kODAttributeTypeFullName: [plan.displayName],
                          kODAttributeTypeNFSHomeDirectory: [auth.stagingPath]]
        try checkWrite(auth, deadline)
        guard ODNodeCreateRecord(local, kODRecordTypeUsers, plan.shortName as CFString, attributes as CFDictionary, nil)?
            .takeRetainedValue() != nil else { throw JITWriteError.failed }
    }

    private func record(_ auth: JITWriteAuthorization, home: String? = nil) throws -> ODRecordRef {
        let plan = auth.plan
        let keys = [kODAttributeTypeGUID, kODAttributeTypeUniqueID, kODAttributeTypePrimaryGroupID, kODAttributeTypeNFSHomeDirectory]
        guard let user = ODNodeCopyRecord(try node(), kODRecordTypeUsers, plan.shortName as CFString, keys as CFArray, nil)?.takeRetainedValue(),
              ODRecordGetRecordName(user)?.takeUnretainedValue() as String? == plan.shortName,
              let attrs = ODRecordCopyDetails(user, keys as CFArray, nil)?.takeRetainedValue() as NSDictionary?,
              attrs[keys[0]] as? [String] == [auth.guid.uuidString], attrs[keys[1]] as? [String] == [String(plan.uid)] else {
            throw JITWriteError.conflict
        }
        if let home {
            guard attrs[keys[2]] as? [String] == ["20"], attrs[keys[3]] as? [String] == [home] else { throw JITWriteError.conflict }
        }
        return user
    }

    private func adminGroup(_ auth: JITWriteAuthorization) throws -> (record: ODRecordRef, containsUser: Bool) {
        let keys = [kODAttributeTypeGroupMembership, kODAttributeTypeGroupMembers, kODAttributeTypePrimaryGroupID]
        guard let group = ODNodeCopyRecord(try node(), kODRecordTypeGroups, "admin" as CFString, keys as CFArray, nil)?.takeRetainedValue(),
              ODRecordGetRecordName(group)?.takeUnretainedValue() as String? == "admin",
              let attrs = ODRecordCopyDetails(group, keys as CFArray, nil)?.takeRetainedValue() as NSDictionary?,
              attrs[keys[2]] as? [String] == ["80"], let names = attrs[keys[0]] as? [String], let ids = attrs[keys[1]] as? [String]
        else { throw JITWriteError.failed }
        return (group, try Self.matchesMembership(auth, names: names, ids: ids))
    }

    static func matchesMembership(_ auth: JITWriteAuthorization, names: [String], ids: [String]) throws -> Bool {
        let named = names.contains { $0.lowercased() == auth.plan.shortName }
        let identified = ids.contains { UUID(uuidString: $0) == auth.guid }
        guard named == identified else { throw JITWriteError.conflict }
        return named
    }

    func prepareHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        _ = try record(auth, home: auth.stagingPath)
        try JITHome(auth).prepare(until: deadline)
    }

    func captureHome(_ auth: JITWriteAuthorization) throws {
        try JITHome(auth).capture()
    }

    // 两端均为 /Local/Default 记录。record 校验本次 GeneratedUID、UID 和主短名，
    // 不让成员解析落入认证搜索路径。撤销时若短名与 GUID 不一致则拒绝改组。
    func setAdmin(_ enabled: Bool, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        guard auth.plan.role == .admin else { throw JITWriteError.denied }
        let group = try adminGroup(auth)
        let user = try record(auth, home: enabled ? auth.stagingPath : nil)
        if group.containsUser == enabled { return }
        try checkWrite(auth, deadline)
        let changed = enabled ? ODRecordAddMember(group.record, user, nil) : ODRecordRemoveMember(group.record, user, nil)
        guard changed, try adminGroup(auth).containsUser == enabled else { throw JITWriteError.failed }
    }

    func publishHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        let user = try record(auth, home: auth.stagingPath)
        guard try adminGroup(auth).containsUser == (auth.plan.role == .admin) else { throw JITWriteError.conflict }
        try JITHome(auth).publish(until: deadline)
        try checkWrite(auth, deadline)
        guard ODRecordSetValue(user, kODAttributeTypeNFSHomeDirectory, auth.plan.home as CFString, nil) else { throw JITWriteError.failed }
    }

    func setPassword(_ value: CFString, auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        let user = try record(auth, home: auth.plan.home)
        try checkWrite(auth, deadline)
        guard ODRecordChangePassword(user, nil, value, nil) else { throw JITWriteError.failed }
    }

    func removeHome(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        try JITHome(auth).remove(until: deadline)
    }

    func deleteAccount(_ auth: JITWriteAuthorization, until deadline: DispatchTime) throws {
        try auth.requireSystemWrite()
        let user = try record(auth)
        try checkWrite(auth, deadline)
        guard ODRecordDelete(user, nil) else { throw JITWriteError.failed }
    }
}
