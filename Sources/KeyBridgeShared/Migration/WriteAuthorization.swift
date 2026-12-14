import Darwin
import Foundation
import IOKit

struct WriteGate {
    let uid: uid_t
    let execute: Bool
    let flag: String?
    let release: Bool
    var eligible: Bool { uid == 0 && execute && flag == "1" && release }
}

// Provisioned out-of-band by the deployment administrator, never by the CLI.
// Each approval is pinned to an independently qualified OS build and target.
struct HostApproval: Decodable, Equatable {
    let host: String
    let qualifiedBuild: String
    let expires: Date
    let binding: BindingIdentity
    let user: String
    let guid: UUID
    let actions: [String]
    let emergencyAdminVerified: Bool
    let recoveryVerified: Bool
    let homePermissionsAudited: Bool
    let adPrimaryGroup: UInt32?

    func matches(host: String, build: String, now: Date) -> Bool {
        !host.isEmpty && self.host == host && !build.isEmpty && qualifiedBuild == build && now < expires &&
            emergencyAdminVerified && homePermissionsAudited && Identity.valid(user)
    }

    func covers(_ plan: Plan) -> Bool {
        let before = plan.before
        guard before.id.guid == guid, before.id.user == user, before.binding == .bound(binding),
              before.evidence.volume == .off || recoveryVerified,
              actions == plan.steps.map(\.label) + ["unbind"] else { return false }
        if !before.evidence.localPrimary {
            guard let gid = adPrimaryGroup, before.attributes[.group] == [.string(String(gid))] else { return false }
        }
        return true
    }
}

final class WriteAuthorization {
    private let approval: HostApproval
    private init(_ approval: HostApproval) { self.approval = approval }

    private static func current() throws -> HostApproval {
        #if DEBUG
        let release = false
        #else
        let release = true
        #endif
        let request = try? MigrationRequest(Array(CommandLine.arguments.dropFirst()))
        let gate = WriteGate(uid: geteuid(), execute: request?.execute == true && request?.mode == .run,
                             flag: ProcessInfo.processInfo.environment["KEYBRIDGE_ALLOW_SYSTEM_WRITE"], release: release)
        guard gate.eligible else { throw MigrationFailure.authorization }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != IO_OBJECT_NULL else { throw MigrationFailure.authorization }
        defer { IOObjectRelease(service) }
        var build = [CChar](repeating: 0, count: 256)
        var count = build.count
        guard let host = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, nil, 0)?.takeRetainedValue() as? String,
              sysctlbyname("kern.osversion", &build, &count, nil, 0) == 0,
              let approval = try? SecureDirectory.approval(),
              approval.matches(host: host, build: String(decoding: build.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self), now: Date()),
              request?.resume != nil || request?.user == approval.user else { throw MigrationFailure.authorization }
        return approval
    }

    static func acquire(for request: MigrationRequest) throws -> WriteAuthorization {
        guard try MigrationRequest(Array(CommandLine.arguments.dropFirst())) == request else { throw MigrationFailure.authorization }
        return try WriteAuthorization(current())
    }

    func check(_ plan: Plan? = nil) throws {
        guard try Self.current() == approval, plan.map(approval.covers) ?? true else { throw MigrationFailure.authorization }
    }
}
