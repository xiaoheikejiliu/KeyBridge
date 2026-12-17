import Foundation
@preconcurrency import GSS

/// 仅在登录用户的安全会话内使用；不枚举所有缓存，不选择系统默认用户，不销毁长期票据缓存。
/// SDK 的 GSS_* OID 地址宏无法导入 Swift，因此只读其导出的描述符，传局部副本给 C API。
struct AppleGSS: GSSOperating {
    func acquire(_ principal: String, password: GSSPassword, beforeSubmit: () throws -> Void) throws {
        try withName(principal) { name in
            try password.withString { secret in
                let attrs = [kGSSICPassword: secret, kGSSCredentialUsage: kGSS_C_INITIATE as CFString] as CFDictionary
                var mechanism = __gss_krb5_mechanism_oid_desc
                var cred: gss_cred_id_t?, detail: Unmanaged<CFError>?
                defer { var ignored: UInt32 = 0; gss_release_cred(&ignored, &cred) }
                try beforeSubmit()
                let major = gss_aapl_initial_cred(name, &mechanism, attrs, &cred, &detail)
                try check(major, detail)
                guard cred != nil else { throw KerberosError.noTicket }
            }
        }
    }

    func change(_ principal: String, old: GSSPassword, new: GSSPassword, beforeSubmit: () throws -> Void) throws {
        try withName(principal) { name in
            try old.withString { previous in
                try new.withString { next in
                    let attrs = [kGSSChangePasswordOldPassword: previous, kGSSChangePasswordNewPassword: next] as CFDictionary
                    var mechanism = __gss_krb5_mechanism_oid_desc
                    var detail: Unmanaged<CFError>?
                    try beforeSubmit()
                    let major = gss_aapl_change_password(name, &mechanism, attrs, &detail)
                    let error = detail?.takeRetainedValue()
                    guard major == 0 else { throw KerberosError.from(major: major, detail: error, changingPassword: true) }
                }
            }
        }
    }

    func remainingLifetime(_ principal: String) throws -> UInt32? {
        do {
            return try withCredential(principal) { cred in
                var mechanism = __gss_krb5_mechanism_oid_desc
                var minor: UInt32 = 0, seconds: UInt32 = 0
                let major = gss_inquire_cred_by_mech(&minor, cred, &mechanism, nil, &seconds, nil, nil)
                try check(major, minor)
                return seconds
            }
        } catch KerberosError.noTicket { return nil }
          catch KerberosError.ticketExpired { return 0 }
    }

    func renew(_ principal: String, beforeSubmit: () throws -> Void) throws {
        try withCredential(principal) { cred in
            var oid = __gss_c_cred_renew_oid_desc
            var minor: UInt32 = 0, output: gss_buffer_set_t?
            defer { var ignored: UInt32 = 0; gss_release_buffer_set(&ignored, &output) }
            // Apple Heimdal 通过 inquire_cred_by_oid(GSS_C_CRED_RENEW) 请求并缓存新的 TGT。
            try beforeSubmit()
            let major = gss_inquire_cred_by_oid(&minor, cred, &oid, &output)
            try check(major, minor)
        }
    }

    private func withName<T>(_ principal: String, _ body: (gss_name_t) throws -> T) throws -> T {
        var type = __gss_krb5_nt_principal_name_oid_desc
        var handle = GSSCreateName(principal as CFString, &type, nil)
        guard let name = handle else { throw KerberosError.invalidPrincipal }
        defer { var ignored: UInt32 = 0; gss_release_name(&ignored, &handle) }
        return try body(name)
    }

    private func withCredential<T>(_ principal: String, _ body: (gss_cred_id_t) throws -> T) throws -> T {
        try withName(principal) { name in
            var mechanism = __gss_krb5_mechanism_oid_desc
            var minor: UInt32 = 0, handle: gss_cred_id_t?
            defer { var ignored: UInt32 = 0; gss_release_cred(&ignored, &handle) }
            let major = withUnsafeMutablePointer(to: &mechanism) { oid in
                var set = gss_OID_set_desc(count: 1, elements: oid)
                return gss_acquire_cred(&minor, name, 0, &set, GSS_C_INITIATE, &handle, nil, nil)
            }
            try check(major, minor)
            guard let handle else { throw KerberosError.noTicket }
            return try body(handle)
        }
    }

    private func check(_ major: UInt32, _ minor: UInt32) throws {
        guard major == 0 else { throw KerberosError.mapped(major: major, minor: Int32(bitPattern: minor)) }
    }

    private func check(_ major: UInt32, _ detail: Unmanaged<CFError>?) throws {
        let error = detail?.takeRetainedValue()
        guard major == 0 else { throw KerberosError.from(major: major, detail: error) }
    }
}
