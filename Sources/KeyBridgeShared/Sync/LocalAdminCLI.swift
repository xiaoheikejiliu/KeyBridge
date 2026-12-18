import Darwin
import Foundation

/// `keybridge-admin`：由 MDM 以 root 运行，保存或清除「忘了旧密码」时用来重置本地密码的管理员凭据。
/// 密码只从标准输入读，不接受命令行参数（会出现在进程列表里），任何输出都不含密码。
public enum LocalAdminCLI {
    static let usage = """
    用法（需要 root）：
      keybridge-admin set-local-admin <管理员短名>   从标准输入读管理员密码，核对后保存
      keybridge-admin show-local-admin               显示已保存的管理员，并核对密码是否仍然可用
      keybridge-admin clear-local-admin              删除已保存的管理员凭据
    管理员必须是本机账号、在 admin 组里、有 SecureToken。
    """

    public static func run(_ args: [String]) -> Int32 {
        run(args, store: .system, isRoot: geteuid() == 0, readPassword: readPasswordFromStandardInput,
            check: LocalAdminCredentialCheck.check, output: { print($0) })
    }

    static func run(_ args: [String], store: LocalAdminCredentialStore, isRoot: Bool,
                    readPassword: () -> SecureBuffer?, check: (LocalAdminCredential) -> LocalAdminCredentialCheck,
                    output: (String) -> Void) -> Int32 {
        guard let command = args.first else { output(usage); return 2 }
        guard isRoot else { output("需要 root 运行（sudo）。"); return 3 }
        switch (command, args.count) {
        case ("set-local-admin", 2):
            let username = args[1]
            guard (try? LocalAccountPolicy.validate(username: username)) != nil else { output("管理员短名不合法。"); return 2 }
            guard let password = readPassword() else { output("没有从标准输入读到密码。"); return 2 }
            defer { password.wipe() }
            let result = check(LocalAdminCredential(username: username, password: password))
            guard result == .usable else { output("未保存：\(describe(result))。"); return 1 }
            do { try store.save(username: username, password: password) } catch {
                output("未保存：写入失败（\(error)）。")
                return 1
            }
            output("已保存管理员 \(username)。")
            return 0
        case ("show-local-admin", 1):
            guard store.isConfigured() else { output("未设置管理员。"); return 1 }
            let credential: LocalAdminCredential
            do { credential = try store.load() } catch {
                output("读取失败（\(error)）。")
                return 1
            }
            defer { credential.password.wipe() }
            let result = check(credential)
            output("管理员 \(credential.username)：\(describe(result))。")
            return result == .usable ? 0 : 1
        case ("clear-local-admin", 1):
            do { try store.clear() } catch {
                output("删除失败（\(error)）。")
                return 1
            }
            output("已删除管理员凭据。")
            return 0
        default:
            output(usage)
            return 2
        }
    }

    static func describe(_ check: LocalAdminCredentialCheck) -> String {
        switch check {
        case .usable: "可用"
        case .notFound: "本机没有这个账号"
        case .notAdmin: "这个账号不是管理员"
        case .noSecureToken: "这个账号没有 SecureToken，不能重置开了 FileVault 的账号"
        case .wrongPassword: "密码不对"
        case .unknown: "无法核对"
        }
    }

    /// 终端里不回显；MDM 脚本用管道传入时读到第一个换行为止。
    static func readPasswordFromStandardInput() -> SecureBuffer? {
        var bytes = [UInt8](repeating: 0, count: 1025)
        defer { bytes.withUnsafeMutableBytes { _ = memset_s($0.baseAddress!, $0.count, 0, $0.count) } }
        var length = 0
        if isatty(STDIN_FILENO) == 1 {
            let ok = bytes.withUnsafeMutableBufferPointer { buffer in
                buffer.baseAddress!.withMemoryRebound(to: CChar.self, capacity: buffer.count) {
                    readpassphrase("管理员密码：", $0, buffer.count, RPP_ECHO_OFF) != nil
                }
            }
            guard ok else { return nil }
            length = bytes.firstIndex(of: 0) ?? 0
        } else {
            while length < bytes.count - 1 {
                let n = bytes.withUnsafeMutableBytes { read(STDIN_FILENO, $0.baseAddress! + length, 1) }
                if n < 0 && errno == EINTR { continue }
                guard n == 1 else { break }
                if bytes[length] == 10 { bytes[length] = 0; break }
                length += 1
            }
        }
        if length > 0 && bytes[length - 1] == 13 { length -= 1 }
        guard length > 0, !bytes[..<length].contains(0) else { return nil }
        var secret = Array(bytes[..<length])
        return try? SecureBuffer(consuming: &secret)
    }
}
