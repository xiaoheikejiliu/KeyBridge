import KeyBridgeShared
import SwiftUI

@main
struct KeyBridgeAgentApp: App {
    @StateObject private var model = AgentViewModel(store: ConfigStore(), notifications: SystemNotifications())
    @State private var credentials = CredentialWindows()

    var body: some Scene {
        MenuBarExtra {
            AgentMenu(model: model, windows: credentials)
        } label: {
            Image(nsImage: model.state.icon.image)
                .renderingMode(.original)
                .accessibilityLabel("KeyBridge：\(model.state.passwordSummary)")
        }
    }
}

private struct AgentMenu: View {
    @ObservedObject var model: AgentViewModel
    let windows: CredentialWindows

    var body: some View {
        let state = model.state
        Text("域：\(state.config.adDomain ?? "未配置")")
        Text("Realm：\(state.config.kerberosRealm ?? "未配置")")
        Text("Kerberos：\(state.ticketSummary)")
        Text("域密码：\(state.passwordSummary)")
        Text("服务健康：\(state.healthSummary)")
        if state.configurationWarning { Text("请检查托管配置与服务地址") }
        Divider()
        Text("上次成功同步：\(state.lastSyncAt?.formatted(date: .numeric, time: .shortened) ?? "本次会话尚无记录")")
        if let sync = state.lastSyncResult { Text("上次同步：\(sync.message)") }
        if let review = state.writeReview {
            Text(review.message)
            if case .completed = review {
                Button("我已核实上次写入结果") { model.acknowledgeWriteReview() }
            }
        }
        if state.isBusy { Text("正在处理，请稍候…") }
        else if let result = state.lastResult, result != state.lastSyncResult { Text(result.message) }
        Divider()
        ForEach(AgentAction.allCases, id: \.self) { action in
            Button(action.title) { windows.open(action, model: model) }
                .disabled(state.isBusy || state.config.kerberosRealm == nil ||
                          (action != .login && state.writeReview != nil) ||
                          (action == .manualSync && !state.config.allowManualSync))
        }
        Button("立即刷新") { model.refresh() }.disabled(state.isBusy)
        Divider()
        Button("退出 KeyBridge") {
            model.stop()
            NSApplication.shared.terminate(nil)
        }.disabled(state.isBusy || state.writeReview == .pending)
    }
}

private extension AgentIcon {
    /// 菜单栏用品牌 logo；即将到期、已过期在右下角加橙色、红色圆点，状态未知时调淡。
    /// 资源缺失时退回系统符号，菜单栏不会空着。
    var image: NSImage {
        guard let logo = NSImage(named: "KeyBridgeLogo"), logo.size.height > 0 else { return symbolImage }
        let badge: NSColor? = switch self {
        case .normal, .unknown: nil
        case .warning: .systemOrange
        case .expired: .systemRed
        }
        let height: CGFloat = 18
        let width = (height * logo.size.width / logo.size.height).rounded()
        let image = NSImage(size: NSSize(width: width, height: height), flipped: false) { _ in
            logo.draw(in: NSRect(x: 0, y: 0, width: width, height: height), from: .zero,
                      operation: .sourceOver, fraction: self == .unknown ? 0.45 : 1)
            if let badge {
                let dot = NSRect(x: width - 8, y: 0, width: 8, height: 8)
                NSColor.white.setFill()
                NSBezierPath(ovalIn: dot.insetBy(dx: -1, dy: -1)).fill()
                badge.setFill()
                NSBezierPath(ovalIn: dot).fill()
            }
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "KeyBridge"
        return image
    }

    private var symbolImage: NSImage {
        let symbol: String
        let color: NSColor
        switch self {
        case .normal: (symbol, color) = ("key.fill", .systemGreen)
        case .warning: (symbol, color) = ("exclamationmark.triangle.fill", .systemOrange)
        case .expired: (symbol, color) = ("xmark.octagon.fill", .systemRed)
        case .unknown: (symbol, color) = ("questionmark.circle", .secondaryLabelColor)
        }
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "KeyBridge")?
            .withSymbolConfiguration(.init(paletteColors: [color])) ?? NSImage()
        image.isTemplate = false
        return image
    }
}

private extension AgentState {
    var healthSummary: String {
        switch daemonAvailable {
        case true: "本地服务正常"
        case false: "本地服务不可用"
        case nil: "待检查"
        }
    }

    var ticketSummary: String {
        switch ticket {
        case nil: "未知"
        case .missing: "未登录"
        case .expired: "已过期"
        case let .valid(expiry): "有效至 \(expiry.formatted(date: .numeric, time: .shortened))"
        }
    }

    var passwordSummary: String {
        switch passwordStatus {
        case .unknown: "离线或未知"
        case .locked: "账号已锁定"
        case .disabled: "账号已停用"
        case .expired: "已过期"
        case .neverExpires: "永不过期"
        case let .valid(_, days): "剩余 \(days) 天"
        }
    }
}

extension AgentAction {
    var title: String {
        switch self {
        case .login: "登录域账号"
        case .changePassword: "修改域密码"
        case .manualSync: "手动同步密码"
        }
    }
}

extension WriteReview {
    var message: String {
        switch self {
        case .pending: "上次写入已提交，结果待核实，请勿重复改密或同步。"
        case .completed(let result): "请核实上次写入：\(result.message)"
        }
    }
}

extension AgentPasswordResult {
    var message: String {
        switch self {
        case .loggedIn: "域账号登录成功"
        case .synced: "本地密码和登录钥匙串已同步"
        case .cancelled: "操作已取消"
        case .invalidInput: "请检查账号、口令及域配置"
        case .unavailable: "配置已变更或服务不可用，请重新打开窗口"
        case .manualSyncDisabled: "策略已禁用手动同步"
        case .authenticationFailed: "域认证未通过，请检查凭据和网络"
        case .changeFailed: "域改密未成功，未执行本地同步"
        case .incorrectOldPassword: "当前密码不正确，域密码未修改"
        case .newPasswordRejected: "域未接受新密码：请检查长度、复杂度、是否最近用过，并确认当前密码无误。域密码未修改"
        case .confirmedOldPassword: "旧域密码仍有效，未执行本地同步"
        case .indeterminate: "域改密结果未知，未同步。请先核实域密码，勿重复改密"
        case .localSyncUnconfirmed(true): "域密码已更新，本地同步未确认，未更新钥匙串"
        case .localSyncUnconfirmed(false): "域验证通过，本地同步未确认，未更新钥匙串"
        case .keychainNotUpdated: "本地密码已同步，登录钥匙串未完成更新，请联系 IT"
        }
    }
}
