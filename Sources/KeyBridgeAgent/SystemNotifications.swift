import Foundation
import KeyBridgeShared
import UserNotifications

struct SystemNotifications: NotificationDispatcher {
    func dispatch(_ reminder: ExpiryReminder) async {
        // 非应用进程调用 current() 可能触发 Objective-C 异常，必须在获取中心之前检查。
        guard Bundle.main.bundleURL.pathExtension == "app",
              Bundle.main.bundleIdentifier == "com.keybridge.agent", !Task.isCancelled else { return }
        let center = UNUserNotificationCenter.current()
        do {
            guard try await center.requestAuthorization(options: [.alert, .sound]), !Task.isCancelled else { return }
            let content = UNMutableNotificationContent()
            content.title = "KeyBridge · 域密码提醒"
            content.sound = .default
            switch reminder {
            case let .threshold(days): content.body = "域密码将在 \(days) 天内到期，请及时修改。"
            case let .daily(daysRemaining): content.body = "域密码剩余 \(daysRemaining) 天，请尽快修改。"
            case .expired: content.body = "域密码已过期，请修改密码或联系 IT。"
            }
            try await center.add(UNNotificationRequest(identifier: "com.keybridge.agent.expiry", content: content, trigger: nil))
        } catch {
            KeyBridgeLog.record(.failed, category: .agent)
        }
    }
}
