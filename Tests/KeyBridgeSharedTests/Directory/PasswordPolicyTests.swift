import Foundation
import XCTest
import KeyBridgeShared

final class PasswordPolicyTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_700_000_000)

    func testFileTimeEpochRoundTripAndSentinels() {
        XCTAssertEqual(ADTime.date(from: 116_444_736_000_000_000), Date(timeIntervalSince1970: 0))
        let ticks: Int64 = 133_444_736_001_250_000
        let date = now.addingTimeInterval(0.125)
        XCTAssertEqual(ADTime.date(from: ticks), date)
        XCTAssertEqual(ADTime.fileTime(from: date), ticks)
        XCTAssertFalse(ADTime.isNeverExpires(0))
        XCTAssertNil(ADTime.date(from: 0))
        XCTAssertTrue(ADTime.isNeverExpires(0x7FFF_FFFF_FFFF_FFFF))
        XCTAssertNil(ADTime.date(from: .max))
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, passwordExpiryTime: .max)), .neverExpires)
        XCTAssertNil(ADTime.fileTime(from: Date(timeIntervalSince1970: .infinity)))
        XCTAssertNil(ADTime.date(from: -1))
    }

    private func evaluate(_ attributes: ADPasswordAttributes) -> PasswordStatus {
        PasswordPolicyEvaluator.evaluate(attributes, now: now)
    }

    func testZeroComputedExpiryRequiresChangeOrIsUnknown() {
        let forced = evaluate(.init(userAccountControl: 0, pwdLastSet: 0, passwordExpiryTime: 0))
        XCTAssertEqual(forced, .expired)
        var planner = ExpiryNotificationPlanner(thresholds: [14, 7, 3])
        XCTAssertEqual(planner.reminder(for: forced, now: now), .expired)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, passwordExpiryTime: 0)), .unknown)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, pwdLastSet: 123, passwordExpiryTime: 0)), .unknown)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x10000, passwordExpiryTime: 0)), .unknown)
    }

    func testUACAndComputedLockoutPrecedence() {
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x10000)), .neverExpires)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x10002, lockoutTime: 1)), .disabled)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x800000)), .expired)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, computedAccountControl: 0x800000)), .expired)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x10)), .locked)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, computedAccountControl: 0x10)), .locked)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, lockoutTime: 1)), .locked)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0x10000, computedAccountControl: 0, lockoutTime: 1)), .neverExpires)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0)), .unknown)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, passwordExpiryTime: -1)), .unknown)
    }

    func testRemainingDayBoundaries() {
        for days in [14, 7, 3, 0, -1] {
            let expiry = now.addingTimeInterval(Double(days) * 86_400)
            let status = evaluate(.init(userAccountControl: 0, passwordExpiryTime: ADTime.fileTime(from: expiry)))
            XCTAssertEqual(status, days > 0 ? .valid(expiresAt: expiry, daysRemaining: days) : .expired)
        }
        let expiry = now.addingTimeInterval(1)
        XCTAssertEqual(evaluate(.init(userAccountControl: 0, passwordExpiryTime: ADTime.fileTime(from: expiry))),
                       .valid(expiresAt: expiry, daysRemaining: 1))
    }

    func testSameDayExpiryEscalatesOnceAfterThresholdOrDaily() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        for days in [7, 1] {
            var planner = ExpiryNotificationPlanner(thresholds: [14, 7, 3], calendar: calendar)
            let status = PasswordStatus.valid(expiresAt: now.addingTimeInterval(Double(days) * 86_400), daysRemaining: days)
            XCTAssertEqual(planner.reminder(for: status, now: now), days == 7 ? .threshold(days: 7) : .daily(daysRemaining: 1))
            XCTAssertEqual(planner.reminder(for: .expired, now: now.addingTimeInterval(60)), .expired)
            XCTAssertNil(planner.reminder(for: .expired, now: now.addingTimeInterval(120)))
            XCTAssertEqual(planner.reminder(for: .expired, now: now.addingTimeInterval(86_400)), .expired)
        }
    }

    func testUndeliveredReminderIsPlannedAgain() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        var planner = ExpiryNotificationPlanner(thresholds: [14, 7, 3], calendar: calendar)
        let expiry = now.addingTimeInterval(10 * 86_400)
        let status = PasswordStatus.valid(expiresAt: expiry, daysRemaining: 10)
        XCTAssertEqual(planner.reminder(for: status, now: now), .threshold(days: 14))
        planner.deliveryFailed(.threshold(days: 14))
        XCTAssertEqual(planner.reminder(for: status, now: now.addingTimeInterval(60)), .threshold(days: 14))
        XCTAssertNil(planner.reminder(for: status, now: now.addingTimeInterval(120)))

        // 每日提醒同理；过期的回退请求（已有更新的提醒）不生效。
        let soon = PasswordStatus.valid(expiresAt: now.addingTimeInterval(2 * 86_400), daysRemaining: 2)
        XCTAssertEqual(planner.reminder(for: soon, now: now), .daily(daysRemaining: 2))
        planner.deliveryFailed(.daily(daysRemaining: 2))
        XCTAssertEqual(planner.reminder(for: soon, now: now.addingTimeInterval(60)), .daily(daysRemaining: 2))
        planner.deliveryFailed(.threshold(days: 14))
        XCTAssertNil(planner.reminder(for: soon, now: now.addingTimeInterval(120)))
    }

    func testThresholdDeduplicationAndDailyEscalation() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        var planner = ExpiryNotificationPlanner(thresholds: [7, 3, 14, 7], calendar: calendar)
        let expiry = now.addingTimeInterval(15 * 86_400)
        func check(_ days: Int, later: Double = 0) -> ExpiryReminder? {
            planner.reminder(for: .valid(expiresAt: expiry, daysRemaining: days),
                             now: expiry.addingTimeInterval(-Double(days) * 86_400 + later))
        }
        XCTAssertNil(check(15))
        XCTAssertEqual(check(14), .threshold(days: 14))
        XCTAssertNil(check(13))
        XCTAssertEqual(check(7), .threshold(days: 7))
        XCTAssertNil(planner.reminder(for: .unknown, now: now))
        XCTAssertNil(check(6))
        XCTAssertEqual(check(3), .daily(daysRemaining: 3))
        XCTAssertNil(check(3, later: 60))
        XCTAssertEqual(check(2), .daily(daysRemaining: 2))
        XCTAssertEqual(check(1), .daily(daysRemaining: 1))
        XCTAssertEqual(planner.reminder(for: .expired, now: expiry), .expired)
        XCTAssertNil(planner.reminder(for: .expired, now: expiry))
        let renewed = PasswordStatus.valid(expiresAt: expiry.addingTimeInterval(6 * 86_400), daysRemaining: 6)
        XCTAssertEqual(planner.reminder(for: renewed, now: expiry), .threshold(days: 7))
    }
}
