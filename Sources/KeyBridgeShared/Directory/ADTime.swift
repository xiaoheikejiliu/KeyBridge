import Foundation

/// FILETIME 是自 1601-01-01 UTC 起的 100 ns 数。先在整数域平移到 Date 参考点，
/// 避免直接将整个 FILETIME 转为 Double 丢失低位。
public enum ADTime {
    private static let referenceTicks: Int64 = 126_227_808_000_000_000
    private static let ticksPerSecond = 10_000_000.0

    public static func isNeverExpires(_ value: Int64) -> Bool {
        value == 0 || value == Int64.max
    }

    public static func date(from fileTime: Int64) -> Date? {
        guard fileTime > 0, !isNeverExpires(fileTime) else { return nil }
        return Date(timeIntervalSinceReferenceDate: Double(fileTime - referenceTicks) / ticksPerSecond)
    }

    public static func fileTime(from date: Date) -> Int64? {
        guard let ticks = Int64(exactly: (date.timeIntervalSinceReferenceDate * ticksPerSecond).rounded()) else { return nil }
        let (result, overflow) = ticks.addingReportingOverflow(referenceTicks)
        guard !overflow, result > 0, !isNeverExpires(result) else { return nil }
        return result
    }
}
