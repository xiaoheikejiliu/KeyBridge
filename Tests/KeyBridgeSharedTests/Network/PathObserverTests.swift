import Foundation
import os
import XCTest
@testable import KeyBridgeShared

/// 注入系统适配器边界，不依赖构建机当时的 Wi-Fi 或 VPN 状态。
private final class MockMonitor: PathMonitoring {
    private let emit = OSAllocatedUnfairLock<(@Sendable (NetworkSnapshot) -> Void)?>(initialState: nil)
    let cancels = OSAllocatedUnfairLock(initialState: 0)
    func start(on queue: DispatchQueue, receive: @escaping @Sendable (NetworkSnapshot) -> Void) {
        emit.withLock { $0 = { next in queue.sync { receive(next) } } }
    }
    func send(_ next: NetworkSnapshot) { emit.withLock { $0 }?(next) }
    func cancel() { cancels.withLock { $0 += 1 } }
}

final class PathObserverTests: XCTestCase {
    func testReplayDeduplicationAndIdempotentCancellation() async {
        let monitor = MockMonitor(), observer = SystemNetworkPathObserver(monitor: monitor)
        XCTAssertNil(observer.snapshot)
        let first = NetworkSnapshot(isSatisfied: true, interfaceTypes: [.wifi], observedAt: .distantPast)
        monitor.send(first)
        var reader = observer.updates().makeAsyncIterator()
        let replay = await reader.next()
        XCTAssertEqual(replay, first)
        let restricted = NetworkSnapshot(isSatisfied: true, interfaceTypes: [.wifi], isConstrained: true)
        monitor.send(restricted)
        let update = await reader.next(); XCTAssertEqual(update, restricted)
        monitor.send(.init(isSatisfied: true, interfaceTypes: [.wifi], isConstrained: true, observedAt: .distantFuture))
        XCTAssertEqual(observer.snapshot, restricted)
        observer.cancel(); observer.cancel(); monitor.send(first)
        let end = await reader.next() // 重复状态未被缓存；取消后迟到的回调也不得发布。
        XCTAssertNil(end); XCTAssertNil(observer.snapshot); XCTAssertEqual(monitor.cancels.withLock { $0 }, 1)
        var late = observer.updates().makeAsyncIterator()
        let noReplay = await late.next(); XCTAssertNil(noReplay)
    }

    func testCancelledFirstFrameWaitDoesNotCancelSharedObserver() async {
        let monitor = MockMonitor(), observer = SystemNetworkPathObserver(monitor: monitor)
        let parsed = KeyBridgeConfig.parse(["kerberosRealm": "EXAMPLE", "networkTimeout": 0.04])
        let probe = IntranetReachabilityProbe(observer: observer, dns: MockSRVQuery(), tcp: MockTCPProbe())
        let state = await probe.probe(config: parsed.config)
        XCTAssertEqual(state, .timedOut)
        XCTAssertEqual(monitor.cancels.withLock { $0 }, 0)
        let offline = NetworkSnapshot(isSatisfied: false); monitor.send(offline)
        XCTAssertEqual(observer.snapshot, offline)
        observer.cancel()
    }
}
