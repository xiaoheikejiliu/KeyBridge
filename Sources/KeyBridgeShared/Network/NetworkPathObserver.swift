import Foundation
import Network

public struct NetworkSnapshot: Equatable, Sendable {
    public enum Interface: Hashable, Sendable { case wifi, ethernet, cellular, loopback, other }
    public let isSatisfied: Bool
    public let interfaceTypes: Set<Interface>
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let observedAt: Date

    public init(isSatisfied: Bool, interfaceTypes: Set<Interface> = [], isExpensive: Bool = false,
                isConstrained: Bool = false, observedAt: Date = Date()) {
        self.isSatisfied = isSatisfied; self.interfaceTypes = interfaceTypes
        self.isExpensive = isExpensive; self.isConstrained = isConstrained; self.observedAt = observedAt
    }

    fileprivate func samePath(as other: Self) -> Bool {
        isSatisfied == other.isSatisfied && interfaceTypes == other.interfaceTypes &&
            isExpensive == other.isExpensive && isConstrained == other.isConstrained
    }
}

public protocol NetworkPathObserver: Sendable {
    /// nil 代表尚未收到系统首帧，不把冷启动误报为断网。
    var snapshot: NetworkSnapshot? { get }
    func updates() -> AsyncStream<NetworkSnapshot>
    func cancel()
}

protocol PathMonitoring: Sendable {
    func start(on queue: DispatchQueue, receive: @escaping @Sendable (NetworkSnapshot) -> Void)
    func cancel()
}

private struct SystemPathMonitor: PathMonitoring {
    let monitor = NWPathMonitor()
    func start(on queue: DispatchQueue, receive: @escaping @Sendable (NetworkSnapshot) -> Void) {
        monitor.pathUpdateHandler = { path in
            let types: [(NWInterface.InterfaceType, NetworkSnapshot.Interface)] = [
                (.wifi, .wifi), (.wiredEthernet, .ethernet), (.cellular, .cellular), (.loopback, .loopback), (.other, .other)]
            receive(.init(isSatisfied: path.status == .satisfied,
                          interfaceTypes: Set(types.compactMap { path.usesInterfaceType($0.0) ? $0.1 : nil }),
                          isExpensive: path.isExpensive, isConstrained: path.isConstrained))
        }
        monitor.start(queue: queue)
    }
    func cancel() { monitor.cancel() }
}

public final class SystemNetworkPathObserver: NetworkPathObserver {
    private let monitor: any PathMonitoring
    private let state = PathState()

    public convenience init() { self.init(monitor: SystemPathMonitor()) }
    init(monitor: any PathMonitoring) {
        self.monitor = monitor
        monitor.start(on: state.queue) { [state] in state.publish($0) }
    }
    public var snapshot: NetworkSnapshot? { state.queue.sync { state.latest } }
    public func updates() -> AsyncStream<NetworkSnapshot> { state.subscribe() }
    public func cancel() { if state.stop() { monitor.cancel() } }
    deinit { cancel() }
}

/// 系统回调与注册、首帧重放、取消按同一队列排序。回调只引用状态，不持有 observer。
private final class PathState: @unchecked Sendable {
    let queue = DispatchQueue(label: "com.keybridge.network.path")
    var latest: NetworkSnapshot?
    private var stopped = false
    private var listeners: [UUID: AsyncStream<NetworkSnapshot>.Continuation] = [:]

    func publish(_ next: NetworkSnapshot) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard !stopped, latest?.samePath(as: next) != true else { return }
        latest = next
        for listener in listeners.values { listener.yield(next) }
    }
    func subscribe() -> AsyncStream<NetworkSnapshot> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { listener in
            queue.sync {
                guard !stopped else { listener.finish(); return }
                let id = UUID()
                listener.onTermination = { [weak self] _ in
                    guard let self else { return }
                    self.queue.async { self.listeners[id] = nil }
                }
                listeners[id] = listener
                if let latest { listener.yield(latest) }
            }
        }
    }
    func stop() -> Bool {
        queue.sync {
            guard !stopped else { return false }
            stopped = true; latest = nil
            for listener in listeners.values { listener.finish() }
            listeners.removeAll()
            return true
        }
    }
}
