import Foundation
import Network

public struct IntranetEndpoint: Equatable, Sendable {
    public let host: String
    public let port: UInt16

    /// 端口探测不是服务认证；结果不得作为 TLS 或 Kerberos 身份校验的替代。
    public init?(host: String, port: UInt16) {
        guard port == 88 || port == 636 else { return nil }
        let address = host.contains(":") ? "[\(host)]" : host
        guard let parsed = KDCEndpoint("\(address):\(port)") else { return nil }
        self.host = parsed.host; self.port = port
    }
}

public enum IntranetState: Equatable, Sendable {
    case reachable(endpoint: IntranetEndpoint, latencyMs: Int)
    case offline, dnsUnavailable, kdcUnreachable, timedOut, notConfigured
}

public protocol TCPProbing: Sendable {
    /// 必须响应任务取消并释放底层连接；不得发送应用数据。
    func connect(to endpoint: IntranetEndpoint, deadline: DispatchTime) async -> Bool
}

public struct SystemTCPProbe: TCPProbing {
    public init() {}
    public func connect(to endpoint: IntranetEndpoint, deadline: DispatchTime) async -> Bool {
        guard !Task.isCancelled, DispatchTime.now() < deadline,
              let port = NWEndpoint.Port(rawValue: endpoint.port) else { return false }
        let connection = NWConnection(host: NWEndpoint.Host(endpoint.host), port: port, using: .tcp)
        let (states, result) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready: result.yield(true)
            case .failed, .waiting, .cancelled: result.yield(false)
            default: return
            }
            result.finish()
        }
        let queue = DispatchQueue(label: "com.keybridge.network.tcp")
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: deadline); timer.setEventHandler { result.finish() }; timer.resume()
        defer { timer.cancel(); connection.cancel(); result.finish() }
        connection.start(queue: queue)
        for await connected in states { return connected && !Task.isCancelled && DispatchTime.now() < deadline }
        return false
    }
}

/// 一次路由只建一个绝对截止时间。看门狗独立于工作任务；不使用离开 scope 时须等待子任务的 race。
public struct LoginBudget: Equatable, Sendable {
    public let deadline: DispatchTime
    public init(_ seconds: TimeInterval) {
        let limit = networkBudget(seconds)
        // 给唤醒、释放连接和发布路由预留最多 10ms，不在预算用尽后才启动降级。
        deadline = .now() + (limit - min(0.010, limit / 10))
    }
    public func remaining(at now: DispatchTime = .now()) -> TimeInterval {
        guard now < deadline else { return 0 }
        return Double(deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1e9
    }
    var expired: Bool { Task.isCancelled || DispatchTime.now() >= deadline }

    func run<T: Sendable>(onTimeout: T, _ work: @escaping @Sendable () async -> T) async -> T {
        guard !expired else { return onTimeout }
        let reply = DeadlineReply<T>(deadline: deadline)
        let worker = Task {
            guard !expired else { reply.finish(.failure(KerberosError.timedOut)); return }
            reply.finish(.success(await work()))
        }
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
        timer.schedule(deadline: deadline)
        timer.setEventHandler { reply.finish(.failure(KerberosError.timedOut)) }
        timer.resume()
        defer { timer.cancel(); worker.cancel() }
        do {
            let result = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { _ = reply.install($0) }
            } onCancel: { reply.finish(.failure(CancellationError())) }
            return expired ? onTimeout : result
        } catch { return onTimeout }
    }
}

private struct BudgetedQuery: SRVQuerying {
    let base: any SRVQuerying
    let deadline: DispatchTime
    func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] {
        let now = DispatchTime.now()
        guard !Task.isCancelled, now < deadline else { throw KerberosError.timedOut }
        let remaining = Double(deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1e9
        return try await base.records(for: absoluteName, timeout: min(timeout, remaining))
    }
}

public struct IntranetReachabilityProbe: Sendable {
    private let observer: any NetworkPathObserver
    private let dns: any SRVQuerying
    private let tcp: any TCPProbing

    public init(observer: any NetworkPathObserver = SystemNetworkPathObserver(),
                dns: any SRVQuerying = DNSServiceSRVQuery(), tcp: any TCPProbing = SystemTCPProbe()) {
        self.observer = observer; self.dns = dns; self.tcp = tcp
    }
    public func probe(config: KeyBridgeConfig) async -> IntranetState {
        let budget = LoginBudget(config.networkTimeout)
        return await budget.run(onTimeout: .timedOut) { await probe(config: config, budget: budget) }
    }

    func probe(config: KeyBridgeConfig, budget: LoginBudget) async -> IntranetState {
        guard config.kerberosRealm != nil, !config.invalidKDCOverrides else { return .notConfigured }
        var path = observer.snapshot
        if path == nil {
            for await first in observer.updates() { path = first; break }
        }
        guard !budget.expired else { return .timedOut }
        guard path?.isSatisfied == true else { return .offline }
        let records: [SRVRecord]
        do {
            let resolver = SRVResolver(query: BudgetedQuery(base: dns, deadline: budget.deadline))
            records = try await resolver.resolve(.kdc, config: config)
        } catch KerberosError.timedOut { return .timedOut }
        catch { return budget.expired ? .timedOut : .dnsUnavailable }
        for record in records {
            guard !budget.expired else { return .timedOut }
            // SRV Target 是绝对名，不让系统搜索后缀将其重定向；固定端点保留配置语义。
            let absolute = config.kdcOverrides.isEmpty && !record.target.hasSuffix(".")
            let host = absolute ? record.target + "." : record.target
            guard let endpoint = IntranetEndpoint(host: host, port: record.port) else { continue }
            let start = DispatchTime.now().uptimeNanoseconds
            if await tcp.connect(to: endpoint, deadline: budget.deadline) {
                guard !budget.expired else { return .timedOut }
                return .reachable(endpoint: endpoint, latencyMs: Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000))
            }
        }
        return budget.expired ? .timedOut : .kdcUnreachable
    }
}
