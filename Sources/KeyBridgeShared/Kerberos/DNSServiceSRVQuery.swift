import dnssd
import Foundation

public struct DNSServiceSRVQuery: SRVQuerying {
    public init() {}

    public func records(for absoluteName: String, timeout: TimeInterval) async throws -> [SRVRecord] {
        let reply = DeadlineReply<[SRVRecord]>(deadline: .now() + networkBudget(timeout))
        let query = Query(reply: reply)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if reply.install(continuation) { query.start(absoluteName) }
            }
        } onCancel: { query.stop(CancellationError()) }
    }
}

/// DNS-SD 操作与 ref 释放串行。独立的看门狗即使本机解析服务的 IPC 阻塞也可释放调用方。
private final class Query: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.keybridge.dns.srv")
    private let reply: DeadlineReply<[SRVRecord]>
    private var service: DNSServiceRef?
    private var answers: [SRVRecord] = []

    init(reply: DeadlineReply<[SRVRecord]>) { self.reply = reply }

    func start(_ name: String) {
        // 强引用覆盖 C 回调上下文的生命周期；查询结束后最多保留至本次截止时间（≤ 5 秒）。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: reply.deadline) { self.stop(KerberosError.timedOut) }
        queue.async { [self] in
            do { try reply.check() } catch { reply.finish(.failure(error)); return }
            var initialized: DNSServiceRef?
            let code = DNSServiceQueryRecord(&initialized, 0, 0, name, UInt16(kDNSServiceType_SRV), UInt16(kDNSServiceClass_IN),
                { _, flags, _, code, _, type, _, length, bytes, _, context in
                    guard let context else { return }
                    let query = Unmanaged<Query>.fromOpaque(context).takeUnretainedValue()
                    guard code == kDNSServiceErr_NoError else {
                        query.finish(.failure(code == kDNSServiceErr_Timeout ? KerberosError.timedOut : .kdcUnreachable)); return
                    }
                    guard type == kDNSServiceType_SRV, let bytes else { return }
                    query.receive(flags, UnsafeRawBufferPointer(start: bytes, count: Int(length)))
                }, Unmanaged.passUnretained(self).toOpaque())
            // 注册失败时输出参数未定义；只接管成功返回的句柄。
            guard code == kDNSServiceErr_NoError, let initialized else { finish(.failure(KerberosError.kdcUnreachable)); return }
            service = initialized
            do { try reply.check() } catch { finish(.failure(error)); return }
            guard DNSServiceSetDispatchQueue(initialized, queue) == kDNSServiceErr_NoError else {
                finish(.failure(KerberosError.kdcUnreachable)); return
            }
        }
    }

    func stop(_ error: any Error) {
        reply.finish(.failure(error))
        queue.async { self.cleanUp() }
    }

    private func receive(_ flags: DNSServiceFlags, _ bytes: UnsafeRawBufferPointer) {
        do {
            try reply.check()
            let record = try SRVRecord.decode(bytes)
            if flags & UInt32(kDNSServiceFlagsAdd) != 0 {
                if !answers.contains(record) { answers.append(record) }
                guard answers.count <= 512 else { throw KerberosError.malformedSRV }
            } else { answers.removeAll { $0 == record } }
            if flags & UInt32(kDNSServiceFlagsMoreComing) == 0 { finish(.success(answers)) }
        } catch { finish(.failure(error)) }
    }

    private func finish(_ result: Result<[SRVRecord], any Error>) {
        reply.finish(result)
        cleanUp()
    }

    private func cleanUp() {
        if let service { DNSServiceRefDeallocate(service); self.service = nil }
        answers.removeAll()
    }
}
