// Costorah Guard network filter: connections from Claude Code, Cursor's agent and everything they start may only go
// to hosts on the egress allowlist (`aineb-agent egress`), on ports 80 and 443. Other processes are not touched.
//
// How a connection is judged:
//   - not from a guarded process, or the egress mode is "off": allowed
//   - to loopback: allowed (the Costorah service and local dev servers)
//   - other ports: dropped
//   - an IP address on the list: allowed
//   - the system gave a host name (Network.framework, URLSession): the name must be on the list and resolve to the
//     address the connection goes to
//   - otherwise (curl, python, node sockets), TCP only: the first bytes are read for the TLS server name or the HTTP
//     Host header, which must be on the list and resolve to that address; anything else is dropped
//
// Decisions are logged: log stream --predicate 'subsystem == "com.costorah.guard.filter"'

import Foundation
import NetworkExtension
import os.log

let filterLog = OSLog(subsystem: "com.costorah.guard.filter", category: "filter")

final class FilterDataProvider: NEFilterDataProvider {
    private let lock = NSLock()
    private var policy = GuardPolicy.fallback
    private var flows: [UUID: (who: String, ip: String)] = [:]
    private var observer: NSKeyValueObservation?
    private let checks = DispatchQueue(label: "com.costorah.guard.filter.checks", attributes: .concurrent)

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        loadPolicy()
        observer = observe(\.filterConfiguration, options: [.new]) { [weak self] _, _ in self?.loadPolicy() }
        let outbound = NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0, protocol: .any, direction: .outbound)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: outbound, action: .filterData)], defaultAction: .allow)
        apply(settings) { error in
            if let error = error {
                os_log("could not apply the filter settings: %{public}@", log: filterLog, type: .error, error.localizedDescription)
            }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        observer = nil
        completionHandler()
    }

    private func loadPolicy() {
        let data = filterConfiguration.vendorConfiguration?["policy"] as? Data
        let next = data.flatMap(GuardPolicy.decode) ?? GuardPolicy.fallback
        lock.lock()
        policy = next
        lock.unlock()
        os_log("policy: mode %{public}@, %d hosts", log: filterLog, type: .info, next.mode, next.allow.count)
    }

    private var current: GuardPolicy {
        lock.lock()
        defer { lock.unlock() }
        return policy
    }

    private func sourcePid(_ flow: NEFilterFlow) -> pid_t? {
        if #available(macOS 13.0, *), let token = flow.sourceProcessAuditToken, let pid = pidFromAuditToken(token) {
            return pid
        }
        return flow.sourceAppAuditToken.flatMap(pidFromAuditToken)
    }

    private func refused(_ who: String, _ dest: String, _ why: String) {
        os_log("blocked %{public}@ -> %{public}@ (%{public}@)", log: filterLog, type: .default, who, dest, why)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow, let endpoint = socket.remoteEndpoint as? NWHostEndpoint else {
            return .allow()
        }
        let p = current
        let ip = endpoint.hostname
        if p.mode == "off" || isLoopback(ip) { return .allow() }
        guard let pid = sourcePid(flow) else { return .allow() }
        let chain = processChain(pid)
        guard p.guarded(chain: chain) else { return .allow() }
        let who = baseName(chain.first?.path ?? "pid \(pid)")
        let port = Int(endpoint.port) ?? 0
        guard p.portAllowed(port) else {
            refused(who, "\(ip):\(port)", "port \(port) is not allowed")
            return .drop()
        }
        if p.hostAllowed(ip) { return .allow() }
        if let name = socket.remoteHostname, !name.isEmpty {
            guard p.hostAllowed(name) else {
                refused(who, name, "not on the allowlist")
                return .drop()
            }
            checks.async {
                let ok = resolves(name, to: ip)
                if !ok { self.refused(who, "\(name) at \(ip)", "the name does not resolve to that address") }
                self.resumeFlow(flow, with: ok ? NEFilterNewFlowVerdict.allow() : NEFilterNewFlowVerdict.drop())
            }
            return .pause()
        }
        guard socket.socketProtocol == IPPROTO_TCP else {
            refused(who, ip, "no host name on a non-TCP connection")
            return .drop()
        }
        lock.lock()
        flows[flow.identifier] = (who, ip)
        lock.unlock()
        return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 2048)
    }

    private func take(_ flow: NEFilterFlow) -> (who: String, ip: String) {
        lock.lock()
        defer { lock.unlock() }
        return flows.removeValue(forKey: flow.identifier) ?? ("?", "?")
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        let p = current
        switch outboundHost([UInt8](readBytes)) {
        case .needMore where readBytes.count < 16384:
            // GUESS: with passBytes 0 the next call hands over the same first bytes plus more, up to peekBytes
            return NEFilterDataVerdict(passBytes: 0, peekBytes: min(16384, max(2048, readBytes.count * 2)))
        case .host(let name) where p.hostAllowed(name):
            let (who, ip) = take(flow)
            checks.async {
                let ok = resolves(name, to: ip)
                if !ok { self.refused(who, "\(name) at \(ip)", "the name does not resolve to that address") }
                self.resumeFlow(flow, with: ok ? NEFilterDataVerdict.allow() : NEFilterDataVerdict.drop())
            }
            return .pause()
        case .host(let name):
            refused(take(flow).who, name, "not on the allowlist")
            return .drop()
        default:
            let (who, ip) = take(flow)
            refused(who, ip, "no host name in the first bytes")
            return .drop()
        }
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        _ = take(flow)
        return .drop()
    }
}
