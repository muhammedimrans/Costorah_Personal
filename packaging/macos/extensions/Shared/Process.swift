// Process lookups shared by both extensions (Darwin only; the decisions themselves are in Policy.swift).

import Darwin
import Foundation

/// The executable of a running process.
func procPath(_ pid: pid_t) -> String? {
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let n = proc_pidpath(pid, &buf, UInt32(buf.count))
    return n > 0 ? String(cString: buf) : nil
}

func parentPid(_ pid: pid_t) -> pid_t? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
    return info.kp_eproc.e_ppid
}

func procArgs(_ pid: pid_t) -> [String] {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, u_int(mib.count), &buf, &size, nil, 0) == 0 else { return [] }
    return parseProcArgs(Array(buf.prefix(size)))
}

/// The process and its ancestors, nearest first. Arguments are read only for node, where they say which program runs.
func processChain(_ pid: pid_t) -> [ProcInfo] {
    var chain: [ProcInfo] = []
    var seen = Set<pid_t>()
    var cur = pid
    while cur > 1 && chain.count < 32 && !seen.contains(cur) {
        seen.insert(cur)
        guard let path = procPath(cur) else { break }
        chain.append(ProcInfo(path: path, args: baseName(path).hasPrefix("node") ? procArgs(cur) : []))
        guard let pp = parentPid(cur) else { break }
        cur = pp
    }
    return chain
}

/// The pid in an audit_token_t (its sixth word), from the token's bytes.
func pidFromAuditToken(_ data: Data) -> pid_t? {
    guard data.count >= 8 * 4 else { return nil }
    return data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 5 * 4, as: pid_t.self) }
}

/// Does `host` resolve, on this Mac, to `ip`? A guarded process names a host in its TLS or HTTP request; this checks
/// that the connection really goes to that host, so a name on the list cannot be put on a connection to another server.
func resolves(_ host: String, to ip: String) -> Bool {
    var hints = addrinfo()
    hints.ai_socktype = SOCK_STREAM
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return false }
    defer { freeaddrinfo(first) }
    let want = normalizeIP(ip)
    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let a = cur {
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        if getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0,
           normalizeIP(String(cString: buf)) == want {
            return true
        }
        cur = a.pointee.ai_next
    }
    return false
}
