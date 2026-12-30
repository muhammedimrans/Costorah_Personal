// What the Costorah Guard extensions enforce, and the decisions they make. Foundation only, so it is tested on its own
// (Shared/Tests/main.swift) without the Network Extension or Endpoint Security frameworks.
//
// The host app gets the policy from `aineb-agent ext policy` (JSON, snake_case keys) and hands it to the network
// filter. The Endpoint Security client uses `GuardPolicy.fallback`, or /Library/Application Support/Costorah/
// guard-policy.json when an administrator puts one there. Keep the lists in `fallback` the same as in
// crates/aineb-agent/src/macext.rs (a test there checks it).

import Foundation

public struct GuardPolicy: Codable, Equatable {
    public var version: Int
    /// egress mode from `aineb-agent egress mode`; "off" lets guarded processes reach every host
    public var mode: String
    /// hosts guarded processes may reach: exact names, or "*.example.com" for subdomains
    public var allow: [String]
    /// programs that are guarded themselves, with everything they start (by file name)
    public var guardedExecutables: [String]
    /// apps whose own processes are left alone but whose other descendants are guarded (terminal commands, MCP
    /// servers), matched as a part of the executable path, e.g. "/Cursor.app/"
    public var childGuardApps: [String]
    /// a node process is guarded when one of its arguments contains one of these
    public var guardedNodeArgs: [String]
    /// files protected in any folder, as path endings (".claude/settings.json")
    public var protectedSuffixes: [String]
    /// files and folders protected in each user's home ("~/Library/Application Support/Costorah") or absolute
    public var protectedPrefixes: [String]
    /// files guarded processes may not even read (the device key and stored secrets), "~/" or absolute
    public var hiddenPrefixes: [String]
    /// the Costorah service's port on loopback
    public var servicePort: Int

    public static let fallback = GuardPolicy(
        version: 1,
        mode: "tainted",
        allow: ["localhost", "127.0.0.1", "::1", "github.com", "*.github.com", "*.githubusercontent.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "crates.io", "*.crates.io", "api.anthropic.com"],
        guardedExecutables: ["claude", "cursor-agent"],
        childGuardApps: ["/Cursor.app/", "/Claude.app/"],
        guardedNodeArgs: ["@anthropic-ai/claude-code", "claude-code/cli"],
        protectedSuffixes: [".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json", ".cursor/mcp.json", ".mcp.json", ".codex/hooks.json", ".config/opencode/plugins/costorah.js", ".config/opencode/plugins/costorah-v2.js"],
        protectedPrefixes: ["~/Library/Application Support/Costorah", "~/Library/Application Support/Claude/claude_desktop_config.json", "~/Library/LaunchAgents/com.costorah.agent.plist", "/usr/local/bin/aineb-agent", "/opt/homebrew/bin/aineb-agent", "/Library/Application Support/Costorah"],
        hiddenPrefixes: ["~/Library/Application Support/Costorah/secrets.json", "~/Library/Application Support/Costorah/device.key", "~/Library/Application Support/Costorah/phone-key.json"],
        servicePort: 7460
    )

    public static func decode(_ data: Data) -> GuardPolicy? {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try? d.decode(GuardPolicy.self, from: data)
    }
}

// MARK: hosts

/// Lower case, no trailing dot, no port, no brackets (same as egress.rs `clean_host`).
public func cleanHost(_ h: String) -> String {
    var s = h.trimmingCharacters(in: .whitespaces).lowercased()
    while s.hasSuffix(".") { s.removeLast() }
    if s.hasPrefix("["), let end = s.firstIndex(of: "]") {
        return String(s[s.index(after: s.startIndex)..<end])
    }
    if s.filter({ $0 == ":" }).count == 1, let colon = s.firstIndex(of: ":") {
        return String(s[..<colon])
    }
    return s
}

public func hostMatches(_ pattern: String, _ host: String) -> Bool {
    let p = cleanHost(pattern)
    let h = cleanHost(host)
    if p.hasPrefix("*.") {
        let base = String(p.dropFirst(2))
        return h.count > base.count + 1 && h.hasSuffix("." + base)
    }
    return p == h
}

extension GuardPolicy {
    public func hostAllowed(_ host: String) -> Bool {
        mode == "off" || allow.contains { hostMatches($0, host) }
    }

    /// Ports a guarded process may use to a host on the list (the Linux hard lock allows the same).
    public func portAllowed(_ port: Int) -> Bool {
        port == 443 || port == 80
    }
}

public func isLoopback(_ ip: String) -> Bool {
    let h = cleanHost(ip)
    let n = normalizeIP(h)
    return h == "localhost" || n == "::1" || n.hasPrefix("127.")
}

// MARK: which processes are guarded

public func baseName(_ path: String) -> String {
    path.split(separator: "/").last.map(String.init) ?? path
}

/// One process in a chain from a process up to its ancestors.
public struct ProcInfo: Equatable {
    public var path: String
    public var args: [String]
    public init(path: String, args: [String] = []) {
        self.path = path
        self.args = args
    }
}

extension GuardPolicy {
    func guardedSelf(_ p: ProcInfo) -> Bool {
        let name = baseName(p.path)
        if guardedExecutables.contains(name) { return true }
        if name == "node" || name.hasPrefix("node") {
            return p.args.contains { a in guardedNodeArgs.contains { a.contains($0) } }
        }
        return false
    }

    /// chain[0] is the process, chain[1] its parent, and so on.
    public func guarded(chain: [ProcInfo]) -> Bool {
        for (i, p) in chain.enumerated() {
            if guardedSelf(p) { return true }
            if i > 0 {
                for app in childGuardApps where p.path.contains(app) && !chain[i - 1].path.contains(app) {
                    return true
                }
            }
        }
        return false
    }

    /// For the Endpoint Security client, which follows processes as they start: is a new program guarded?
    public func guardedAfterExec(newImage: ProcInfo, parentPath: String?, alreadyGuarded: Bool) -> Bool {
        if alreadyGuarded || guardedSelf(newImage) { return true }
        if let pp = parentPath {
            return childGuardApps.contains { pp.contains($0) && !newImage.path.contains($0) }
        }
        return false
    }
}

// MARK: protected files

/// The home folder a path is in: /Users/NAME or /var/root.
func homeOf(_ path: String) -> String? {
    let parts = path.split(separator: "/", omittingEmptySubsequences: false)
    if parts.count > 2 && parts[1] == "Users" && !parts[2].isEmpty { return "/Users/\(parts[2])" }
    if path.hasPrefix("/var/root/") || path.hasPrefix("/private/var/root/") { return path.hasPrefix("/private") ? "/private/var/root" : "/var/root" }
    return nil
}

func underOrAt(_ path: String, _ prefix: String) -> Bool {
    path == prefix || path.hasPrefix(prefix.hasSuffix("/") ? prefix : prefix + "/")
}

func matchesPrefix(_ path: String, _ prefixes: [String]) -> Bool {
    for p in prefixes {
        if p.hasPrefix("~/") {
            guard let home = homeOf(path) else { continue }
            if underOrAt(path, home + "/" + String(p.dropFirst(2))) { return true }
        } else if underOrAt(path, p) || underOrAt(path, "/private" + p) {
            return true
        }
    }
    return false
}

func trimSlashes(_ raw: String) -> String {
    var path = raw
    while path.count > 1 && path.hasSuffix("/") { path.removeLast() }
    return path
}

extension GuardPolicy {
    /// Guarded processes may read these but not change, replace, delete or create them.
    public func isProtected(_ rawPath: String) -> Bool {
        let path = trimSlashes(rawPath)
        if protectedSuffixes.contains(where: { path.hasSuffix("/" + $0) }) { return true }
        return matchesPrefix(path, protectedPrefixes) || matchesPrefix(path, hiddenPrefixes)
    }

    /// Guarded processes may not open these at all.
    public func isHidden(_ rawPath: String) -> Bool {
        matchesPrefix(trimSlashes(rawPath), hiddenPrefixes)
    }
}

/// An IP address as text in one form: lower case, no zone, IPv4-mapped IPv6 as plain IPv4.
public func normalizeIP(_ ip: String) -> String {
    var s = cleanHost(ip)
    if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
    if s.hasPrefix("::ffff:") && s.contains(".") { s = String(s.dropFirst(7)) }
    return s
}

// MARK: reading the destination from the first bytes of a connection

public enum Peek: Equatable {
    case host(String)
    /// not enough bytes yet
    case needMore
    /// not TLS or HTTP, or no name in it
    case unknown
}

func be16(_ d: [UInt8], _ i: Int) -> Int { Int(d[i]) << 8 | Int(d[i + 1]) }

/// The server name (SNI) in a TLS ClientHello.
public func tlsServerName(_ d: [UInt8]) -> Peek {
    guard d.count >= 6 else { return d.isEmpty || d[0] == 0x16 ? .needMore : .unknown }
    guard d[0] == 0x16, d[1] == 0x03 else { return .unknown }
    let recordLen = be16(d, 3)
    guard d[5] == 0x01 else { return .unknown }
    // a ClientHello can span records; read what the first record holds
    let end = 5 + recordLen
    if d.count < 9 { return .needMore }
    var i = 9 + 2 + 32 // handshake header, version, random
    func need(_ n: Int) -> Bool { i + n <= min(d.count, end) }
    guard need(1) else { return d.count < end ? .needMore : .unknown }
    i += 1 + Int(d[i]) // session id
    guard need(2) else { return d.count < end ? .needMore : .unknown }
    i += 2 + be16(d, i) // cipher suites
    guard need(1) else { return d.count < end ? .needMore : .unknown }
    i += 1 + Int(d[i]) // compression methods
    guard need(2) else { return d.count < end ? .needMore : .unknown }
    let extEnd = i + 2 + be16(d, i)
    i += 2
    while i + 4 <= extEnd {
        guard need(4) else { return .needMore }
        let type = be16(d, i)
        let len = be16(d, i + 2)
        i += 4
        guard need(len) else { return d.count < end ? .needMore : .unknown }
        if type == 0 {
            // server_name_list: length, then entries of (type, length, name)
            var j = i + 2
            while j + 3 <= i + len {
                let nameType = d[j]
                let nameLen = be16(d, j + 1)
                j += 3
                guard j + nameLen <= i + len else { return .unknown }
                if nameType == 0 {
                    let name = String(decoding: d[j..<(j + nameLen)], as: UTF8.self)
                    return name.isEmpty ? .unknown : .host(cleanHost(name))
                }
                j += nameLen
            }
            return .unknown
        }
        i += len
    }
    return .unknown
}

/// The Host header of a plain HTTP request.
public func httpHost(_ d: [UInt8]) -> Peek {
    let methods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT "]
    let start = String(decoding: d.prefix(8), as: UTF8.self)
    guard methods.contains(where: { start.hasPrefix($0) || $0.hasPrefix(start) }) else { return .unknown }
    let text = String(decoding: d, as: UTF8.self)
    guard let headEnd = text.range(of: "\r\n\r\n") else { return d.count < 16384 ? .needMore : .unknown }
    for line in text[..<headEnd.lowerBound].components(separatedBy: "\r\n").dropFirst() {
        let lower = line.lowercased()
        if lower.hasPrefix("host:") {
            let v = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
            return v.isEmpty ? .unknown : .host(cleanHost(v))
        }
    }
    return .unknown
}

public func outboundHost(_ d: [UInt8]) -> Peek {
    if let first = d.first, first == 0x16 { return tlsServerName(d) }
    if d.isEmpty { return .needMore }
    return httpHost(d)
}

// MARK: process arguments (sysctl KERN_PROCARGS2 layout)

/// Arguments from a KERN_PROCARGS2 buffer: argc (Int32), the executable path, padding NULs, then argv.
public func parseProcArgs(_ buf: [UInt8]) -> [String] {
    guard buf.count >= 4 else { return [] }
    let argc = Int(buf[0]) | Int(buf[1]) << 8 | Int(buf[2]) << 16 | Int(buf[3]) << 24
    var i = 4
    while i < buf.count && buf[i] != 0 { i += 1 } // executable path
    while i < buf.count && buf[i] == 0 { i += 1 }
    var args: [String] = []
    while args.count < argc && i < buf.count {
        var j = i
        while j < buf.count && buf[j] != 0 { j += 1 }
        args.append(String(decoding: buf[i..<j], as: UTF8.self))
        i = j + 1
    }
    return args
}
