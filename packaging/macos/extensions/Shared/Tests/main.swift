// Tests for Shared/Policy.swift. Built and run by `build.sh --check` (CI, macOS):
//   swiftc Shared/Policy.swift Shared/Tests/main.swift -o policy-tests && ./policy-tests

import Foundation

var failures = 0
func check(_ ok: Bool, _ what: String, line: Int = #line) {
    if !ok {
        failures += 1
        print("FAIL line \(line): \(what)")
    }
}

let p = GuardPolicy.fallback

// hosts
check(hostMatches("github.com", "GitHub.com."), "exact host, any case")
check(hostMatches("*.github.com", "api.github.com"), "subdomain")
check(!hostMatches("*.github.com", "github.com"), "*. needs a subdomain")
check(!hostMatches("*.github.com", "evilgithub.com"), "not a suffix trick")
check(cleanHost("[::1]:443") == "::1" && cleanHost("example.com:8080") == "example.com", "clean host")
check(p.hostAllowed("api.anthropic.com") && !p.hostAllowed("webhook.site"), "fallback list")
var off = p
off.mode = "off"
check(off.hostAllowed("webhook.site"), "mode off allows every host")
check(isLoopback("127.0.0.1") && isLoopback("::1") && !isLoopback("10.0.0.1"), "loopback")
check(p.portAllowed(443) && !p.portAllowed(22), "ports")

// guarded processes
check(p.guarded(chain: [ProcInfo(path: "/usr/bin/curl"), ProcInfo(path: "/bin/zsh"), ProcInfo(path: "/Users/k/.local/bin/claude")]), "curl started by Claude Code")
check(p.guarded(chain: [ProcInfo(path: "/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"])]), "npm Claude Code")
check(!p.guarded(chain: [ProcInfo(path: "/opt/homebrew/bin/node", args: ["node", "server.js"])]), "other node programs")
let helper = "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)"
check(!p.guarded(chain: [ProcInfo(path: helper), ProcInfo(path: "/Applications/Cursor.app/Contents/MacOS/Cursor")]), "Cursor itself is left alone")
check(p.guarded(chain: [ProcInfo(path: "/usr/bin/curl"), ProcInfo(path: "/bin/zsh"), ProcInfo(path: helper), ProcInfo(path: "/Applications/Cursor.app/Contents/MacOS/Cursor")]), "a command Cursor starts")
check(!p.guarded(chain: [ProcInfo(path: "/usr/bin/curl"), ProcInfo(path: "/bin/zsh"), ProcInfo(path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")]), "your own terminal")
check(p.guardedAfterExec(newImage: ProcInfo(path: "/usr/bin/python3"), parentPath: helper, alreadyGuarded: false), "exec under Cursor")
check(!p.guardedAfterExec(newImage: ProcInfo(path: helper), parentPath: "/Applications/Cursor.app/Contents/MacOS/Cursor", alreadyGuarded: false), "Cursor's own helper")
check(p.guardedAfterExec(newImage: ProcInfo(path: "/bin/ls"), parentPath: "/bin/zsh", alreadyGuarded: true), "stays guarded")

// protected files
check(p.isProtected("/Users/khan/.claude/settings.json"), "user settings")
check(p.isProtected("/Users/khan/code/app/.claude/settings.local.json"), "project settings")
check(p.isProtected("/Users/khan/code/app/.mcp.json") && p.isProtected("/Users/khan/.cursor/hooks.json"), "MCP and Cursor files")
check(p.isProtected("/Users/khan/Library/Application Support/Costorah/egress.json"), "state folder")
check(p.isProtected("/Users/khan/Library/Application Support/Costorah"), "the folder itself")
check(p.isProtected("/opt/homebrew/bin/aineb-agent") && p.isProtected("/private/Library/Application Support/Costorah/x"), "program and system folder")
check(!p.isProtected("/Users/khan/.claude.json"), "Claude Code's own state stays writable")
check(!p.isProtected("/Users/khan/code/app/src/main.rs"), "ordinary files")
check(!p.isProtected("/Users/khan/Library/Application Support/CostorahOther/x"), "prefix on a folder boundary")

check(p.isHidden("/Users/khan/Library/Application Support/Costorah/secrets.json") && !p.isHidden("/Users/khan/Library/Application Support/Costorah/token"), "hidden files")
check(normalizeIP("::FFFF:93.184.216.34") == "93.184.216.34" && normalizeIP("fe80::1%en0") == "fe80::1", "IP forms")
check(isLoopback("::ffff:127.0.0.1"), "mapped loopback")

// peeking at the first bytes
func be(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 0xff), UInt8(v & 0xff)] }
func clientHello(_ name: String, extraBefore: Int = 0) -> [UInt8] {
    let n = Array(name.utf8)
    let sni: [UInt8] = [0x00, 0x00] + be(n.count + 5) + be(n.count + 3) + [0x00] + be(n.count) + n
    let padding: [UInt8] = extraBefore > 0 ? [0x00, 0x15] + be(extraBefore) + [UInt8](repeating: 0, count: extraBefore) : []
    let exts = padding + sni
    var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 7, count: 32) + [0x00] + [0x00, 0x02, 0x13, 0x01] + [0x01, 0x00]
    body += be(exts.count) + exts
    let hs: [UInt8] = [0x01, 0x00] + be(body.count) + body
    return [0x16, 0x03, 0x01] + be(hs.count) + hs
}
check(outboundHost(clientHello("api.anthropic.com")) == .host("api.anthropic.com"), "SNI")
check(outboundHost(clientHello("Webhook.Site", extraBefore: 600)) == .host("webhook.site"), "SNI after other extensions")
let full = clientHello("example.com", extraBefore: 900)
check(outboundHost(Array(full.prefix(300))) == .needMore, "a partial ClientHello asks for more")
check(outboundHost(Array("GET /x HTTP/1.1\r\nHost: deb.debian.org\r\nAccept: */*\r\n\r\n".utf8)) == .host("deb.debian.org"), "HTTP Host")
check(outboundHost(Array("GET /x HTTP/1.1\r\nHost: deb.de".utf8)) == .needMore, "partial HTTP head")
check(outboundHost(Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)) == .unknown, "other protocols")
check(outboundHost([0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 0, 0]) == .unknown, "not a ClientHello")

// policy JSON from `aineb-agent ext policy`
let json = """
{"version":1,"mode":"deny","allow":["example.com"],"guarded_executables":["claude"],"child_guard_apps":[],"guarded_node_args":[],"protected_suffixes":[".mcp.json"],"protected_prefixes":[],"hidden_prefixes":[],"service_port":7460}
"""
let decoded = GuardPolicy.decode(Data(json.utf8))
check(decoded?.mode == "deny" && decoded?.allow == ["example.com"] && decoded?.servicePort == 7460, "decode the agent's policy")
check(GuardPolicy.decode(Data("{}".utf8)) == nil, "an incomplete policy is refused")

// KERN_PROCARGS2
var buf: [UInt8] = [2, 0, 0, 0] + Array("/opt/homebrew/bin/node".utf8) + [0, 0, 0]
buf += Array("node".utf8) + [0] + Array("/x/@anthropic-ai/claude-code/cli.js".utf8) + [0] + Array("PATH=/bin".utf8) + [0]
check(parseProcArgs(buf) == ["node", "/x/@anthropic-ai/claude-code/cli.js"], "process arguments")

if failures > 0 {
    print("\(failures) check(s) failed")
    exit(1)
}
print("policy tests passed")
