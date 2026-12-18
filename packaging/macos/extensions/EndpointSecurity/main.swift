// Costorah Guard Endpoint Security client: Claude Code, Cursor's agent and everything they start may not change
// agent config files or Costorah's own files, may not read Costorah's secrets, and may not signal the Costorah
// service. It follows processes as they start (fork and exec) to know which ones are guarded.
//
// Policy: GuardPolicy.fallback, or /Library/Application Support/Costorah/guard-policy.json when an administrator
// writes one (`sudo aineb-agent ext policy > ...`). That folder is protected too. Checked again every minute.
//
// Decisions are logged: log stream --predicate 'subsystem == "com.costorah.guard.es"'

import EndpointSecurity
import Foundation
import os.log

let esLog = OSLog(subsystem: "com.costorah.guard.es", category: "es")
let policyFile = "/Library/Application Support/Costorah/guard-policy.json"

// GUESS: kernel open flags as in <sys/fcntl.h>
let FWRITE_FLAG: Int32 = 0x0002
let O_APPEND_FLAG: Int32 = 0x0008
let O_TRUNC_FLAG: Int32 = 0x0400

final class Guard {
    private let lock = NSLock()
    private var policy = GuardPolicy.fallback
    private var policyStamp: Date?
    /// pid -> (executable, guarded), filled as processes start; others are looked up when first seen
    private var procs: [pid_t: (path: String, guarded: Bool)] = [:]

    func reloadPolicy(client: OpaquePointer) {
        let attrs = try? FileManager.default.attributesOfItem(atPath: policyFile)
        let stamp = attrs?[.modificationDate] as? Date
        lock.lock()
        let changed = stamp != policyStamp
        lock.unlock()
        guard changed else { return }
        let next = (try? Data(contentsOf: URL(fileURLWithPath: policyFile))).flatMap(GuardPolicy.decode) ?? GuardPolicy.fallback
        lock.lock()
        policy = next
        policyStamp = stamp
        procs.removeAll()
        lock.unlock()
        es_clear_cache(client)
        os_log("policy loaded (%{public}@)", log: esLog, type: .info, stamp == nil ? "built in" : policyFile)
    }

    private var current: GuardPolicy {
        lock.lock()
        defer { lock.unlock() }
        return policy
    }

    func isGuarded(_ pid: pid_t) -> Bool {
        lock.lock()
        if let known = procs[pid] {
            lock.unlock()
            return known.guarded
        }
        lock.unlock()
        let chain = processChain(pid)
        let g = current.guarded(chain: chain)
        lock.lock()
        procs[pid] = (chain.first?.path ?? "", g)
        lock.unlock()
        return g
    }

    func pathOf(_ pid: pid_t) -> String? {
        lock.lock()
        let known = procs[pid]?.path
        lock.unlock()
        return known ?? procPath(pid)
    }

    func forked(child: pid_t, parent: pid_t, path: String) {
        let g = isGuarded(parent)
        lock.lock()
        procs[child] = (path, g)
        lock.unlock()
    }

    func execed(pid: pid_t, ppid: pid_t, image: ProcInfo) {
        let before = isGuarded(pid)
        let g = current.guardedAfterExec(newImage: image, parentPath: pathOf(ppid), alreadyGuarded: before)
        lock.lock()
        procs[pid] = (image.path, g)
        lock.unlock()
    }

    func exited(_ pid: pid_t) {
        lock.lock()
        procs.removeValue(forKey: pid)
        lock.unlock()
    }

    /// nil: allow. Otherwise the reason for refusing.
    func fileVerdict(pid: pid_t, paths: [String], write: Bool, read: Bool) -> String? {
        let p = current
        let hidden = paths.first(where: { p.isHidden($0) })
        let protected = write ? paths.first(where: { p.isProtected($0) }) : nil
        guard hidden != nil || protected != nil else { return nil }
        guard isGuarded(pid) else { return nil }
        if let h = hidden, read || write { return "\(h) is not readable by agents" }
        if let pr = protected { return "\(pr) is protected from agents" }
        return nil
    }

    /// A guarded process may not signal the Costorah service (the hooks it runs are guarded too, and may be signalled).
    func signalVerdict(sender: pid_t, target: pid_t, targetPath: String) -> String? {
        guard baseName(targetPath) == "aineb-agent", isGuarded(sender), !isGuarded(target) else { return nil }
        return "agents may not signal the Costorah service"
    }

    func touchesProtected(_ paths: [String]) -> Bool {
        let p = current
        return paths.contains { p.isProtected($0) || p.isHidden($0) }
    }
}

func str(_ t: es_string_token_t) -> String {
    guard let data = t.data, t.length > 0 else { return "" }
    return String(decoding: UnsafeRawBufferPointer(start: data, count: t.length), as: UTF8.self)
}

func path(_ f: UnsafeMutablePointer<es_file_t>) -> String { str(f.pointee.path) }

func pid(_ p: UnsafeMutablePointer<es_process_t>) -> pid_t { pid_t(bitPattern: p.pointee.audit_token.val.5) }

func execArgs(_ exec: UnsafePointer<es_event_exec_t>) -> [String] {
    let n = es_exec_arg_count(exec)
    return (0..<n).map { str(es_exec_arg(exec, $0)) }
}

let guardState = Guard()

func handle(_ client: OpaquePointer, _ msg: UnsafePointer<es_message_t>) {
    let m = msg.pointee
    let who = pid(m.process)
    var paths: [String] = []
    var write = true
    var read = false

    switch m.event_type {
    case ES_EVENT_TYPE_NOTIFY_FORK:
        let child = m.event.fork.child
        guardState.forked(child: pid(child), parent: who, path: path(child.pointee.executable))
        return
    case ES_EVENT_TYPE_NOTIFY_EXEC:
        let target = m.event.exec.target
        let image = path(target.pointee.executable)
        let args = baseName(image).hasPrefix("node") ? withUnsafePointer(to: m.event.exec) { execArgs($0) } : []
        guardState.execed(pid: pid(target), ppid: target.pointee.ppid, image: ProcInfo(path: image, args: args))
        return
    case ES_EVENT_TYPE_NOTIFY_EXIT:
        guardState.exited(who)
        return
    case ES_EVENT_TYPE_AUTH_OPEN:
        let flags = m.event.open.fflag
        let p = path(m.event.open.file)
        write = flags & (FWRITE_FLAG | O_APPEND_FLAG | O_TRUNC_FLAG) != 0
        read = true
        let reason = guardState.fileVerdict(pid: who, paths: [p], write: write, read: read)
        if let reason = reason {
            os_log("blocked pid %d opening %{public}@: %{public}@", log: esLog, type: .default, who, p, reason)
        }
        // a file that is not protected may be cached; a protected one never, since the same program may be guarded
        // in one process and not in another
        es_respond_flags_result(client, msg, reason == nil ? UInt32.max : 0, reason == nil && !guardState.touchesProtected([p]))
        return
    case ES_EVENT_TYPE_AUTH_RENAME:
        let e = m.event.rename
        paths.append(path(e.source))
        if e.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
            paths.append(path(e.destination.existing_file))
        } else {
            paths.append(path(e.destination.new_path.dir) + "/" + str(e.destination.new_path.filename))
        }
    case ES_EVENT_TYPE_AUTH_UNLINK:
        paths.append(path(m.event.unlink.target))
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        paths.append(path(m.event.truncate.target))
    case ES_EVENT_TYPE_AUTH_LINK:
        // a hard link to a protected file would be a second, unprotected name for it
        paths.append(path(m.event.link.source))
        paths.append(path(m.event.link.target_dir) + "/" + str(m.event.link.target_filename))
    case ES_EVENT_TYPE_AUTH_CREATE:
        let e = m.event.create
        if e.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
            paths.append(path(e.destination.existing_file))
        } else {
            paths.append(path(e.destination.new_path.dir) + "/" + str(e.destination.new_path.filename))
        }
    case ES_EVENT_TYPE_AUTH_CLONE:
        paths.append(path(m.event.clone.source))
        paths.append(path(m.event.clone.target_dir) + "/" + str(m.event.clone.target_name))
    case ES_EVENT_TYPE_AUTH_SIGNAL:
        let target = m.event.signal.target
        let reason = guardState.signalVerdict(sender: who, target: pid(target), targetPath: path(target.pointee.executable))
        if let reason = reason {
            os_log("blocked pid %d sending signal %d: %{public}@", log: esLog, type: .default, who, m.event.signal.sig, reason)
        }
        es_respond_auth_result(client, msg, reason == nil ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        return
    default:
        if m.action_type == ES_ACTION_TYPE_AUTH {
            es_respond_auth_result(client, msg, ES_AUTH_RESULT_ALLOW, false)
        }
        return
    }

    let reason = guardState.fileVerdict(pid: who, paths: paths, write: write, read: read)
    if let reason = reason {
        os_log("blocked pid %d: %{public}@", log: esLog, type: .default, who, reason)
    }
    // an answer about a file that is not protected holds for every process, so it may be cached
    let cache = reason == nil && !guardState.touchesProtected(paths)
    es_respond_auth_result(client, msg, reason == nil ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, cache)
}

var client: OpaquePointer?
let created = es_new_client(&client) { c, msg in handle(c, msg) }
guard created == ES_NEW_CLIENT_RESULT_SUCCESS, let es = client else {
    // ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: Full Disk Access is not granted yet
    // ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: the build lacks the Endpoint Security entitlement
    os_log("could not start the Endpoint Security client: %d", log: esLog, type: .error, created.rawValue)
    exit(1)
}

if let me = procPath(getpid()) {
    es_mute_path(es, me, ES_MUTE_PATH_TYPE_LITERAL)
}
guardState.reloadPolicy(client: es)

let events: [es_event_type_t] = [
    ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT,
    ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK, ES_EVENT_TYPE_AUTH_TRUNCATE,
    ES_EVENT_TYPE_AUTH_LINK, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_SIGNAL,
]
guard es_subscribe(es, events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
    os_log("could not subscribe to Endpoint Security events", log: esLog, type: .error)
    exit(1)
}

let timer = DispatchSource.makeTimerSource(queue: .global())
timer.schedule(deadline: .now() + 60, repeating: 60)
timer.setEventHandler { guardState.reloadPolicy(client: es) }
timer.resume()

os_log("Costorah Guard Endpoint Security client running", log: esLog, type: .info)
dispatchMain()
