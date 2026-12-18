// Costorah Guard.app: installs the two system extensions and turns the network filter on, then keeps the filter's
// policy in step with `aineb-agent egress` (checked every minute while the app runs; the filter keeps the last policy
// when it quits).
//
//   open "/Applications/Costorah Guard.app"                                  install and turn on
//   "/Applications/Costorah Guard.app/Contents/MacOS/Costorah Guard" --deactivate   turn off and remove

import Foundation
import NetworkExtension
import SystemExtensions

let filterID = "com.costorah.guard.filter"
let esID = "com.costorah.guard.es"
let deactivate = CommandLine.arguments.contains("--deactivate")

func say(_ s: String) {
    FileHandle.standardError.write(("Costorah Guard: " + s + "\n").data(using: .utf8)!)
    NSLog("Costorah Guard: %@", s)
}

/// The policy from `aineb-agent ext policy`, or nil when aineb-agent is not found (the filter then uses its own
/// built-in list).
func agentPolicy() -> Data? {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let candidates = ["/opt/homebrew/bin/aineb-agent", "/usr/local/bin/aineb-agent", home + "/.local/bin/aineb-agent", home + "/.cargo/bin/aineb-agent"]
    guard let exe = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else { return nil }
    let task = Process()
    task.executableURL = URL(fileURLWithPath: exe)
    task.arguments = ["ext", "policy"]
    let out = Pipe()
    task.standardOutput = out
    task.standardError = FileHandle.nullDevice
    do { try task.run() } catch { return nil }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0, GuardPolicy.decode(data) != nil else { return nil }
    return data
}

var lastPolicy: Data?
var policyTimer: DispatchSourceTimer?

func configureFilter(enable: Bool, then: (() -> Void)? = nil) {
    let manager = NEFilterManager.shared()
    manager.loadFromPreferences { error in
        if let error = error {
            say("could not read the filter settings: \(error.localizedDescription)")
        }
        if enable {
            let conf = manager.providerConfiguration ?? NEFilterProviderConfiguration()
            conf.filterSockets = true
            conf.filterPackets = false
            conf.filterDataProviderBundleIdentifier = filterID
            var vendor: [String: Any] = [:]
            if let p = lastPolicy { vendor["policy"] = p }
            conf.vendorConfiguration = vendor
            manager.providerConfiguration = conf
            manager.localizedDescription = "Costorah Guard"
            manager.isEnabled = true
        } else {
            manager.isEnabled = false
        }
        manager.saveToPreferences { error in
            if let error = error {
                say("could not save the filter settings: \(error.localizedDescription)")
            } else {
                say(enable ? "network filter on" : "network filter off")
            }
            then?()
        }
    }
}

final class Requests: NSObject, OSSystemExtensionRequestDelegate {
    private var waiting: Set<String>
    private var ids: [ObjectIdentifier: String] = [:]
    private let finished: () -> Void

    init(ids: [String], finished: @escaping () -> Void) {
        waiting = Set(ids)
        self.finished = finished
    }

    func start() {
        for id in waiting {
            let r = deactivate
                ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: id, queue: .main)
                : OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: id, queue: .main)
            r.delegate = self
            ids[ObjectIdentifier(r)] = id
            OSSystemExtensionManager.shared.submitRequest(r)
        }
    }

    private func id(_ r: OSSystemExtensionRequest) -> String { ids[ObjectIdentifier(r)] ?? "extension" }

    private func done(_ id: String) {
        waiting.remove(id)
        if waiting.isEmpty { finished() }
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        say("approve \(id(request)) in System Settings > General > Login Items & Extensions")
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        say("\(id(request)): \(result == .completed ? "done" : "done after a restart")")
        done(id(request))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        say("\(id(request)) failed: \(error.localizedDescription)")
        done(id(request))
    }
}

lastPolicy = agentPolicy()
if lastPolicy == nil {
    say("aineb-agent was not found or gave no policy; the filter uses its built-in host list")
}

let requests: Requests
if deactivate {
    requests = Requests(ids: [filterID, esID]) { exit(0) }
    configureFilter(enable: false) { requests.start() }
} else {
    requests = Requests(ids: [filterID, esID]) {
        configureFilter(enable: true)
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler {
            if let next = agentPolicy(), next != lastPolicy {
                lastPolicy = next
                configureFilter(enable: true)
            }
        }
        timer.resume()
        policyTimer = timer
    }
    requests.start()
}
dispatchMain()
