import Foundation
import PQCore

let usage = """
qguard: find and safely fix what keeps this Mac from being quantum-secure.

Usage:
  qguard audit [--json] [--fresh]        Check every rule (add --redact before sharing the output)
  qguard plan <rule>                     Show the exact change a fix would make
  qguard fix <rule> [--yes] [--live] [--mine]
                                          Review, then apply (asks unless --yes).
                                          --live probes github.com, gitlab.com and bitbucket.org
                                          before and after, and rolls back on any regression.
                                          --mine adds your own Host aliases to the live test.
  qguard verify [--mine] [host ...]      Live SSH key-exchange test (no keys or passwords are sent)
  qguard undo <rule>                     Restore the original
  qguard rules                           List rules

Options:
  --config PATH     Use this ssh config instead of ~/.ssh/config (test on a copy)
  --state-dir PATH  Keep state and backups here instead of ~/Library/Application Support/PQ Guard
  --redact          Hide your Host names and the HostName, User and key lines, for bug reports

Rules: ssh-kex, curl-path, git-https, remote-login, apple-tls, browsers
"""

var args = Array(CommandLine.arguments.dropFirst())
func takeOption(_ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    let v = args[i + 1]
    args.removeSubrange(i...(i + 1))
    return v
}
func takeFlag(_ name: String) -> Bool {
    guard let i = args.firstIndex(of: name) else { return false }
    args.remove(at: i)
    return true
}

let configPath = takeOption("--config")
let stateDir = takeOption("--state-dir")
let json = takeFlag("--json")
let fresh = takeFlag("--fresh")
let yes = takeFlag("--yes")
let live = takeFlag("--live")
let mine = takeFlag("--mine")
let redact = takeFlag("--redact")
if let unknown = args.first(where: { $0.hasPrefix("-") && $0 != "-h" && $0 != "--help" }) {
    FileHandle.standardError.write(Data("Unknown option: \(unknown)\n\n\(usage)\n".utf8))
    exit(64)
}

let env = PQEnvironment.current(
    sshConfig: configPath.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath).standardizedFileURL },
    stateDir: stateDir.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
)
let engine = Engine(env: env)

/// Every line goes through here, so output never shows the home folder path, and with --redact
/// never shows Host names either.
let redactAliases: [String] = redact
    ? Redact.hostNames(in: (try? String(contentsOf: env.sshConfig, encoding: .utf8)) ?? "",
                       aliases: SSHInspector(env: env).aliases(configText: (try? String(contentsOf: env.sshConfig, encoding: .utf8)) ?? ""))
    : []
func clean(_ s: String) -> String { redact ? Redact.full(s, aliases: redactAliases) : Redact.home(s) }
func print(_ items: Any..., separator: String = " ", terminator: String = "\n") {
    Swift.print(clean(items.map { "\($0)" }.joined(separator: separator)), terminator: terminator)
}
func writeErr(_ s: String) { FileHandle.standardError.write(Data(clean(s).utf8)) }

/// Redacts each string value before it becomes JSON, so keys and escapes are never touched.
func emit<T: Encodable>(_ value: T) {
    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    enc.dateEncodingStrategy = .iso8601
    let tree = try! JSONSerialization.jsonObject(with: enc.encode(value), options: [.fragmentsAllowed])
    func walk(_ v: Any) -> Any {
        if let s = v as? String { return clean(s) }
        if let a = v as? [Any] { return a.map(walk) }
        if let d = v as? [String: Any] { return d.mapValues(walk) }
        return v
    }
    let data = try! JSONSerialization.data(withJSONObject: walk(tree),
                                           options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed])
    Swift.print(String(decoding: data, as: UTF8.self))
}

/// `qguard audit --json`. Documented in docs/cli-json.md; bump schemaVersion on any breaking change.
struct AuditOutput: Encodable {
    let schemaVersion = 1
    let tool = "qguard"
    let version: String
    let generatedAt = Date()
    let checks: [CheckResult]
    var worst: String { (checks.map(\.status).max() ?? .info).token }

    init(_ checks: [CheckResult]) {
        self.checks = checks
        // The CLI lives in Quantum Guard.app/Contents/Helpers, so the app's Info.plist is one level up.
        let exe = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let plist = exe.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Info.plist")
        version = (NSDictionary(contentsOf: plist)?["CFBundleShortVersionString"] as? String) ?? "dev"
    }

    enum CodingKeys: String, CodingKey { case schemaVersion, tool, version, generatedAt, checks, worst }
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(tool, forKey: .tool)
        try c.encode(version, forKey: .version)
        try c.encode(generatedAt, forKey: .generatedAt)
        try c.encode(worst, forKey: .worst)
        try c.encode(checks, forKey: .checks)
    }
}

func icon(_ s: CheckStatus) -> String {
    switch s {
    case .pq: return "[PQ]   "
    case .info: return "[ok]   "
    case .unknown: return "[?]    "
    case .warning: return "[part] "
    case .notPQ: return "[NO PQ]"
    }
}

func printCheck(_ c: CheckResult) {
    print("\(icon(c.status)) \(c.title): \(c.summary)")
    for d in c.details { print("          \(d)") }
    if c.hosts.count > 1 {
        for h in c.hosts { print("          \(h.isPQ ? "PQ " : "-- ") \(h.host): \(h.firstAlgorithm ?? "?") first") }
    }
    switch c.fix {
    case .available: print("          Fix available: qguard fix \(c.id)")
    case .adminRequired: print("          Fix available (admin password): qguard fix \(c.id)")
    default: break
    }
    if let note = c.fixNote { print("          Note: \(note)") }
    if c.canUndo { print("          Undo: qguard undo \(c.id)") }
}

/// With --json, stdout carries only the JSON report, so the human-readable plan goes to stderr.
func printPlan(_ p: FixPlan, toStderr: Bool = false) {
    func say(_ s: String = "") {
        if toStderr { writeErr(s + "\n") } else { print(s) }
    }
    say("\(p.title)\n")
    say(p.explanation + "\n")
    for s in p.steps {
        say("\(s.title)\(s.path.map { " (\($0))" } ?? "")")
        say(s.preview.split(separator: "\n", omittingEmptySubsequences: false).map { "    " + $0 }.joined(separator: "\n"))
        say()
    }
    for w in p.warnings { say("Note: \(w)") }
    if p.requiresAdmin { say("This fix asks for your admin password.") }
}

func printProbes(_ title: String, _ probes: [ProbeResult]) {
    guard !probes.isEmpty else { return }
    print(title)
    for p in probes {
        print("  \(p.isPQ ? "PQ " : p.unverified == true ? "?? " : "-- ") \(clean(p.host).padding(toLength: 22, withPad: " ", startingAt: 0)) \(p.label)")
    }
}

func fail(_ error: Error) -> Never {
    writeErr("qguard: \(error.localizedDescription)\n")
    exit(1)
}

guard let command = args.first else { print(usage); exit(0) }
let rest = Array(args.dropFirst())

switch command {
case "audit":
    let results = engine.audit(fresh: fresh)
    if json { emit(AuditOutput(results)) } else { results.forEach(printCheck) }
    exit(results.contains { $0.status == .notPQ } ? 2 : 0)

case "rules":
    for r in engine.rules { print("\(r.spec.id.padding(toLength: 14, withPad: " ", startingAt: 0)) \(r.spec.title)") }

case "plan":
    guard let id = rest.first else { print(usage); exit(64) }
    do {
        let plan = try engine.plan(id)
        if json { emit(plan) } else { printPlan(plan) }
    } catch { fail(error) }

case "fix":
    guard let id = rest.first else { print(usage); exit(64) }
    do {
        let plan = try engine.plan(id)
        printPlan(plan, toStderr: json)
        if !yes {
            if json { writeErr("\nApply this change? [y/N] ") }
            else { print("\nApply this change? [y/N] ", terminator: "") }
            guard readLine()?.lowercased().hasPrefix("y") == true else {
                if json { writeErr("Nothing changed.\n") } else { print("Nothing changed.") }
                exit(0)
            }
        }
        let hosts = live && id == "ssh-kex" ? engine.liveHosts(includeMine: mine) : []
        if !hosts.isEmpty && !json { print("Testing \(hosts.joined(separator: ", ")) before and after…") }
        let report = try engine.apply(plan, liveHosts: hosts)
        let code: Int32 = report.rolledBack || !report.regressions.isEmpty ? 3 : 0
        if json { emit(report); exit(code) }
        print("\n" + report.message)
        if let b = report.backupPath { print("Backup: \(b)") }
        printProbes("Before:", report.before)
        printProbes("After:", report.after)
        print()
        engine.audit(only: [id], fresh: true).forEach(printCheck)
        exit(code)
    } catch { fail(error) }

case "verify":
    let hosts = rest.isEmpty ? engine.liveHosts(includeMine: mine) : rest
    let probes = engine.probe(hosts)
    if json { emit(probes) } else { printProbes("Live key exchange (no credentials sent):", probes) }

case "undo":
    guard let id = rest.first else { print(usage); exit(64) }
    do {
        let report = try engine.undo(id)
        if json { emit(report); exit(0) }
        print(report.message)
        engine.audit(only: [id], fresh: true).forEach(printCheck)
    } catch { fail(error) }

case "help", "-h", "--help":
    print(usage)

default:
    print(usage)
    exit(64)
}
