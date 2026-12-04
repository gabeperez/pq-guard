import Foundation

/// The Mac's own SSH server reads the same Apple crypto.conf. In SSH the client's preference
/// picks the algorithm, so the server only matters if it can't do post-quantum at all
/// (for example under the FIPS profile). The admin fix is offered only in that case.
public final class RemoteLoginRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    var dropIn: String { spec.dropInPath ?? "/etc/ssh/sshd_config.d/000-pq-guard.conf" }
    var pqList: [String] { spec.pqAlgorithms ?? ["mlkem768x25519-sha256"] }

    /// sshd ships with the same OpenSSH as the client, so `ssh -Q kex` tells what it can offer.
    func supported(_ env: PQEnvironment) -> Set<String> { Set(SSHInspector(env: env).supportedKex()) }

    func remoteLoginOn() -> Bool {
        Shell.run("/usr/bin/nc", ["-z", "-G", "2", "127.0.0.1", "22"], timeout: 5).ok
    }

    /// Offers only post-quantum algorithms to localhost, with no config, keys or known_hosts writes.
    func serverAcceptsPQ(_ env: PQEnvironment) -> ProbeResult {
        let usable = pqList.filter(supported(env).contains)
        guard !usable.isEmpty else {
            return ProbeResult(host: "localhost", kex: nil, isPQ: false, error: "No post-quantum key exchange in this OpenSSH", skipped: nil)
        }
        let r = Shell.run("/usr/bin/ssh", [
            "-F", "/dev/null", "-v", "-T", "-n",
            "-o", "KexAlgorithms=\(usable.joined(separator: ","))",
            "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=4", "127.0.0.1", "true",
        ], environment: Shell.baseEnvironment(), timeout: 10)
        let kex = SSHInspector.negotiatedKex(r.stderr)
        let error = kex == nil ? (r.stderr.contains("no matching key exchange") ? "No shared post-quantum key exchange" : "Couldn't connect") : nil
        return ProbeResult(host: "localhost", kex: kex, isPQ: kex != nil, error: error, skipped: nil)
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        var result = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .info, summary: "")
        result.canUndo = ctx.state.record(spec.id) != nil && FileManager.default.fileExists(atPath: dropIn)
        guard remoteLoginOn() else {
            result.summary = "Remote Login is off"
            return result
        }
        let probe = serverAcceptsPQ(ctx.env)
        if probe.isPQ {
            result.status = .pq
            result.summary = "Accepts \(probe.kex ?? "post-quantum") when a client asks"
            result.details = [
                "Apple's config lists ecdh-sha2-nistp256 first, but the client's order decides. Clients that prefer post-quantum key exchange get it. No change needed.",
            ]
        } else if probe.error == "No shared post-quantum key exchange" {
            result.status = .notPQ
            result.summary = "Refuses post-quantum key exchange"
            result.details = ["The server's crypto profile leaves out the post-quantum algorithms."]
            result.fix = .adminRequired
        } else if probe.error == "No post-quantum key exchange in this OpenSSH" {
            result.status = .notPQ
            result.summary = "This Mac's OpenSSH has no post-quantum key exchange"
            result.fixNote = "A macOS update adds it."
        } else {
            result.status = .unknown
            result.summary = "Couldn't test the local SSH server"
        }
        return result
    }

    /// The KexAlgorithms value of Apple's active crypto profile (crypto.conf links to apple.conf or fips.conf).
    static func profileKex(_ path: String = "/etc/ssh/crypto.conf") -> String? {
        guard let data = FileManager.default.contents(atPath: path), let text = String(data: data, encoding: .utf8) else { return nil }
        return SSHConfigText.directives(text).first { $0.keyword == "kexalgorithms" }?.args.first
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        let supported = supported(ctx.env)
        guard var line = SSHConfigText.directive(spec.directive ?? "", keepingOnly: supported) else {
            throw PQError.notApplicable("This Mac's OpenSSH has no post-quantum key exchange yet. A macOS update adds it.")
        }
        // An explicit profile list (FIPS) is a limit: `^` would widen it to OpenSSH's defaults.
        if let profile = Self.profileKex(), let c = profile.first, !"^+-".contains(c) {
            guard let explicit = SSHConfigText.explicitKex(adding: SSHConfigText.algorithms(of: line),
                                                           to: profile.split(separator: ",").map(String.init), supported: supported) else {
                throw PQError.notApplicable("The SSH server's crypto profile has no post-quantum version here. Nothing was changed.")
            }
            line = explicit
        }
        let content = ["# Quantum Guard: post-quantum key exchange for Remote Login (added \(Dates.day())). Undo in Quantum Guard.", line]
        return FixPlan(
            ruleId: spec.id,
            title: "Let this Mac's SSH server use post-quantum key exchange",
            explanation: "Adds a drop-in file that sshd reads before Apple's 100-macos.conf. Needs your admin password. sshd -t checks the config, and the file is removed if the check fails.",
            steps: [PlanStep(kind: .adminCommand, title: "Create \(dropIn)", path: dropIn, preview: content.map { "+ " + $0 }.joined(separator: "\n"))],
            warnings: ["Applies to new SSH connections to this Mac. Existing sessions are unaffected."],
            requiresAdmin: true,
            payload: ["content": content.joined(separator: "\n") + "\n"]
        )
    }

    static func adminShell(_ script: String) -> ShellResult {
        let escaped = script.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        return Shell.run("/usr/bin/osascript", ["-e", "do shell script \"\(escaped)\" with administrator privileges"], timeout: 300)
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        guard let content = plan.payload["content"] else { throw PQError.io("Plan is incomplete.") }
        guard !FileManager.default.fileExists(atPath: dropIn) else { throw PQError.notApplicable("\(dropIn) already exists.") }
        let b64 = Data(content.utf8).base64EncodedString()
        let script = "set -e; f='\(dropIn)'; echo '\(b64)' | /usr/bin/base64 -D > \"$f\"; /bin/chmod 644 \"$f\"; if ! /usr/sbin/sshd -t; then /bin/rm -f \"$f\"; exit 3; fi"
        let r = Self.adminShell(script)
        guard r.ok else {
            if r.stderr.contains("-128") { throw PQError.commandFailed("Cancelled.") }
            throw PQError.validationFailed("sshd -t rejected the change, so it was removed. \(r.stderr)")
        }
        return AppliedRecord(ruleId: spec.id, appliedAt: Date(), targetPath: dropIn, backupPath: nil, originalExisted: false,
                             originalSHA256: nil, writtenSHA256: SafeFile.sha256(Data(content.utf8)))
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        guard ctx.state.record(spec.id) != nil else { throw PQError.notApplied(spec.title) }
        guard FileManager.default.fileExists(atPath: dropIn) else {
            return UndoReport(ruleId: spec.id, mode: .nothingToUndo, message: "\(dropIn) is already gone.", byteIdentical: nil)
        }
        let r = Self.adminShell("/bin/rm -f '\(dropIn)'")
        guard r.ok else { throw PQError.commandFailed(r.stderr.contains("-128") ? "Cancelled." : r.stderr) }
        return UndoReport(ruleId: spec.id, mode: .restoredBackup, message: "Removed \(dropIn).", byteIdentical: true)
    }
}
