import Foundation

/// Apple's /usr/bin/curl uses LibreSSL 3.3.6, which only negotiates classical X25519.
/// Homebrew's curl uses OpenSSL 3.5+, which negotiates X25519MLKEM768 by default.
public final class CurlRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    public init(spec: RuleSpec) { self.spec = spec }

    var traceURL: String { spec.traceURL ?? "https://pq.cloudflareresearch.com/cdn-cgi/trace" }
    var pqGroups: Set<String> { Set(spec.pqGroups ?? []) }

    static func brewPrefix() -> String? {
        ["/opt/homebrew", "/usr/local"].first { FileManager.default.isExecutableFile(atPath: "\($0)/bin/brew") }
    }

    /// Asks Cloudflare's post-quantum test endpoint which key exchange this curl negotiated.
    func traceKex(curl: String, ctx: RuleContext) -> String? {
        let version = Shell.run(curl, ["--version"], timeout: 5).stdout.lineList.first.map(String.init) ?? ""
        let key = "trace|\(curl)|\(version)"
        if !ctx.fresh, let hit = ctx.state.cached(key, maxAge: 6 * 3600) { return hit }
        let r = Shell.run(curl, ["-q", "-s", "--proto", "=https", "--max-time", "8", traceURL], timeout: 12)
        guard let line = r.stdout.lineList.first(where: { $0.hasPrefix("kex=") }) else { return nil }
        let kex = String(line.dropFirst(4))
        ctx.state.setCached(key, kex)
        return kex
    }

    func pathBlock(_ prefix: String) -> [String] {
        [
            "\(SSHConfigText.beginMarker) Homebrew curl first in PATH, for post-quantum TLS (added \(Dates.day())). Undo in Quantum Guard, or delete through the end marker.",
            "export PATH=\"\(prefix)/opt/curl/bin:$PATH\"",
            SSHConfigText.endMarker,
        ]
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        var result = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .unknown, summary: "")
        result.canUndo = ctx.state.record(spec.id) != nil
        let shell = LoginShell.userShell()
        guard let curl = ctx.which("curl", fallback: "/usr/bin/curl") else {
            result.summary = "Checked when you open Quantum Guard"
            return result
        }
        let lib = Shell.run(curl, ["--version"], timeout: 5).stdout.lineList.first?
            .split(separator: " ").first { $0.contains("SSL") }.map(String.init) ?? "unknown TLS library"

        guard let kex = traceKex(curl: curl, ctx: ctx) else {
            result.summary = "Couldn't reach the test server"
            result.details = ["curl in your PATH: \(curl) (\(lib))"]
            return result
        }
        let pq = pqGroups.contains(kex)
        result.status = pq ? .pq : .notPQ
        result.summary = pq ? "\(curl) negotiates \(kex)" : "\(curl) negotiates \(kex) (classical)"
        result.details = ["curl in a new Terminal: \(curl) (\(lib)), handshake kex=\(kex)"]
        if curl != "/usr/bin/curl" || !pq {
            result.details.append("Scripts that call /usr/bin/curl directly stay classical. Quantum Guard can't change Apple's curl.")
        }

        if !pq {
            if let prefix = Self.brewPrefix(), curl == "\(prefix)/opt/curl/bin/curl" {
                // Homebrew's curl is already first; a PATH line wouldn't help.
                result.fixNote = "Homebrew's curl is first but too old. Run: brew upgrade curl"
            } else if Self.brewPrefix() == nil {
                result.fix = .needsPrerequisite
                result.fixNote = "Install Homebrew first (brew.sh), then Quantum Guard can switch curl."
            } else if !LoginShell.isSupported(shell) {
                result.fixNote = "Your shell (\(shell)) isn't supported. Put Homebrew's curl first in PATH by hand."
            } else if result.canUndo {
                result.fixNote = "Quantum Guard's PATH line is in place. Open a new Terminal window."
            } else {
                result.fix = .available
            }
        }
        return result
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        guard let prefix = Self.brewPrefix() else { throw PQError.notApplicable("Homebrew isn't installed.") }
        let shell = LoginShell.userShell()
        guard let profile = LoginShell.profile(for: shell, home: ctx.env.home) else {
            throw PQError.notApplicable("Your shell (\(shell)) isn't supported yet.")
        }
        let data = SafeFile.read(profile.url)
        let text = try SafeFile.editableText(data, name: "~/" + profile.url.lastPathComponent)
        if SSHConfigText.containsBlock(text) { throw PQError.notApplicable("\(profile.url.lastPathComponent) already has Quantum Guard's PATH line.") }
        let block = pathBlock(prefix)
        let curlInstalled = FileManager.default.isExecutableFile(atPath: "\(prefix)/opt/curl/bin/curl")

        var steps: [PlanStep] = []
        if !curlInstalled {
            steps.append(PlanStep(kind: .command, title: "Install Homebrew's curl", path: nil, preview: "$ \(prefix)/bin/brew install curl"))
        }
        steps.append(PlanStep(kind: .editFile, title: "Add a PATH line to ~/\(profile.url.lastPathComponent)",
                              path: profile.url.path, preview: Preview.append(block, after: text)))
        return FixPlan(
            ruleId: spec.id,
            title: "Use Homebrew's curl in Terminal",
            explanation: "Homebrew's curl is keg-only, so it needs to come first in PATH. The line goes at the end of your shell profile to win over earlier PATH changes. New Terminal windows use it.",
            steps: steps,
            warnings: [
                "Scripts that call /usr/bin/curl directly stay classical.",
                "Undo removes the PATH line. It doesn't uninstall Homebrew's curl.",
            ],
            requiresAdmin: false,
            payload: [
                "prefix": prefix, "profile": profile.url.path, "shell": shell,
                "sourceSHA": data.map(SafeFile.sha256) ?? "", "install": curlInstalled ? "0" : "1",
            ]
        )
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        try ctx.env.ensureDirectories()
        guard let prefix = plan.payload["prefix"], let profilePath = plan.payload["profile"], let shell = plan.payload["shell"] else {
            throw PQError.io("Plan is incomplete.")
        }
        let profile = URL(fileURLWithPath: profilePath)
        let data = SafeFile.read(profile)
        guard (data.map(SafeFile.sha256) ?? "") == plan.payload["sourceSHA"] else { throw PQError.fileChanged(profilePath) }

        if plan.payload["install"] == "1" {
            var env = Shell.baseEnvironment()
            env["HOMEBREW_NO_ENV_HINTS"] = "1"
            env["HOMEBREW_NO_ANALYTICS"] = "1"
            env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
            let r = Shell.run("\(prefix)/bin/brew", ["install", "curl"], environment: env, timeout: 900)
            guard FileManager.default.isExecutableFile(atPath: "\(prefix)/opt/curl/bin/curl") else {
                throw PQError.commandFailed("brew install curl failed: " + (r.stderr.lineList.last.map(String.init) ?? "exit \(r.status)"))
            }
        }

        let text = try SafeFile.editableText(data, name: "~/" + profile.lastPathComponent)
        let newText = SSHConfigText.append(block: pathBlock(prefix), to: text)
        let outcome = try SafeFile.replace(
            profile, with: Data(newText.utf8), expectedSHA256: data.map(SafeFile.sha256),
            backupDir: ctx.env.backupDir, backupLabel: profile.lastPathComponent.trimmingCharacters(in: CharacterSet(charactersIn: ".")),
            defaultMode: 0o644
        ) { candidate in
            let r = Shell.run(shell, ["-n", candidate.path], timeout: 20)
            guard r.ok else { throw PQError.validationFailed("\(shell) -n reported: \(r.stderr)") }
        }
        return AppliedRecord(
            ruleId: spec.id, appliedAt: Date(), targetPath: outcome.target.path,
            backupPath: outcome.backup?.path, originalExisted: outcome.originalExisted,
            originalSHA256: outcome.originalSHA256, writtenSHA256: outcome.writtenSHA256 ?? "",
            extra: ["installedCurl": plan.payload["install"] ?? "0", "shell": shell]
        )
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        guard let record = ctx.state.record(spec.id) else { throw PQError.notApplied(spec.title) }
        // Only the system shells: the record comes from state.json and must not pick the program.
        let shell = (record.extra["shell"] ?? "").hasSuffix("bash") ? "/bin/bash" : "/bin/zsh"
        let label = URL(fileURLWithPath: record.targetPath).lastPathComponent.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return try BlockFile.undo(record, ctx: ctx, label: label, allowedTarget: {
            SafeFile.isHomeDotfile($0, env: ctx.env, names: [".zshrc", ".zprofile", ".zlogin", ".bash_profile", ".bash_login", ".profile", ".bashrc"])
                || LoginShell.profile(for: record.extra["shell"] ?? "", home: ctx.env.home)?.url.resolvingSymlinksInPath().path == $0.path
        }) { candidate in
            let r = Shell.run(shell, ["-n", candidate.path], timeout: 20)
            guard r.ok else { throw PQError.validationFailed("\(shell) -n reported: \(r.stderr)") }
        }
    }
}
