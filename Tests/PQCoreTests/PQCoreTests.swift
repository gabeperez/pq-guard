import Foundation
import Testing
@testable import PQCore

/// Each test gets its own folder with an ssh config and a state dir. These tests call the real
/// /usr/bin/ssh (offline: ssh -G only), so they exercise the same parser ssh uses.
struct Sandbox {
    let dir: URL
    let config: URL
    let engine: Engine

    init(config text: String?) throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pqguard-tests-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        config = dir.appendingPathComponent("config")
        if let text {
            FileManager.default.createFile(atPath: config.path, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600])
        }
        let env = PQEnvironment(home: FileManager.default.homeDirectoryForCurrentUser, sshConfig: config, stateDir: dir.appendingPathComponent("state"))
        engine = Engine(env: env)
    }

    var text: String { (try? String(contentsOf: config, encoding: .utf8)) ?? "" }
    var bytes: Data? { FileManager.default.contents(atPath: config.path) }
    func ssh() -> SSHCheck { SSHCheck(engine: engine) }
}

struct SSHCheck {
    let engine: Engine
    var result: CheckResult { engine.audit(only: ["ssh-kex"]).first! }
    func firstKex(_ host: String) -> String? { SSHInspector(env: engine.env).effective(host: host).kex.first }
}

let sample = """
# my hosts
Host box
    HostName 192.0.2.5
    User me

Host other
    HostName other.example.com
"""

@Suite struct ParsingTests {
    @Test func aliasesSkipWildcardsAndNegations() {
        let text = "Host a b *.corp !c\nHost=d\n  Host e # comment\nMatch host x\n"
        #expect(SSHConfigText.hostAliases(text) == ["a", "b", "d", "e"])
    }

    @Test func pinnedHostsComeFromHostBlocksOnly() {
        let text = "Host legacy old\n KexAlgorithms diffie-hellman-group14-sha256\nHost fine\n User x\nMatch host m\n KexAlgorithms curve25519-sha256\n"
        let p = SSHConfigText.pinnedKexHosts(text)
        #expect(p.hosts == ["legacy", "old"])
        #expect(p.inMatchBlock)
    }

    @Test func insertAndRemoveRoundTrip() {
        for original in [sample, sample + "\n", "", "Host x\r\n  User y\r\n"] {
            let block = SSHConfigText.makeBlock(directive: "KexAlgorithms ^x", exemptHosts: [], date: "2026-12-03")
            let edited = SSHConfigText.insert(block: block, into: original)
            #expect(edited.hasPrefix(SSHConfigText.beginMarker))
            #expect(SSHConfigText.removeBlock(from: edited) == original || (original.isEmpty && SSHConfigText.removeBlock(from: edited) == ""))
        }
    }
}

@Suite(.serialized) struct SSHRuleTests {
    @Test func fixThenUndoIsByteIdentical() throws {
        let box = try Sandbox(config: sample)
        let original = box.bytes
        #expect(box.ssh().result.status == .notPQ)
        #expect(box.ssh().result.fix == .available)

        let plan = try box.engine.plan("ssh-kex")
        let report = try box.engine.apply(plan)
        #expect(report.backupPath != nil)
        #expect(FileManager.default.contents(atPath: report.backupPath!) == original)
        #expect(box.ssh().firstKex("*") == "mlkem768x25519-sha256")
        #expect(box.ssh().firstKex("box") == "mlkem768x25519-sha256")
        #expect(box.ssh().result.status == .pq)
        let mode = try FileManager.default.attributesOfItem(atPath: box.config.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)

        let undo = try box.engine.undo("ssh-kex")
        #expect(undo.mode == .restoredBackup)
        #expect(undo.byteIdentical == true)
        #expect(box.bytes == original)
        #expect(box.ssh().result.status == .notPQ)
    }

    @Test func corruptedConfigWritesNothing() throws {
        let broken = sample + "\nThisIsNotAnOption yes\n"
        let box = try Sandbox(config: broken)
        let before = box.bytes
        #expect(box.ssh().result.status == .unknown)  // ssh -G fails; no fix is offered
        let plan = try box.engine.plan("ssh-kex")
        #expect(throws: PQError.self) { try box.engine.apply(plan) }
        #expect(box.bytes == before)
        #expect(box.engine.state.record("ssh-kex") == nil)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: box.dir.path).filter { $0.contains("pq-guard") }
        #expect(leftovers.isEmpty)
    }

    @Test func handEditAfterFixKeepsUserEdits() throws {
        let box = try Sandbox(config: sample)
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        let edited = box.text + "\nHost added-later\n    User someone\n"
        try edited.write(to: box.config, atomically: true, encoding: .utf8)

        #expect(box.ssh().result.status == .pq)
        let undo = try box.engine.undo("ssh-kex")
        #expect(undo.mode == .removedBlock)
        #expect(box.text.contains("Host added-later"))
        #expect(!SSHConfigText.containsBlock(box.text))
        // The block sat at the end; the newline added before it stays, so one blank line remains.
        #expect(box.text == sample + "\n\nHost added-later\n    User someone\n")
    }

    @Test func endPlacementLeavesUnlistablePinsAlone() throws {
        // A wildcard Match pin can't be listed by name; the line at the end can't reach it.
        let config = "Match host web*\n    KexAlgorithms curve25519-sha256\nHost web7\n    User x\n"
        let box = try Sandbox(config: config)
        let plan = try box.engine.plan("ssh-kex")
        #expect(plan.payload["position"] == "end")
        _ = try box.engine.apply(plan)
        #expect(box.ssh().firstKex("web7") == "curve25519-sha256")
        #expect(box.ssh().firstKex("*") == "mlkem768x25519-sha256")
    }

    @Test func undoAfterAHandEditKeepsLaterLinesTopLevel() throws {
        let box = try Sandbox(config: "Host a\n    User x\n")
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        try (box.text + "ForwardAgent yes\n").write(to: box.config, atomically: true, encoding: .utf8)
        _ = try box.engine.undo("ssh-kex")
        #expect(!SSHConfigText.containsBlock(box.text))
        let inspector = SSHInspector(env: box.engine.env)
        #expect(inspector.effective(host: "b").values["forwardagent"] == "yes")
    }

    @Test func unnamedPinDetection() {
        #expect(SSHConfigText.hasUnnamedKexPin("Match exec \"true\"\n    Include x.conf\n"))
        #expect(SSHConfigText.hasUnnamedKexPin("Match host web*\n    KexAlgorithms a\n"))
        #expect(SSHConfigText.hasUnnamedKexPin("Host web*\n    Include x.conf\n"))
        #expect(!SSHConfigText.hasUnnamedKexPin("Match canonical host foo\n    KexAlgorithms a\n"))
        #expect(!SSHConfigText.hasUnnamedKexPin("Match final all\n    KexAlgorithms a\n"))
        #expect(!SSHConfigText.hasUnnamedKexPin("Match host foo,bar\n    KexAlgorithms a\n"))
        #expect(!SSHConfigText.hasUnnamedKexPin("Host foo\n    Include x.conf\n"))
        #expect(SSHConfigText.hasUnnamedKexPin("Host a !*.corp *\n    KexAlgorithms a\n"))
        #expect(SSHConfigText.hasUnnamedKexPin("Host *.corp\n    KexAlgorithms a\n"))
        #expect(!SSHConfigText.hasUnnamedKexPin("Host *\n    KexAlgorithms a\n"))
    }

    @Test func aUserWideLinePlusAnUnlistablePinIsRefused() throws {
        let config = "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nMatch !host legacy\n    KexAlgorithms curve25519-sha256\n"
        let box = try Sandbox(config: config)
        #expect(throws: PQError.self) { try box.engine.plan("ssh-kex") }
    }

    @Test func fileChangedBetweenReviewAndApplyIsRefused() throws {
        let box = try Sandbox(config: sample)
        let plan = try box.engine.plan("ssh-kex")
        try (sample + "\n# edited meanwhile\n").write(to: box.config, atomically: true, encoding: .utf8)
        #expect(throws: PQError.self) { try box.engine.apply(plan) }
        #expect(box.text == sample + "\n# edited meanwhile\n")
    }

    @Test func blockGoesAboveIncludesOnlyWhenTheyCoverEveryHost() throws {
        // An Include that sets nothing for every host: the line goes at the end.
        let quiet = try Sandbox(config: "Include ~/.orbstack/ssh/config-that-does-not-exist\n" + sample)
        _ = try quiet.engine.apply(try quiet.engine.plan("ssh-kex"))
        #expect(quiet.text.hasPrefix("Include"))
        #expect(quiet.ssh().firstKex("*") == "mlkem768x25519-sha256")

        // An included file with a line for every host wins over a line at the end, so it goes on top.
        let inc = try Sandbox(config: nil)
        let file = inc.dir.appendingPathComponent("global.conf")
        try "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n".write(to: file, atomically: true, encoding: .utf8)
        try "Include \(file.path)\n\(sample)".write(to: inc.config, atomically: true, encoding: .utf8)
        let plan = try inc.engine.plan("ssh-kex")
        #expect(plan.payload["position"] == "top")
        _ = try inc.engine.apply(plan)
        #expect(inc.ssh().firstKex("*") == "mlkem768x25519-sha256")
    }

    @Test func pinnedHostKeepsItsOwnSetting() throws {
        let text = sample + "\nHost legacy\n    HostName old.example.com\n    KexAlgorithms diffie-hellman-group14-sha256\n"
        let box = try Sandbox(config: text)
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        #expect(box.ssh().firstKex("*") == "mlkem768x25519-sha256")
        #expect(box.ssh().firstKex("box") == "mlkem768x25519-sha256")
        #expect(box.ssh().firstKex("legacy") == "diffie-hellman-group14-sha256")
        // Top-level lines the user had stay global: "Match all" closes Quantum Guard's block.
        let undo = try box.engine.undo("ssh-kex")
        #expect(undo.byteIdentical == true)
    }

    @Test func missingConfigIsCreatedAndUndoRemovesIt() throws {
        let box = try Sandbox(config: nil)
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        #expect(box.ssh().firstKex("*") == "mlkem768x25519-sha256")
        let undo = try box.engine.undo("ssh-kex")
        #expect(undo.mode == .restoredBackup)
        #expect(!FileManager.default.fileExists(atPath: box.config.path))
    }

    @Test func symlinkedConfigIsWrittenThrough() throws {
        let box = try Sandbox(config: nil)
        let real = box.dir.appendingPathComponent("dotfiles-ssh-config")
        FileManager.default.createFile(atPath: real.path, contents: Data(sample.utf8), attributes: [.posixPermissions: 0o600])
        try FileManager.default.createSymbolicLink(at: box.config, withDestinationURL: real)
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: box.config.path) == real.path)
        #expect(SSHConfigText.containsBlock(try String(contentsOf: real, encoding: .utf8)))
        _ = try box.engine.undo("ssh-kex")
        #expect(try String(contentsOf: real, encoding: .utf8) == sample)
    }

    @Test func removedByHandIsReportedNotReapplied() throws {
        let box = try Sandbox(config: sample)
        _ = try box.engine.apply(try box.engine.plan("ssh-kex"))
        try SSHConfigText.removeBlock(from: box.text)!.write(to: box.config, atomically: true, encoding: .utf8)
        let r = box.ssh().result
        #expect(r.status == .notPQ)
        #expect(r.fixNote?.contains("removed") == true)
        #expect(try box.engine.undo("ssh-kex").mode == .nothingToUndo)
    }
}

@Suite struct RollbackTests {
    /// Whatever the catalog adds, no host loses an algorithm it has now.
    @Test func aFixNeverRemovesAlgorithms() throws {
        var catalog = RuleCatalog.bundled()
        catalog.rules[0].directive = "KexAlgorithms diffie-hellman-group1-sha1"
        catalog.rules[0].pqAlgorithms = ["diffie-hellman-group1-sha1"]
        let box = try Sandbox(config: sample + "\nHost loop\n    HostName 127.0.0.1\n")
        let engine = Engine(env: box.engine.env, catalog: catalog)
        let inspector = SSHInspector(env: engine.env)
        let before = Set(inspector.effective(host: "loop").kex)
        if let plan = try? engine.plan("ssh-kex") {
            _ = try engine.apply(plan)
            #expect(before.isSubset(of: Set(inspector.effective(host: "loop").kex)))
        }
    }
}

@Suite struct ProbeParsingTests {
    @Test func noMatchIsNotAnAlgorithm() {
        #expect(SSHInspector.negotiatedKex("debug1: kex: algorithm: (no match)\r\nUnable to negotiate") == nil)
        #expect(SSHInspector.negotiatedKex("debug1: x\r\ndebug1: kex: algorithm: mlkem768x25519-sha256\r\ndebug1: y") == "mlkem768x25519-sha256")
    }
}

@Suite struct HostRemovalTests {
    let config = """
    # header
    Host keep
        HostName 192.0.2.10

    Host gone
        HostName 198.51.100.8
        User x
    # Renamed from old -> new; aliases kept
    Host new old older
        HostName new.example
    """

    @Test func removesWholeBlockButKeepsNextBlocksComment() {
        let r = SSHConfigText.removeAliases(["gone"], from: config)
        #expect(!r.text.contains("198.51.100.8"))
        #expect(r.text.contains("# Renamed from old -> new"))
        #expect(r.text.contains("Host keep"))
        #expect(r.removed == ["gone"])
    }

    @Test func removesOneAliasFromSharedLine() {
        let r = SSHConfigText.removeAliases(["old"], from: config)
        #expect(r.text.contains("Host new older\n    HostName new.example"))
        #expect(r.preview == ["- Host new old older", "+ Host new older"])
    }

    @Test func removeApplyAndRestoreThroughEngine() throws {
        let box = try Sandbox(config: config)
        let original = box.bytes
        let plan = try box.engine.planHostRemoval(["gone", "older"])
        _ = try box.engine.apply(plan)
        #expect(!box.text.contains("Host gone"))
        #expect(SSHConfigText.hostAliases(box.text) == ["keep", "new", "old"])
        #expect(try box.engine.undoHostRemoval().byteIdentical == true)
        #expect(box.bytes == original)
    }

    @Test func realConfigCopyStaysValid() throws {
        guard let data = FileManager.default.contents(atPath: NSHomeDirectory() + "/.ssh/config") else { return }
        let box = try Sandbox(config: String(decoding: data, as: UTF8.self))
        let aliases = SSHConfigText.hostAliases(box.text)
        guard aliases.count > 1 else { return }
        _ = try box.engine.apply(try box.engine.planHostRemoval([aliases[0]]))
        #expect(SSHConfigText.hostAliases(box.text) == Array(aliases.dropFirst()))
        #expect(SSHInspector(env: box.engine.env).effective(host: "*").ok)
    }
}
