import Foundation
import Testing
@testable import PQCore

/// Regression tests for the 0.3.1 review fixes.
@Suite struct StateStoreTests {
    func record(_ id: String) -> AppliedRecord {
        AppliedRecord(ruleId: id, appliedAt: Date(), targetPath: "/tmp/x", backupPath: nil, originalExisted: true,
                      originalSHA256: nil, writtenSHA256: "abc")
    }

    @Test func twoProcessesDontEraseEachOthersRecords() throws {
        let mac = try FakeMac()
        let app = StateStore(env: mac.env), cli = StateStore(env: mac.env)
        _ = app.record("ssh-kex")                      // the app has already looked at state
        cli.setRecord(record("ssh-kex"), for: "ssh-kex") // the CLI applies a fix
        app.setCached("curl", "X25519")                 // the app writes its cache afterwards
        #expect(app.record("ssh-kex") != nil)
        #expect(StateStore(env: mac.env).record("ssh-kex") != nil)
    }

    @Test func oldBackupsArePrunedButUndoBackupsAreKept() throws {
        let mac = try FakeMac()
        let dir = mac.env.backupDir
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let names = (10...24).map { "ssh-config-20261201-1200\($0).bak" } + ["gitconfig-20261201-120000.bak"]
        for n in names { try mac.write(dir.appendingPathComponent(n), Data("x".utf8)) }
        let needed = dir.appendingPathComponent("ssh-config-20261201-120010.bak").standardizedFileURL.path
        SafeFile.pruneBackups(in: dir, keep: 10, protecting: [needed])
        let left = Set(try FileManager.default.contentsOfDirectory(atPath: dir.path))
        #expect(left.contains("ssh-config-20261201-120010.bak"))      // oldest, but an Undo needs it
        #expect(left.contains("ssh-config-20261201-120024.bak"))      // newest
        #expect(!left.contains("ssh-config-20261201-120014.bak"))     // pruned
        #expect(left.contains("gitconfig-20261201-120000.bak"))       // other labels counted separately
        #expect(left.filter { $0.hasPrefix("ssh-config") }.count == 11)
    }

    @Test func undoRefusesRecordsPointingOutsideItsFiles() throws {
        let mac = try FakeMac()
        func rec(_ target: String, _ backup: String?) -> AppliedRecord {
            AppliedRecord(ruleId: "ssh-kex", appliedAt: Date(), targetPath: target, backupPath: backup,
                          originalExisted: true, originalSHA256: nil, writtenSHA256: "x")
        }
        let isSSH: (URL) -> Bool = { SafeFile.isSSHConfig($0, env: mac.env) }
        let goodBackup = mac.env.backupDir.appendingPathComponent("ssh-config-20261201-120000.bak").path
        try FileManager.default.createDirectory(at: mac.env.backupDir, withIntermediateDirectories: true)
        #expect(throws: Never.self) { try SafeFile.checkUndoPaths(rec(mac.env.sshConfig.path, goodBackup), env: mac.env, target: isSSH) }
        #expect(throws: PQError.self) {   // another file in home
            try SafeFile.checkUndoPaths(rec(mac.env.home.appendingPathComponent(".zshrc").path, goodBackup), env: mac.env, target: isSSH)
        }
        #expect(throws: PQError.self) {   // backup from elsewhere
            try SafeFile.checkUndoPaths(rec(mac.env.sshConfig.path, "/tmp/payload"), env: mac.env, target: isSSH)
        }
    }

    @Test func unreadableReadOnlyAndHardLinkedFilesAreNeverReplaced() throws {
        let mac = try FakeMac()
        let f = mac.env.home.appendingPathComponent("cfg")
        try mac.write(f, Data("Host important\n".utf8))
        chmod(f.path, 0o000)
        #expect(throws: PQError.self) { try SafeFile.replace(f, with: Data("x".utf8), expectedSHA256: nil, backupDir: nil, backupLabel: "t") }
        chmod(f.path, 0o600)
        #expect(FileManager.default.contents(atPath: f.path) == Data("Host important\n".utf8))
        chmod(f.path, 0o444)
        #expect(throws: PQError.self) { try SafeFile.checkReplaceable(f) }
        chmod(f.path, 0o600)
        link(f.path, f.path + "2")
        #expect(throws: PQError.self) { try SafeFile.checkReplaceable(f) }
    }

    @Test func onlyASCIIWhitespaceSplitsHostNames() {
        let d = SSHConfigText.directives("Host foo\u{00A0}bar baz\n")
        #expect(d.first?.args == ["foo\u{00A0}bar", "baz"])
        #expect(throws: PQError.self) { try SafeFile.editableText(Data([0xEF, 0xBB, 0xBF] + Array("Host a\n".utf8)), name: "x") }
    }

    @Test func corruptStateIsMovedAsideNotOverwritten() throws {
        let mac = try FakeMac()
        try mac.write(mac.env.stateDir.appendingPathComponent("state.json"), Data("{ not json".utf8))
        let store = StateStore(env: mac.env)
        #expect(store.record("ssh-kex") == nil)
        let names = try FileManager.default.contentsOfDirectory(atPath: mac.env.stateDir.path)
        #expect(names.contains { $0.hasPrefix("state.corrupt-") })
    }
}

@Suite struct ConfigEditTests {
    @Test func removingAHostKeepsQuotedNamesAndComments() {
        let r = SSHConfigText.removeAliases(["other"], from: "Host \"my box\" other\n  User a\n")
        #expect(r.text == "Host \"my box\"\n  User a\n")
        let c = SSHConfigText.removeAliases(["b"], from: "Host a b # work machines\n  User a\n")
        #expect(c.text == "Host a # work machines\n  User a\n")
    }

    @Test func removingTheLastHostKeepsTheNewlineAndTakesItsScopedInclude() {
        // An Include after `Host gone` only applied to gone; leaving it would attach it to `keep`.
        let text = "Host keep\n  User a\nHost gone\n  User b\nInclude ~/.orbstack/ssh/config\n"
        let r = SSHConfigText.removeAliases(["gone"], from: text)
        #expect(r.text == "Host keep\n  User a\n")
        #expect(r.preview.contains("- Include ~/.orbstack/ssh/config"))
        let last = SSHConfigText.removeAliases(["gone"], from: "Host keep\n  User a\nHost gone\n  User b\n")
        #expect(last.text == "Host keep\n  User a\n")
    }

    @Test func crlfBlockIsFoundAndRemoved() {
        let text = "# Quantum Guard: x (added 2026-12-01). Undo in Quantum Guard.\r\nKexAlgorithms ^a\r\n# Quantum Guard end\r\nHost h\r\n"
        #expect(SSHConfigText.removeBlock(from: text) == "Host h\r\n")
    }

    @Test func blocksWrittenBeforeTheRenameAreStillFound() {
        let old = "# PQ Guard: prefer post-quantum key exchange (added 2026-12-01). Undo in PQ Guard.\nKexAlgorithms ^a\n# PQ Guard end\nHost h\n"
        #expect(SSHConfigText.containsBlock(old))
        #expect(SSHConfigText.removeBlock(from: old) == "Host h\n")
    }

    @Test func aUsersOwnMarkerLikeCommentIsNeverDeleted() {
        let block = SSHConfigText.makeBlock(directive: "KexAlgorithms ^a", exemptHosts: [], date: "2026-12-01").joined(separator: "\n")
        let text = "# Quantum Guard: my own note\nalias x=y\n" + block + "\nHost h\n"
        #expect(SSHConfigText.removeBlock(from: text) == "# Quantum Guard: my own note\nalias x=y\nHost h\n")
        #expect(SSHConfigText.removeBlock(from: block + "\n" + block + "\n") == nil)  // two blocks: refuse
    }

    @Test func hostLinesWithEscapesAreNotRewritten() {
        #expect(SSHConfigText.removeAliases(["b"], from: "Host a\\ b c\n").removed.isEmpty)  // "a b" is one name, like ssh reads it
        #expect(SSHConfigText.removeAliases(["c"], from: "Host a\\ b c\n").unsafeLine != nil)
        #expect(SSHConfigText.removeAliases(["old"], from: "Host 'old'\n  User u\n").removed == ["old"])
        #expect(SSHConfigText.removeAliases(["c"], from: "Host \"#keep\" c\n").unsafeLine != nil)
        #expect(SSHConfigText.removeAliases(["c"], from: "Host keep c\n").text == "Host keep\n")
    }

    @Test func addedLinesUseTheFilesLineEndings() {
        let crlf = "Host a\r\n  User x\r\n"
        let inserted = SSHConfigText.insert(block: ["# b", "c"], into: crlf)
        #expect(inserted == "# b\r\nc\r\n" + crlf)
        #expect(SSHConfigText.insert(block: ["# b"], into: "Host a\n") == "# b\nHost a\n")
        #expect(SSHConfigText.removeAliases(["b"], from: "Host a b\r\n  User x\r\n").text == "Host a\r\n  User x\r\n")
    }

    @Test func aLoneEndMarkerStillCountsAsPresent() {
        #expect(SSHConfigText.containsBlock("KexAlgorithms ^a\n# Quantum Guard end\n"))
        #expect(SSHConfigText.removeBlock(from: "KexAlgorithms ^a\n# Quantum Guard end\n") == nil)
    }

    @Test func nonUTF8FilesAreRefused() {
        #expect(throws: PQError.self) { try SafeFile.editableText(Data([0x63, 0x61, 0x66, 0xE9]), name: "x") }
        #expect((try? SafeFile.editableText(Data("café".utf8), name: "x")) == "café")
    }

    @Test func wildcardHostPinIsReported() {
        let p = SSHConfigText.pinnedKexHosts("Host * !bastion\n  KexAlgorithms curve25519-sha256\n")
        #expect(p.wildcardHostBlock)
        #expect(p.hosts.isEmpty)
    }

    @Test func quotedHostNamesNeverReachTheMatchLine() {
        // `Host "box exec /tmp/x"` is inert as a Host pattern but would run a command in a Match line.
        let pinned = SSHConfigText.pinnedKexHosts("Host \"box exec /tmp/x\" ok.example\n  KexAlgorithms curve25519-sha256\n")
        #expect(pinned.hosts.contains("box exec /tmp/x"))
        #expect(!SSHConfigText.isPlainHostPattern("box exec /tmp/x"))
        #expect(SSHConfigText.isPlainHostPattern("ok.example") && SSHConfigText.isPlainHostPattern("[::1]:2222"))
        let block = SSHConfigText.makeBlock(directive: "KexAlgorithms ^a", exemptHosts: pinned.hosts, date: "d")
        #expect(!block.joined().contains("exec"))
        #expect(block.contains("Match originalhost *,!ok.example"))
    }

    @Test func bashUsesTheStartupFileThatExists() throws {
        let mac = try FakeMac()
        try mac.write(mac.env.home.appendingPathComponent(".profile"), Data("export A=1\n".utf8))
        #expect(LoginShell.profile(for: "/bin/bash", home: mac.env.home)?.url.lastPathComponent == ".profile")
        try mac.write(mac.env.home.appendingPathComponent(".bash_profile"), Data("\n".utf8))
        #expect(LoginShell.profile(for: "/bin/bash", home: mac.env.home)?.url.lastPathComponent == ".bash_profile")
    }
}

@Suite struct ShellAndProbeTests {
    @Test func aServerBannerCantFakeTheKeyExchange() {
        let banner = "debug1: Remote protocol version 2.0, remote software version x kex: algorithm: mlkem768x25519-sha256\n"
        #expect(SSHInspector.negotiatedKex(banner) == nil)
        #expect(SSHInspector.negotiatedKex(banner + "debug1: kex: algorithm: curve25519-sha256\n") == "curve25519-sha256")
        #expect(SSHInspector.negotiatedKex("debug1: kex: algorithm: (no match)\n") == nil)
    }

    @Test func restrictedListsOnlyGainPostQuantum() {
        let all: Set = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512", "ecdh-sha2-nistp256", "curve25519-sha256"]
        let pq = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
        // FIPS style: P-256 only, so the P-256 hybrid goes in front and nothing else is added.
        #expect(SSHConfigText.explicitKex(adding: pq, to: ["ecdh-sha2-nistp256"], supported: all)
                == "KexAlgorithms mlkem768nistp256-sha256,ecdh-sha2-nistp256")
        #expect(SSHConfigText.explicitKex(adding: pq, to: ["curve25519-sha256"], supported: all)
                == "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256")
        #expect(SSHConfigText.explicitKex(adding: pq, to: ["ecdh-sha2-nistp256"], supported: ["ecdh-sha2-nistp256"]) == nil)
        #expect(SSHConfigText.algorithms(of: "KexAlgorithms ^a,b") == ["a", "b"])
    }

    @Test func redactionHidesHostsAndMachineLines() {
        let text = "Host db.internal box\n  HostName 10.1.2.3\n  User alice\nkeep it: box.\n"
        let out = Redact.full(text, aliases: ["*", "db.internal", "box"])
        #expect(!out.contains("db.internal") && !out.contains("10.1.2.3") && !out.contains("alice"))
        #expect(!out.contains("box"))
        #expect(Redact.home(FileManager.default.homeDirectoryForCurrentUser.path + "/.ssh/config") == "~/.ssh/config")
    }

    @Test func wildcardAndMatchHostNamesAreRedacted() {
        let names = Redact.hostNames(in: "Host *.secretcorp.com\nMatch originalhost box,!jump.corp exec true\n", aliases: [])
        #expect(names.contains("*.secretcorp.com") && names.contains("box") && names.contains("jump.corp"))
        #expect(!names.contains("originalhost") && !names.contains("exec"))
        #expect(!Redact.full("Match originalhost *,!*.secretcorp.com", aliases: names).contains("secretcorp"))
        let negated = Redact.hostNames(in: "Match !host secret.megacorp.example\nMatch host=bar.megacorp.example\n", aliases: [])
        #expect(negated.contains("secret.megacorp.example") && negated.contains("bar.megacorp.example"))
    }

    @Test func aHostThatWouldLoseAnAlgorithmIsCaught() {
        let before = ["*": ["a", "b"], "legacy": ["dh-sha1"]]
        let after = ["*": ["pq", "a", "b"], "legacy": ["pq", "a", "b"]]
        #expect(SSHKexRule.changed(pq: ["pq"], before: before, after: after) == ["legacy"])
        #expect(SSHKexRule.changed(pq: ["pq"], before: before, after: ["*": ["pq", "a", "b"], "legacy": ["dh-sha1"]]).isEmpty)
        // Gaining a classical method is a change too (a restricted host widened).
        #expect(SSHKexRule.changed(pq: ["pq"], before: ["r": ["a"]], after: ["r": ["pq", "a", "b"]]) == ["r"])
    }

    @Test func tokenizerMatchesOpenSSH() {
        #expect(SSHConfigText.tokenize("Host 'old' \"a b\" c\\ d e#f #g") == ["Host", "old", "a b", "c d", "e#f"])
        #expect(SSHConfigText.matchHostNames("Match host a,b,!c,*.d originalhost=e user x\n") == ["a", "b", "e"])
    }

    @Test func matchCriteriaWithoutValuesAndWildcardHostNames() {
        #expect(SSHConfigText.matchHostNames("Match canonical host foo\nMatch final originalhost bar\n") == ["foo", "bar"])
        let text = "Host web*\n  HostName 10.0.0.5\nMatch host 10.0.0.5\n  KexAlgorithms curve25519-sha256\n"
        #expect(SSHConfigText.matchPinnedNames(text) == ["10.0.0.5"])
        #expect(SSHConfigText.wildcardPatternsReaching(["10.0.0.5"], in: text) == ["web*"])
        let crlf = SSHConfigText.makeBlock(directive: "KexAlgorithms ^a", exemptHosts: ["a", "b"], date: "d").joined(separator: "\r\n")
        #expect(SSHConfigText.blockExemptions(crlf + "\r\n") == ["a", "b"])
    }

    @Test func blockExemptionsAreReadBack() {
        let block = SSHConfigText.makeBlock(directive: "KexAlgorithms ^a", exemptHosts: ["legacy", "*.corp"], date: "d")
        #expect(SSHConfigText.blockExemptions(block.joined(separator: "\n") + "\nHost x\n") == ["legacy", "*.corp"])
    }

    @Test func includesAreFollowedToAnyDepth() throws {
        let mac = try FakeMac()
        let dir = mac.env.sshConfig.deletingLastPathComponent()
        try mac.write(dir.appendingPathComponent("a.conf"), Data("Include \(dir.path)/b.conf\n".utf8))
        try mac.write(dir.appendingPathComponent("b.conf"), Data("Include \(dir.path)/a.conf\nHost deep\n  KexAlgorithms x\n".utf8))
        let texts = SSHInspector(env: mac.env).includedTexts("Include \(dir.path)/a.conf\n")
        #expect(texts.count == 2)  // b.conf found, and the a.conf <-> b.conf loop doesn't recurse forever
        #expect(texts.contains { $0.contains("Host deep") })
    }

    @Test func outputIsKeptWhenABackgroundChildHoldsThePipe() {
        // Like a .zshrc that starts a background job: the answer must survive.
        let r = Shell.run("/bin/sh", ["-c", "echo /opt/homebrew/opt/curl/bin/curl; sleep 30 &"], timeout: 10)
        #expect(r.stdout.contains("/opt/homebrew/opt/curl/bin/curl"))
    }

    @Test func hostNamesThatLookLikeOptionsAreNeverUsed() throws {
        let mac = try FakeMac()
        let inspector = SSHInspector(env: mac.env)
        #expect(inspector.aliases(configText: "Host -oProxyCommand=touch good\n").contains("good"))
        #expect(!inspector.aliases(configText: "Host -oProxyCommand=touch good\n").contains { $0.hasPrefix("-") })
        let probe = inspector.probe(host: "-oProxyCommand=/usr/bin/true", pqAlgorithms: [])
        #expect(probe.kex == nil && probe.error == "Not a valid host name")
    }
}
