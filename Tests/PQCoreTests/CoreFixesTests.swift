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
        let text = "# Quantum Guard: x\r\nKexAlgorithms ^a\r\n# Quantum Guard end\r\nHost h\r\n"
        #expect(SSHConfigText.removeBlock(from: text) == "Host h\r\n")
    }

    @Test func blocksWrittenBeforeTheRenameAreStillFound() {
        let old = "# PQ Guard: prefer post-quantum key exchange\nKexAlgorithms ^a\n# PQ Guard end\nHost h\n"
        #expect(SSHConfigText.containsBlock(old))
        #expect(SSHConfigText.removeBlock(from: old) == "Host h\n")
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
