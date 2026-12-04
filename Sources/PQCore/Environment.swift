import Foundation

public struct PQEnvironment: Sendable {
    public var home: URL
    /// The user SSH config Quantum Guard reads and edits.
    public var sshConfig: URL
    /// Where state, backups and temp files live.
    public var stateDir: URL
    public var sshBinary = "/usr/bin/ssh"
    /// The running macOS major version; tests set it so OS-gated rules behave the same on every runner.
    public var macOSMajor = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
    public var systemSSHConfig = "/etc/ssh/ssh_config"
    /// Prefix for system paths such as /Applications and /Library. Tests point it at a temp folder.
    public var systemRoot = URL(fileURLWithPath: "/")

    public func systemPath(_ path: String) -> URL {
        systemRoot.appendingPathComponent(path.hasPrefix("/") ? String(path.dropFirst()) : path)
    }

    public var backupDir: URL { stateDir.appendingPathComponent("Backups", isDirectory: true) }
    public var tmpDir: URL { stateDir.appendingPathComponent("tmp", isDirectory: true) }

    public var defaultSSHConfig: URL { home.appendingPathComponent(".ssh/config") }

    /// True when ssh reads `sshConfig` on its own (no -F needed to reproduce real behavior).
    public var usesDefaultSSHConfig: Bool {
        sshConfig.standardizedFileURL.path == defaultSSHConfig.standardizedFileURL.path
    }

    public init(home: URL, sshConfig: URL, stateDir: URL) {
        self.home = home
        self.sshConfig = sshConfig
        self.stateDir = stateDir
    }

    /// Rules that may change files in this environment. Nil means all. Test runs with a copied SSH
    /// config still see the real home folder, so they may only edit that copy.
    public var editableRules: Set<String>?

    public static func current(sshConfig: URL? = nil, stateDir: URL? = nil) -> PQEnvironment {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? home.appendingPathComponent("Library/Application Support")
        var env = PQEnvironment(
            home: home,
            sshConfig: sshConfig ?? home.appendingPathComponent(".ssh/config"),
            stateDir: stateDir ?? support.appendingPathComponent("PQ Guard", isDirectory: true)
        )
        if sshConfig != nil {
            env.editableRules = ["ssh-kex", "ssh-host-removal"]
            // Never share the real Undo records with a test run.
            // Never share the real Undo records, but keep one stable folder per config copy so a
            // later `qguard --config <copy> undo` finds what `fix` recorded.
            if stateDir == nil {
                let id = SafeFile.sha256(Data(sshConfig!.standardizedFileURL.path.utf8)).prefix(12)
                env.stateDir = support.appendingPathComponent("PQ Guard/test-runs/\(id)", isDirectory: true)
            }
        }
        return env
    }

    public func ensureDirectories() throws {
        for dir in [stateDir, backupDir, tmpDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
    }
}
