import Foundation

public struct RuleContext: Sendable {
    public var env: PQEnvironment
    public var state: StateStore
    /// Skip cached network results.
    public var fresh: Bool
    /// False for scans nobody asked for (login, wake, timer, file changes). Those never start the
    /// user's shell, because that runs their startup files under Quantum Guard's name.
    public var interactive: Bool = true
    public var inspector: SSHInspector { SSHInspector(env: env) }

    /// Where the user's shell finds `command`. Background scans reuse the last answer; nil means
    /// there is none yet.
    public func which(_ command: String, fallback: String) -> String? {
        let shell = LoginShell.userShell()
        let key = "which|\(shell)|\(command)"
        guard interactive else {
            return state.cached(key, maxAge: .greatestFiniteMagnitude).map { $0.isEmpty ? fallback : $0 }
        }
        let found = LoginShell.which(command, shell: shell)
        state.setCached(key, found ?? "")
        return found ?? fallback
    }
}

/// One fix rule: detect, plan (the exact change, shown for consent), apply, undo.
/// Verification is a fresh `detect` plus, for SSH, the live probes the engine runs.
public protocol PQRule: AnyObject, Sendable {
    var spec: RuleSpec { get }
    func detect(_ ctx: RuleContext) -> CheckResult
    func plan(_ ctx: RuleContext) throws -> FixPlan
    func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord
    func undo(_ ctx: RuleContext) throws -> UndoReport
}

enum Dates {
    static func day(_ date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: date)
    }
}

enum Preview {
    /// Added lines, then a little of what follows, in a diff-like layout.
    static func insertion(_ block: [String], before text: String, context: Int = 3) -> String {
        var lines = block.map { "+ " + $0 }
        let following = text.components(separatedBy: "\n").prefix(context)
        lines += following.map { "  " + $0 }
        if text.components(separatedBy: "\n").count > context { lines.append("  …") }
        return lines.joined(separator: "\n")
    }

    static func append(_ block: [String], after text: String, context: Int = 2) -> String {
        var all = text.components(separatedBy: "\n")
        if all.last == "" { all.removeLast() }
        var lines: [String] = []
        if all.count > context { lines.append("  …") }
        lines += all.suffix(context).map { "  " + $0 }
        lines += block.map { "+ " + $0 }
        return lines.joined(separator: "\n")
    }
}

/// Undo for rules that add a marked block to a text file.
enum BlockFile {
    static func undo(
        _ record: AppliedRecord,
        ctx: RuleContext,
        label: String,
        allowedTarget: (URL) -> Bool,
        validate: ((URL) throws -> Void)? = nil
    ) throws -> UndoReport {
        try SafeFile.checkUndoPaths(record, env: ctx.env, target: allowedTarget)
        let url = URL(fileURLWithPath: record.targetPath)
        let current = FileManager.default.contents(atPath: url.path)
        let currentSHA = current.map(SafeFile.sha256)

        // Unchanged since the fix: put the original bytes back exactly.
        if currentSHA == record.writtenSHA256 {
            var original: Data?
            var haveOriginal = !record.originalExisted
            if record.originalExisted, let path = record.backupPath, let data = FileManager.default.contents(atPath: path) {
                original = data
                haveOriginal = true
            }
            if haveOriginal {
                _ = try SafeFile.replace(url, with: original, expectedSHA256: currentSHA, backupDir: nil, backupLabel: label)
                let after = FileManager.default.contents(atPath: url.path).map(SafeFile.sha256)
                let identical = after == record.originalSHA256
                let message = record.originalExisted
                    ? (identical ? "Restored the original file byte for byte." : "Restored the backup, but it doesn't match the recorded original.")
                    : "Removed the file Quantum Guard created."
                return UndoReport(ruleId: record.ruleId, mode: .restoredBackup, message: message, byteIdentical: identical)
            }
        }

        // Edited by hand since the fix: take out only Quantum Guard's lines and keep everything else.
        let currentText = try current.map { try SafeFile.editableText($0, name: url.path) }
        if let currentText, let stripped = SSHConfigText.removeBlock(from: currentText) {
            _ = try SafeFile.replace(url, with: Data(stripped.utf8), expectedSHA256: currentSHA,
                                     backupDir: ctx.env.backupDir, backupLabel: label, validate: validate)
            return UndoReport(ruleId: record.ruleId, mode: .removedBlock,
                              message: "The file was edited after the fix. Only Quantum Guard's lines were removed. Your edits are kept.",
                              byteIdentical: nil)
        }
        if let currentText, SSHConfigText.containsBlock(currentText) {
            // One marker is left but not the other. Guessing could delete the user's own lines.
            throw PQError.notApplicable("A Quantum Guard marker line was deleted from \(url.path). Remove the remaining Quantum Guard lines by hand. Nothing was changed.")
        }
        return UndoReport(ruleId: record.ruleId, mode: .nothingToUndo,
                          message: "Quantum Guard's lines are already gone. Nothing to undo.",
                          byteIdentical: nil)
    }
}

/// What a new Terminal window would see, by asking the user's own login shell.
enum LoginShell {
    static func userShell() -> String {
        let r = Shell.run("/usr/bin/dscl", [".", "-read", "/Users/\(NSUserName())", "UserShell"], timeout: 5)
        if let path = r.stdout.split(separator: " ").last?.trimmingCharacters(in: .whitespacesAndNewlines), path.hasPrefix("/") {
            return path
        }
        return ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
    }

    /// The executable the shell would run (aliases and functions ignored). A marker separates the
    /// answer from anything the startup files print.
    static func which(_ command: String, shell: String) -> String? {
        let name = (shell as NSString).lastPathComponent
        let lookup = name == "bash" ? "type -P \(command)" : ["zsh", "ksh"].contains(name) ? "whence -p \(command)" : "command -v \(command)"
        let r = Shell.run(shell, ["-l", "-i", "-c", "printf 'QG-WHICH:%s\\n' \"$(\(lookup))\""], timeout: 20)
        let answer = r.stdout.lineList.last { $0.hasPrefix("QG-WHICH:") }.map { String($0.dropFirst("QG-WHICH:".count)) }
        return answer.flatMap { $0.hasPrefix("/") ? $0 : nil }
    }

    /// A GUI app never sees a ZDOTDIR set in ~/.zshenv, so ask zsh itself. Only for the real home
    /// folder; sandboxed runs use their own.
    static func zdotdir(shell: String, home: URL) -> URL {
        guard home.standardizedFileURL.path == FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.path else { return home }
        let r = Shell.run(shell, ["-l", "-i", "-c", "print -r -- \"${ZDOTDIR:-$HOME}\""], timeout: 20)
        let dir = r.stdout.lineList.map { $0.trimmingCharacters(in: .whitespaces) }.last { $0.hasPrefix("/") }
        return dir.map { URL(fileURLWithPath: String($0)) } ?? home
    }

    static func isSupported(_ shell: String) -> Bool { ["zsh", "bash"].contains((shell as NSString).lastPathComponent) }

    /// The file a PATH line goes in, and how to syntax-check it without running it.
    static func profile(for shell: String, home: URL) -> (url: URL, check: [String])? {
        switch (shell as NSString).lastPathComponent {
        case "zsh":
            return (zdotdir(shell: shell, home: home).appendingPathComponent(".zshrc"), [shell, "-n"])
        case "bash":
            // bash login shells read only the first of these that exists. Creating .bash_profile
            // when the user's settings live in .profile would stop .profile from loading.
            let candidates = [".bash_profile", ".bash_login", ".profile"].map { home.appendingPathComponent($0) }
            let existing = candidates.first { FileManager.default.fileExists(atPath: $0.path) }
            return (existing ?? candidates[0], [shell, "-n"])
        default:
            return nil
        }
    }
}
