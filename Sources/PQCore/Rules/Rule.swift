import Foundation

public struct RuleContext: Sendable {
    public var env: PQEnvironment
    public var state: StateStore
    /// Skip cached network results.
    public var fresh: Bool
    public var inspector: SSHInspector { SSHInspector(env: env) }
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
        validate: ((URL) throws -> Void)? = nil
    ) throws -> UndoReport {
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
                    : "Removed the file PQ Guard created."
                return UndoReport(ruleId: record.ruleId, mode: .restoredBackup, message: message, byteIdentical: identical)
            }
        }

        // Edited by hand since the fix: take out only PQ Guard's lines and keep everything else.
        if let current, let stripped = SSHConfigText.removeBlock(from: String(decoding: current, as: UTF8.self)) {
            _ = try SafeFile.replace(url, with: Data(stripped.utf8), expectedSHA256: currentSHA,
                                     backupDir: ctx.env.backupDir, backupLabel: label, validate: validate)
            return UndoReport(ruleId: record.ruleId, mode: .removedBlock,
                              message: "The file was edited after the fix, so only PQ Guard's lines were removed. Your other edits are kept.",
                              byteIdentical: nil)
        }
        return UndoReport(ruleId: record.ruleId, mode: .nothingToUndo,
                          message: "PQ Guard's lines are no longer in the file, so there was nothing to undo.",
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

    static func which(_ command: String, shell: String) -> String? {
        let r = Shell.run(shell, ["-l", "-i", "-c", "command -v \(command)"], timeout: 20)
        return r.stdout.lineList.map { $0.trimmingCharacters(in: .whitespaces) }
            .last { $0.hasPrefix("/") }
    }

    /// The file a PATH line goes in, and how to syntax-check it without running it.
    static func profile(for shell: String, home: URL) -> (url: URL, check: [String])? {
        switch (shell as NSString).lastPathComponent {
        case "zsh":
            let dir = ProcessInfo.processInfo.environment["ZDOTDIR"].map { URL(fileURLWithPath: $0) } ?? home
            return (dir.appendingPathComponent(".zshrc"), [shell, "-n"])
        case "bash":
            return (home.appendingPathComponent(".bash_profile"), [shell, "-n"])
        default:
            return nil
        }
    }
}
