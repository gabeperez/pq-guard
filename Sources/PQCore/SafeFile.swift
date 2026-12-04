import CryptoKit
import Foundation

/// Backup, validate, then atomically replace. Nothing is written if validation fails
/// or if the file changed after it was read.
public enum SafeFile {
    public struct Outcome: Sendable {
        public var target: URL
        public var backup: URL?
        public var originalExisted: Bool
        public var originalSHA256: String?
        public var writtenSHA256: String?
    }

    public static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Follows symlinks (dotfile managers often link ~/.ssh/config) so the rename
    /// replaces the real file instead of turning the link into a plain file.
    public static func resolveTarget(_ url: URL) throws -> URL {
        var current = url
        for _ in 0..<16 {
            guard let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: current.path) else {
                return current
            }
            current = dest.hasPrefix("/")
                ? URL(fileURLWithPath: dest)
                : current.deletingLastPathComponent().appendingPathComponent(dest)
            current = current.standardizedFileURL
        }
        throw PQError.io("Too many symbolic links at \(url.path)")
    }

    /// Text for editing. Refuses bytes that aren't UTF-8, because decoding them leniently and
    /// writing back would silently replace them (e.g. a Latin-1 comment) with U+FFFD.
    public static func editableText(_ data: Data?, name: String) throws -> String {
        guard let data else { return "" }
        if data.starts(with: [0xEF, 0xBB, 0xBF]) {
            throw PQError.notApplicable("\(name) starts with a byte-order mark, so Quantum Guard won't edit it. Nothing was changed.")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw PQError.notApplicable("\(name) contains text that isn't UTF-8, so Quantum Guard won't edit it. Nothing was changed.")
        }
        return text
    }

    /// Refuses files Quantum Guard can't safely replace: one that exists but can't be read (it would
    /// look missing and be overwritten without a backup), a read-only file, a file with several hard
    /// links (the rename would split them), and a symlink whose target folder doesn't exist.
    public static func checkReplaceable(_ url: URL) throws {
        let fm = FileManager.default
        let target = try resolveTarget(url)
        var isLink = false
        if let type = (try? fm.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType { isLink = type == .typeSymbolicLink }
        guard let attrs = try? fm.attributesOfItem(atPath: target.path) else {
            if isLink && !fm.fileExists(atPath: target.deletingLastPathComponent().path) {
                throw PQError.notApplicable("\(url.path) links to a folder that doesn't exist. Nothing was changed.")
            }
            return  // missing: creating it is fine
        }
        guard fm.isReadableFile(atPath: target.path) else {
            throw PQError.notApplicable("\(target.path) exists but can't be read. Nothing was changed.")
        }
        guard fm.isWritableFile(atPath: target.path) else {
            throw PQError.notApplicable("\(target.path) is read-only. Nothing was changed.")
        }
        if let links = attrs[.referenceCount] as? NSNumber, links.intValue > 1 {
            throw PQError.notApplicable("\(target.path) has other hard links, which an edit would split. Nothing was changed.")
        }
    }

    public static func read(_ url: URL) -> Data? {
        guard let target = try? resolveTarget(url) else { return nil }
        return FileManager.default.contents(atPath: target.path)
    }

    /// Backups hold full copies of dotfiles, which may contain secrets the user later removes, so
    /// only the newest `keep` per label survive. Backups an Undo record still needs are never deleted.
    public static func pruneBackups(in dir: URL, keep: Int = 10, protecting: Set<String>) {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
        var byLabel: [String: [String]] = [:]
        for name in names where name.hasSuffix(".bak") {
            guard let r = name.range(of: #"-\d{8}-\d{6}"#, options: .regularExpression) else { continue }
            byLabel[String(name[..<r.lowerBound]), default: []].append(name)
        }
        for (_, files) in byLabel {
            func modified(_ name: String) -> Date {
                ((try? FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent(name).path))?[.modificationDate] as? Date) ?? .distantPast
            }
            for name in files.sorted(by: { (modified($0), $0) > (modified($1), $1) }).dropFirst(keep) {
                let url = dir.appendingPathComponent(name)
                guard !protecting.contains(url.standardizedFileURL.path) else { continue }
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    /// An Undo record comes from state.json, so before restoring, check that its target is a file
    /// this fix edits and its backup is one Quantum Guard made. Otherwise a crafted record could
    /// make Undo overwrite any file with any content.
    public static func checkUndoPaths(_ record: AppliedRecord, env: PQEnvironment, target allowed: (URL) -> Bool) throws {
        let target = URL(fileURLWithPath: record.targetPath).resolvingSymlinksInPath()
        guard allowed(target) else { throw PQError.notApplicable("The Undo record points at an unexpected file. Nothing was changed.") }
        if let backup = record.backupPath {
            let dir = env.backupDir.resolvingSymlinksInPath().path + "/"
            guard URL(fileURLWithPath: backup).resolvingSymlinksInPath().path.hasPrefix(dir) else {
                throw PQError.notApplicable("The Undo record points at a backup outside Quantum Guard's folder. Nothing was changed.")
            }
        }
    }

    /// The user's SSH config, or the file it links to.
    public static func isSSHConfig(_ url: URL, env: PQEnvironment) -> Bool {
        let resolved = url.resolvingSymlinksInPath().path
        return resolved == env.sshConfig.resolvingSymlinksInPath().path
    }

    /// One of these files in the user's home folder (paths relative to home), or the file it links to,
    /// so dotfiles kept as symlinks into a dotfiles repo still work.
    public static func isHomeDotfile(_ url: URL, env: PQEnvironment, names: [String]) -> Bool {
        let target = url.resolvingSymlinksInPath().path
        return names.contains { env.home.appendingPathComponent($0).resolvingSymlinksInPath().path == target }
    }

    public static func backup(_ data: Data, label: String, into dir: URL) throws -> URL {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let stamp = Self.stamp()
        var url = dir.appendingPathComponent("\(label)-\(stamp).bak")
        var n = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = dir.appendingPathComponent("\(label)-\(stamp)-\(n).bak")
            n += 1
        }
        guard FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw PQError.io("Could not write backup at \(url.path)")
        }
        return url
    }

    static func stamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmmss"
        return f.string(from: Date())
    }

    /// Replaces `url` with `newData`, or deletes it when `newData` is nil.
    /// - expectedSHA256: hash of the content the caller based its edit on (nil = file must not exist).
    public static func replace(
        _ url: URL,
        with newData: Data?,
        expectedSHA256: String?,
        backupDir: URL?,
        backupLabel: String,
        defaultMode: Int = 0o600,
        validate: ((URL) throws -> Void)? = nil
    ) throws -> Outcome {
        let fm = FileManager.default
        try checkReplaceable(url)
        let target = try resolveTarget(url)
        let current = fm.contents(atPath: target.path)
        let currentSHA = current.map(sha256)
        guard currentSHA == expectedSHA256 else { throw PQError.fileChanged(target.path) }

        var backupURL: URL?
        if let current, let backupDir {
            backupURL = try backup(current, label: backupLabel, into: backupDir)
        }

        let attrs = (try? fm.attributesOfItem(atPath: target.path)) ?? [:]
        let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? defaultMode

        guard let newData else {
            if current != nil { try fm.removeItem(at: target) }
            return Outcome(target: target, backup: backupURL, originalExisted: current != nil, originalSHA256: currentSHA, writtenSHA256: nil)
        }

        let dir = target.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temp = dir.appendingPathComponent(".\(target.lastPathComponent).pq-guard-\(UUID().uuidString.prefix(8))")
        guard fm.createFile(atPath: temp.path, contents: newData, attributes: [.posixPermissions: 0o600]) else {
            throw PQError.io("Could not write a temporary file in \(dir.path)")
        }
        do {
            try validate?(temp)
            var newAttrs: [FileAttributeKey: Any] = [.posixPermissions: mode]
            if let owner = attrs[.ownerAccountID] { newAttrs[.ownerAccountID] = owner }
            if let group = attrs[.groupOwnerAccountID] { newAttrs[.groupOwnerAccountID] = group }
            try fm.setAttributes(newAttrs, ofItemAtPath: temp.path)
            // Last check right before the swap, so an edit made during validation is never lost.
            guard fm.contents(atPath: target.path).map(sha256) == currentSHA else {
                throw PQError.fileChanged(target.path)
            }
            guard rename(temp.path, target.path) == 0 else {
                throw PQError.io("Could not replace \(target.path): \(String(cString: strerror(errno)))")
            }
        } catch {
            try? fm.removeItem(at: temp)
            throw error
        }
        return Outcome(target: target, backup: backupURL, originalExisted: current != nil, originalSHA256: currentSHA, writtenSHA256: sha256(newData))
    }
}
