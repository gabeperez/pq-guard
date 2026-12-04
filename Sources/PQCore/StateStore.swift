import Foundation

/// Records of applied changes plus a small cache, persisted as JSON in the state directory.
/// The app and the CLI can run at the same time, so every read goes to disk and every change is a
/// read-modify-write under an exclusive file lock; nothing is kept in memory between calls.
public final class StateStore: @unchecked Sendable {
    struct Cached: Codable { var value: String; var at: Date }
    struct Contents: Codable {
        var applied: [String: AppliedRecord] = [:]
        var cache: [String: Cached] = [:]
    }

    private let url: URL
    private let lockURL: URL
    private let threadLock = NSLock()

    public init(env: PQEnvironment) {
        url = env.stateDir.appendingPathComponent("state.json")
        lockURL = env.stateDir.appendingPathComponent("state.lock")
    }

    public func record(_ ruleId: String) -> AppliedRecord? {
        withContents(write: false) { $0.applied[ruleId] }
    }

    public func setRecord(_ record: AppliedRecord?, for ruleId: String) {
        withContents(write: true) { $0.applied[ruleId] = record }
    }

    /// Every backup an Undo record points to.
    public func referencedBackups() -> Set<String> {
        withContents(write: false) { c in
            Set(c.applied.values.compactMap { $0.backupPath.map { URL(fileURLWithPath: $0).standardizedFileURL.path } })
        }
    }

    public func cached(_ key: String, maxAge: TimeInterval) -> String? {
        withContents(write: false) { c in
            guard let hit = c.cache[key], Date().timeIntervalSince(hit.at) < maxAge else { return nil }
            return hit.value
        }
    }

    public func setCached(_ key: String, _ value: String) {
        withContents(write: true) { $0.cache[key] = Cached(value: value, at: Date()) }
    }

    private func withContents<T>(write: Bool, _ body: (inout Contents) -> T) -> T {
        threadLock.lock(); defer { threadLock.unlock() }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fd = open(lockURL.path, O_RDWR | O_CREAT, 0o600)
        if fd >= 0 { flock(fd, write ? LOCK_EX : LOCK_SH) }
        defer { if fd >= 0 { flock(fd, LOCK_UN); close(fd) } }

        var contents = load()
        let result = body(&contents)
        if write { save(contents) }
        return result
    }

    private func load() -> Contents {
        guard let data = FileManager.default.contents(atPath: url.path), !data.isEmpty else { return Contents() }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let c = try? decoder.decode(Contents.self, from: data) { return c }
        // Unreadable: keep it for inspection instead of silently overwriting the Undo records in it.
        let aside = url.deletingLastPathComponent()
            .appendingPathComponent("state.corrupt-\(Int(Date().timeIntervalSince1970)).json")
        try? FileManager.default.moveItem(at: url, to: aside)
        return Contents()
    }

    private func save(_ contents: Contents) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(contents) else { return }
        try? data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
