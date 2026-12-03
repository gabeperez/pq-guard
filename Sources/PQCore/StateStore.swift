import Foundation

/// Records of applied changes plus a small cache, persisted as JSON in the state directory.
public final class StateStore: @unchecked Sendable {
    struct Cached: Codable { var value: String; var at: Date }
    struct Contents: Codable {
        var applied: [String: AppliedRecord] = [:]
        var cache: [String: Cached] = [:]
    }

    private let url: URL
    private let lock = NSLock()
    private var contents: Contents

    public init(env: PQEnvironment) {
        url = env.stateDir.appendingPathComponent("state.json")
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let data = FileManager.default.contents(atPath: url.path),
           let c = try? decoder.decode(Contents.self, from: data) {
            contents = c
        } else {
            contents = Contents()
        }
    }

    public func record(_ ruleId: String) -> AppliedRecord? {
        lock.lock(); defer { lock.unlock() }
        return contents.applied[ruleId]
    }

    public func setRecord(_ record: AppliedRecord?, for ruleId: String) {
        lock.lock()
        contents.applied[ruleId] = record
        lock.unlock()
        save()
    }

    public func cached(_ key: String, maxAge: TimeInterval) -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let c = contents.cache[key], Date().timeIntervalSince(c.at) < maxAge else { return nil }
        return c.value
    }

    public func setCached(_ key: String, _ value: String) {
        lock.lock()
        contents.cache[key] = Cached(value: value, at: Date())
        lock.unlock()
        save()
    }

    private func save() {
        lock.lock()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try? encoder.encode(contents)
        lock.unlock()
        guard let data else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
