import Foundation

/// Ordered from best to worst so the overall status is simply the maximum.
public enum CheckStatus: Int, Codable, Sendable, Comparable {
    case pq = 0
    case info = 1
    case unknown = 2
    case warning = 3
    case notPQ = 4

    public static func < (a: CheckStatus, b: CheckStatus) -> Bool { a.rawValue < b.rawValue }

    /// Stable token used in JSON output. Scripts depend on these; never rename them.
    public var token: String {
        switch self {
        case .pq: return "pq"
        case .info: return "ok"
        case .unknown: return "unknown"
        case .warning: return "partial"
        case .notPQ: return "not_pq"
        }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let n = try? c.decode(Int.self), let s = CheckStatus(rawValue: n) { self = s; return }
        let t = try c.decode(String.self)
        guard let s = [CheckStatus.pq, .info, .unknown, .warning, .notPQ].first(where: { $0.token == t }) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Unknown status \(t)")
        }
        self = s
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(token)
    }

    public var label: String {
        switch self {
        case .pq: return "Quantum-secure"
        case .info: return "OK"
        case .unknown: return "Not checked"
        case .warning: return "Partly quantum-secure"
        case .notPQ: return "Not quantum-secure"
        }
    }
}

public enum RuleGroup: String, Codable, Sendable {
    case fixWithConsent, fixWithAdmin, prompt, report
}

public enum FixState: String, Codable, Sendable {
    /// Nothing to fix, or no fix exists.
    case none
    /// A user-level fix can be reviewed and applied.
    case available
    /// A fix exists but needs something else first (see `fixNote`).
    case needsPrerequisite
    /// A fix exists and asks for the admin password.
    case adminRequired
    /// Blocked on something only the user can do outside Quantum Guard (see `setup`).
    case needsSetup
}

/// A step the user takes outside Quantum Guard, made as short as possible.
public struct SetupAction: Codable, Sendable {
    public var label: String
    public var url: String
    /// Copied to the clipboard before the page opens (e.g. a public key).
    public var copyText: String?
    public var hint: String
}

public struct HostKex: Codable, Sendable, Hashable, Identifiable {
    public var id: String { host }
    public var host: String
    public var firstAlgorithm: String?
    public var isPQ: Bool
}

public struct CheckResult: Codable, Sendable, Identifiable {
    public var id: String
    public var title: String
    public var group: RuleGroup
    public var status: CheckStatus
    public var summary: String
    public var details: [String] = []
    public var hosts: [HostKex] = []
    public var fix: FixState = .none
    public var fixNote: String?
    /// Quantum Guard has a recorded change for this rule that can be undone.
    public var canUndo: Bool = false
    public var setup: SetupAction?
}

public struct PlanStep: Codable, Sendable, Identifiable {
    public enum Kind: String, Codable, Sendable { case editFile, command, adminCommand }
    public var id: String { title }
    public var kind: Kind
    public var title: String
    public var path: String?
    /// Diff-style preview: lines starting with "+ " are added, "- " removed, "  " context.
    public var preview: String
}

public struct FixPlan: Codable, Sendable {
    public var ruleId: String
    public var title: String
    public var explanation: String
    public var steps: [PlanStep]
    public var warnings: [String]
    public var requiresAdmin: Bool
    /// Rule-specific values carried from review to apply (e.g. the hash of the file that was reviewed).
    public var payload: [String: String]
}

public struct ProbeResult: Codable, Sendable, Identifiable, Hashable {
    public var id: String { host }
    public var host: String
    public var kex: String?
    public var isPQ: Bool
    /// Key exchange completed, so the server was reachable and compatible.
    public var reachedKex: Bool { kex != nil }
    public var error: String?
    public var skipped: String?
    /// Key exchange happened, but the host key isn't in known_hosts, so it may not be the real server.
    public var unverified: Bool?

    /// What to show next to the host.
    public var label: String {
        if let kex { return unverified == true ? "\(kex) (host key not verified)" : kex }
        return skipped ?? error ?? "?"
    }
    public var symbol: String { isPQ ? "checkmark.circle.fill" : unverified == true ? "questionmark.circle" : reachedKex ? "xmark.circle" : "minus.circle" }
}

public struct AppliedRecord: Codable, Sendable {
    public var ruleId: String
    public var appliedAt: Date
    public var targetPath: String
    public var backupPath: String?
    public var originalExisted: Bool
    public var originalSHA256: String?
    public var writtenSHA256: String
    public var extra: [String: String] = [:]
}

public struct ApplyReport: Codable, Sendable {
    public var ruleId: String
    public var message: String
    public var backupPath: String?
    public var before: [ProbeResult] = []
    public var after: [ProbeResult] = []
    public var rolledBack: Bool = false
    public var regressions: [String] = []
}

public struct UndoReport: Codable, Sendable {
    public enum Mode: String, Codable, Sendable { case restoredBackup, removedBlock, nothingToUndo }
    public var ruleId: String
    public var mode: Mode
    public var message: String
    /// For `restoredBackup`: the file now matches the pre-fix bytes exactly.
    public var byteIdentical: Bool?
}

public enum PQError: LocalizedError, Sendable {
    case validationFailed(String)
    case fileChanged(String)
    case notApplicable(String)
    case commandFailed(String)
    case notApplied(String)
    case unknownRule(String)
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .validationFailed(let s): return "Validation failed, nothing was written. \(s)"
        case .fileChanged(let s): return "\(s) changed since it was reviewed. Review the fix again."
        case .notApplicable(let s): return s
        case .commandFailed(let s): return s
        case .notApplied(let s): return "Quantum Guard has no recorded change for \(s)."
        case .unknownRule(let s): return "Unknown rule: \(s)"
        case .io(let s): return s
        }
    }
}
