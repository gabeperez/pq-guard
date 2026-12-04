import Foundation

/// Declarative description of a rule. The engine implements one behavior per `kind`;
/// everything that names an algorithm, host, path or line lives here as data.
public struct RuleSpec: Codable, Sendable {
    public var id: String
    public var kind: String
    public var title: String
    public var group: RuleGroup
    public var directive: String?
    public var pqAlgorithms: [String]?
    public var verifyHosts: [String]?
    public var gitHosts: [String]?
    public var traceURL: String?
    public var pqGroups: [String]?
    public var dropInPath: String?
    /// `defaults` domain and key, for rules that read or change a preference.
    public var defaultsDomain: String?
    public var defaultsKey: String?
    /// First macOS major version where the behavior the rule checks exists.
    public var minOSMajor: Int?
    /// First Chromium major version that offers X25519MLKEM768 by default.
    public var chromiumPQMajor: Int?
    /// First Chromium major version that no longer reads the PostQuantumKeyAgreementEnabled policy.
    public var chromiumPolicyRemovedMajor: Int?
    /// First Firefox major version that offers ML-KEM by default.
    public var firefoxPQMajor: Int?
}

public struct RuleCatalog: Codable, Sendable {
    public var version: Int
    public var updated: String
    public var rules: [RuleSpec]

    public static func bundled() -> RuleCatalog {
        // The bundled catalog is a compile-time constant; failing to decode it is a build error.
        try! JSONDecoder().decode(RuleCatalog.self, from: Data(bundledJSON.utf8))
    }

    public func spec(_ id: String) -> RuleSpec? { rules.first { $0.id == id } }

    static let bundledJSON = #"""
    {
      "version": 1,
      "updated": "2026-12-03",
      "rules": [
        {
          "id": "ssh-kex",
          "kind": "sshKexPrepend",
          "title": "SSH key exchange",
          "group": "fixWithConsent",
          "directive": "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
          "pqAlgorithms": [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "mlkem768nistp256-sha256"
          ],
          "verifyHosts": ["github.com", "gitlab.com", "bitbucket.org"]
        },
        {
          "id": "curl-path",
          "kind": "homebrewCurlPath",
          "title": "curl in Terminal",
          "group": "fixWithConsent",
          "traceURL": "https://pq.cloudflareresearch.com/cdn-cgi/trace",
          "pqGroups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00"]
        },
        {
          "id": "git-https",
          "kind": "gitInsteadOfSSH",
          "title": "Git over HTTPS",
          "group": "fixWithConsent",
          "gitHosts": ["github.com", "gitlab.com", "bitbucket.org"]
        },
        {
          "id": "remote-login",
          "kind": "sshdKexDropIn",
          "title": "This Mac's SSH server",
          "group": "fixWithAdmin",
          "directive": "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
          "pqAlgorithms": [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "mlkem768nistp256-sha256"
          ],
          "dropInPath": "/etc/ssh/sshd_config.d/000-pq-guard.conf"
        },
        {
          "id": "apple-tls",
          "kind": "appleTLSFallback",
          "title": "Apple apps and Safari",
          "group": "fixWithConsent",
          "defaultsDomain": "com.apple.network.tls",
          "defaultsKey": "AllowPQTLSFallback",
          "minOSMajor": 26
        },
        {
          "id": "browsers",
          "kind": "browserVersions",
          "title": "Web browsers",
          "group": "report",
          "chromiumPQMajor": 131,
          "chromiumPolicyRemovedMajor": 147,
          "firefoxPQMajor": 132
        }
      ]
    }
    """#
}
