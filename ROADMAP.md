# Quantum Guard roadmap

Research done 2026-12-03 from vendor and primary sources, plus live probes from a macOS 27 test machine. Items marked *unverified* need a primary source before they ship as checks.

This is a planning document, not a promise. Some items below have shipped; the rest may change or be dropped.

## Where Quantum Guard stands

Of the post-quantum tools we looked at, none audit or fix a Mac itself:
- **Enterprise inventory tools** (IBM Quantum Safe / Guardium, SandboxAQ AQtive Guard, Keyfactor AgileSec, QuSecure) inventory code and fleets.
- **Open scanners** (pqcscan, testssl.sh, CBOMkit) probe remote servers or scan repos.
- **Web checks** (Cloudflare, DigiCert) test one browser.

Quantum Guard's opening is "this Mac, checked locally, fixed safely".

## Findings that change the existing checks

1. **GitHub HTTPS is classical on the server side.** github.com:443 picked plain X25519 even when the client offered ML-KEM. Routing git over SSH is the right fix. The UI should say the limit is on GitHub's end, so users don't go hunting for a client setting.
2. **Homebrew git doesn't help.** Its `git-remote-https` links Apple's `/usr/lib/libcurl`. The curl PATH fix doesn't reach git.
3. **Azure DevOps SSH (`ssh.dev.azure.com`) is classical.** Add it to the git check as a known limit (report only).
4. **Apple's TLS stack (URLSession, Network.framework, Safari) offers X25519MLKEM768 by default since macOS 26.** It can be quietly turned off by `AllowPQTLSFallback` in `com.apple.network.tls` Apple calls it a temporary compatibility switch.
5. **ML-KEM-768 hybrids meet NIST guidance but not CNSA 2.0, which requires ML-KEM-1024.** Quantum Guard must never claim CNSA 2.0.

## Considered first

| Check or feature | Detect | Fix | Why first |
|---|---|---|---|
| Apple TLS fallback flag | `defaults read com.apple.network.tls AllowPQTLSFallback` | `defaults delete` (user level) | Downgrades every app on the Mac; one-line fix |
| Chromium browsers (Chrome, Edge, Brave, Arc) | Version from Info.plist; below 131 is classical; below 147, also the `PostQuantumKeyAgreementEnabled` policy | Update; managed policy is report-only | Most traffic on most Macs |
| Firefox | Version 132+; `security.tls.enable_kyber`, `network.http.http3.enable_kyber`, `media.webrtc.enable_pq_hybrid_kex` in prefs/user.js; `policies.json` | Remove `false` lines from user.js (Firefox closed) | Same |
| Runtime TLS libraries | `/usr/bin/python3` uses LibreSSL 2.8.3; Python/Node/Ruby `ssl` OpenSSL below 3.5; `GODEBUG=tlsmlkem=0` | PATH or version-manager default (user level) | Scripts and CLIs fetch data constantly |
| `WarnWeakCrypto no` in ssh config | `ssh -G` | Remove the override | Hides the warning OpenSSH 10.1+ gives for non-PQ hosts |
| Read-only CLI contract | `qguard audit --json` with a documented schema and exit codes | n/a | Lets IT script it, and shows the GUI does nothing hidden |
| Honest compliance labels | Tag each result "NIST hybrid OK" vs "CNSA 2.0: no" | n/a | Prevents overclaiming |

## Next

- **VPNs.** Report-only unless noted:
  - Tailscale: WireGuard with no PSK, so not PQ; nothing to fix.
  - Raw WireGuard: missing `PresharedKey`.
  - Cloudflare WARP: MASQUE is PQ. Fix: `warp-cli tunnel protocol set MASQUE`.
  - Mullvad: PQ by default since 2025.2.
  - NordVPN: has a toggle; whether it's on by default is unclear.
  - The CLI syntax for each is *unverified*.
- **Electron apps.** Electron below about 34 (Chromium below 131) is effectively classical. Read `Electron Framework.framework/Resources/Info.plist` for each app. Recommend an update.
- **GnuPG encryption subkeys without Kyber.** This is a real harvest-now-decrypt-later exposure for stored mail and files. GnuPG 2.5 supports `--quick-add-key <fpr> pqc`; offer it with review and undo.
- **age.** Flag classical `age1` recipients and offer an `age1pq1` identity.
- **Encrypted DNS resolver.**
  - PQ: Cloudflare, Google, NextDNS.
  - Classical: Quad9, Mullvad DNS.
  - Detect with `scutil --dns` and profiles. A fix would be a user-installed profile: needs consent, and it's reversible.
- **Mail servers (report only).**
  - Classical: iCloud IMAP, Microsoft 365 IMAP, Yahoo.
  - PQ: Gmail, Fastmail, Proton.
- **Harvest-now-decrypt-later risk weighting.** Rank key exchange (SSH, TLS, VPN, GnuPG encryption) above signatures (SSH host/user keys, certificates). Signatures aren't recorded-then-broken, so they're low urgency.
- **Exports.** CycloneDX 1.6 CBOM (the format enterprise tools share) plus an HTML report.
- **Fleet mode.** Read managed preferences (Santa-style keys) with a report-only mode that overrides local settings, and ship an example `.mobileconfig`.
- **Privileged helper** for the sshd drop-in, replacing the `osascript` admin prompt:
  - An SMAppService daemon.
  - An XPC listener gated by a code-signing requirement pinned to the Team ID.
  - Typed verbs only, never "write file X".

## Later

- **Signed rule packs.** Declarative checks and typed fix operations, never shell. Use TUF or ed25519 with a key separate from the app-update key, so coverage can grow without shipping code.
- **Optional per-app TLS monitor.** A separate opt-in `NEFilterDataProvider` extension that peeks only at the ClientHello's supported groups. No MITM, no root certificate, no decryption. Whether Developer ID allows content filters is *unverified* (LuLu suggests it does).
- **Keychain inventory.** Count RSA/ECC identities, especially S/MIME and client-auth certificates. Inventory only: Chrome is betting on Merkle Tree Certificates instead of PQ X.509 roots, with an MTC-only PQ root store planned for Q3 2027.
- **mSCP-format rules**, so Quantum Guard checks can sit in existing macOS compliance baselines.
- **PQ SSH user keys.** OpenSSH 10.5 enabled `mldsa44-ed25519`. Servers need support, and signatures aren't harvest-now-decrypt-later exposed, so offer it as optional.

## Trust requirements (non-negotiable)

1. Publish the source, or at least the rules and fix code.
2. Developer ID signed, notarized, hardened runtime (already in place). Sparkle 2.6.4+ with EdDSA for updates.
3. No telemetry. List every network destination: the connection test hosts and the Cloudflare trace. Scanning works offline.
4. Every change is previewed, approved, backed up, validated (`ssh -G`, `zsh -n`, `sshd -t`), written atomically and undoable (already in place). Next: hash backups and check the hash before undo.
5. Fix values are allowlisted tokens, never templated shell.
6. Never install a root certificate or decrypt traffic.
7. Say "unknown" when a binary's capability can't be determined.

## Policy context

- **FIPS 203/204/205:** final since Aug 2024.
- **NIST IR 8547 (final, Oct 2026):** quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035.
- **EO 14412 (June 2026):** federal high-value systems need PQ key establishment by Dec 31, 2030.
- **Joint statements (Dec 2, 2026):** ONCD, NSA and CISA issued a joint statement ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)); NSA separately advised an immediate transition for national security systems. An industry statement backed it ([Anthropic](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography), [OpenAI](https://openai.com/index/joint-statement-post-quantum-cryptography/)); the two copies list the signers differently (Anthropic's includes Meta), so don't enumerate them.
- **EU coordinated roadmap:** start by end of 2026, high-risk systems by 2030.
