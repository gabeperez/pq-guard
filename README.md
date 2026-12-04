# PQ Guard

[![CI](https://github.com/gabeperez/pq-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gabeperez/pq-guard/actions/workflows/ci.yml)

A macOS menu bar app that finds where this Mac isn't using post-quantum cryptography and fixes
it safely after you approve each change. Free and open source.

<p align="center"><img src="docs/assets/menu.png" width="380" alt="The PQ Guard menu: one fix ready for SSH key exchange, five areas protected"></p>

## Install

Download the latest `PQ-Guard-<version>.dmg` from [Releases](https://github.com/gabeperez/pq-guard/releases/latest),
open it and drag PQ Guard into Applications. It needs macOS 15 (Sequoia) or later; some checks need macOS 26 to pass, and the app says so. The app is signed with a Developer ID
and notarized by Apple, and it updates itself (you can turn on automatic installs in Settings).

On first launch a setup guide scans the Mac, shows each fix with the exact lines it would change, applies the
ones you pick, and lists anything only you can do (like adding your SSH key on GitHub).

<p align="center"><img src="docs/assets/onboarding.png" width="640" alt="The setup guide's welcome screen"></p>

## What changes on your Mac

Nothing until you approve it. These are the only things PQ Guard ever writes:

| Fix | What it writes | Undo |
|---|---|---|
| SSH key exchange | One marked block at the top of `~/.ssh/config` | Restores the original byte for byte |
| curl in Terminal | `brew install curl`, plus one marked PATH line at the end of `~/.zshrc` or `~/.bash_profile` | Removes the line |
| Git over HTTPS | `url."git@host:".insteadOf "https://host/"` in your global git config, per host where your SSH key works | Removes those entries |
| This Mac's SSH server | A drop-in file in `/etc/ssh/sshd_config.d/` (admin password; only if the server refuses post-quantum) | Deletes the file |
| Apple apps and Safari | `defaults delete com.apple.network.tls AllowPQTLSFallback`, only if that switch is on in your own settings | Writes the old value back |

Web browsers are report only.

The first proof point is SSH. macOS ships `/etc/ssh/crypto.conf → crypto/apple.conf` with
`KexAlgorithms ^ecdh-sha2-nistp256`, so the SSH client offers classical ECDH first even though
OpenSSH 10.5 supports `mlkem768x25519-sha256`. PQ Guard adds one line at the top of
`~/.ssh/config`:

```
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
```

## Build and run

```sh
./build.sh              # universal build, Developer ID signed, into ~/Applications/PQ Guard.app
open ~/Applications/PQ\ Guard.app
swift test              # 34 tests; calls the real /usr/bin/ssh (offline, except the rollback test, which uses localhost)
```

`build.sh` refuses to ad-hoc sign, so login-item and notification permissions survive rebuilds.
`NOTARIZE=1 NOTARY_PROFILE=<profile> ./build.sh` notarizes and staples, using a `notarytool store-credentials` keychain profile.
`SIGN_IDENTITY="Developer ID Application: …"` picks a certificate when you have more than one.

## Releasing

`release.sh` builds a signed DMG with the drag-to-Applications window, notarizes and staples both the app
and the DMG, writes the Sparkle update feed `dist/appcast.xml`, and prints the SHA-256 for the release notes:

```sh
xcrun notarytool store-credentials pq-guard-notary --apple-id <apple-id> --team-id <team-id>   # once
NOTARY_PROFILE=pq-guard-notary ./release.sh     # → dist/PQ-Guard-<version>.dmg
SKIP_NOTARIZE=1 ./release.sh                    # signed only, to check the layout
gh release create v<version> dist/PQ-Guard-<version>.dmg dist/appcast.xml
```

Bump `CFBundleShortVersionString` and `CFBundleVersion` in `Info.plist` first. Always upload `appcast.xml`
with the DMG: the app checks `releases/latest/download/appcast.xml` once a day (Sparkle 2), so a release
without it leaves existing installs on the old version.

The appcast is signed with Sparkle's EdDSA key. The private key lives only in the login keychain (created
once with Sparkle's `generate_keys`, found in `.build/artifacts/sparkle/Sparkle/bin/` after `swift build`);
`Info.plist` holds just the public key (`SUPublicEDKey`). Never export the private key into the repo. If it
is lost, existing installs can't verify new updates. `scripts/backup-sparkle-key.sh` exports it into an
AES-256 encrypted disk image (your passphrase), saves it to Documents and uploads it to Google Drive with `gws`.

The DMG window is laid out by `packaging/dmg_settings.py` (dmgbuild, run through `uvx`) over a background
drawn by `packaging/make_dmg_background.swift`.

## What it checks

| Rule | What it does |
|---|---|
| `ssh-kex` | `ssh -G` for `*` and every Host alias (including Included files). Fix: the line above, at the very top of `~/.ssh/config`, above every Host, Match and Include line. |
| `curl-path` | Asks your login shell which `curl` a new Terminal uses, then reads `kex=` from `https://pq.cloudflareresearch.com/cdn-cgi/trace`. Fix: `brew install curl` if needed, plus a marked PATH line at the end of `~/.zshrc` (or `~/.bash_profile`). |
| `git-https` | `git-remote-https` links Apple's `/usr/lib/libcurl`. Fix (only after `ssh-kex`, and only for hosts where your SSH key works): `url."git@host:".insteadOf "https://host/"`. |
| `apple-tls` | Reads `AllowPQTLSFallback` in `com.apple.network.tls` (your settings, the Mac-wide plist and managed profiles). Apple's TLS stack offers X25519MLKEM768 by default since macOS 26; this switch turns that off. Fix: delete the key at user level. If a profile or the Mac-wide file sets it, PQ Guard says who controls it instead. |
| `browsers` | Report only. Chrome, Edge and Brave below Chromium 131 are classical, as is the `PostQuantumKeyAgreementEnabled` policy set to false before 147. Firefox below 132, or with `security.tls.enable_kyber` off in `user.js`/`prefs.js`/`policies.json`. Arc shows as unknown because its version isn't the Chromium version. |
| `remote-login` | If Remote Login is on, offers *only* PQ algorithms to localhost. Stock macOS sshd accepts them, so usually no change is needed. The admin-password fix (a drop-in in `/etc/ssh/sshd_config.d/`) is offered only if the server refuses PQ, such as under the FIPS profile. |

Rules are declarative data (`Sources/PQCore/RuleSpec.swift`): algorithms, hosts, lines and paths
live in the catalog, and the engine implements one behavior per `kind`.

## Safety

- Nothing is written without consent. The review window shows the exact diff first. Auto-apply is off by default; when on, it covers only `ssh-kex`, and never re-applies a fix you undid, removed by hand, or that rolled back.
- Every write: timestamped backup in `~/Library/Application Support/PQ Guard/Backups` (mode 600), temp file in the same folder, validation, then `rename(2)`. The original mode and owner are kept. Symlinked configs are written through, not replaced.
- Validation: the candidate file is checked by `ssh -G` through a wrapper (`Include candidate` + `Include /etc/ssh/ssh_config`). The wrapper is needed because `ssh -F` alone skips the system config. If ssh rejects it, or PQ still isn't first, nothing is written.
- The file is re-hashed right before the swap. If it changed after you reviewed it, the fix is refused.
- Hosts with their own `KexAlgorithms` line are exempted with `Match originalhost *,!host` … `Match all`, never downgraded globally.
- Live tests send no credentials: every auth method off, `IdentityAgent=none`, `ControlPath=none`, `BatchMode=yes`. Hosts that use ProxyJump/ProxyCommand are skipped.
- Auto-rollback: if a host completed key exchange before the change and doesn't after, the backup is restored and you're notified.
- Undo: if the file is unchanged since the fix, the backup is restored byte for byte. If you've edited it since, only PQ Guard's marked lines are removed.

## Status in the menu

Each row's badge says what's true and what to do: **Fixed** (PQ Guard's change, with Undo), **Post-quantum**,
**Fix ready** (red; review and apply), **Needs setup** (amber; a step only you can do, e.g. adding your
SSH key on GitHub, with a button that copies the key and opens the page), **After SSH fix**, **Not checked**.
The menu bar icon is red only when a fix is ready, amber when something needs you, green otherwise.
Git hosts you've never connected to over SSH (no known_hosts entry) don't count.

## Live test hosts

Hover a host in the live test and use the ⋯ menu: **Hide from live test** (Settings lists hidden hosts), or
**Remove from SSH config…**, which reviews the exact lines, backs up, validates with `ssh -G`, and can be restored
from Settings while the file is unchanged. Removing one name of a multi-name Host line keeps the others.

## Watching

Re-checks at launch/login, after a macOS build change (`kern.osversion`), on wake, every 6 hours,
and on FSEvents in `~/.ssh` and `/etc/ssh` (which covers `crypto.conf` and `ssh_config.d/`). It notifies you
when a check that was post-quantum stops being post-quantum.

## CLI

The app bundles `pqguard` (linked to `~/.local/bin/pqguard` by `build.sh`):

```sh
pqguard audit                      # exit 2 if anything is not post-quantum
pqguard plan ssh-kex               # show the exact change
pqguard fix ssh-kex --live         # review, apply, probe before/after, roll back on regression
pqguard verify [--mine] [host…]    # live key-exchange test
pqguard undo ssh-kex
pqguard --config /tmp/copy --state-dir /tmp/st fix ssh-kex --yes --live   # rehearse on a copy
```

`pqguard audit --json` prints a versioned report for scripts and MDM checks. The format and exit codes are
documented in [docs/cli-json.md](docs/cli-json.md).

## Privacy

No telemetry, accounts or analytics. Everything runs on your Mac. The only network connections are the
ones you can see in the app:

- SSH key-exchange tests to `github.com`, `gitlab.com`, `bitbucket.org` (and your own SSH hosts, if you turn
  that on). Every login method is off and the connection stops at the host-key check, so no key, password
  or user name is sent and nothing is written to `known_hosts`.
- For the Git check, once SSH is post-quantum: `ssh -T git@github.com` (and GitLab or Bitbucket, only if
  they're already in your `known_hosts`) with your own SSH key, the same login `git clone` does, to see
  whether your key is added there.
- One HTTPS request to `https://pq.cloudflareresearch.com/cdn-cgi/trace` to see which TLS group curl negotiates.
- `brew install curl`, only if you approve the curl fix.
- Once a day, the update check downloads `appcast.xml` from this repo's GitHub Releases (Sparkle). Turn it
  off in Settings.

## Not built yet

- Signed rule updates: the catalog is bundled and versioned, not downloaded.
- Traffic scanner, binary scanner, keys/certificates scan, local PQ proxy. See [ROADMAP.md](ROADMAP.md).
- Runtime monitors (Python, Node, Go, OpenSSL, VPNs), Electron apps, Homebrew upgrade prompts.

## License

Apache License 2.0. See [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
