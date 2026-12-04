# Quantum Guard for Mac

[![CI](https://github.com/gabeperez/quantum-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gabeperez/quantum-guard/actions/workflows/ci.yml)

A free, open source menu bar app that makes your Mac quantum-secure. You approve every change, and each one can be undone.

<p align="center"><img src="docs/assets/menu.png" width="380" alt="The Quantum Guard menu: one fix ready for SSH key exchange, five areas protected"></p>

## Install

Download the latest `Quantum-Guard-<version>.dmg` from [Releases](https://github.com/gabeperez/quantum-guard/releases/latest),
open it and drag Quantum Guard into Applications. Needs macOS 15 or later (some checks need macOS 26). Signed, notarized, and updates itself.

On first launch, a setup guide scans your Mac and shows each fix before applying it.

<p align="center"><img src="docs/assets/onboarding.png" width="640" alt="The setup guide's welcome screen"></p>

## What changes on your Mac

Nothing until you approve it. These are the only things Quantum Guard ever writes:

| Fix | What it writes | Undo |
|---|---|---|
| SSH key exchange | One marked block in `~/.ssh/config` | Restores the original byte for byte |
| curl in Terminal | `brew install curl`, plus one marked PATH line at the end of `~/.zshrc` or `~/.bash_profile` | Removes the line |
| Git over HTTPS | `url."git@host:".insteadOf "https://host/"` in your global git config, per host where your SSH key works | Removes those entries |
| This Mac's SSH server | A drop-in file in `/etc/ssh/sshd_config.d/` (admin password; only if the server refuses post-quantum) | Deletes the file |
| Apple apps and Safari | `defaults delete com.apple.network.tls AllowPQTLSFallback`, only if that switch is on in your own settings | Writes the old value back |

Web browsers are report only.

Example: macOS's SSH offers classical ECDH first (`/etc/ssh/crypto.conf`), though it supports
`mlkem768x25519-sha256`. Quantum Guard adds one line at the end of `~/.ssh/config`:

```
Match all
    KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
```

## Build and run

```sh
./build.sh              # universal build, Developer ID signed, into ~/Applications/Quantum Guard.app
open ~/Applications/Quantum\ Guard.app
swift test              # calls the real /usr/bin/ssh; offline except one localhost test
```

`build.sh` refuses to ad-hoc sign, so login-item and notification permissions survive rebuilds.
`NOTARIZE=1 NOTARY_PROFILE=<profile> ./build.sh` notarizes and staples, using a `notarytool store-credentials` keychain profile.
`SIGN_IDENTITY="Developer ID Application: …"` picks a certificate when you have more than one.

## Releasing

`release.sh` builds a signed DMG with the drag-to-Applications window, notarizes and staples both the app
and the DMG, writes the Sparkle update feed `dist/appcast.xml`, and prints the SHA-256 for the release notes:

```sh
xcrun notarytool store-credentials pq-guard-notary --apple-id <apple-id> --team-id <team-id>   # once
NOTARY_PROFILE=pq-guard-notary ./release.sh     # → dist/Quantum-Guard-<version>.dmg
SKIP_NOTARIZE=1 ./release.sh                    # signed only, to check the layout
gh release create v<version> dist/Quantum-Guard-<version>.dmg dist/appcast.xml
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
| `ssh-kex` | `ssh -G` for `*` and every Host alias (including Included files). Fix: the line above, at the end of `~/.ssh/config`. ssh uses the first value it reads, so hosts you've already set keep their own. If your config sets one list for every host, the line goes at the top instead. |
| `curl-path` | Asks your login shell which `curl` a new Terminal uses, then reads `kex=` from `https://pq.cloudflareresearch.com/cdn-cgi/trace`. Fix: `brew install curl` if needed, plus a marked PATH line at the end of `~/.zshrc` (or `~/.bash_profile`). |
| `git-https` | `git-remote-https` links Apple's `/usr/lib/libcurl`. Fix (only after `ssh-kex`, and only for hosts where your SSH key works): `url."git@host:".insteadOf "https://host/"`. |
| `apple-tls` | Reads `AllowPQTLSFallback` in `com.apple.network.tls` (your settings, the Mac-wide plist and managed profiles). Apple's TLS stack offers X25519MLKEM768 by default since macOS 26; this switch lets connections fall back to classical TLS. Fix: delete the key at user level. If a profile or the Mac-wide file sets it, Quantum Guard says who controls it instead. |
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
- Undo: if the file is unchanged since the fix, the backup is restored byte for byte. If you've edited it since, only Quantum Guard's marked lines are removed.

## Status in the menu

Each row's badge says what's true and what to do: **Fixed** (Quantum Guard's change, with Undo), **Quantum-secure**,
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
when a check turns classical.

## CLI

The app bundles `qguard`. To use it from Terminal:

```sh
ln -s "/Applications/Quantum Guard.app/Contents/Helpers/qguard" ~/.local/bin/qguard
```

```sh
qguard audit                      # exit 2 if anything is not quantum-secure
qguard plan ssh-kex               # show the exact change
qguard fix ssh-kex --live         # review, apply, probe before/after, roll back on regression
qguard verify [--mine] [host…]    # live key-exchange test
qguard undo ssh-kex
qguard --config /tmp/copy --state-dir /tmp/st fix ssh-kex --yes --live   # rehearse on a copy
```

`qguard audit --json` prints a versioned report for scripts and MDM checks. The format and exit codes are
documented in [docs/cli-json.md](docs/cli-json.md).

## Privacy

No telemetry, accounts or analytics. Quantum Guard only connects to:

- `github.com`, `gitlab.com`, `bitbucket.org` (and your own hosts, if you choose) to test SSH key exchange.
  The test stops before login: no key or password is sent (the public hosts see the user name `git`), and `known_hosts` isn't touched.
- Git hosts already in your `known_hosts`, with `ssh -T` (the same sign-in `git clone` does, so the host sees
  the keys your agent offers), to see if your key is added. Only after SSH is quantum-secure; repeated every few
  hours at most, and when you refresh.
- `pq.cloudflareresearch.com`, about every 6 hours, to see which TLS group curl negotiates. Your `~/.curlrc` isn't used.
- Homebrew, only if you approve the curl fix (with Homebrew analytics and auto-update off).
- GitHub Releases, once a day, for updates. You can turn this off in Settings.

Scans you start also run your login shell once to find which curl and git you use, which loads your shell
startup files.

## Not built yet

- Signed rule updates: the catalog is bundled and versioned, not downloaded.
- Traffic scanner, binary scanner, keys/certificates scan, local PQ proxy. See [ROADMAP.md](ROADMAP.md).
- Runtime monitors (Python, Node, Go, OpenSSL, VPNs), Electron apps, Homebrew upgrade prompts.

## License

Apache License 2.0. See [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
