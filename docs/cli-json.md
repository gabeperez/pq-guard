# `qguard audit --json`

A read-only report for scripts, MDM checks and CI. It changes nothing on the Mac and sends nothing anywhere except the network checks listed in the README's Privacy section.

```sh
qguard audit --json            # cached network results are fine
qguard audit --json --fresh    # re-run the network checks
```

The CLI ships inside the app at `Quantum Guard.app/Contents/Helpers/qguard`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No check reported `not_pq` |
| 2 | At least one check reported `not_pq` |
| 1 | An error (message on stderr) |
| 64 | Bad usage |

`qguard fix` also exits 3, with or without `--json`, when a host that connected before the change stopped connecting after it. The report's `rolledBack` says whether the change was undone automatically.

## Output (schema version 1)

```json
{
  "schemaVersion": 1,
  "tool": "qguard",
  "version": "0.3.0",
  "generatedAt": "2026-12-04T06:37:32Z",
  "worst": "pq",
  "checks": [
    {
      "id": "ssh-kex",
      "title": "SSH key exchange",
      "group": "fixWithConsent",
      "status": "pq",
      "summary": "…",
      "details": ["…"],
      "hosts": [{ "host": "github.com", "firstAlgorithm": "mlkem768x25519-sha256", "isPQ": true }],
      "fix": "none",
      "canUndo": true
    }
  ]
}
```

`hosts[].firstAlgorithm` is the algorithm ssh would offer first according to the resolved config (`ssh -G`), not a live connection result; `host` can be `All hosts (*)`. Live results come from `qguard verify`.

Keys are sorted alphabetically in the real output. Optional keys (`fixNote`, `setup`) are left out when empty.

### `status` and `worst`

| Value | Meaning |
|---|---|
| `pq` | Uses hybrid post-quantum key exchange |
| `ok` | Nothing to do (for example, the feature is off) |
| `unknown` | Couldn't be determined. Quantum Guard says so rather than guessing |
| `partial` | Some paths are post-quantum, some aren't |
| `not_pq` | Classical key exchange only |

`worst` is the most serious status across all checks, in the order above.

### `fix`

| Value | Meaning |
|---|---|
| `none` | Nothing to fix, or no fix exists |
| `available` | A user-level fix can be reviewed with `qguard plan <id>` and applied with `qguard fix <id>` |
| `adminRequired` | A fix exists and asks for the admin password |
| `needsPrerequisite` | A fix exists but needs something first (see `fixNote`) |
| `needsSetup` | Blocked on a step only you can do outside Quantum Guard (see `setup`) |

### Check ids

`ssh-kex`, `curl-path`, `git-https`, `remote-login`, `apple-tls`, `browsers`. New checks add new ids; existing ids are never renamed.

## Compatibility

Within schema version 1, fields and values are only ever added, never renamed or removed. Anything breaking bumps `schemaVersion`.

Check results can still change when a check gets more accurate. In 0.3.1, `apple-tls` reports `partial` (was `not_pq`)
when `AllowPQTLSFallback` is on, because that setting allows a fallback rather than turning post-quantum TLS off. Scripts
that should flag it can test `worst` for `partial`.

"Post-quantum" here means hybrid key exchange such as ML-KEM-768 with X25519, which follows NIST guidance. It does not mean CNSA 2.0 compliance, which requires ML-KEM-1024.
