# Security policy

Quantum Guard edits SSH, shell and git configuration files. Please report security problems privately.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository.
Don't open a public issue for anything that could let Quantum Guard be used to change a file it shouldn't,
run a command it shouldn't, or send something off the Mac.

Include the macOS version, the Quantum Guard version, and the steps to reproduce. A sanitized copy of the
config file involved helps; remove host names, user names and addresses first. To share `qguard` output,
add `--redact`, which hides them for you.

## Scope

In scope: anything in this repository, including the `qguard` CLI and the rule catalog.

Out of scope: weaknesses in OpenSSH, curl, git or macOS itself. Report those upstream.
