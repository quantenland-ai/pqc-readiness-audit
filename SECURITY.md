# Security policy

## This tool’s threat model

`pqc-audit` is a **read-only inventory helper**. It must never:

- Send scan data off the machine
- Probe hosts without an explicit `--host` / `--path` and, for network scans,
  `--i-am-authorized`
- Decrypt or brute-force keys or PKCS#12 files
- Change TLS, SSH, or PKI configuration

If you find the tool doing any of the above, that is a vulnerability.

## Reporting a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/quantenland-ai/pqc-readiness-audit/security/advisories/new)
when it is enabled, or open an issue **without** exploit details and ask a
maintainer to contact you.

Include:

- Affected version / commit
- What the tool did that it should not (unexpected network, file write to a
  scan target, command injection via host/path, secret leakage)
- A minimal, authorized reproduction

Do not attach customer inventories, private keys, or production certificates.

## Operator security

Scan only systems you are authorized to assess. Treat output as an internal
vulnerability assessment. This project does not authorize scanning third-party
networks.

## Scope

In scope: this repository’s scripts, templates, and skill instructions.

Out of scope: vulnerabilities in OpenSSL, OpenSSH, or third-party services you
point the scanners at; and requests to help exploit weak cryptography.
