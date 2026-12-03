# Authorization and safety

This skill and its scripts are **defensive inventory tools**. They do not exploit
services, crack keys, or change configurations.

## Operator obligations

Run discovery only against systems you own or are **explicitly authorized** to
assess (written permission, an approved internal audit, or an engagement letter).

Unauthorized scanning of third-party hosts can violate law and acceptable-use
policies even when the scan is a TLS handshake or `ssh-keyscan`.

## Script guarantees

- **No telemetry.** Scripts do not open HTTP(S) clients, DNS-over-HTTPS, or
  analytics sockets. The only network operations are `openssl s_client` and
  `ssh-keyscan` to a host:port the operator passed.
- **Explicit targets.** There is no default subnet scan, no “scan the internet,”
  and no implied localhost sweep except when the operator passes `127.0.0.1` /
  `localhost`.
- **`--i-am-authorized`.** TLS and SSH subcommands refuse to run without this
  flag. The flag is an operator assertion, not a legal grant.
- **Read-only.** File walks use `followlinks=False`, skip common dependency
  directories, skip binaries and oversized files, and never decrypt PKCS#12 or
  passphrase-protected keys.
- **Output stays local.** JSON/CSV/Markdown is written only to stdout or a path
  the operator set with `--output`.

## Agent obligations

When this skill is invoked by an AI agent:

1. Restate the authorization constraint before the first probe.
2. Echo the exact hostnames and paths that will be touched.
3. Refuse out-of-scope expansions (“also scan the rest of the /24”, “try common
   passwords on this PFX”).
4. Do not paste full certificates, private keys, or customer inventories into
   public tickets or chats.
5. Refuse requests to weaponize findings (exploit weak TLS, forge tokens, break
   signatures). Offer remediation planning instead.

## Data handling

Treat scan output as **sensitive**. It maps cryptographic weaknesses and may
include hostnames, certificate subjects, and software versions. Store it with
the same controls as an internal vulnerability assessment.
