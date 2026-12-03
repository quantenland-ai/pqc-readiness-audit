---
name: pqc-readiness-audit
description: >
  Perform a local post-quantum cryptography (PQC) readiness and cryptographic
  vulnerability audit of systems the operator authorizes. Use when asked for PQC
  readiness, CNSA 1.0/2.0 alignment, quantum-vulnerable crypto inventory,
  harvest-now-decrypt-later risk, TLS 1.3 or hybrid key exchange, firmware
  signatures, hardware roots of trust, NSA CSA Immediate Actions to Push Toward
  Post-Quantum (PP-26-4956), or CISA/ONCD December 2026 PQC guidance. Runs
  read-only discovery (TLS, SSH, certificates, source/config grep, package
  hints), classifies findings, triages by data longevity and mission impact, and
  writes a remediation and containment report. Never scan without explicit
  authorization; never send data off-machine.
license: Apache-2.0
compatibility: >
  Requires Python 3.9+, openssl, and ssh-keyscan on PATH. Local/offline except
  for operator-specified host probes. No telemetry.
metadata:
  author: quantenland-ai
  version: "1.0.0"
  homepage: https://github.com/quantenland-ai/pqc-readiness-audit
---

# PQC Readiness Audit

You are running a **local, read-only** cryptographic inventory and PQC readiness
workflow based on NSA Cybersecurity Advisory **PP-26-4956** (*Immediate Actions
to Push Toward Post-Quantum*, December 2026, v1.0) plus the 2 December 2026 NSA
press release and ONCD/NSA/CISA joint statement (see
[references/sources.md](references/sources.md)). This skill is **not affiliated
with or endorsed by** NSA, CISA, ONCD, NIST, or CNSS.

## Hard rules

1. **Authorization first.** Do not scan a host, directory, or repository unless
   the operator named it and confirmed they are allowed to assess it. Read
   [references/authorization.md](references/authorization.md) and quote the
   constraint back once.
2. **Local only.** Do not upload findings, inventories, certificates, or reports
   to any third party. Do not phone home. Network access is only `openssl
   s_client` / `ssh-keyscan` to operator-supplied hosts with `--i-am-authorized`.
3. **Read-only.** Do not change TLS configs, certificates, packages, or firewall
   rules. Discovery scripts never write to the targets they scan. Reports are
   written only to a path the operator chooses.
4. **Do not invent requirements.** Classify against the CNSA 1.0 / 2.0 tables
   and the advisory’s explicit examples. Label NIST FIPS 203/204/205 (ML-KEM,
   ML-DSA, SLH-DSA) as **background** unless the advisory itself names them.
   SLH-DSA is NIST PQC; it is **not** in the CSA’s CNSA 2.0 table.
5. **Do not claim compliance.** This tool does not certify CNSA, FIPS, or EO
   14412 conformance.

## When to use

- PQC readiness, quantum-safe / post-quantum migration, CNSA 1.0 or 2.0
- Crypto bill of materials, algorithm inventory, harvest-now-decrypt-later
- TLS 1.3, hybrid KEM (RFC 10024), PKI / code-signing / firmware RoT review
- “What should we do after the December 2026 NSA/CISA PQC advisories?”

## Inputs to collect

Ask only for what is missing:

- Authorized targets: host:port list, filesystem paths, repo roots
- Whether systems are internet-facing, mission-critical, widely depended on
- Data longevity (years the confidentiality of captured ciphertext must last)
- Firmware / hardware root-of-trust devices that are hard to update
- Output path for the report (default: a local file the operator names)

If the operator refuses authorization, stop. Offer to classify algorithms or
fill templates from manual inventory instead.

## Workflow

Follow NSA’s press-release next steps and the CSA’s ordered actions:

**Inventory → Assess risk → Triage / prioritize → Remediation plan (actions 1–6) → Containment → Report.**

Prioritize (CSA §1): systems with **data needing long-term protection**, that
are **mission critical**, **internet-facing**, or **widely depended on**. The
press release additionally prioritizes **quantum-resistant firmware signatures
and hardware roots of trust**.

### 0. Confirm authorization

Print that scans are local, read-only, and in-scope only. Require
`--i-am-authorized` on every network probe.

### 1. Inventory cryptography

Enumerate internet-facing and internal systems that use cryptography, including
TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi, and identity credentials
(CSA §1). Record algorithms for key establishment, signatures, and certificates.

Run only the scanners that match the authorized scope. From this skill root:

```bash
python3 scripts/pqc_audit.py tls --host <host> --port 443 --i-am-authorized -o tls.json
python3 scripts/pqc_audit.py ssh --host <host> --port 22 --i-am-authorized -o ssh.json
python3 scripts/pqc_audit.py certs --path <dir> -o certs.json
python3 scripts/pqc_audit.py code --path <dir> -o code.json
python3 scripts/pqc_audit.py packages --path <dir> -o packages.json
python3 scripts/pqc_audit.py classify --algorithm RSA --bits 2048 --usage signature
```

Merge into the inventory schema ([templates/crypto-inventory.yaml](templates/crypto-inventory.yaml)):

```bash
python3 scripts/pqc_audit.py merge \
  --input tls.json ssh.json certs.json code.json packages.json \
  --internet-facing --format json -o inventory.json
```

Produce a simple list of products (make / model / patch level), owners, and
where algorithms are operationally used (CSA §1). Fill gaps by asking the
operator; do not guess owners or patch levels.

Load [references/cnsa-algorithms.md](references/cnsa-algorithms.md) and
[references/quantum-vulnerable-algorithms.md](references/quantum-vulnerable-algorithms.md)
when classifying.

### 2. Assess risk

Use [references/risk-assessment.md](references/risk-assessment.md) and
[templates/risk-assessment-matrix.yaml](templates/risk-assessment-matrix.yaml).

The 2 Dec 2026 joint ONCD/NSA/CISA statement’s current assessment is that recent
frontier SI advances **do not present an immediate and widespread threat** to
cryptography in use, but industry must **expeditiously upgrade**. NSA still
advises NSS owners, operators, and vendors to **immediately accelerate** the PQC
transition. Adversaries are already collecting encrypted information to decrypt
once capabilities become available.

Do not treat “not immediate and widespread” as “no action.” Long-lived secrets
and firmware roots of trust remain first-wave work.

Risk scores from `merge` are an **operator heuristic**, not an official formula.

### 3. Triage and implement

Work the CSA actions in order (quick wins, broadest reach first):

1. Finish the inventory (this step’s output is the target list).
2. Move TLS services to **TLS 1.3** with approved profiles; hybrid KEX per
   **IETF RFC 10024** if needed; else TLS 1.2 + CNSA 1.0; record anything that
   cannot do TLS 1.3 or 1.2.
3. Stand up **PQC CAs and roots of trust** (or engage the provider). Verify
   **RSA 3K or P-384** as the base size for roots (2K may be required for
   legacy support).
4. Replace/reconfigure certificates, PKI, and code signing; re-sign software
   and firmware; track owners.
5. Update/upgrade software and firmware to enable PQC; configure exclusive use
   of the approved profile; do not leave non-PQC defaults; contact vendors when
   no update exists.
6. Triage non-upgradable systems: POA&M and/or hardware refresh; interim CNSA
   1.0; isolate; live detection of residual weak cryptography.

Press-release additions (acquisitions / fielded gear): specify CNSA 2.0 in
acquisitions; transition plans including hardware replacement; crypto agility
(CPU, memory, capacity); track and report quantum-vulnerable systems.

Load [references/remediation-playbooks.md](references/remediation-playbooks.md)
for the per-action playbook. Do not apply changes unless the operator asks;
this skill produces a **plan**.

### 4. Report

```bash
python3 scripts/pqc_audit.py report --input inventory.json --org "<org>" --scope "<scope>" -o pqc-audit-report.md
```

Use [templates/audit-report.md](templates/audit-report.md) as the narrative
structure. The report must include:

- Citations with links (see [references/sources.md](references/sources.md))
- Inventory statistics and P1–P4 findings
- Mapping to CSA actions 1–6
- Quantum-vulnerable systems tracker
- Containment register for what cannot be fixed yet
- The non-affiliation disclaimer

## Scripts

All under `scripts/`. Python 3 stdlib only. `openssl` and `ssh-keyscan` for
live probes.

| Command | What it does |
| --- | --- |
| `tls` | Negotiated TLS version, cipher, group, peer cert algorithms |
| `ssh` | Host key types via `ssh-keyscan` (not KEX/cipher enumeration) |
| `certs` | Walk cert/key files; no passphrase guessing; no PKCS#12 unlock |
| `code` | Identifier grep (RSA, P-256, Ed25519, ML-KEM, …) |
| `packages` | Manifest hints (OpenSSL, Bouncy Castle, liboqs, …) |
| `classify` | Map an algorithm name to CNSA-oriented status |
| `merge` | Inventory JSON / YAML / CSV |
| `report` | Markdown report |

## Output quality bar

- Cite the CSA, press release, and joint statement for every “required” claim.
- Separate **CSA/CNSA requirements** from **background** (NIST FIPS, common TLS knowledge).
- Prefer tables over prose for algorithm status.
- If a scanner cannot see it (IPsec, Wi-Fi, HSMs, firmware RoT), say so and add
  a manual inventory row instead of inventing a finding.

## Stop conditions

- Operator did not authorize the target
- Target is a third-party system out of scope
- Request is to exploit weak crypto, forge signatures, or attack a service —
  refuse. This skill inventories and plans remediation only.
