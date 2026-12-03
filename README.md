# PQC Readiness Audit

[![CI](https://github.com/quantenland-ai/pqc-readiness-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/quantenland-ai/pqc-readiness-audit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB.svg)](https://www.python.org/)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-SKILL.md-7B61FF.svg)](https://agentskills.io/specification)
[![Local only](https://img.shields.io/badge/data-stays%20on%20this%20machine-3DDC97.svg)](skills/pqc-readiness-audit/references/authorization.md)

**Local, read-only post-quantum cryptography (PQC) readiness and cryptographic vulnerability analysis** that companies can run against *their own* environment.

An [Agent Skill](https://agentskills.io/specification) (Claude Code, Cursor, and other agents that load `SKILL.md`) plus a dependency-light CLI. It encodes the December 2026 U.S. guidance to **inventory cryptography, assess harvest-now-decrypt-later risk, triage, and produce a remediation and containment plan** — without sending data anywhere.

> **Not affiliated with or endorsed by NSA, CISA, ONCD, NIST, or CNSS.** This is an independent open-source project by [Quantenland AI](https://github.com/quantenland-ai). It does **not** certify CNSA, FIPS, or Executive Order 14412 compliance.

## Why this exists

On 2 December 2026, NSA advised National Security Systems owners, operators, and vendors to **immediately accelerate** the transition to post-quantum cryptography. Frontier SI companies had responsibly disclosed discoveries impacting some cryptosystems in use. The same-day ONCD/NSA/CISA [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) assessed that those SI advances **do not present an immediate and widespread threat**, but that industry must **expeditiously upgrade**. Executive Order 14412 (*Securing the Nation Against Advanced Cryptographic Attacks*, June 2026) already accelerates PQC readiness.

NSA’s cybersecurity advisory *[Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)* (PP-26-4956, v1.0) orders the work: visibility first, then TLS and trust/signing, then updates, then containment of what cannot yet be fixed.

This repository turns that sequence into something an engineer or an AI agent can run **on-premises**.

| You need | This repo gives you |
| --- | --- |
| A crypto bill of materials | Inventory schema + scanners for TLS, SSH host keys, cert/key files, source/config identifiers, package hints |
| CNSA 1.0 / 2.0 mapping | Classifier built from the CSA appendix tables — no invented extra algorithms |
| A board-ready action list | Report template mapped to CSA actions 1–6 + firmware/RoT / acquisition notes from the press release |
| Safety | Read-only, explicit targets, `--i-am-authorized` for network probes, **no telemetry** |

## Authorization

**Scan only systems you are allowed to assess.** Network probes require an explicit `--host` and `--i-am-authorized`. File walks require an explicit `--path`. There is no subnet sweep and no default localhost scan.

See [skills/pqc-readiness-audit/references/authorization.md](skills/pqc-readiness-audit/references/authorization.md).

## Quick start

### 1. Use it as an Agent Skill

The skill lives at [`skills/pqc-readiness-audit/`](skills/pqc-readiness-audit/). Agents that implement [Agent Skills](https://agentskills.io/specification) load `SKILL.md` (name + description) and then the references/scripts on demand.

**Claude Code** — copy or symlink the skill into your personal or project skills directory:

```bash
git clone https://github.com/quantenland-ai/pqc-readiness-audit.git
mkdir -p ~/.claude/skills
ln -s "$PWD/pqc-readiness-audit/skills/pqc-readiness-audit" ~/.claude/skills/pqc-readiness-audit
```

Project-scoped: copy `skills/pqc-readiness-audit` to `.claude/skills/pqc-readiness-audit` in the repo you are auditing.

Then ask: *“Run the PQC readiness audit on these authorized hosts and this repo.”*

**Cursor** — copy to `~/.cursor/skills/pqc-readiness-audit` or `.cursor/skills/pqc-readiness-audit`, or import this GitHub repository as a plugin (this repo includes `.cursor-plugin/plugin.json` and `marketplace.json`). Invoke with `/pqc-readiness-audit` or ask in chat.

**Any Agent Skills-compatible tool** — point it at `skills/pqc-readiness-audit/` (folder name must match the `name:` field).

### 2. Use the CLI without an agent

Linux or macOS. Requires **Python 3.9+**, **OpenSSL**, and **ssh-keyscan** (OpenSSH client). No pip packages for runtime.

```bash
git clone https://github.com/quantenland-ai/pqc-readiness-audit.git
cd pqc-readiness-audit
chmod +x skills/pqc-readiness-audit/scripts/pqc-audit

# Classify one algorithm (offline)
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py -q classify \
  --algorithm RSA --bits 2048 --usage signature

# TLS and SSH: only against hosts you are authorized to test
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py tls \
  --host app.internal.example --port 443 --i-am-authorized -o tls.json

python3 skills/pqc-readiness-audit/scripts/pqc_audit.py ssh \
  --host app.internal.example --port 22 --i-am-authorized -o ssh.json

# Filesystem (read-only)
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py certs --path /path/to/certs -o certs.json
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py code --path /path/to/src -o code.json
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py packages --path /path/to/src -o packages.json

# Merge + report (stays on disk)
python3 skills/pqc-readiness-audit/scripts/pqc_audit.py merge \
  --input tls.json ssh.json certs.json code.json packages.json \
  --internet-facing --long-lived-data --format json -o inventory.json

python3 skills/pqc-readiness-audit/scripts/pqc_audit.py report \
  --input inventory.json --org "Example Corp" --scope "prod TLS + repo" \
  -o pqc-audit-report.md
```

## Example: classify and report

```text
$ python3 skills/pqc-readiness-audit/scripts/pqc_audit.py -q classify --algorithm P-256
{
  "algorithm": "P-256",
  "classification": {
    "cnsa_status": "not_approved",
    "display_name": "P-256",
    "quantum_vulnerable": true,
    "notes": "The advisory lists elliptic curves other than P-384 or P-521
              for ECDH or ECDSA as examples of algorithms not approved in
              CNSA 2.0 or CNSA 1.0. ...",
    "source": "NSA CSA PP-26-4956 §1 inventory examples ..."
  }
}
```

A filled-in narrative report is in [`examples/sample-report.md`](examples/sample-report.md). Scanner JSON looks like:

```json
{
  "scanner": "pqc-audit-tls",
  "target": { "host": "app.internal.example", "port": 443 },
  "negotiated": {
    "protocol": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "server_temp_key": "X25519, 253 bits"
  },
  "findings": [
    {
      "algorithm": "X25519, 253 bits",
      "usage": "key_establishment",
      "classification": {
        "cnsa_status": "not_approved",
        "quantum_vulnerable": true
      }
    }
  ]
}
```

TLS 1.3 with X25519 is **better than TLS 1.0** but still not a CNSA 1.0 (P-384) or CNSA 2.0 (ML-KEM-1024) key-establishment parameter. The CSA says to enable PQC where available, otherwise the strongest approved classical options, and to configure hybrid KEX per **IETF RFC 10024** when a hybrid is needed.

## Workflow the skill follows

NSA press release next steps, with CSA ordered actions inside triage/implement:

```text
Inventory  →  Assess risk  →  Triage (long-lived / mission-critical /
internet-facing / widely depended-on first; firmware & HW roots of trust)
           →  Remediate in CSA order (TLS, CAs, PKI/signing, upgrades)
           →  Contain what cannot be fixed yet
           →  Report + quantum-vulnerable systems tracker
```

| CSA # | Immediate action |
| --- | --- |
| 1 | Inventory where cryptography is used (TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity) |
| 2 | Move TLS to **TLS 1.3** with approved profiles; hybrid per RFC 10024; else TLS 1.2 + CNSA 1.0 |
| 3 | Stand up PQC CAs and roots of trust (RSA 3K or P-384 as root base size; 2K only if legacy requires it) |
| 4 | Replace/reconfigure certificates, PKI, and code signing; re-sign firmware/software |
| 5 | Update/upgrade to enable PQC; exclusive approved profile; **do not leave non-PQC defaults** |
| 6 | Triage non-upgradable systems (POA&M / refresh / CNSA 1.0 interim); isolate; live detection |

CNSA 2.0 (NSS PQC suite in the CSA appendix): **AES-256**, **ML-KEM-1024**, **ML-DSA-87**, **SHA-384/512**, plus **LMS/XMSS** for firmware/software signing and **SHA3-384/512** for internal hardware integrity only. Full tables: [skills/pqc-readiness-audit/references/cnsa-algorithms.md](skills/pqc-readiness-audit/references/cnsa-algorithms.md).

**Background (not extra CSA requirements):** NIST also standardized SLH-DSA (FIPS 205). It is **not** in this CSA’s CNSA 2.0 table. ML-KEM/ML-DSA parameter sets other than 1024/87 are NIST PQC but not the CNSA 2.0 parameters in the advisory.

## Repository layout

```text
skills/pqc-readiness-audit/
  SKILL.md                 # Agent instructions (progressive disclosure)
  references/              # Sources, CNSA tables, playbooks, authorization
  scripts/                 # pqc-audit CLI (Python 3 stdlib)
  templates/               # Inventory CSV/YAML, risk matrix, report
examples/                  # Sample inventory + report
tests/                     # Parser, classifier, and CLI tests
```

## Development

```bash
python3 -m pip install pytest ruff
python3 -m pytest -q
ruff check skills/pqc-readiness-audit/scripts tests
ruff format skills/pqc-readiness-audit/scripts tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Please do not add exploit code or invented algorithm mandates.

## Sources

1. NSA Cybersecurity Advisory, *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956, December 2026, v1.0 — https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
2. NSA press release, 2 December 2026 — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
3. ONCD / NSA / CISA joint statement, 2 December 2026 — https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities

CSA-cited follow-ons: CNSS Policy 15; IETF `draft-becker-cnsa2-tls-profile`; IETF RFC 10024; CISA/NSA/NIST automated PQC inventory strategy (2023); ASD ACSC/CISA/NSA vendor questions (2026). Details in [skills/pqc-readiness-audit/references/sources.md](skills/pqc-readiness-audit/references/sources.md).

## Disclaimer

Provided **as is**, without warranty. You are responsible for authorization, for how you interpret findings, and for production changes. U.S. Government publications cited here include their own endorsement disclaimers; quoting them does not make this software official.

Security issues: [SECURITY.md](SECURITY.md). Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). License: [Apache-2.0](LICENSE).

---

## Kurzfassung (Deutsch)

**PQC Readiness Audit** ist eine **lokal** laufende Agent-Skill und CLI, mit der Organisationen ihre kryptografische Aufstellung gegen die NSA/CISA-Leitlinien vom Dezember 2026 prüfen können.

- **Inventar** von Public-Key-Verfahren, Signaturen, TLS, SSH-Hostkeys, Zertifikaten, Code-Hinweisen und Firmware-/Trust-Ankern
- **Risikobewertung** mit den offiziellen Prioritäten: langlebige Daten, missionskritische und internetexponierte Systeme, breit genutzte Abhängigkeiten, schwer aktualisierbare Firmware-Signaturen und Hardware-Roots-of-Trust
- **Maßnahmenplan** entlang der sechs Sofortmaßnahmen des NSA Cybersecurity Advisory (Inventar → TLS 1.3 → PQC-CAs → PKI/Signing → Updates → Eindämmung)
- **Keine Telemetrie.** Nur explizit freigegebene Ziele. Keine Zugehörigkeit zu NSA, CISA oder einer Behörde; keine amtliche Zertifizierung.

Installation der Skill wie oben (Claude Code: `~/.claude/skills/`, Cursor: `~/.cursor/skills/` oder Plugin-Import). CLI: `python3 skills/pqc-readiness-audit/scripts/pqc_audit.py --help`.
