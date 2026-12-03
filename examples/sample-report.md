# PQC Readiness Audit Report

<!-- Classification: Internal. Do not publish raw scan data. -->

- **Organization:** Example Corp
- **Scope:** lab illustration using documentation names (example.com); not a live scan
- **Generated:** 2026-12-03T09:44:39Z
- **Method:** Local `pqc-audit` discovery + NSA CSA PP-26-4956 workflow
- **Authorization:** Operator-confirmed, in-scope systems only

## Disclaimer

This report is produced by the open-source **PQC Readiness Audit** skill
(Quantenland AI). It is **not affiliated with, endorsed by, or certified by**
NSA, CISA, NIST, CNSS, ONCD, or any government. Algorithm tables follow
CSA PP-26-4956; background NIST names (FIPS 203/204/205) are labeled as such.
Heuristic risk scores are for operator triage, not an official formula.

## Executive summary

- Findings recorded: **6**
- Quantum-vulnerable public-key findings: **4**
- Counts by CNSA-oriented status:
  - `below_cnsa_1_0` (Below CNSA 1.0 parameter (quantum-vulnerable if public-key)): 1
  - `cnsa_2_0` (CNSA 2.0 parameter): 1
  - `cnsa_2_0_path` (TLS 1.3 path (configure PQC / approved groups separately)): 1
  - `not_approved` (Not approved in CNSA 2.0 or 1.0 (per advisory examples / tables)): 3

The December 2026 joint ONCD/NSA/CISA assessment is that recent frontier SI
advances **do not present an immediate and widespread threat** to cryptography
in use, but industry and government must **expeditiously upgrade** digital
infrastructure. NSA advises NSS owners, operators, and vendors to
**immediately accelerate** the PQC transition. Adversaries are already
collecting encrypted information to decrypt later (harvest-now-decrypt-later).

## Sources of requirements

1. NSA Cybersecurity Advisory, *Immediate Actions to Push Toward Post-Quantum*
   (PP-26-4956, December 2026, v1.0).
2. NSA press release, 2 December 2026,
   [Immediate transition to PQC](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
3. ONCD/NSA/CISA joint statement, 2 December 2026,
   [Recent advances in cryptographic and cybersecurity capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
4. Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks* (June 2026), as cited in those documents.

## Next steps (NSA press release)

1. **Inventory** cryptographic dependencies.
2. **Assess** risk.
3. **Triage and implement**.

## Priority findings

### P1 (4)

| Asset | Algorithm | Usage | Status | Notes |
| --- | --- | --- | --- | --- |
| `www.example.com:443` | `X25519, 253 bits` | key_establishment | `not_approved` | X25519 is not a CNSA 1.0 (P-384) or CNSA 2.0 (ML-KEM-1024) parameter. |
| `www.example.com:443` | `P-256` | certificate | `not_approved` | CSA §1 lists elliptic curves other than P-384 or P-521 as not approved in CNSA 2.0 or 1.0. |
| `git.example.com:22` | `ssh-ed25519` | host_key | `not_approved` | The advisory lists EdDSA as not approved in CNSA 2.0 or CNSA 1.0. |
| `/etc/pki/ca-trust/example-root.pem` | `RSA` | certificate | `below_cnsa_1_0` | CNSA 1.0 requires a minimum 3072-bit RSA modulus. CSA §3: verify RSA 3K or P-384 as the base size for roots. |

### P2 (0)

_None._

### P3 (0)

_None._

### P4 (2)

| Asset | Algorithm | Usage | Status | Notes |
| --- | --- | --- | --- | --- |
| `www.example.com:443` | `TLSv1.3` | protocol | `cnsa_2_0_path` | CSA §2: upgrade TLS-enabled servers to TLS 1.3 where possible; configure key establishment separately. |
| `www.example.com:443` | `TLS_AES_256_GCM_SHA384` | symmetric | `cnsa_2_0` | CNSA 2.0 and CNSA 1.0 both specify AES with 256-bit keys. |

## Mapping to NSA immediate actions

| # | Action (CSA PP-26-4956) | How this audit used it |
| --- | --- | --- |
| 1 | Inventory where cryptography is currently used | Discovery scripts + this inventory |
| 2 | Move TLS services to TLS 1.3 with approved profiles | `pqc-audit tls` findings |
| 3 | Stand up PQC CAs and roots of trust | Certificate inventory; flag RSA < 3K / non-P-384 roots |
| 4 | Replace or reconfigure certificates, PKI, and code signing | Cert/key scan + code signing hints |
| 5 | Update and upgrade software and firmware to enable PQC | Package inventory + vendor follow-up |
| 6 | Triage non-upgradable systems and add live detection | Containment register below |

## Quantum-vulnerable systems tracker

NSA: *Track and report quantum-vulnerable systems in accordance with applicable requirements.*

Tracked items: **4**

| Asset | Algorithm | Usage | Status | Source |
| --- | --- | --- | --- | --- |
| `www.example.com:443` | `X25519, 253 bits` | key_establishment | `not_approved` | tls |
| `www.example.com:443` | `P-256` | certificate | `not_approved` | tls |
| `git.example.com:22` | `ssh-ed25519` | host_key | `not_approved` | ssh |
| `/etc/pki/ca-trust/example-root.pem` | `RSA` | certificate | `below_cnsa_1_0` | certs |

## Containment register (systems that cannot be remediated yet)

For each remaining system, CSA §6 asks for a simple mitigation plan that includes
the product, affected algorithm, mission criticality, and proposed path forward
(POA&M, hardware refresh, or both). An interim solution may be CNSA 1.0 algorithms.
Apply isolation where practical and deploy live traffic detection for residual weak cryptography.

| Product | Algorithm | Mission critical? | Path forward | Owner |
| --- | --- | --- | --- | --- |
|  |  |  | POA&M / refresh / CNSA 1.0 interim |  |

## Acquisition and crypto-agility notes

From the NSA press release (not extra CSA appendix requirements):

- Prioritize quantum-resistant firmware signatures and hardware roots of trust;
  they may be difficult or impossible to update after acquisition.
- Specify CNSA 2.0 requirements in acquisitions and prioritize appropriately validated products.
- Develop transition plans for fielded equipment, including hardware replacement when necessary.
- Ensure systems support cryptographic agility, including sufficient processing power, memory, and capacity for future algorithm updates.

## Appendix A — methodology

Scanners are read-only. Network probes run only against operator-supplied hosts
with `--i-am-authorized`. File walks do not follow symlinks and do not exfiltrate data.
Classification uses the CNSA 1.0/2.0 tables and the advisory's explicit examples
(DSA, curves other than P-384 or P-521, EdDSA, deprecated DH groups, pairing-based crypto).

## Appendix B — related resources cited by the CSA

- CNSS Policy 15 (CNSA 2.0 / 1.0).
- IETF draft *CNSA Suite 2.0 Profile for TLS 1.3* (`draft-becker-cnsa2-tls-profile`).
- IETF RFC 10024, PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3.
- CISA/NSA/NIST, *Strategy for Migrating to Automated PQC Discovery and Inventory Tools* (2023).
- ASD ACSC / CISA / NSA, *Post-quantum questions to ask your vendors* (2026).
