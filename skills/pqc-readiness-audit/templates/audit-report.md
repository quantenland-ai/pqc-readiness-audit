# PQC Readiness Audit Report

<!-- Classification: Internal. Do not publish raw scan data. -->

- **Organization:**
- **Scope:**
- **Date:**
- **Auditor / operator:**
- **Authorization:** In-scope systems only; local read-only discovery
- **Tool:** pqc-readiness-audit 1.0.0 (Quantenland AI, Apache-2.0)

## Disclaimer

This report is **not affiliated with, endorsed by, or certified by** the
National Security Agency, CISA, ONCD, NIST, CNSS, or any government. It applies
the public December 2026 guidance cited below. It does **not** constitute CNSA,
FIPS, or Executive Order 14412 certification.

## Executive summary

_Replace this paragraph with: how many assets, how many quantum-vulnerable
public-key findings, the top three P1 items, and whether TLS 1.3 / PQC CAs /
firmware signing are the binding constraints._

Context from the 2 December 2026 ONCD/NSA/CISA joint statement: recent frontier
SI advances **do not present an immediate and widespread threat** to
cryptography in use, but industry must **expeditiously upgrade**. NSA’s same-day
press release advises NSS owners, operators, and vendors to **immediately
accelerate** the PQC transition. Adversaries are already collecting encrypted
information to decrypt later.

## Sources of requirements

1. NSA Cybersecurity Advisory, *Immediate Actions to Push Toward Post-Quantum*
   (PP-26-4956, December 2026, v1.0)
   https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
2. NSA press release, 2 December 2026
   https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
3. ONCD/NSA/CISA joint statement, 2 December 2026
   https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
4. Executive Order 14412, *Securing the Nation Against Advanced Cryptographic
   Attacks* (June 2026), as cited in those documents

## Next steps (NSA press release)

1. Inventory cryptographic dependencies
2. Assess risk
3. Triage and implement

## Inventory snapshot

| Metric | Count |
| --- | --- |
| Assets in scope | |
| Findings | |
| Quantum-vulnerable public-key findings | |
| Internet-facing TLS endpoints below TLS 1.3 | |
| Certificates / keys reviewed | |
| Products with no PQC upgrade path (vendor TBD) | |

## Priority findings

### P1

| Asset | Algorithm | Flags | Recommended CSA action |
| --- | --- | --- | --- |
|  |  |  |  |

### P2

| Asset | Algorithm | Flags | Recommended CSA action |
| --- | --- | --- | --- |
|  |  |  |  |

## Mapping to NSA immediate actions

| # | Action | Status | Notes |
| --- | --- | --- | --- |
| 1 | Inventory where cryptography is currently used |  | |
| 2 | Move TLS services to TLS 1.3 with approved profiles |  | Hybrid: RFC 10024 |
| 3 | Stand up PQC CAs and roots of trust |  | RSA 3K or P-384 base size for roots |
| 4 | Replace or reconfigure certificates, PKI, and code signing |  | |
| 5 | Update and upgrade software and firmware to enable PQC |  | No non-PQC defaults |
| 6 | Triage non-upgradable systems; live detection of weak crypto |  | |

## Quantum-vulnerable systems tracker

NSA: track and report quantum-vulnerable systems in accordance with applicable
requirements.

| Asset | Product (make/model/patch) | Owner | Algorithms | Flags | Next milestone |
| --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |

## Containment register

For systems that cannot currently be configured or upgraded (CSA §6): product,
affected algorithm, mission criticality, path forward (POA&M, hardware refresh,
or both). Interim: CNSA 1.0. Isolate where practical; detect residual weak
cryptography in live traffic.

| Product | Algorithm | Mission critical? | Isolation | Detection | Path forward | Owner |
| --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |

## Acquisition and crypto agility

From the NSA press release:

- [ ] Quantum-resistant firmware signatures and hardware roots of trust specified
- [ ] CNSA 2.0 requirements in acquisitions; appropriately validated products
- [ ] Transition plans for fielded equipment (including hardware replacement)
- [ ] Headroom for crypto agility (CPU, memory, capacity)

## Appendix — methodology and limits

- Scanners are read-only. Network probes required `--i-am-authorized`.
- IPsec, Wi-Fi, HSMs, and in-silicon roots of trust may need manual inventory.
- `ssh-keyscan` lists host keys, not KEX/cipher/MAC algorithms.
- Heuristic risk tiers are not an official NSA/CISA formula.
- Background NIST names (FIPS 203/204/205) are labeled where used. SLH-DSA is
  not in the CSA CNSA 2.0 table.
