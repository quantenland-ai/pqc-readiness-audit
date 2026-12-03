# Risk assessment

## Official sequencing

NSA press release, 2 December 2026, **Next steps**:

1. Inventory your cryptographic dependencies
2. Assess risk
3. Triage and implement

## Joint-statement context (do not over- or under-read)

ONCD/NSA/CISA, 2 December 2026:

- Frontier SI models solved previously unsolved math problems with implications
  for cryptographic systems.
- American SI companies disclosed discoveries that impact the security of some
  cryptography currently in use.
- **Current assessment:** these SI advances **do not present an immediate and
  widespread threat** to that cryptography.
- Industry and government must still **expeditiously upgrade** digital
  infrastructure.
- EO 14412 (June 2026), *Securing the Nation Against Advanced Cryptographic
  Attacks*, accelerates PQC readiness.

Use this as context in the report. Do **not** translate it into “wait.” NSA’s
same-day press release still says to **immediately accelerate** the PQC
transition, including because of harvest-now-decrypt-later collection.

## CSA priority flags (authoritative)

When assessing each inventory row, record at least:

| Flag | Why it matters | Source |
| --- | --- | --- |
| Data needing **long-term protection** | Harvest-now-decrypt-later; ciphertext captured today may be decrypted later | CSA §1; NSA press release |
| **Mission critical** | Disruption and authenticity failure | CSA §1, §6 |
| **Internet-facing** | Broadest reach, first TLS action | CSA §1, §2 |
| **Widely depended on** by others | Shared PKI, IdP, update services | CSA §1 |
| **Firmware signatures / hardware roots of trust** | Hard or impossible to update in the field | NSA press release |

CSA §1: use the inventory to prioritize remediation of the **flagged** systems
first.

CSA §6: for systems that cannot be upgraded, start with the **highest-use,
highest-impact** systems. The mitigation plan includes product, affected
algorithm, mission criticality, and path forward (POA&M, hardware refresh, or
both). Interim path: CNSA 1.0 algorithms.

## Operator heuristic (not official)

`pqc-audit merge` attaches a numeric score and P1–P4 tier. That formula is a
**local convenience** so agents sort findings consistently. It is **not** an
NSA, CISA, CNSS, or EO 14412 scoring system.

Factors:

- Base from CNSA-oriented status (`not_approved` / `below_cnsa_1_0` highest,
  `cnsa_2_0` lowest)
- Extra weight if the algorithm is a quantum-vulnerable public-key scheme
- Additive flags: long-lived data, firmware/HW RoT, internet-facing,
  mission-critical, widely depended-on

Analysts should override the tier when operational context disagrees (for
example a non-internet HSM that signs all firmware is still P1).

## Suggested questions for each asset

1. How long must captured traffic or stored ciphertext stay confidential?
2. Does a break in signatures halt operations or enable malicious updates?
3. Can the algorithm be changed in software, or is it fused in hardware?
4. Is the product internet-facing or a dependency of internet-facing systems?
5. Is a vendor PQC roadmap / CNSA 2.0-validated product available? (CSA [6])

See [templates/risk-assessment-matrix.yaml](../templates/risk-assessment-matrix.yaml).
