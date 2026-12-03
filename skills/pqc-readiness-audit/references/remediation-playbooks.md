# Remediation playbooks (CSA ordered actions)

Produce a **plan**. Do not apply production changes unless the operator asks.
Every “must” below is from CSA PP-26-4956 or the 2 Dec 2026 NSA press release.

## Action 1 — Inventory

**Goal:** a target list for every later action.

- Enumerate internet-facing and internal systems using TLS, IPsec, SSH,
  PKI/certificates, code signing, Wi-Fi, and identity credentials.
- Record algorithms for key establishment, signatures, and certificates.
  Check for algorithms not approved in CNSA 2.0 or 1.0 (DSA, curves other than
  P-384 or P-521, EdDSA, deprecated DH groups, pairing-based crypto).
- Flag long-term-protection, mission-critical, internet-facing, widely
  depended-on systems.
- Produce make / model / patch level, owner, and where algorithms are used.
- Use that list to prioritize flagged systems first.

**This skill:** `tls`, `ssh`, `certs`, `code`, `packages`, `merge`. Manual
rows for IPsec, Wi-Fi, HSMs, and firmware RoT.

## Action 2 — TLS 1.3 with approved profiles

TLS is described as the broadest-reach protocol; configuration changes can
reduce risk without major redesigns.

- Identify all TLS-enabled servers and load balancers from the inventory.
- Upgrade and configure them, where possible, to TLS 1.3.
  - Enable PQC settings where available; otherwise strongest approved classical
    (CNSA 1.0).
  - Hybrid key exchange: **IETF RFC 10024**.
  - Remove weaker elliptic-curve and deprecated DH options (e.g. IKE groups
    22–24).
  - Validate the resulting server configuration and document the change.
- Where TLS 1.3 is not possible: TLS 1.2 + CNSA 1.0 guidelines.
- Record servers that cannot do TLS 1.3 or TLS 1.2 on the mitigation plan.

**Note from the CSA:** TLS 1.3 selects algorithms differently than TLS 1.2; key
establishment must be configured separately. Profile details:
`draft-becker-cnsa2-tls-profile`.

**This skill:** `pqc-audit tls`. The plan should name each host, negotiated
protocol/group/cert, and the intended target (TLS 1.3 + PQC or hybrid per RFC
10024, else TLS 1.2 + P-384 / RSA-3072 / AES-256).

## Action 3 — PQC CAs and roots of trust

To use PQC, infrastructure must be able to process it. If the organization does
not manage its own infrastructure, engage the provider on updated CAs and roots
of trust.

- Verify **RSA 3K or P-384** as the base size for roots when updating
  infrastructure.
- 2K may be required for legacy support in certain instances.

**This skill:** certificate inventory; flag roots and issuing CAs below RSA-3072
or not on P-384; add a workstream to stand up PQC-capable CAs (ML-DSA-87 per
CNSA 2.0 table) as hardware allows.

## Action 4 — Certificates, PKI, and code signing

Certificates and signatures reach identity, TLS, software distribution, and
trust chains at once.

- Review all X.509 certificates, CAs, trust chains, ICAM identities, and other
  credentials.
- Replace or reissue certificates that rely on deprecated algorithms with
  approved algorithms and PQC algorithms as new hardware allows.
- Re-sign software, firmware, and update packages using the new algorithms.
  Install vendor packages so systems recognize future updates signed with the
  new certificates.
- Remove references to old certificate chains or trust anchors.
- Track which teams own each certificate or signing process.
- Include credentials that cannot be updated in the mitigation plan.

**This skill:** `certs` + code-signing mentions in `code` / `packages`.

## Action 5 — Updates and upgrades

Many immediate implementations depend on vendor updates that unlock TLS, IPsec,
certificate, and code-signing changes.

- For each product, update software or firmware to enable PQC if available.
- If no update exists, contact the vendor on PQC readiness (CSA resource [6]).
- Prioritize widely deployed products, internet-facing systems, and shared
  infrastructure.
- Apply the update in a test environment where possible, prior to production.
- After upgrading, configure the product to **exclusively** use the approved
  cryptography profile. **Do not leave non-PQC defaults in place.**
- Record products that cannot be upgraded as a risk and escalate to mitigation
  plans.

**This skill:** `packages` for library/product hints; the report’s vendor
follow-up list.

## Action 6 — Containment and live detection

Some systems cannot be remediated immediately.

- Identify remaining systems that cannot be appropriately configured or upgraded.
- Highest-use, highest-impact first: mitigation plan with product, affected
  algorithm, mission criticality, path forward (POA&M, hardware refresh, or both).
- Interim solution may be CNSA 1.0 algorithms.
- Isolate / segment / restrict the traffic path everywhere practical.
- Deploy live traffic detection tuned to identify weak, legacy cryptography
  still in use; use results to drive follow-on remediation and verify change.
- Use inventory and mitigation plans to prioritize future upgrades.

**This skill:** containment register in the report template. Detection tooling
is out of band (network IDS, TLS fingerprinting); do not build exploits.

## Press-release workstreams (alongside CSA 1–6)

- Prioritize quantum-resistant firmware signatures and hardware roots of trust.
- Specify CNSA 2.0 in acquisitions; prioritize appropriately validated products.
- Transition plans for fielded equipment, including hardware replacement.
- Crypto agility: processing power, memory, and capacity for future algorithms.
- Track and report quantum-vulnerable systems in accordance with applicable
  requirements.

## Suggested plan artifact per finding

| Field | Content |
| --- | --- |
| Asset | make / model / patch / owner |
| Current algorithms | from inventory |
| CNSA-oriented status | `cnsa_2_0` / `cnsa_1_0` / `below_cnsa_1_0` / `not_approved` / hybrid / unknown |
| Flags | long-lived, mission-critical, internet-facing, widely depended-on, firmware/HW RoT |
| CSA action | 2–6 |
| Near-term change | e.g. TLS 1.3, disable P-256, RSA-3072 cert |
| PQC target | ML-KEM-1024, ML-DSA-87, LMS/XMSS as applicable |
| Blocker | vendor, hardware, protocol peer |
| Containment | segment, monitor, time-box |
| Residual risk | explicit |
