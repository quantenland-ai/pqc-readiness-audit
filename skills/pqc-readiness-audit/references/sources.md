# Sources

Only these primary documents define the “required” claims this skill may make.
Quote them; do not paraphrase into extra algorithm mandates.

## 1. NSA Cybersecurity Advisory — Immediate Actions to Push Toward Post-Quantum

- Identifier: **PP-26-4956**, December 2026, Version 1.0
- Title: *Immediate Actions to Push Toward Post-Quantum*
- PDF: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF

Ordered actions (visibility first, then TLS and trust/signing, then updates, then containment):

1. Inventory where cryptography is currently used
2. Move TLS services to TLS 1.3 with approved crypto profiles
3. Stand up PQC certificate authorities and roots of trust
4. Replace or reconfigure certificates, PKI, and code signing
5. Update and upgrade software and firmware to enable PQC
6. Triage non-upgradable systems and add live detection for residual weak cryptography

These actions “need to be part of the organization’s planned, coordinated effort in accelerating PQC transition in line with Executive Order 14412.”

CNSA 2.0 is “the suite of post-quantum cryptography (PQC) approved for national security systems (NSS).” When the CSA notes PQC, CNSA 2.0 is the guidance specific for NSS.

### Resources listed by the CSA

| # | Resource |
| --- | --- |
| [1] | Committee on National Security Systems, *CNSS Policy 15: Use of Public Standards for Secure Information Sharing*, March 2025. https://www.cnss.gov/CNSS/issuances/Policies.cfm |
| [2] | NSA, *CNSA 2.0 and Quantum Computing FAQ*, October 2026. https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF |
| [3] | CISA, NSA, NIST, *Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools*, 2023. https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography |
| [4] | IETF Internet-Draft, *Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3*, 2026. https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/ |
| [5] | IETF RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*. https://datatracker.ietf.org/doc/rfc10024/ |
| [6] | ASD’s ACSC, CISA, NSA, *Post-quantum questions to ask your vendors: Evaluating third-party readiness for post-quantum cryptography*, 2026. https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors |

The CSA PDF’s printed URL for [3] wraps across lines as `quantum` + `readiness-migration-post-quantum-cryptography`. The live CISA resource path is the one in the table.

## 2. NSA press release — 2 December 2026

- Title: *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems*
- Date: 2 December 2026
- URL: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

Facts used by this skill (wording condensed, not extended):

- NSA advises NSS owners, operators, and vendors to **immediately accelerate** the transition to PQC. Delaying modernization exposes sensitive information, increases costs, and disrupts critical mission systems.
- Frontier SI companies engaged with the U.S. government to **responsibly disclose** recent discoveries that impact the security of some cryptographic systems currently in use. This threat, alongside existing quantum-computing concerns, presents a significant threat to cryptographic systems protecting sensitive information.
- NSS, critical infrastructure, and nearly every other facet of modern technology depend on cryptography.
- Adversaries are already collecting encrypted information to decrypt once the capabilities become available.
- Firmware signatures and hardware roots of trust present additional challenges because their cryptographic algorithms may be difficult to update throughout a device’s operational lifetime. Failing to implement quantum-resistant protections during acquisition could create persistent vulnerabilities and require costly hardware replacement.
- Immediate actions listed: inventory cryptographic dependencies (public-key algorithms, digital signatures, firmware validation); prioritize quantum-resistant firmware signatures and hardware roots of trust; specify CNSA 2.0 in acquisitions and prioritize appropriately validated products; develop transition plans for fielded equipment, including hardware replacement when necessary; ensure cryptographic agility (processing power, memory, capacity); track and report quantum-vulnerable systems in accordance with applicable requirements.
- Next steps: (1) Inventory cryptographic dependencies, (2) Assess risk, (3) Triage and implement.

## 3. Joint statement — ONCD / NSA / CISA, 2 December 2026

- Title: *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities*
- Date: 2 December 2026
- URL: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
- Issuers: Office of the National Cyber Director, National Security Agency, Cybersecurity and Infrastructure Security Agency

Facts used by this skill:

- Frontier SI models developed by U.S. companies have demonstrated the capability to solve some of the most complex and previously unsolved problems in mathematics, with real implications for cryptographic systems.
- American SI companies have disclosed discoveries that impact the security of some cryptography currently in use.
- **Current assessment**, in consultation with those companies: recent SI advances **do not present an immediate and widespread threat** to that cryptography. With rapid SI evolution, industry and government must work together to **expeditiously upgrade** digital infrastructure and cybersecurity capabilities.
- In June, President Trump signed **Executive Order 14412** (“Securing the Nation Against Advanced Cryptographic Attacks”) to accelerate the nation’s transition to a post-quantum cryptography readiness posture. As SI capabilities have advanced, the Administration has further accelerated this effort.

## Background (not extra CSA requirements)

Label these clearly when mentioned:

- NIST FIPS 203 — ML-KEM (formerly CRYSTALS-Kyber). Named in the CSA CNSA 2.0 table (ML-KEM-1024).
- NIST FIPS 204 — ML-DSA (formerly CRYSTALS-Dilithium). Named in the CSA CNSA 2.0 table (ML-DSA-87).
- NIST FIPS 205 — SLH-DSA (formerly SPHINCS+). **Not** listed in the CSA’s CNSA 2.0 table.
- NIST SP 800-208 — LMS and XMSS (named in the CSA CNSA 2.0 “specific applications” rows).
- IETF RFC 3526 — named in the CSA CNSA 1.0 DH row.

## Endorsement

The CSA itself contains a disclaimer of endorsement: reference to commercial products does not imply U.S. Government endorsement, and the guidance shall not be used for advertising or product endorsement purposes.

This open-source skill is independently published by Quantenland AI under Apache-2.0. It is not a U.S. Government publication.
