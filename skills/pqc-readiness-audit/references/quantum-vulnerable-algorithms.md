# Quantum-vulnerable and not-approved algorithms

Public-key algorithms used for key establishment and signatures are the
harvest-now-decrypt-later and authenticity-break concern. Symmetric AES-256 and
SHA-384/512 as listed in CNSA are **not** classified here as quantum-vulnerable
public-key algorithms.

## Explicitly called out by CSA §1 as not approved in CNSA 2.0 or 1.0

Flag these whenever they appear in inventory:

| Identifier | Why it is flagged | Source |
| --- | --- | --- |
| DSA | Example of an algorithm not approved in CNSA 2.0 or CNSA 1.0 | CSA §1 |
| Elliptic curves **other than P-384 or P-521** for ECDH or ECDSA (includes **P-256 / secp256r1 / prime256v1**) | Same | CSA §1 |
| EdDSA (**Ed25519**, Ed448) | Same | CSA §1 |
| Deprecated Diffie-Hellman groups | Same; TLS §2 names **IKE groups 22–24** | CSA §1, §2 |
| Pairing-based cryptography | Same | CSA §1 |

P-521 is **not** in that “other than” list. CNSA 1.0 parameters themselves
specify **P-384**. Treat P-521 as allowed by the inventory check, still a
classical (quantum-vulnerable) public-key algorithm, and **not** a CNSA 2.0
algorithm.

## Below CNSA 1.0 parameters (still quantum-vulnerable if public-key)

From Appendix Table II — classify as `below_cnsa_1_0` when smaller than:

| Algorithm | CNSA 1.0 minimum | Common shortfall |
| --- | --- | --- |
| RSA (key establishment or signature) | 3072-bit modulus | RSA-2048, RSA-1024 |
| Diffie-Hellman | 3072-bit modulus (RFC 3526) | ffdhe2048, MODP 1024/2048 |
| AES | 256-bit keys | AES-128 (classical; not a CNSA parameter) |
| SHA | SHA-384 | SHA-256, SHA-1 |

RSA 2K “may be required for legacy support” for some roots (CSA §3 footnote).
That is not the target size.

## Classical public-key algorithms that remain quantum-vulnerable even when CNSA 1.0-sized

CNSA 1.0 is an **interim** classical suite. Shor-class attacks on RSA, finite-field DH, and elliptic curves still apply:

- RSA ≥ 3072
- DH ≥ 3072
- ECDH / ECDSA P-384 (and P-521)

These may be `cnsa_1_0` **and** `quantum_vulnerable: true` in scanner output.
That is intentional: they are the approved classical stopgap, not CNSA 2.0 PQC.

X25519 / X448 are widely deployed ECDH and are **not** CNSA 1.0 (P-384) or
CNSA 2.0 (ML-KEM-1024) parameters. Classify as not approved / not a CNSA
parameter, quantum-vulnerable.

## TLS protocol versions (CSA §2)

| Version | Treatment |
| --- | --- |
| TLS 1.3 | Required path where possible; configure KEM/group separately; PQC or strongest CNSA 1.0 classical |
| TLS 1.2 | Allowed only if TLS 1.3 is not possible, with CNSA 1.0 guidelines |
| Anything that cannot do TLS 1.3 **or** TLS 1.2 | Record and put on the mitigation plan |

## Firmware and hardware roots of trust

NSA press release (2 Dec 2026): firmware signatures and hardware roots of trust
may be **difficult or impossible to update** after acquisition. Prioritize
quantum-resistant firmware signatures and hardware RoT, and specify CNSA 2.0 in
acquisitions. CNSA 2.0 signature options in the CSA table: **ML-DSA-87**
(including firmware and software) and **LMS / XMSS** for firmware and software
signing.

## What “harvest now, decrypt later” applies to

Press release: adversaries are already collecting encrypted information to
decrypt once capabilities become available. Prioritize recorded ciphertext whose
confidentiality must last many years (the CSA’s “data needing long term
protection” flag).
