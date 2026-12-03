# CNSA 1.0 and CNSA 2.0 algorithm tables

Source: NSA Cybersecurity Advisory **PP-26-4956**, December 2026, v1.0,
**Appendix: CNSA 2.0 and CNSA 1.0 Algorithms**. The CSA states that the tables
summarize algorithms, functions, related standards and specifications, and
parameters from **CNSS Policy 15**.

CNSA 2.0 is the PQC suite approved for **national security systems (NSS)**.
Organizations that are not NSS owners still use these tables in this skill as
the classification baseline because they are the algorithms in the
December 2026 immediate-actions advisory. This is **not** a claim that the
operator is an NSS or is CNSA-compliant.

## Table I — CNSA 2.0 (CNSS Policy 15, March 2025)

### General purpose

| Function | Algorithm | Specification | Parameters |
| --- | --- | --- | --- |
| Symmetric block cipher for information protection | AES | FIPS PUB 197 | Use **256-bit keys** for all classification levels |
| Asymmetric algorithm for key establishment | ML-KEM (previously CRYSTALS-Kyber) | FIPS PUB 203 | **ML-KEM-1024** for all classification levels |
| Asymmetric algorithm for digital signatures in any use case, including signing firmware and software | ML-DSA (previously CRYSTALS-Dilithium) | FIPS PUB 204 | **ML-DSA-87** for all classification levels |
| Algorithm for computing a condensed representation of information | SHA | FIPS PUB 180-4 | Use **SHA-384 or SHA-512** for all classification levels |

### Allowed in specific applications

| Function | Algorithm | Specification | Parameters |
| --- | --- | --- | --- |
| Asymmetric algorithm for digitally signing firmware and software | LMS and XMSS | NIST SP 800-208 | All parameters approved for all classification levels. **LMS SHA-256/192 is recommended.** |
| Algorithm used for computing a condensed representation of information as part of hardware integrity | SHA-3 | FIPS PUB 202 | **SHA3-384 or SHA3-512** allowed for **internal hardware functionality only** (e.g. boot-up integrity checks) |

## Table II — CNSA 1.0 (CNSS Policy 15, October 2016)

The CSA treats CNSA 1.0 as the **interim / strongest approved classical** path
when PQC is not yet available (TLS §2, containment §6).

| Function | Algorithm | Specification | Parameters |
| --- | --- | --- | --- |
| Symmetric block cipher for information protection | AES | FIPS PUB 197 | Use **256-bit keys** for all classification levels |
| Asymmetric algorithm for key establishment | ECDH | NIST SP 800-56A | Use **Curve P-384** for all classification levels |
| Asymmetric algorithm for digital signatures | ECDSA | FIPS PUB 186-4 | Use **Curve P-384** for all classification levels |
| Algorithm for computing a condensed representation of information | SHA | FIPS PUB 180-4 | Use **SHA-384** for all classification levels |
| Asymmetric algorithm for key establishment | Diffie-Hellman | IETF RFC 3526 | **Minimum 3072-bit modulus** for all classification levels |
| Asymmetric algorithm for key establishment | RSA | SP 800-56B | **Minimum 3072-bit modulus** for all classification levels |
| Asymmetric algorithm for digital signatures | RSA | FIPS PUB 186-4 | **Minimum 3072-bit modulus** for all classification levels |

## Roots of trust (CSA §3)

When updating infrastructure, **verify the use of RSA 3K or P-384 as the base
size for roots**. Footnote: **2K may be required for legacy support** in
certain instances.

## TLS notes (CSA §2)

- Prefer **TLS 1.3**. TLS 1.3 selects algorithms differently than TLS 1.2; the
  **key establishment mechanism must be separately configured**.
- Enable PQC settings where available; otherwise the strongest approved
  classical options (CNSA 1.0).
- If a **hybrid** key exchange is needed, configure according to
  **IETF RFC 10024**.
- Remove weaker elliptic-curve and deprecated DH options (e.g. **IKE groups
  22–24**).
- Where TLS 1.3 is not possible, use **TLS 1.2** and follow CNSA 1.0.
- Record servers that cannot update to TLS 1.3 or TLS 1.2.

Approved TLS 1.3 cipher/profile details beyond this CSA live in IETF
`draft-becker-cnsa2-tls-profile`. Do not invent extra cipher-suite mandates
here; point operators at that draft.

## Background — NIST names beyond the CSA tables

These are widely published NIST standards. They are **not** additional rows in
the CSA appendix:

| Name | Standard | Relation to this CSA |
| --- | --- | --- |
| ML-KEM-512 / ML-KEM-768 | FIPS 203 | NIST PQC, **not** the CNSA 2.0 parameter (ML-KEM-1024) |
| ML-DSA-44 / ML-DSA-65 | FIPS 204 | NIST PQC, **not** the CNSA 2.0 parameter (ML-DSA-87) |
| SLH-DSA (SPHINCS+) | FIPS 205 | NIST PQC signature scheme **not listed** in the CSA CNSA 2.0 table |
