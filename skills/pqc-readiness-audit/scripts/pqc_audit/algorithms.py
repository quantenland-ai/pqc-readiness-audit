"""Algorithm classification tables.

CNSA 1.0 / 2.0 rows and the "not approved" examples are taken from NSA
Cybersecurity Advisory PP-26-4956 (December 2026, v1.0), appendix and
inventory section.

NIST FIPS 203/204/205 names and additional classical identifiers are
labeled ``background`` so they are never presented as extra NSA
requirements.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Status values used in findings and reports.
CNSA_2_0 = "cnsa_2_0"
CNSA_1_0 = "cnsa_1_0"
HYBRID_PQC = "hybrid_pqc"
NIST_PQC_OTHER = "nist_pqc_not_cnsa_2_0_parameter"
BELOW_CNSA_1_0 = "below_cnsa_1_0"
NOT_APPROVED = "not_approved"
UNKNOWN = "unknown"

SOURCE_CNSA_2_0 = "NSA CSA PP-26-4956 Appendix Table I (CNSA 2.0 / CNSS Policy 15, March 2025)"
SOURCE_CNSA_1_0 = "NSA CSA PP-26-4956 Appendix Table II (CNSA 1.0 / CNSS Policy 15, October 2016)"
SOURCE_CSA_NOT_APPROVED = (
    "NSA CSA PP-26-4956 §1 inventory examples of algorithms not approved in CNSA 2.0 or CNSA 1.0"
)
SOURCE_CSA_TLS = "NSA CSA PP-26-4956 §2 TLS actions"
SOURCE_BACKGROUND = "Background (widely published; not an additional CSA requirement)"


@dataclass(frozen=True)
class Classification:
    cnsa_status: str
    display_name: str
    family: str
    quantum_vulnerable: bool
    interim_ok: bool
    notes: str
    source: str
    source_kind: str  # "csa" or "background"


def _norm(value: str) -> str:
    return value.strip().lower().replace("_", "-").replace(" ", "-").replace("/", "-")


# Aliases map normalized names to a canonical family id plus optional bits.
_ALIASES: dict[str, tuple[str, int | None]] = {}


def _alias(canonical: str, bits: int | None, *names: str) -> None:
    for name in names:
        _ALIASES[_norm(name)] = (canonical, bits)


_alias("aes", 256, "aes-256", "aes256", "aes-256-gcm", "aes-256-cbc", "tls-aes-256-gcm-sha384")
_alias("aes", 128, "aes-128", "aes128", "aes-128-gcm", "aes-128-cbc", "tls-aes-128-gcm-sha256")
_alias("ml-kem", 1024, "ml-kem-1024", "mlkem1024", "kyber1024", "kyber-1024", "crystals-kyber-1024")
_alias("ml-kem", 768, "ml-kem-768", "mlkem768", "kyber768", "kyber-768")
_alias("ml-kem", 512, "ml-kem-512", "mlkem512", "kyber512", "kyber-512")
_alias("ml-dsa", 87, "ml-dsa-87", "mldsa87", "dilithium5", "dilithium-5", "crystals-dilithium-5")
_alias("ml-dsa", 65, "ml-dsa-65", "mldsa65", "dilithium3", "dilithium-3")
_alias("ml-dsa", 44, "ml-dsa-44", "mldsa44", "dilithium2", "dilithium-2")
_alias("slh-dsa", None, "slh-dsa", "slhdsa", "sphincs", "sphincs+", "sphincsplus")
_alias("lms", None, "lms", "leighton-micali", "lms-sha256-192", "lms-sha-256-192")
_alias("xmss", None, "xmss", "xmssmt")
_alias("sha", 384, "sha-384", "sha384", "sha2-384")
_alias("sha", 512, "sha-512", "sha512", "sha2-512")
_alias("sha", 256, "sha-256", "sha256", "sha2-256")
_alias("sha", 1, "sha-1", "sha1")
_alias("sha3", 384, "sha3-384")
_alias("sha3", 512, "sha3-512")
_alias("sha3", 256, "sha3-256")
_alias(
    "p-384", 384, "p-384", "p384", "secp384r1", "prime384v1", "nistp384", "ecdsa-p384", "ecdh-p384"
)
_alias("p-521", 521, "p-521", "p521", "secp521r1", "nistp521", "ecdsa-p521", "ecdh-p521")
_alias(
    "p-256", 256, "p-256", "p256", "secp256r1", "prime256v1", "nistp256", "ecdsa-p256", "ecdh-p256"
)
_alias("p-224", 224, "p-224", "secp224r1", "nistp224")
_alias("x25519", 255, "x25519", "curve25519")
_alias("x448", 448, "x448")
_alias("ed25519", 255, "ed25519", "eddsa-ed25519", "ssh-ed25519")
_alias("ed448", 448, "ed448")
_alias("eddsa", None, "eddsa")
_alias("dsa", None, "dsa", "dss", "ssh-dss")
_alias("rsa", None, "rsa", "rsaencryption", "sha256withrsaencryption", "sha384withrsaencryption")
_alias("dh", None, "dh", "diffie-hellman", "modp", "ffdhe")
_alias("ike-22", None, "ike-group-22", "group-22", "dh-group-22")
_alias("ike-23", None, "ike-group-23", "group-23", "dh-group-23")
_alias("ike-24", None, "ike-group-24", "group-24", "dh-group-24")
_alias("3des", None, "3des", "des-ede3", "triple-des")
_alias("rc4", None, "rc4", "arcfour")
_alias("md5", None, "md5")
_alias("pairing", None, "pairing", "bls", "bn256", "bn254", "bls12-381", "bls12381")
_alias("tls-1.3", None, "tls-1.3", "tls1.3", "tlsv1.3", "tls 1.3")
_alias("tls-1.2", None, "tls-1.2", "tls1.2", "tlsv1.2", "tls 1.2")
_alias("tls-1.1", None, "tls-1.1", "tls1.1", "tlsv1.1", "tls 1.1")
_alias("tls-1.0", None, "tls-1.0", "tls1.0", "tlsv1.0", "tls 1.0")
_alias(
    "hybrid-mlkem",
    768,
    "x25519mlkem768",
    "secp256r1mlkem768",
    "p256mlkem768",
    "x25519kyber768",
    "mlkem768x25519",
)
_alias(
    "hybrid-mlkem",
    1024,
    "x25519mlkem1024",
    "secp384r1mlkem1024",
    "p384mlkem1024",
    "mlkem1024x25519",
)


_BITS_RE = re.compile(r"(\d{3,5})")


def parse_bits(value: str | int | None) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return value
    match = _BITS_RE.search(str(value))
    if match:
        return int(match.group(1))
    return None


def resolve_name(name: str) -> tuple[str, int | None]:
    raw = _norm(name)
    if raw in _ALIASES:
        return _ALIASES[raw]
    # rsa-2048, ffdhe3072, tls_aes_256_gcm_sha384 already covered; try stripping bits
    bits = parse_bits(raw)
    stripped = re.sub(r"-?\d{3,5}$", "", raw).strip("-")
    if stripped in _ALIASES:
        family, alias_bits = _ALIASES[stripped]
        return family, bits or alias_bits
    if raw.startswith("rsa"):
        return "rsa", bits
    if raw.startswith("dh") or raw.startswith("ffdhe") or "modp" in raw:
        return "dh", bits
    if "ml-kem" in raw or raw.startswith("kyber") or "mlkem" in raw:
        return "ml-kem", bits
    if "ml-dsa" in raw or "dilithium" in raw or "mldsa" in raw:
        return "ml-dsa", bits
    if raw.startswith("aes"):
        return "aes", bits
    if "x25519" in raw and "mlkem" in raw:
        return "hybrid-mlkem", bits or 768
    return raw, bits


def classify_algorithm(
    name: str,
    *,
    bits: int | None = None,
    usage: str | None = None,
) -> Classification:
    """Map an observed algorithm to a CNSA-oriented status.

    ``usage`` is informational (key_establishment, signature, certificate,
    symmetric, hash, firmware_signature). It does not invent extra rules.
    """
    family, alias_bits = resolve_name(name)
    size = bits or alias_bits

    if family == "tls-1.3":
        return Classification(
            CNSA_2_0,
            "TLS 1.3",
            "tls",
            False,
            True,
            "CSA §2: upgrade TLS-enabled servers to TLS 1.3 where possible. Key establishment must be configured separately; enable PQC or strongest approved classical (CNSA 1.0).",
            SOURCE_CSA_TLS,
            "csa",
        )
    if family == "tls-1.2":
        return Classification(
            CNSA_1_0,
            "TLS 1.2",
            "tls",
            False,
            True,
            "CSA §2: where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA 1.0 guidelines.",
            SOURCE_CSA_TLS,
            "csa",
        )
    if family in {"tls-1.1", "tls-1.0"}:
        return Classification(
            NOT_APPROVED,
            family.replace("-", " ").upper(),
            "tls",
            False,
            False,
            "CSA §2: record servers that cannot update to TLS 1.3 or TLS 1.2 and include them in the mitigation plan.",
            SOURCE_CSA_TLS,
            "csa",
        )

    if family == "aes":
        if size and size >= 256:
            return Classification(
                CNSA_2_0,
                "AES-256",
                "aes",
                False,
                True,
                "CNSA 2.0 and CNSA 1.0 both specify AES with 256-bit keys for all classification levels.",
                SOURCE_CNSA_2_0,
                "csa",
            )
        return Classification(
            BELOW_CNSA_1_0,
            f"AES-{size or '?'}",
            "aes",
            False,
            False,
            "CNSA 1.0 and 2.0 specify 256-bit AES keys. AES-128 is classical and not listed as a CNSA parameter.",
            SOURCE_CNSA_1_0,
            "csa",
        )

    if family == "ml-kem":
        if size == 1024:
            return Classification(
                CNSA_2_0,
                "ML-KEM-1024",
                "ml-kem",
                False,
                True,
                "CNSA 2.0 specifies ML-KEM-1024 (FIPS 203; previously CRYSTALS-Kyber) for all classification levels.",
                SOURCE_CNSA_2_0,
                "csa",
            )
        return Classification(
            NIST_PQC_OTHER,
            f"ML-KEM-{size or '?'}",
            "ml-kem",
            False,
            True,
            "Background: ML-KEM is NIST FIPS 203. CNSA 2.0 in this advisory specifies ML-KEM-1024 only; other parameter sets are NIST PQC but not the CNSA 2.0 parameter.",
            SOURCE_BACKGROUND,
            "background",
        )

    if family == "ml-dsa":
        if size == 87:
            return Classification(
                CNSA_2_0,
                "ML-DSA-87",
                "ml-dsa",
                False,
                True,
                "CNSA 2.0 specifies ML-DSA-87 (FIPS 204; previously CRYSTALS-Dilithium) for digital signatures including firmware and software.",
                SOURCE_CNSA_2_0,
                "csa",
            )
        return Classification(
            NIST_PQC_OTHER,
            f"ML-DSA-{size or '?'}",
            "ml-dsa",
            False,
            True,
            "Background: ML-DSA is NIST FIPS 204. CNSA 2.0 in this advisory specifies ML-DSA-87 only.",
            SOURCE_BACKGROUND,
            "background",
        )

    if family == "lms":
        return Classification(
            CNSA_2_0,
            "LMS",
            "lms",
            False,
            True,
            "CNSA 2.0 allows LMS for firmware and software signing (NIST SP 800-208). All parameters approved; LMS SHA-256/192 is recommended.",
            SOURCE_CNSA_2_0,
            "csa",
        )

    if family == "xmss":
        return Classification(
            CNSA_2_0,
            "XMSS",
            "xmss",
            False,
            True,
            "CNSA 2.0 allows XMSS for firmware and software signing (NIST SP 800-208). All parameters approved for all classification levels.",
            SOURCE_CNSA_2_0,
            "csa",
        )

    if family == "sha":
        if size in {384, 512}:
            label = f"SHA-{size}"
            return Classification(
                CNSA_2_0,
                label,
                "sha",
                False,
                True,
                "CNSA 2.0 specifies SHA-384 or SHA-512 (FIPS 180-4). CNSA 1.0 specifies SHA-384.",
                SOURCE_CNSA_2_0,
                "csa",
            )
        if size == 256:
            return Classification(
                BELOW_CNSA_1_0,
                "SHA-256",
                "sha",
                False,
                False,
                "CNSA 1.0 specifies SHA-384; CNSA 2.0 specifies SHA-384 or SHA-512. SHA-256 is widely used but is not a CNSA parameter in the advisory tables.",
                SOURCE_CNSA_1_0,
                "csa",
            )
        if size == 1:
            return Classification(
                NOT_APPROVED,
                "SHA-1",
                "sha",
                False,
                False,
                "Background: SHA-1 is a broken classical hash and is not a CNSA parameter.",
                SOURCE_BACKGROUND,
                "background",
            )

    if family == "sha3":
        if size in {384, 512}:
            return Classification(
                CNSA_2_0,
                f"SHA3-{size}",
                "sha3",
                False,
                True,
                "CNSA 2.0 allows SHA3-384 or SHA3-512 for internal hardware functionality only (e.g. boot-up integrity checks), FIPS 202.",
                SOURCE_CNSA_2_0,
                "csa",
            )
        return Classification(
            NIST_PQC_OTHER,
            f"SHA3-{size or '?'}",
            "sha3",
            False,
            True,
            "Background: SHA-3 is FIPS 202. CNSA 2.0 in this advisory allows SHA3-384 or SHA3-512 for internal hardware functionality only.",
            SOURCE_BACKGROUND,
            "background",
        )

    if family == "hybrid-mlkem":
        return Classification(
            HYBRID_PQC,
            name,
            "hybrid-mlkem",
            False,
            True,
            "The advisory says that if a hybrid key exchange is needed, configure it according to IETF RFC 10024 (PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3). Hybrid is a transition mechanism, not a replacement for the CNSA 2.0 ML-KEM-1024 parameter.",
            SOURCE_CSA_TLS,
            "csa",
        )

    if family == "slh-dsa":
        return Classification(
            NIST_PQC_OTHER,
            "SLH-DSA",
            "slh-dsa",
            False,
            True,
            "Background: SLH-DSA (FIPS 205, formerly SPHINCS+) is a NIST-standardized PQC signature scheme. It is not listed in the CNSA 2.0 algorithm table of CSA PP-26-4956 (that table lists ML-DSA-87 and LMS/XMSS for signatures).",
            SOURCE_BACKGROUND,
            "background",
        )

    if family == "p-384":
        return Classification(
            CNSA_1_0,
            "P-384 (ECDH/ECDSA)",
            "ec",
            True,
            True,
            "CNSA 1.0 specifies Curve P-384 for ECDH and ECDSA. The advisory treats CNSA 1.0 as the strongest approved classical option / interim path when PQC is not yet available. Elliptic-curve public-key algorithms remain quantum-vulnerable.",
            SOURCE_CNSA_1_0,
            "csa",
        )

    if family == "p-521":
        return Classification(
            CNSA_1_0,
            "P-521 (ECDH/ECDSA)",
            "ec",
            True,
            True,
            "The advisory's inventory section lists 'elliptic curves other than P-384 or P-521' as examples of algorithms not approved in CNSA 2.0 or 1.0. CNSA 1.0 parameters themselves specify P-384. Treat P-521 as a permitted classical curve in that inventory check, still quantum-vulnerable, and not a CNSA 2.0 algorithm.",
            SOURCE_CSA_NOT_APPROVED,
            "csa",
        )

    if family in {"p-256", "p-224"}:
        return Classification(
            NOT_APPROVED,
            family.upper(),
            "ec",
            True,
            False,
            "The advisory lists elliptic curves other than P-384 or P-521 for ECDH or ECDSA as examples of algorithms not approved in CNSA 2.0 or CNSA 1.0. P-256 is also the common TLS default and should be flagged.",
            SOURCE_CSA_NOT_APPROVED,
            "csa",
        )

    if family in {"ed25519", "ed448", "eddsa"}:
        return Classification(
            NOT_APPROVED,
            "EdDSA",
            "eddsa",
            True,
            False,
            "The advisory lists EdDSA as an example of an algorithm not approved in CNSA 2.0 or CNSA 1.0. Ed25519/Ed448 are EdDSA instances and are quantum-vulnerable public-key schemes.",
            SOURCE_CSA_NOT_APPROVED,
            "csa",
        )

    if family in {"x25519", "x448"}:
        return Classification(
            NOT_APPROVED,
            family.upper(),
            "ecdh",
            True,
            False,
            "X25519/X448 are widely deployed ECDH algorithms. They are not CNSA 1.0 (P-384) or CNSA 2.0 (ML-KEM-1024) parameters. Treat as classical, quantum-vulnerable key establishment.",
            SOURCE_CNSA_1_0,
            "csa",
        )

    if family == "dsa":
        return Classification(
            NOT_APPROVED,
            "DSA",
            "dsa",
            True,
            False,
            "The advisory lists DSA as an example of an algorithm not approved in CNSA 2.0 or CNSA 1.0.",
            SOURCE_CSA_NOT_APPROVED,
            "csa",
        )

    if family in {"ike-22", "ike-23", "ike-24"}:
        return Classification(
            NOT_APPROVED,
            family.replace("-", " group ").upper(),
            "dh",
            True,
            False,
            "The advisory says to remove deprecated DH options (e.g. IKE groups 22-24) from cipher suite and key exchange preferences.",
            SOURCE_CSA_TLS,
            "csa",
        )

    if family == "rsa":
        if size and size >= 3072:
            return Classification(
                CNSA_1_0,
                f"RSA-{size}",
                "rsa",
                True,
                True,
                "CNSA 1.0 specifies RSA with a minimum 3072-bit modulus for key establishment (SP 800-56B) and signatures (FIPS 186-4). For roots of trust the advisory says to verify RSA 3K or P-384 as the base size (2K may be required for legacy support). RSA remains quantum-vulnerable.",
                SOURCE_CNSA_1_0,
                "csa",
            )
        return Classification(
            BELOW_CNSA_1_0,
            f"RSA-{size or '?'}",
            "rsa",
            True,
            False,
            "CNSA 1.0 requires a minimum 3072-bit RSA modulus. RSA-2048 is still common and is quantum-vulnerable. The advisory notes 2K may be required for legacy support in certain root-of-trust instances, but that is not the target size.",
            SOURCE_CNSA_1_0,
            "csa",
        )

    if family == "dh":
        if size and size >= 3072:
            return Classification(
                CNSA_1_0,
                f"DH-{size}",
                "dh",
                True,
                True,
                "CNSA 1.0 specifies Diffie-Hellman with a minimum 3072-bit modulus (IETF RFC 3526) for all classification levels. Finite-field DH remains quantum-vulnerable.",
                SOURCE_CNSA_1_0,
                "csa",
            )
        return Classification(
            BELOW_CNSA_1_0,
            f"DH-{size or '?'}",
            "dh",
            True,
            False,
            "CNSA 1.0 requires a minimum 3072-bit DH modulus. Smaller groups (including ffdhe2048 / MODP 2048) are below that parameter. The advisory also calls out deprecated DH groups (e.g. IKE groups 22-24) for removal.",
            SOURCE_CNSA_1_0,
            "csa",
        )

    if family == "pairing":
        return Classification(
            NOT_APPROVED,
            "Pairing-based cryptography",
            "pairing",
            True,
            False,
            "The advisory lists pairing-based cryptography as an example of algorithms not approved in CNSA 2.0 or CNSA 1.0.",
            SOURCE_CSA_NOT_APPROVED,
            "csa",
        )

    if family in {"3des", "rc4", "md5"}:
        return Classification(
            NOT_APPROVED,
            family.upper(),
            family,
            False,
            False,
            "Background: legacy algorithm, not a CNSA parameter, and historically broken or deprecated for TLS/PKI use.",
            SOURCE_BACKGROUND,
            "background",
        )

    pretty = name.strip() or family
    return Classification(
        UNKNOWN,
        pretty,
        family,
        False,
        False,
        "Not matched against the CNSA 1.0/2.0 tables or the advisory's explicit examples. Record it in the inventory and classify manually.",
        SOURCE_BACKGROUND,
        "background",
    )


def classification_to_dict(result: Classification) -> dict[str, object]:
    return {
        "cnsa_status": result.cnsa_status,
        "display_name": result.display_name,
        "family": result.family,
        "quantum_vulnerable": result.quantum_vulnerable,
        "interim_classical_ok": result.interim_ok,
        "notes": result.notes,
        "source": result.source,
        "source_kind": result.source_kind,
    }


# Heuristic risk scoring — NOT an NSA/CISA formula. Documented as such.
STATUS_BASE_SCORE = {
    NOT_APPROVED: 3,
    BELOW_CNSA_1_0: 3,
    UNKNOWN: 2,
    CNSA_1_0: 2,
    NIST_PQC_OTHER: 1,
    HYBRID_PQC: 1,
    CNSA_2_0: 0,
}


def risk_score(
    *,
    cnsa_status: str,
    quantum_vulnerable: bool,
    long_lived_data: bool = False,
    mission_critical: bool = False,
    internet_facing: bool = False,
    widely_depended_on: bool = False,
    firmware_or_hw_rot: bool = False,
) -> dict[str, object]:
    """Operator heuristic aligned to the advisory's triage flags.

    The CSA says to prioritize systems with data needing long-term
    protection, that are mission critical, internet-facing, or widely
    depended on. The press release additionally prioritizes firmware
    signatures and hardware roots of trust.
    """
    score = STATUS_BASE_SCORE.get(cnsa_status, 2)
    aligned = cnsa_status in {CNSA_2_0, "cnsa_2_0_path"} and not quantum_vulnerable
    if not aligned:
        if quantum_vulnerable:
            score += 1
        if long_lived_data:
            score += 3
        if firmware_or_hw_rot:
            score += 3
        if internet_facing:
            score += 2
        if mission_critical:
            score += 2
        if widely_depended_on:
            score += 2

    if score >= 10:
        tier = "P1"
    elif score >= 7:
        tier = "P2"
    elif score >= 4:
        tier = "P3"
    else:
        tier = "P4"

    return {
        "score": score,
        "tier": tier,
        "method": "heuristic",
        "disclaimer": (
            "Heuristic scoring for operator triage. Not an official NSA, "
            "CISA, or CNSS risk formula. Factors follow the advisory's "
            "priority flags: long-term data protection, mission criticality, "
            "internet-facing exposure, wide dependence, plus firmware / "
            "hardware roots of trust from the 2 Dec 2026 NSA press release."
        ),
    }
