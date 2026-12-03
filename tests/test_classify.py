from __future__ import annotations

from pqc_audit.algorithms import (
    BELOW_CNSA_1_0,
    CNSA_1_0,
    CNSA_2_0,
    HYBRID_PQC,
    NIST_PQC_OTHER,
    NOT_APPROVED,
    classify_algorithm,
    risk_score,
)


def test_cnsa_2_0_core_parameters() -> None:
    assert classify_algorithm("ML-KEM-1024").cnsa_status == CNSA_2_0
    assert classify_algorithm("Kyber1024").cnsa_status == CNSA_2_0
    assert classify_algorithm("ML-DSA-87").cnsa_status == CNSA_2_0
    assert classify_algorithm("AES-256").cnsa_status == CNSA_2_0
    assert classify_algorithm("SHA-384").cnsa_status == CNSA_2_0
    assert classify_algorithm("LMS").cnsa_status == CNSA_2_0
    assert classify_algorithm("XMSS").cnsa_status == CNSA_2_0
    assert classify_algorithm("SHA3-384").cnsa_status == CNSA_2_0


def test_nist_pqc_other_parameters_are_labeled_background() -> None:
    kem768 = classify_algorithm("ML-KEM-768")
    assert kem768.cnsa_status == NIST_PQC_OTHER
    assert kem768.source_kind == "background"
    slh = classify_algorithm("SLH-DSA")
    assert slh.cnsa_status == NIST_PQC_OTHER
    assert "not listed" in slh.notes.lower() or "not listed" in slh.notes


def test_cnsa_1_0_and_below() -> None:
    assert classify_algorithm("P-384").cnsa_status == CNSA_1_0
    assert classify_algorithm("RSA", bits=3072).cnsa_status == CNSA_1_0
    assert classify_algorithm("RSA-2048").cnsa_status == BELOW_CNSA_1_0
    assert classify_algorithm("DH", bits=2048).cnsa_status == BELOW_CNSA_1_0
    rsa = classify_algorithm("RSA-2048")
    assert rsa.quantum_vulnerable is True


def test_csa_not_approved_examples() -> None:
    assert classify_algorithm("DSA").cnsa_status == NOT_APPROVED
    assert classify_algorithm("P-256").cnsa_status == NOT_APPROVED
    assert classify_algorithm("secp256r1").cnsa_status == NOT_APPROVED
    assert classify_algorithm("Ed25519").cnsa_status == NOT_APPROVED
    assert classify_algorithm("EdDSA").cnsa_status == NOT_APPROVED
    assert classify_algorithm("ike-group-22").cnsa_status == NOT_APPROVED
    assert classify_algorithm("BLS12-381").cnsa_status == NOT_APPROVED


def test_hybrid_rfc10024_path() -> None:
    hybrid = classify_algorithm("X25519MLKEM768")
    assert hybrid.cnsa_status == HYBRID_PQC
    assert "10024" in hybrid.notes


def test_p521_is_not_in_other_than_list() -> None:
    p521 = classify_algorithm("P-521")
    assert p521.cnsa_status == CNSA_1_0
    assert p521.quantum_vulnerable is True


def test_risk_heuristic_prioritizes_flags() -> None:
    low = risk_score(cnsa_status=CNSA_2_0, quantum_vulnerable=False)
    high = risk_score(
        cnsa_status=NOT_APPROVED,
        quantum_vulnerable=True,
        long_lived_data=True,
        internet_facing=True,
        firmware_or_hw_rot=True,
    )
    assert high["score"] > low["score"]
    assert high["tier"] == "P1"
    assert "not an official" in high["disclaimer"].lower()
    aligned_on_critical_asset = risk_score(
        cnsa_status=CNSA_2_0,
        quantum_vulnerable=False,
        internet_facing=True,
        mission_critical=True,
        long_lived_data=True,
    )
    assert aligned_on_critical_asset["tier"] == "P4"
