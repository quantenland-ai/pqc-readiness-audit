from __future__ import annotations

from pathlib import Path

import pytest

from pqc_audit.certs import inventory_certs
from pqc_audit.code_scan import scan_code
from pqc_audit.packages import scan_packages
from pqc_audit.ssh import scan_ssh
from pqc_audit.tls import scan_tls

FIXTURES = Path(__file__).parent / "fixtures"


def test_tls_requires_authorization() -> None:
    with pytest.raises(PermissionError):
        scan_tls("example.com", authorized=False)


def test_ssh_requires_authorization() -> None:
    with pytest.raises(PermissionError):
        scan_ssh("example.com", authorized=False)


def test_reject_unsafe_host() -> None:
    with pytest.raises(ValueError):
        scan_tls("example.com; rm -rf /", authorized=True)


def test_code_scan_fixture() -> None:
    result = scan_code(FIXTURES / "code")
    algos = {f["algorithm"] for f in result["findings"]}
    assert "RSA-2048" in algos
    assert "P-256" in algos
    assert "Ed25519" in algos
    assert "ML-KEM-1024" in algos
    assert "DSA" in algos
    assert "TLS 1.2" in algos
    rsa_generic = [f for f in result["findings"] if f["algorithm"] == "RSA"]
    assert rsa_generic == []


def test_package_scan_fixture() -> None:
    result = scan_packages(FIXTURES / "packages")
    labels = {f["algorithm"] for f in result["findings"]}
    assert "node-forge" in labels
    assert "pyca/cryptography" in labels
    assert "NaCl/libsodium" in labels


def test_certs_on_empty_tree(tmp_path: Path) -> None:
    result = inventory_certs(tmp_path)
    assert result["files_examined"] == 0
    assert result["findings"] == []
