from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from pqc_audit.certs import inventory_certs

openssl = shutil.which("openssl")
pytestmark = pytest.mark.skipif(openssl is None, reason="openssl required")


def test_inventory_generated_rsa_cert(tmp_path: Path) -> None:
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=pqc-audit.test",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    result = inventory_certs(tmp_path)
    algos = {f["algorithm"] for f in result["findings"]}
    statuses = {f["classification"]["cnsa_status"] for f in result["findings"]}
    assert result["files_examined"] >= 1
    assert (
        any("rsa" in a.lower() or a.lower().startswith("sha256") for a in algos)
        or "rsaEncryption" in algos
    )
    assert "below_cnsa_1_0" in statuses or "cnsa_1_0" in statuses
