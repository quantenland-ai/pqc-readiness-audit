from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqc_audit.cli import main
from pqc_audit.inventory import merge_findings


def test_tls_cli_requires_authorization() -> None:
    assert main(["-q", "tls", "--host", "example.com"]) == 2


def test_classify_cli(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["-q", "classify", "--algorithm", "RSA", "--bits", "2048"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["classification"]["cnsa_status"] == "below_cnsa_1_0"


def test_merge_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    findings = {
        "findings": [
            {
                "source": "tls",
                "asset": "app.example.com:443",
                "algorithm": "P-256",
                "usage": "key_establishment",
                "detail": "fixture",
                "classification": {
                    "cnsa_status": "not_approved",
                    "quantum_vulnerable": True,
                    "notes": "CSA §1 curve example",
                },
            }
        ]
    }
    src = tmp_path / "findings.json"
    src.write_text(json.dumps(findings), encoding="utf-8")
    inventory_path = tmp_path / "inventory.json"
    code = main(
        [
            "-q",
            "--format",
            "json",
            "-o",
            str(inventory_path),
            "merge",
            "--input",
            str(src),
            "--internet-facing",
            "--long-lived-data",
        ]
    )
    assert code == 0
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    assert inventory["summary"]["finding_count"] == 1
    assert inventory["quantum_vulnerable_tracker"]
    assert inventory["findings"][0]["risk"]["tier"] in {"P1", "P2", "P3"}

    report_path = tmp_path / "report.md"
    code = main(
        [
            "-q",
            "report",
            "--input",
            str(inventory_path),
            "--org",
            "Example Corp",
            "--scope",
            "lab",
            "-o",
            str(report_path),
        ]
    )
    assert code == 0
    text = report_path.read_text(encoding="utf-8")
    assert "Example Corp" in text
    assert "PP-26-4956" in text
    assert "not affiliated" in text.lower()
    assert "Quantum-vulnerable systems tracker" in text


def test_merge_helper_enriches_without_classification() -> None:
    merged = merge_findings(
        [{"findings": [{"asset": "x", "algorithm": "Ed25519", "usage": "signature"}]}],
        flags={"internet_facing": True},
    )
    assert merged["findings"][0]["classification"]["cnsa_status"] == "not_approved"
