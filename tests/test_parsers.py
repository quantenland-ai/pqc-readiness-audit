from __future__ import annotations

from pathlib import Path

from pqc_audit.ssh import parse_ssh_keyscan
from pqc_audit.tls import parse_s_client, parse_x509_text

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_s_client_tls13() -> None:
    text = (FIXTURES / "openssl-sclient.txt").read_text(encoding="utf-8")
    parsed = parse_s_client(text)
    assert parsed["protocol"] == "TLSv1.3"
    assert parsed["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert "X25519" in (parsed["server_temp_key"] or "")
    assert parsed["connected"] is True


def test_parse_x509_rsa2048() -> None:
    text = (FIXTURES / "x509-rsa2048.txt").read_text(encoding="utf-8")
    parsed = parse_x509_text(text)
    assert parsed["public_key_algorithm"] == "rsaEncryption"
    assert parsed["public_key_bits"] == 2048
    assert parsed["signature_algorithm"] == "sha256WithRSAEncryption"
    assert "example.com" in (parsed["subject"] or "")


def test_parse_ssh_keyscan() -> None:
    text = (FIXTURES / "ssh-keyscan.txt").read_text(encoding="utf-8")
    keys = parse_ssh_keyscan(text)
    types = {k["type"] for k in keys}
    assert types == {"ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519"}
    rsa = next(k for k in keys if k["type"] == "ssh-rsa")
    assert rsa["bits"] == 2048
