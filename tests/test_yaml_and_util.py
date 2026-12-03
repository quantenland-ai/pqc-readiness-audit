from __future__ import annotations

import pytest

from pqc_audit.util import dump_yaml, openssl_connect_arg, validate_host


def test_validate_host_accepts_dns_and_ipv6() -> None:
    assert validate_host("app.example.com") == "app.example.com"
    assert validate_host("127.0.0.1") == "127.0.0.1"
    assert validate_host("::1") == "::1"
    assert validate_host("[2001:db8::1]") == "[2001:db8::1]"


def test_validate_host_rejects_metacharacters() -> None:
    with pytest.raises(ValueError):
        validate_host("host.example.com;id")
    with pytest.raises(ValueError):
        validate_host("host$(reboot)")


def test_openssl_connect_arg_brackets_ipv6() -> None:
    assert openssl_connect_arg("::1", 443) == "[::1]:443"
    assert openssl_connect_arg("example.com", 8443) == "example.com:8443"


def test_dump_yaml_roundtrip_shape() -> None:
    text = dump_yaml(
        {
            "schema_version": "1.0",
            "flags": {"internet_facing": True, "count": 2},
            "assets": [{"id": "a", "name": "one"}, {"id": "b", "name": "two"}],
            "empty": [],
        }
    )
    assert 'schema_version: "1.0"' in text or "schema_version: 1.0" in text
    assert "internet_facing: true" in text
    assert "- id: a" in text
    assert "empty: []" in text
