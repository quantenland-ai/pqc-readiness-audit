"""Read-only SSH host-key discovery via ssh-keyscan."""

from __future__ import annotations

import subprocess
from typing import Any

from .algorithms import classification_to_dict, classify_algorithm
from .util import require_tool, utc_now, validate_host, validate_port

KEY_TYPE_MAP = {
    "ssh-rsa": "RSA",
    "rsa-sha2-256": "RSA",
    "rsa-sha2-512": "RSA",
    "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "P-256",
    "ecdsa-sha2-nistp384": "P-384",
    "ecdsa-sha2-nistp521": "P-521",
    "ssh-ed25519": "Ed25519",
    "sk-ssh-ed25519@openssh.com": "Ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "P-256",
    "ssh-ed448": "Ed448",
}


def scan_ssh(
    host: str,
    port: int = 22,
    *,
    timeout: float = 8.0,
    authorized: bool = False,
) -> dict[str, Any]:
    if not authorized:
        raise PermissionError(
            "SSH scans require --i-am-authorized and an explicit host you are allowed to test."
        )
    host = validate_host(host)
    port = validate_port(port)
    ssh_keyscan = require_tool("ssh-keyscan")
    cmd = [
        ssh_keyscan,
        "-T",
        str(max(1, int(timeout))),
        "-p",
        str(port),
        "-t",
        "rsa,ecdsa,ed25519,dsa,ed448",
        host,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        proc = subprocess.CompletedProcess(cmd, 1, stdout, stderr + "\ntimeout")

    keys = parse_ssh_keyscan(proc.stdout)
    stderr = proc.stderr or ""
    if not keys and "Unknown key type" in stderr:
        # OpenSSH >= 10 removed DSA and ed448 keyscan support; an unknown type
        # in -t aborts the whole scan with no output. Retry with the set every
        # supported OpenSSH version accepts.
        retry = subprocess.run(
            cmd[: cmd.index("-t") + 1] + ["rsa,ecdsa,ed25519", host],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            check=False,
        )
        keys = parse_ssh_keyscan(retry.stdout)
        stderr = (stderr + "\n" + retry.stderr).strip()
    asset = f"{host}:{port}"
    findings = []
    for key in keys:
        algo_name = KEY_TYPE_MAP.get(key["type"], key["type"])
        cls = classify_algorithm(algo_name, usage="signature")
        findings.append(
            {
                "source": "ssh",
                "asset": asset,
                "algorithm": key["type"],
                "bits": key.get("bits"),
                "usage": "host_key",
                "detail": f"SSH host key of type {key['type']}",
                "evidence": f"{key['type']} {key.get('fingerprint_hint', '')}".strip(),
                "classification": classification_to_dict(cls),
            }
        )

    return {
        "schema_version": "1.0",
        "scanner": "pqc-audit-ssh",
        "scanner_version": __import__("pqc_audit").__version__,
        "generated_at": utc_now(),
        "target": {"host": host, "port": port},
        "host_keys": keys,
        "stderr": stderr.strip()[-2000:] or None,
        "findings": findings,
        "notes": (
            "ssh-keyscan lists offered host-key types. It does not enumerate "
            "KEX, cipher, or MAC algorithms. Record those from sshd_config or "
            "an authorized configuration review. Ed25519 is EdDSA, which the "
            "advisory lists as not approved in CNSA 2.0 or 1.0."
        ),
    }


def parse_ssh_keyscan(text: str) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        # host keytype base64 [comment]
        key_type = parts[1]
        blob = parts[2]
        marker = (key_type, blob[:32])
        if marker in seen:
            continue
        seen.add(marker)
        keys.append(
            {
                "type": key_type,
                "fingerprint_hint": blob[:24] + "…",
                "bits": _guess_rsa_bits(key_type, blob),
            }
        )
    return keys


def _guess_rsa_bits(key_type: str, blob: str) -> int | None:
    """Best-effort RSA length from typical OpenSSH blob sizes. Not a parser."""
    if key_type not in {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"}:
        return None
    # Rough: 2048-bit ssh-rsa blobs are ~372 chars; 3072 ~564; 4096 ~736.
    n = len(blob)
    if n < 420:
        return 2048
    if n < 650:
        return 3072
    return 4096
