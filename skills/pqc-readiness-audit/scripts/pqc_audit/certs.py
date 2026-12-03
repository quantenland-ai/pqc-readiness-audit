"""Read-only certificate and key file inventory."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from .algorithms import classification_to_dict, classify_algorithm, parse_bits
from .tls import parse_x509_text
from .util import iter_files, require_tool, utc_now

CERT_SUFFIXES = {
    ".pem",
    ".crt",
    ".cer",
    ".der",
    ".cert",
    ".csr",
    ".p12",
    ".pfx",
    ".key",
    ".pub",
}
PEM_CERT_BEGIN = b"-----BEGIN CERTIFICATE-----"
PEM_KEY_BEGIN = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
)


def inventory_certs(root: Path, *, timeout: float = 5.0) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    openssl = require_tool("openssl")
    findings: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []

    for path in iter_files(root, suffixes=CERT_SUFFIXES, max_bytes=5_000_000):
        record = inspect_file(openssl, path, timeout=timeout)
        files.append(record)
        findings.extend(record.get("findings") or [])

    return {
        "schema_version": "1.0",
        "scanner": "pqc-audit-certs",
        "scanner_version": __import__("pqc_audit").__version__,
        "generated_at": utc_now(),
        "target": {"path": str(root)},
        "files_examined": len(files),
        "files": files,
        "findings": findings,
        "notes": (
            "Private keys are never decrypted. PKCS#12/PFX containers are listed "
            "but not opened. This walk is followlinks=False and skips typical "
            "dependency directories."
        ),
    }


def inspect_file(openssl: str, path: Path, *, timeout: float) -> dict[str, Any]:
    record: dict[str, Any] = {
        "path": str(path),
        "suffix": path.suffix.lower(),
        "kind": "unknown",
        "findings": [],
    }
    try:
        header = path.read_bytes()[:4096]
    except OSError as exc:
        record["error"] = str(exc)
        return record

    suffix = path.suffix.lower()
    if suffix in {".p12", ".pfx"}:
        record["kind"] = "pkcs12"
        record["findings"].append(
            {
                "source": "certs",
                "asset": str(path),
                "algorithm": "pkcs12",
                "usage": "container",
                "detail": "PKCS#12/PFX present; not parsed (may be password-protected).",
                "evidence": path.name,
                "classification": {
                    "cnsa_status": "unknown",
                    "display_name": "PKCS#12",
                    "family": "container",
                    "quantum_vulnerable": False,
                    "interim_classical_ok": False,
                    "notes": "Open only in an authorized process with the operator's credential. Do not brute-force.",
                    "source": "tool limitation",
                    "source_kind": "background",
                },
            }
        )
        return record

    if any(h in header for h in PEM_KEY_BEGIN):
        record["kind"] = "private_key"
        if b"ENCRYPTED" in header:
            record["encrypted"] = True
            return record
        record["findings"].extend(_key_findings(openssl, path, timeout=timeout))
        return record

    if PEM_CERT_BEGIN in header or suffix in {".crt", ".cer", ".der", ".cert", ".pem", ".csr"}:
        text = _x509_text(openssl, path, header, timeout=timeout)
        if text:
            record["kind"] = "certificate"
            parsed = parse_x509_text(text)
            record["certificate"] = parsed
            record["findings"].extend(_cert_findings(path, parsed))
            return record

    return record


def _x509_text(openssl: str, path: Path, header: bytes, *, timeout: float) -> str:
    inform = "DER" if not header.lstrip().startswith(b"-----") else "PEM"
    cmd = [openssl, "x509", "-in", str(path), "-inform", inform, "-noout", "-text"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout
    if inform == "PEM":
        cmd = [openssl, "req", "-in", str(path), "-noout", "-text"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout
    return proc.stdout


def _cert_findings(path: Path, parsed: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    if parsed.get("public_key_algorithm"):
        label = parsed.get("curve") or parsed["public_key_algorithm"]
        bits = parsed.get("public_key_bits")
        cls = classify_algorithm(str(label), bits=bits, usage="certificate")
        findings.append(
            {
                "source": "certs",
                "asset": str(path),
                "algorithm": str(label),
                "bits": bits,
                "usage": "certificate",
                "detail": "Certificate public key",
                "evidence": parsed.get("public_key_line") or str(label),
                "classification": classification_to_dict(cls),
            }
        )
    if parsed.get("signature_algorithm"):
        cls = classify_algorithm(parsed["signature_algorithm"], usage="signature")
        findings.append(
            {
                "source": "certs",
                "asset": str(path),
                "algorithm": parsed["signature_algorithm"],
                "usage": "signature",
                "detail": "Certificate signature algorithm",
                "evidence": parsed["signature_algorithm"],
                "classification": classification_to_dict(cls),
            }
        )
    return findings


def _key_findings(openssl: str, path: Path, *, timeout: float) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [openssl, "pkey", "-in", str(path), "-noout", "-text", "-pubout"],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    text = proc.stdout + proc.stderr
    if "unable" in text.lower() or proc.returncode != 0:
        # Try RSA-specific legacy form; still read-only, no passphrase guessing.
        proc = subprocess.run(
            [openssl, "rsa", "-in", str(path), "-noout", "-text"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        text = proc.stdout
        if proc.returncode != 0:
            return [
                {
                    "source": "certs",
                    "asset": str(path),
                    "algorithm": "private_key",
                    "usage": "key",
                    "detail": "Private key file present; not parsed (encrypted or unsupported).",
                    "evidence": path.name,
                    "classification": {
                        "cnsa_status": "unknown",
                        "display_name": "private key",
                        "family": "key",
                        "quantum_vulnerable": False,
                        "interim_classical_ok": False,
                        "notes": "Do not attempt to crack or guess the passphrase.",
                        "source": "tool limitation",
                        "source_kind": "background",
                    },
                }
            ]
    algo = "private_key"
    bits = parse_bits(text)
    curve = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("NIST CURVE:") or s.startswith("ASN1 OID:"):
            curve = s.split(":", 1)[-1].strip()
        if "RSA" in s and "Private-Key" in s:
            algo = "RSA"
        if s.startswith("Private-Key:") and "EC" in text:
            algo = "EC"
    label = curve or algo
    cls = classify_algorithm(label, bits=bits, usage="key")
    return [
        {
            "source": "certs",
            "asset": str(path),
            "algorithm": label,
            "bits": bits,
            "usage": "key",
            "detail": "Private key material (algorithm metadata only)",
            "evidence": f"{label} {bits or ''}".strip(),
            "classification": classification_to_dict(cls),
        }
    ]
