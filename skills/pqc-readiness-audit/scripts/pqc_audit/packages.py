"""Read-only hints about cryptographic libraries in package manifests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .util import iter_files, read_text_limited, utc_now

MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "go.mod",
    "gomod",
    "cargo.toml",
    "cargo.lock",
    "gemfile",
    "gemfile.lock",
    "composer.json",
    "composer.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}

# Library name -> why it matters for PQC inventory. Hints only.
CRYPTO_HINTS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"\bopenssl\b", re.I),
        "OpenSSL",
        "TLS/PKI library; check version for ML-KEM/ML-DSA support (3.5+ range is typical background, not a CSA requirement).",
    ),
    (
        re.compile(r"\blibressl\b", re.I),
        "LibreSSL",
        "TLS library fork; confirm PQC/CNSA algorithm availability with the vendor.",
    ),
    (
        re.compile(r"\bboringssl\b", re.I),
        "BoringSSL",
        "TLS library; Google BoringSSL has been adding hybrid KEMs. Confirm the build in use.",
    ),
    (
        re.compile(r"\bwolfssl\b", re.I),
        "wolfSSL",
        "Embedded TLS; ask the vendor about CNSA 2.0 / PQC readiness.",
    ),
    (
        re.compile(r"\bmbedtls\b", re.I),
        "Mbed TLS",
        "Embedded TLS; confirm PQC support before treating devices as upgradable.",
    ),
    (
        re.compile(r"\bcryptography\b", re.I),
        "pyca/cryptography",
        "Python crypto bindings to OpenSSL.",
    ),
    (re.compile(r"\bpyopenssl\b", re.I), "pyOpenSSL", "Python OpenSSL wrapper."),
    (
        re.compile(r"\bpynacl\b|\blibsodium\b", re.I),
        "NaCl/libsodium",
        "Primarily Ed25519/X25519 — EdDSA is listed by the CSA as not approved in CNSA 2.0 or 1.0.",
    ),
    (
        re.compile(r"['\"]tls['\"]", re.I),
        "language TLS module",
        "Language TLS stack; inspect negotiated groups and certificate algorithms.",
    ),
    (re.compile(r"\bnode-forge\b", re.I), "node-forge", "JS PKI; typically classical RSA/ECDSA."),
    (re.compile(r"\bjsrsasign\b", re.I), "jsrsasign", "JS PKI; typically classical RSA/ECDSA."),
    (
        re.compile(r"\bbouncycastle\b|\bbcprov\b|\bbcpkix\b", re.I),
        "Bouncy Castle",
        "Java crypto provider; PQC APIs exist in some versions — verify the deployed version.",
    ),
    (re.compile(r"\bconscrypt\b", re.I), "Conscrypt", "Java TLS provider on BoringSSL."),
    (
        re.compile(r"\bgo\.crypto\b|\bgolang.org/x/crypto\b", re.I),
        "Go x/crypto",
        "Go extra crypto; inspect for classical vs PQC packages.",
    ),
    (re.compile(r"\bring\b", re.I), "ring (Rust)", "Rust crypto; typically classical AES/EC."),
    (
        re.compile(r"\brustls\b", re.I),
        "rustls",
        "Rust TLS; check whether the deployed crate enables a PQC/hybrid KEX.",
    ),
    (
        re.compile(
            r"\blibpqcrypto\b|\bpqcrypto\b|\bliboqs\b|\boqsprovider\b|\blibmldsa\b|\blibmlkem\b",
            re.I,
        ),
        "PQC library",
        "Post-quantum library reference — confirm parameter sets (CNSA 2.0 wants ML-KEM-1024 and ML-DSA-87).",
    ),
    (
        re.compile(r"\baws-lc\b", re.I),
        "AWS-LC",
        "AWS libcrypto; confirm PQC algorithm availability in the shipped version.",
    ),
]


def scan_packages(root: Path) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    findings: list[dict[str, Any]] = []
    manifests: list[str] = []

    for path in iter_files(root, suffixes=None):
        if path.name.lower() not in MANIFEST_NAMES:
            continue
        text = read_text_limited(path, max_bytes=2_000_000)
        if text is None:
            continue
        manifests.append(str(path))
        haystack = _haystack(path, text)
        seen: set[str] = set()
        for pattern, label, note in CRYPTO_HINTS:
            if label in seen:
                continue
            if pattern.search(haystack):
                seen.add(label)
                findings.append(
                    {
                        "source": "packages",
                        "asset": str(path),
                        "algorithm": label,
                        "usage": "library",
                        "detail": f"Cryptographic library hint: {label}",
                        "evidence": path.name,
                        "classification": {
                            "cnsa_status": "unknown",
                            "display_name": label,
                            "family": "library",
                            "quantum_vulnerable": False,
                            "interim_classical_ok": False,
                            "notes": note,
                            "source": "package inventory hint",
                            "source_kind": "background",
                        },
                    }
                )

    return {
        "schema_version": "1.0",
        "scanner": "pqc-audit-packages",
        "scanner_version": __import__("pqc_audit").__version__,
        "generated_at": utc_now(),
        "target": {"path": str(root)},
        "manifests_examined": manifests,
        "findings": findings,
        "notes": (
            "These are dependency hints for the CSA §1 product inventory "
            "(make/model/patch level). They do not prove a negotiated algorithm. "
            "For products with no available PQC updates, the advisory says to "
            "contact vendors to assess PQC readiness."
        ),
    }


def _haystack(path: Path, text: str) -> str:
    if path.name.lower() == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return text
        deps = {}
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            value = data.get(key) or {}
            if isinstance(value, dict):
                deps.update(value)
        return " ".join(deps.keys()) + " " + text[:2000]
    return text
