"""Read-only grep of source and config for cryptographic identifiers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .algorithms import classification_to_dict, classify_algorithm
from .util import iter_files, read_text_limited, utc_now

CODE_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".kt",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".swift",
    ".m",
    ".scala",
    ".conf",
    ".cnf",
    ".cfg",
    ".ini",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".xml",
    ".properties",
    ".tf",
    ".tfvars",
    ".nginx",
    ".env",
    ".pem",
    ".md",
    ".gradle",
    ".kts",
}

# Each pattern is labeled with the algorithm id passed to classify_algorithm.
# DSA uses a lookbehind so ECDSA is not double-counted as DSA.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("RSA-2048", re.compile(r"\bRSA[-_ ]?2048\b", re.I)),
    ("RSA-3072", re.compile(r"\bRSA[-_ ]?3072\b", re.I)),
    ("RSA-4096", re.compile(r"\bRSA[-_ ]?4096\b", re.I)),
    ("RSA-1024", re.compile(r"\bRSA[-_ ]?1024\b", re.I)),
    ("RSA", re.compile(r"\bRSA\b(?![-_ ]?\d)")),
    ("ECDSA", re.compile(r"\bECDSA\b")),
    ("ECDH", re.compile(r"\bECDH\b")),
    ("P-256", re.compile(r"\b(P-256|secp256r1|prime256v1|nistp256)\b", re.I)),
    ("P-384", re.compile(r"\b(P-384|secp384r1|prime384v1|nistp384)\b", re.I)),
    ("P-521", re.compile(r"\b(P-521|secp521r1|nistp521)\b", re.I)),
    ("Ed25519", re.compile(r"\b(Ed25519|ed25519)\b")),
    ("EdDSA", re.compile(r"\bEdDSA\b", re.I)),
    ("X25519", re.compile(r"\bX25519\b", re.I)),
    ("DSA", re.compile(r"(?<![A-Za-z])DSA(?![A-Za-z])")),
    ("DH", re.compile(r"\b(Diffie-Hellman|ffdhe\d+|modp\d+|IKE group 2[234])\b", re.I)),
    ("ike-group-22", re.compile(r"\b(IKE[- ]group[- ]22|dh[- ]group[- ]22)\b", re.I)),
    ("TLS 1.0", re.compile(r"\bTLS[- ]?1\.0\b", re.I)),
    ("TLS 1.1", re.compile(r"\bTLS[- ]?1\.1\b", re.I)),
    ("TLS 1.2", re.compile(r"\bTLS[- ]?1\.2\b", re.I)),
    ("TLS 1.3", re.compile(r"\bTLS[- ]?1\.3\b", re.I)),
    ("ML-KEM-1024", re.compile(r"\b(ML-KEM-1024|MLKEM1024|Kyber1024)\b", re.I)),
    ("ML-KEM-768", re.compile(r"\b(ML-KEM-768|MLKEM768|Kyber768|X25519MLKEM768)\b", re.I)),
    ("ML-DSA-87", re.compile(r"\b(ML-DSA-87|MLDSA87|Dilithium5)\b", re.I)),
    ("SLH-DSA", re.compile(r"\b(SLH-DSA|SPHINCS\+?)\b", re.I)),
    ("LMS", re.compile(r"\bLMS\b")),
    ("XMSS", re.compile(r"\bXMSS\b")),
    ("AES-128", re.compile(r"\bAES[-_ ]?128\b", re.I)),
    ("AES-256", re.compile(r"\bAES[-_ ]?256\b", re.I)),
    ("SHA-1", re.compile(r"\bSHA-?1\b", re.I)),
    ("MD5", re.compile(r"\bMD5\b")),
    ("3DES", re.compile(r"\b(3DES|TripleDES|DES-EDE3)\b", re.I)),
    ("RC4", re.compile(r"\b(RC4|ARCFOUR)\b", re.I)),
    ("pairing", re.compile(r"\b(BLS12-381|BN254|pairing-based)\b", re.I)),
]


def scan_code(root: Path, *, max_hits_per_file: int = 20) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    findings: list[dict[str, Any]] = []
    files_hit = 0
    files_scanned = 0

    for path in iter_files(root, suffixes=CODE_SUFFIXES):
        text = read_text_limited(path)
        if text is None:
            continue
        files_scanned += 1
        file_hits = 0
        matched_this_file = False
        for algo, pattern in PATTERNS:
            if file_hits >= max_hits_per_file:
                break
            match = pattern.search(text)
            if not match:
                continue
            line_no, snippet = _line_context(text, match.start())
            usage = _usage_for(algo)
            cls = classify_algorithm(algo, usage=usage)
            findings.append(
                {
                    "source": "code",
                    "asset": str(path),
                    "line": line_no,
                    "algorithm": algo,
                    "usage": usage,
                    "detail": f"Identifier {algo!r} in {path.name}",
                    "evidence": snippet,
                    "classification": classification_to_dict(cls),
                }
            )
            file_hits += 1
            matched_this_file = True
        if matched_this_file:
            files_hit += 1

    return {
        "schema_version": "1.0",
        "scanner": "pqc-audit-code",
        "scanner_version": __import__("pqc_audit").__version__,
        "generated_at": utc_now(),
        "target": {"path": str(root)},
        "files_scanned": files_scanned,
        "files_with_hits": files_hit,
        "findings": findings,
        "notes": (
            "Static identifier search only. Hits are hints, not proof that the "
            "algorithm is negotiated at runtime. Review before treating as inventory."
        ),
    }


def _line_context(text: str, index: int) -> tuple[int, str]:
    line_no = text.count("\n", 0, index) + 1
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end < 0:
        end = len(text)
    snippet = text[start:end].strip()
    if len(snippet) > 200:
        snippet = snippet[:197] + "..."
    return line_no, snippet


def _usage_for(algo: str) -> str:
    lower = algo.lower()
    if lower.startswith("tls"):
        return "protocol"
    if lower.startswith("sha") or lower in {"md5"}:
        return "hash"
    if lower.startswith("aes") or lower in {"3des", "rc4"}:
        return "symmetric"
    if "kem" in lower or lower in {"x25519", "ecdh", "dh"}:
        return "key_establishment"
    return "signature_or_public_key"
