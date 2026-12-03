"""Read-only TLS endpoint inspection via openssl s_client."""

from __future__ import annotations

import subprocess
from typing import Any

from .algorithms import classification_to_dict, classify_algorithm, parse_bits
from .util import openssl_connect_arg, require_tool, utc_now, validate_host, validate_port

OPENSSL_TIMEOUT_S = 15


def scan_tls(
    host: str,
    port: int = 443,
    *,
    sni: str | None = None,
    timeout: float = 10.0,
    authorized: bool = False,
) -> dict[str, Any]:
    if not authorized:
        raise PermissionError(
            "TLS scans require --i-am-authorized and an explicit host you are allowed to test."
        )
    host = validate_host(host)
    port = validate_port(port)
    sni = sni or host
    openssl = require_tool("openssl")
    connect = openssl_connect_arg(host, port)

    handshake = _s_client(openssl, connect, sni, timeout, extra=["-brief"])
    full = _s_client(openssl, connect, sni, timeout, extra=[])
    cert_text = _peer_cert_text(openssl, full.stdout, timeout)

    negotiated = parse_s_client(
        full.stdout + "\n" + handshake.stdout, full.stderr + "\n" + handshake.stderr
    )
    cert_info = parse_x509_text(cert_text) if cert_text else {}

    findings: list[dict[str, Any]] = []
    asset = f"{host}:{port}"

    proto = negotiated.get("protocol")
    if proto:
        findings.append(
            _finding(
                asset,
                algorithm=proto,
                usage="protocol",
                detail=f"Negotiated protocol {proto}",
                evidence=proto,
                classification=_classify_protocol(proto),
            )
        )

    cipher = negotiated.get("cipher")
    if cipher:
        cls = classify_algorithm(cipher, usage="symmetric")
        findings.append(
            _finding(
                asset,
                algorithm=cipher,
                usage="symmetric",
                detail="Negotiated TLS cipher",
                evidence=cipher,
                classification=classification_to_dict(cls),
            )
        )

    group = negotiated.get("server_temp_key") or negotiated.get("group")
    if group:
        cls = classify_algorithm(group, bits=parse_bits(group), usage="key_establishment")
        findings.append(
            _finding(
                asset,
                algorithm=group,
                usage="key_establishment",
                detail="Server ephemeral key / group",
                evidence=group,
                classification=classification_to_dict(cls),
            )
        )

    if cert_info.get("public_key_algorithm"):
        bits = cert_info.get("public_key_bits")
        curve = cert_info.get("curve")
        label = curve or cert_info["public_key_algorithm"]
        cls = classify_algorithm(str(label), bits=bits, usage="certificate")
        findings.append(
            _finding(
                asset,
                algorithm=str(label),
                bits=bits,
                usage="certificate",
                detail="Peer certificate public key",
                evidence=cert_info.get("public_key_line") or str(label),
                classification=classification_to_dict(cls),
            )
        )

    if cert_info.get("signature_algorithm"):
        cls = classify_algorithm(cert_info["signature_algorithm"], usage="signature")
        findings.append(
            _finding(
                asset,
                algorithm=cert_info["signature_algorithm"],
                usage="signature",
                detail="Peer certificate signature algorithm",
                evidence=cert_info["signature_algorithm"],
                classification=classification_to_dict(cls),
            )
        )

    return {
        "schema_version": "1.0",
        "scanner": "pqc-audit-tls",
        "scanner_version": __import__("pqc_audit").__version__,
        "generated_at": utc_now(),
        "target": {"host": host, "port": port, "sni": sni},
        "negotiated": negotiated,
        "certificate": cert_info,
        "openssl_error": (full.stderr or handshake.stderr or "").strip()[-2000:] or None,
        "findings": findings,
    }


def _finding(
    asset: str,
    *,
    algorithm: str,
    usage: str,
    detail: str,
    evidence: str,
    classification: dict[str, Any],
    bits: int | None = None,
) -> dict[str, Any]:
    return {
        "source": "tls",
        "asset": asset,
        "algorithm": algorithm,
        "bits": bits,
        "usage": usage,
        "detail": detail,
        "evidence": evidence,
        "classification": classification,
    }


def _classify_protocol(proto: str) -> dict[str, Any]:
    p = proto.lower().replace(" ", "")
    if "tlsv1.3" in p or p in {"tls1.3", "tls13"}:
        return {
            "cnsa_status": "cnsa_2_0_path",
            "display_name": "TLS 1.3",
            "family": "tls",
            "quantum_vulnerable": False,
            "interim_classical_ok": True,
            "notes": (
                "CSA §2: upgrade and configure TLS-enabled servers to TLS 1.3 where possible, "
                "enable PQC settings where available, otherwise the strongest approved classical "
                "options (CNSA 1.0). TLS 1.3 selects algorithms differently than TLS 1.2; the "
                "key establishment mechanism must be separately configured."
            ),
            "source": "NSA CSA PP-26-4956 §2",
            "source_kind": "csa",
        }
    if "tlsv1.2" in p or p in {"tls1.2", "tls12"}:
        return {
            "cnsa_status": "cnsa_1_0_path",
            "display_name": "TLS 1.2",
            "family": "tls",
            "quantum_vulnerable": False,
            "interim_classical_ok": True,
            "notes": (
                "CSA §2: where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow "
                "CNSA 1.0 guidelines."
            ),
            "source": "NSA CSA PP-26-4956 §2",
            "source_kind": "csa",
        }
    return {
        "cnsa_status": "not_approved",
        "display_name": proto,
        "family": "tls",
        "quantum_vulnerable": False,
        "interim_classical_ok": False,
        "notes": (
            "CSA §2: record servers that cannot update to TLS 1.3 or TLS 1.2 and include "
            "them in the mitigation plan. TLS 1.0/1.1 are not acceptable substitutes."
        ),
        "source": "NSA CSA PP-26-4956 §2",
        "source_kind": "csa",
    }


def _s_client(
    openssl: str,
    connect: str,
    sni: str,
    timeout: float,
    extra: list[str],
) -> subprocess.CompletedProcess[str]:
    cmd = [
        openssl,
        "s_client",
        "-connect",
        connect,
        "-servername",
        sni,
        *extra,
    ]
    # Intentionally omit -verify_return_error: the audit needs negotiated
    # algorithms even when the peer certificate is untrusted.
    try:
        return subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(
            cmd,
            1,
            exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            (exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            + f"\ntimeout after {timeout}s",
        )


def _peer_cert_text(openssl: str, s_client_out: str, timeout: float) -> str:
    pem = _extract_first_pem(s_client_out)
    if not pem:
        return ""
    proc = subprocess.run(
        [openssl, "x509", "-noout", "-text"],
        input=pem,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.stdout


def _extract_first_pem(text: str) -> str:
    start = text.find("-----BEGIN CERTIFICATE-----")
    end = text.find("-----END CERTIFICATE-----")
    if start < 0 or end < 0:
        return ""
    return text[start : end + len("-----END CERTIFICATE-----")] + "\n"


def parse_s_client(stdout: str, stderr: str = "") -> dict[str, Any]:
    text = stdout + "\n" + stderr
    result: dict[str, Any] = {
        "protocol": None,
        "cipher": None,
        "server_temp_key": None,
        "group": None,
        "alpn": None,
        "connected": "CONNECTED" in text or "Protocol" in text or "Cipher is" in text,
    }
    for line in text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("protocol"):
            result["protocol"] = stripped.split(":", 1)[-1].strip()
        elif "new, tls" in lower or stripped.startswith("New, "):
            # e.g. New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
            parts = [p.strip() for p in stripped.replace("New,", "").split(",")]
            for part in parts:
                if part.lower().startswith("tls"):
                    result["protocol"] = part.split()[0]
                if "cipher is" in part.lower():
                    result["cipher"] = part.split("is", 1)[-1].strip()
        elif lower.startswith("cipher") and "is" not in lower[:12]:
            result["cipher"] = stripped.split(":", 1)[-1].strip()
        elif "cipher is" in lower:
            result["cipher"] = stripped.split("is", 1)[-1].strip()
        elif "server temp key" in lower:
            result["server_temp_key"] = stripped.split(":", 1)[-1].strip()
        elif lower.startswith("negotiated tls1.3 group") or lower.startswith("negotiated group"):
            result["group"] = stripped.split(":", 1)[-1].strip()
        elif "alpn protocol" in lower:
            result["alpn"] = stripped.split(":", 1)[-1].strip()
    return result


def parse_x509_text(text: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "subject": None,
        "issuer": None,
        "not_after": None,
        "signature_algorithm": None,
        "public_key_algorithm": None,
        "public_key_bits": None,
        "curve": None,
        "public_key_line": None,
    }
    if not text:
        return info
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Subject:") and "Public Key" not in line:
            info["subject"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Issuer:"):
            info["issuer"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Not After"):
            info["not_after"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Signature Algorithm:"):
            if not info["signature_algorithm"]:
                info["signature_algorithm"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Public Key Algorithm:"):
            info["public_key_algorithm"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Public-Key:") or line.startswith("RSA Public-Key:"):
            info["public_key_line"] = line
            info["public_key_bits"] = parse_bits(line)
        elif line.startswith("NIST CURVE:") or line.startswith("ASN1 OID:"):
            info["curve"] = line.split(":", 1)[-1].strip()
    return info
