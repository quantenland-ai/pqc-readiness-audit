"""Shared helpers. Keep this module free of network I/O."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HOST_UNSAFE = re.compile(r"""[\s;"'`|&$()<>\\]""")
IPV6_LITERAL = re.compile(r"^\[([0-9A-Fa-f:]+)\]$")
HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$"
)
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".mypy_cache",
        "dist",
        "build",
        ".idea",
        ".vscode",
        "vendor",
        "target",
        ".terraform",
    }
)

AUTHORIZATION_BANNER = """\
================================================================
 PQC Readiness Audit — LOCAL, READ-ONLY, NO TELEMETRY
----------------------------------------------------------------
 Scan only systems you are authorized to assess.
 Network probes require --i-am-authorized and an explicit host.
 Nothing is uploaded. Findings stay on this machine.
 This project is not affiliated with or endorsed by NSA, CISA,
 NIST, CNSS, or any government agency.
================================================================
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def eprint(*parts: object) -> None:
    print(*parts, file=sys.stderr)


def print_banner() -> None:
    eprint(AUTHORIZATION_BANNER.rstrip())


def validate_host(host: str) -> str:
    """Reject values that could confuse subprocess argv or DNS.

    Accepts DNS names, IPv4, IPv6, and bracketed IPv6 literals.
    """
    if not host or HOST_UNSAFE.search(host):
        raise ValueError(f"invalid host: {host!r}")
    if IPV6_LITERAL.match(host):
        return host
    if ":" in host and not host.startswith("["):
        if all(c in "0123456789abcdefABCDEF:" for c in host):
            return host
        raise ValueError(f"invalid host: {host!r}")
    if IPV4.match(host) or HOSTNAME.match(host):
        return host
    raise ValueError(f"invalid host: {host!r}")


def validate_port(port: int) -> int:
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"invalid port: {port!r}")
    return port


def openssl_connect_arg(host: str, port: int) -> str:
    host = validate_host(host)
    port = validate_port(port)
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def which(name: str) -> str | None:
    from shutil import which as _which

    return _which(name)


def require_tool(name: str) -> str:
    path = which(name)
    if not path:
        raise FileNotFoundError(
            f"required tool {name!r} was not found on PATH. "
            "Install OpenSSL / OpenSSH client tools and retry."
        )
    return path


def dump_json(data: Any, *, indent: int = 2) -> str:
    return json.dumps(data, indent=indent, sort_keys=False, default=str) + "\n"


def emit(data: Any, *, fmt: str, output: str | None) -> None:
    if fmt == "json":
        text = dump_json(data)
    elif fmt == "text":
        text = render_text(data)
    elif fmt == "yaml":
        text = dump_yaml(data)
    else:
        raise ValueError(f"unsupported format: {fmt}")
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        eprint(f"wrote {path}")
    else:
        sys.stdout.write(text)


def render_text(data: Any) -> str:
    if isinstance(data, Mapping) and "findings" in data:
        lines = [
            f"scanner: {data.get('scanner', '')} {data.get('scanner_version', '')}",
            f"generated_at: {data.get('generated_at', '')}",
            f"findings: {len(data.get('findings') or [])}",
            "",
        ]
        for item in data.get("findings") or []:
            algo = item.get("algorithm") or item.get("display_name") or "?"
            status = (item.get("classification") or {}).get("cnsa_status", "")
            asset = item.get("asset", "")
            usage = item.get("usage", "")
            lines.append(f"- {asset}: {algo} ({usage}) -> {status}")
        return "\n".join(lines) + "\n"
    return dump_json(data)


def dump_yaml(value: Any) -> str:
    """Minimal YAML emitter for the inventory subset we produce. Stdlib only."""
    return _dump_yaml(value, indent=0) + "\n"


def _dump_yaml(value: Any, *, indent: int) -> str:
    pad = "  " * indent
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, str):
        if value == "" or _yaml_needs_quote(value):
            return json.dumps(value, ensure_ascii=False)
        return value
    if isinstance(value, list):
        if not value:
            return "[]"
        chunks: list[str] = []
        for item in value:
            if isinstance(item, dict):
                nested = _dump_yaml(item, indent=indent + 1)
                nested_lines = nested.splitlines()
                first = nested_lines[0].lstrip() if nested_lines else "{}"
                rest = nested_lines[1:]
                chunks.append(f"{pad}- {first}")
                chunks.extend(rest)
            elif isinstance(item, list):
                chunks.append(f"{pad}-")
                chunks.append(_dump_yaml(item, indent=indent + 1))
            else:
                chunks.append(f"{pad}- {_dump_yaml(item, indent=0)}")
        return "\n".join(chunks)
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines: list[str] = []
        for key, item in value.items():
            key_s = str(key)
            if isinstance(item, dict) and item:
                lines.append(f"{pad}{key_s}:")
                lines.append(_dump_yaml(item, indent=indent + 1))
            elif isinstance(item, list) and item:
                lines.append(f"{pad}{key_s}:")
                lines.append(_dump_yaml(item, indent=indent + 1))
            else:
                rendered = _dump_yaml(item, indent=0)
                lines.append(f"{pad}{key_s}: {rendered}")
        return "\n".join(lines)
    return json.dumps(str(value), ensure_ascii=False)


def _yaml_needs_quote(value: str) -> bool:
    if value.lower() in {"true", "false", "null", "yes", "no", "on", "off"}:
        return True
    if not value:
        return True
    if value[:1] in "-?:{}[],&*!|>%#`'\"@`":
        return True
    if any(c in value for c in ":#[]{},&*!|>%@`'\"\n\t"):
        return True
    return False


def iter_files(
    root: Path,
    *,
    suffixes: Iterable[str] | None = None,
    max_bytes: int = 10_000_000,
) -> Iterable[Path]:
    suffix_set = {s.lower() for s in suffixes} if suffixes else None
    root = root.resolve()
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES and not d.startswith(".")]
        for name in filenames:
            path = Path(dirpath) / name
            if suffix_set is not None and path.suffix.lower() not in suffix_set:
                continue
            try:
                if path.is_symlink():
                    continue
                if path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield path


def read_text_limited(path: Path, *, max_bytes: int = 10_000_000) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > max_bytes:
        return None
    if b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")
