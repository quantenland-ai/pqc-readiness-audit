"""Command-line interface for local PQC discovery helpers."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .algorithms import classification_to_dict, classify_algorithm, parse_bits
from .certs import inventory_certs
from .code_scan import scan_code
from .inventory import load_findings_file, merge_findings, to_csv, to_yaml
from .packages import scan_packages
from .report import render_report
from .ssh import scan_ssh
from .tls import scan_tls
from .util import emit, eprint, print_banner


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.quiet:
        print_banner()
    try:
        data = _dispatch(args)
    except PermissionError as exc:
        eprint(f"error: {exc}")
        return 2
    except FileNotFoundError as exc:
        eprint(f"error: {exc}")
        return 2
    except ValueError as exc:
        eprint(f"error: {exc}")
        return 2
    if data is None:
        return 0
    fmt = args.format
    if args.cmd == "report":
        text = data if isinstance(data, str) else str(data)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            eprint(f"wrote {args.output}")
        else:
            sys.stdout.write(text)
        return 0
    if args.cmd == "merge" and args.format == "csv":
        text = to_csv(data)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            eprint(f"wrote {args.output}")
        else:
            sys.stdout.write(text)
        return 0
    if args.cmd == "merge" and args.format == "yaml":
        text = to_yaml(data)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            eprint(f"wrote {args.output}")
        else:
            sys.stdout.write(text)
        return 0
    emit(data, fmt=fmt, output=args.output)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-audit",
        description=(
            "Local, read-only post-quantum cryptography readiness helpers. "
            "Scan only systems you are authorized to assess. No telemetry."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pqc-audit {__version__}")
    parser.add_argument("--format", choices=("json", "text", "yaml", "csv"), default="json")
    parser.add_argument(
        "-o", "--output", help="Write machine output to this path instead of stdout"
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Do not print the authorization banner"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    tls = sub.add_parser("tls", help="Inspect a TLS endpoint with openssl s_client")
    tls.add_argument("--host", required=True, help="Hostname or IP the operator authorized")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--sni", default=None, help="SNI name (defaults to --host)")
    tls.add_argument("--timeout", type=float, default=10.0)
    tls.add_argument("--i-am-authorized", action="store_true")

    ssh = sub.add_parser("ssh", help="List SSH host keys with ssh-keyscan")
    ssh.add_argument("--host", required=True)
    ssh.add_argument("--port", type=int, default=22)
    ssh.add_argument("--timeout", type=float, default=8.0)
    ssh.add_argument("--i-am-authorized", action="store_true")

    certs = sub.add_parser("certs", help="Inventory certificate and key files (read-only)")
    certs.add_argument("--path", required=True, help="Directory or file the operator authorized")

    code = sub.add_parser("code", help="Grep source/config for cryptographic identifiers")
    code.add_argument("--path", required=True)

    packages = sub.add_parser("packages", help="Hint at crypto libraries in package manifests")
    packages.add_argument("--path", required=True)

    classify = sub.add_parser("classify", help="Classify an algorithm or a findings JSON file")
    classify.add_argument("--algorithm", help="Algorithm name, e.g. RSA, P-256, ML-KEM-1024")
    classify.add_argument("--bits", type=int, default=None)
    classify.add_argument("--usage", default=None)
    classify.add_argument("--input", help="Findings JSON from a previous scan")

    merge = sub.add_parser("merge", help="Merge findings JSON files into an inventory")
    merge.add_argument("--input", nargs="+", required=True, help="One or more findings JSON files")
    merge.add_argument("--owner", default="")
    merge.add_argument("--product-make", default="")
    merge.add_argument("--product-model", default="")
    merge.add_argument("--patch-level", default="")
    merge.add_argument("--exposure", default="", help="internet-facing or internal")
    merge.add_argument("--long-lived-data", action="store_true")
    merge.add_argument("--mission-critical", action="store_true")
    merge.add_argument("--internet-facing", action="store_true")
    merge.add_argument("--widely-depended-on", action="store_true")
    merge.add_argument("--firmware-or-hw-rot", action="store_true")
    merge.add_argument("--data-longevity-years", type=int, default=None)

    report = sub.add_parser("report", help="Render a Markdown report from merged inventory JSON")
    report.add_argument("--input", required=True)
    report.add_argument("--org", default="")
    report.add_argument("--scope", default="")
    report.add_argument("-o", "--output", dest="output", default=argparse.SUPPRESS)

    return parser


def _dispatch(args: argparse.Namespace) -> Any:
    if args.cmd == "tls":
        return scan_tls(
            args.host,
            args.port,
            sni=args.sni,
            timeout=args.timeout,
            authorized=args.i_am_authorized,
        )
    if args.cmd == "ssh":
        return scan_ssh(
            args.host,
            args.port,
            timeout=args.timeout,
            authorized=args.i_am_authorized,
        )
    if args.cmd == "certs":
        return inventory_certs(Path(args.path))
    if args.cmd == "code":
        return scan_code(Path(args.path))
    if args.cmd == "packages":
        return scan_packages(Path(args.path))
    if args.cmd == "classify":
        if args.input:
            doc = json.loads(Path(args.input).read_text(encoding="utf-8"))
            findings = doc.get("findings", doc if isinstance(doc, list) else [])
            out = []
            for item in findings:
                algo = item.get("algorithm") or ""
                bits = item.get("bits") or parse_bits(algo)
                cls = classify_algorithm(str(algo), bits=bits, usage=item.get("usage"))
                row = dict(item)
                row["classification"] = classification_to_dict(cls)
                out.append(row)
            return {"schema_version": "1.0", "findings": out}
        if not args.algorithm:
            raise ValueError("classify requires --algorithm or --input")
        cls = classify_algorithm(args.algorithm, bits=args.bits, usage=args.usage)
        return {
            "algorithm": args.algorithm,
            "bits": args.bits,
            "usage": args.usage,
            "classification": classification_to_dict(cls),
        }
    if args.cmd == "merge":
        docs = [load_findings_file(Path(p)) for p in args.input]
        flags = {
            "owner": args.owner,
            "product_make": args.product_make,
            "product_model": args.product_model,
            "patch_level": args.patch_level,
            "exposure": args.exposure or ("internet-facing" if args.internet_facing else ""),
            "long_lived_data": args.long_lived_data,
            "mission_critical": args.mission_critical,
            "internet_facing": args.internet_facing,
            "widely_depended_on": args.widely_depended_on,
            "firmware_or_hw_rot": args.firmware_or_hw_rot,
            "data_longevity_years": args.data_longevity_years,
        }
        return merge_findings(docs, flags=flags)
    if args.cmd == "report":
        inventory = json.loads(Path(args.input).read_text(encoding="utf-8"))
        return render_report(inventory, org=args.org, scope=args.scope)
    raise ValueError(f"unknown command {args.cmd}")
