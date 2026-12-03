"""Merge scanner findings into the crypto-inventory schema."""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from .algorithms import classification_to_dict, classify_algorithm, risk_score
from .util import dump_yaml, utc_now

CSV_FIELDS = [
    "id",
    "asset",
    "source",
    "product_make",
    "product_model",
    "patch_level",
    "owner",
    "exposure",
    "usage",
    "algorithm",
    "bits",
    "cnsa_status",
    "quantum_vulnerable",
    "long_lived_data",
    "mission_critical",
    "internet_facing",
    "widely_depended_on",
    "firmware_or_hw_rot",
    "data_longevity_years",
    "risk_tier",
    "risk_score",
    "detail",
]


def load_findings_file(path: Path) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text)
    if isinstance(data, list):
        return {"findings": data}
    return data


def merge_findings(
    documents: list[dict[str, Any]],
    *,
    flags: dict[str, Any] | None = None,
) -> dict[str, Any]:
    flags = flags or {}
    findings: list[dict[str, Any]] = []
    for doc in documents:
        for item in doc.get("findings") or []:
            findings.append(_enrich(item, flags))

    assets: dict[str, dict[str, Any]] = {}
    for item in findings:
        asset_id = item.get("asset") or "unknown"
        bucket = assets.setdefault(
            asset_id,
            {
                "id": _asset_id(asset_id),
                "asset": asset_id,
                "product": {
                    "make": flags.get("product_make", ""),
                    "model": flags.get("product_model", ""),
                    "patch_level": flags.get("patch_level", ""),
                },
                "owner": flags.get("owner", ""),
                "exposure": flags.get("exposure", ""),
                "functions": [],
                "algorithms": [],
                "flags": {
                    "long_lived_data": bool(flags.get("long_lived_data")),
                    "mission_critical": bool(flags.get("mission_critical")),
                    "internet_facing": bool(flags.get("internet_facing")),
                    "widely_depended_on": bool(flags.get("widely_depended_on")),
                    "firmware_or_hw_rot": bool(flags.get("firmware_or_hw_rot")),
                },
                "data_longevity_years": flags.get("data_longevity_years"),
                "findings": [],
            },
        )
        bucket["findings"].append(item)
        if item.get("usage") and item["usage"] not in bucket["functions"]:
            bucket["functions"].append(item["usage"])
        algo_entry = {
            "usage": item.get("usage"),
            "name": item.get("algorithm"),
            "bits": item.get("bits"),
            "cnsa_status": (item.get("classification") or {}).get("cnsa_status"),
            "quantum_vulnerable": (item.get("classification") or {}).get("quantum_vulnerable"),
        }
        if algo_entry not in bucket["algorithms"]:
            bucket["algorithms"].append(algo_entry)

    asset_list = list(assets.values())
    for asset in asset_list:
        worst = _worst_status(asset["findings"])
        asset["risk"] = worst
        asset["functions"] = sorted(f for f in asset["functions"] if f)

    summary = _summary(findings)
    return {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "scanner": "pqc-audit-merge",
        "authorization": "Operator must confirm scans were authorized. This file does not prove authorization.",
        "summary": summary,
        "assets": asset_list,
        "findings": findings,
        "quantum_vulnerable_tracker": [
            f
            for f in findings
            if (f.get("classification") or {}).get("quantum_vulnerable")
            or (f.get("classification") or {}).get("cnsa_status")
            in {"not_approved", "below_cnsa_1_0"}
        ],
    }


def _enrich(item: dict[str, Any], flags: dict[str, Any]) -> dict[str, Any]:
    out = dict(item)
    classification = out.get("classification")
    if not classification and out.get("algorithm"):
        cls = classify_algorithm(
            str(out["algorithm"]),
            bits=out.get("bits"),
            usage=out.get("usage"),
        )
        classification = classification_to_dict(cls)
        out["classification"] = classification
    risk = risk_score(
        cnsa_status=(classification or {}).get("cnsa_status") or "unknown",
        quantum_vulnerable=bool((classification or {}).get("quantum_vulnerable")),
        long_lived_data=bool(flags.get("long_lived_data")),
        mission_critical=bool(flags.get("mission_critical")),
        internet_facing=bool(flags.get("internet_facing")),
        widely_depended_on=bool(flags.get("widely_depended_on")),
        firmware_or_hw_rot=bool(flags.get("firmware_or_hw_rot")),
    )
    out["risk"] = risk
    out["flags"] = {
        "long_lived_data": bool(flags.get("long_lived_data")),
        "mission_critical": bool(flags.get("mission_critical")),
        "internet_facing": bool(flags.get("internet_facing")),
        "widely_depended_on": bool(flags.get("widely_depended_on")),
        "firmware_or_hw_rot": bool(flags.get("firmware_or_hw_rot")),
        "data_longevity_years": flags.get("data_longevity_years"),
        "owner": flags.get("owner", ""),
        "product_make": flags.get("product_make", ""),
        "product_model": flags.get("product_model", ""),
        "patch_level": flags.get("patch_level", ""),
        "exposure": flags.get("exposure", ""),
    }
    return out


def _asset_id(asset: str) -> str:
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in asset.lower()).strip("-")
    return cleaned[:80] or "asset"


def _worst_status(findings: list[dict[str, Any]]) -> dict[str, Any]:
    order = [
        "not_approved",
        "below_cnsa_1_0",
        "unknown",
        "cnsa_1_0",
        "cnsa_1_0_path",
        "nist_pqc_not_cnsa_2_0_parameter",
        "hybrid_pqc",
        "cnsa_2_0_path",
        "cnsa_2_0",
    ]
    best = {"cnsa_status": "unknown", "tier": "P4", "score": 0}
    rank = {name: i for i, name in enumerate(order)}
    current = 999
    for item in findings:
        status = (item.get("classification") or {}).get("cnsa_status") or "unknown"
        risk = item.get("risk") or {}
        r = rank.get(status, 2)
        if r < current:
            current = r
            best = {
                "cnsa_status": status,
                "tier": risk.get("tier", "P4"),
                "score": risk.get("score", 0),
            }
        elif r == current and (risk.get("score") or 0) > (best.get("score") or 0):
            best = {
                "cnsa_status": status,
                "tier": risk.get("tier", "P4"),
                "score": risk.get("score", 0),
            }
    return best


def _summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    qv = 0
    for item in findings:
        status = (item.get("classification") or {}).get("cnsa_status") or "unknown"
        counts[status] += 1
        if (item.get("classification") or {}).get("quantum_vulnerable"):
            qv += 1
    return {
        "finding_count": len(findings),
        "by_cnsa_status": dict(sorted(counts.items())),
        "quantum_vulnerable_count": qv,
    }


def to_csv(inventory: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for i, item in enumerate(inventory.get("findings") or [], start=1):
        flags = item.get("flags") or {}
        cls = item.get("classification") or {}
        risk = item.get("risk") or {}
        writer.writerow(
            {
                "id": i,
                "asset": item.get("asset"),
                "source": item.get("source"),
                "product_make": flags.get("product_make"),
                "product_model": flags.get("product_model"),
                "patch_level": flags.get("patch_level"),
                "owner": flags.get("owner"),
                "exposure": flags.get("exposure"),
                "usage": item.get("usage"),
                "algorithm": item.get("algorithm"),
                "bits": item.get("bits"),
                "cnsa_status": cls.get("cnsa_status"),
                "quantum_vulnerable": cls.get("quantum_vulnerable"),
                "long_lived_data": flags.get("long_lived_data"),
                "mission_critical": flags.get("mission_critical"),
                "internet_facing": flags.get("internet_facing"),
                "widely_depended_on": flags.get("widely_depended_on"),
                "firmware_or_hw_rot": flags.get("firmware_or_hw_rot"),
                "data_longevity_years": flags.get("data_longevity_years"),
                "risk_tier": risk.get("tier"),
                "risk_score": risk.get("score"),
                "detail": item.get("detail"),
            }
        )
    return buf.getvalue()


def to_yaml(inventory: dict[str, Any]) -> str:
    return dump_yaml(inventory)
