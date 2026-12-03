"""Render a Markdown audit report from a merged inventory."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .util import utc_now

STATUS_LABELS = {
    "cnsa_2_0": "CNSA 2.0 parameter",
    "cnsa_2_0_path": "TLS 1.3 path (configure PQC / approved groups separately)",
    "hybrid_pqc": "PQ/T hybrid (RFC 10024 path)",
    "nist_pqc_not_cnsa_2_0_parameter": "NIST PQC, not the CNSA 2.0 parameter in this advisory",
    "cnsa_1_0": "CNSA 1.0 interim classical parameter",
    "cnsa_1_0_path": "TLS 1.2 + CNSA 1.0 path",
    "below_cnsa_1_0": "Below CNSA 1.0 parameter (quantum-vulnerable if public-key)",
    "not_approved": "Not approved in CNSA 2.0 or 1.0 (per advisory examples / tables)",
    "unknown": "Unclassified — needs analyst review",
}


def render_report(inventory: dict[str, Any], *, org: str = "", scope: str = "") -> str:
    summary = inventory.get("summary") or {}
    findings = inventory.get("findings") or []
    tracker = inventory.get("quantum_vulnerable_tracker") or []
    generated = inventory.get("generated_at") or utc_now()
    by_tier: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in findings:
        tier = (item.get("risk") or {}).get("tier") or "P4"
        by_tier[tier].append(item)

    lines = [
        "# PQC Readiness Audit Report",
        "",
        "<!-- Classification: Internal. Do not publish raw scan data. -->",
        "",
        f"- **Organization:** {org or '(fill in)'}",
        f"- **Scope:** {scope or '(fill in)'}",
        f"- **Generated:** {generated}",
        "- **Method:** Local `pqc-audit` discovery + NSA CSA PP-26-4956 workflow",
        "- **Authorization:** Operator-confirmed, in-scope systems only",
        "",
        "## Disclaimer",
        "",
        "This report is produced by the open-source **PQC Readiness Audit** skill",
        "(Quantenland AI). It is **not affiliated with, endorsed by, or certified by**",
        "NSA, CISA, NIST, CNSS, ONCD, or any government. Algorithm tables follow",
        "CSA PP-26-4956; background NIST names (FIPS 203/204/205) are labeled as such.",
        "Heuristic risk scores are for operator triage, not an official formula.",
        "",
        "## Executive summary",
        "",
        f"- Findings recorded: **{summary.get('finding_count', len(findings))}**",
        f"- Quantum-vulnerable public-key findings: **{summary.get('quantum_vulnerable_count', 0)}**",
        "- Counts by CNSA-oriented status:",
    ]
    for status, count in (summary.get("by_cnsa_status") or {}).items():
        lines.append(f"  - `{status}` ({STATUS_LABELS.get(status, status)}): {count}")
    lines += [
        "",
        "The December 2026 joint ONCD/NSA/CISA assessment is that recent frontier SI",
        "advances **do not present an immediate and widespread threat** to cryptography",
        "in use, but industry and government must **expeditiously upgrade** digital",
        "infrastructure. NSA advises NSS owners, operators, and vendors to",
        "**immediately accelerate** the PQC transition. Adversaries are already",
        "collecting encrypted information to decrypt later (harvest-now-decrypt-later).",
        "",
        "## Sources of requirements",
        "",
        "1. NSA Cybersecurity Advisory, *Immediate Actions to Push Toward Post-Quantum*",
        "   (PP-26-4956, December 2026, v1.0).",
        "2. NSA press release, 2 December 2026,",
        "   [Immediate transition to PQC](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).",
        "3. ONCD/NSA/CISA joint statement, 2 December 2026,",
        "   [Recent advances in cryptographic and cybersecurity capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).",
        "4. Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks* (June 2026), as cited in those documents.",
        "",
        "## Next steps (NSA press release)",
        "",
        "1. **Inventory** cryptographic dependencies.",
        "2. **Assess** risk.",
        "3. **Triage and implement**.",
        "",
        "## Priority findings",
        "",
    ]
    for tier in ("P1", "P2", "P3", "P4"):
        rows = by_tier.get(tier) or []
        lines.append(f"### {tier} ({len(rows)})")
        lines.append("")
        if not rows:
            lines.append("_None._")
            lines.append("")
            continue
        lines.append("| Asset | Algorithm | Usage | Status | Notes |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in rows[:50]:
            cls = item.get("classification") or {}
            note = (cls.get("notes") or item.get("detail") or "").replace("|", "/")
            if len(note) > 140:
                note = note[:137] + "..."
            lines.append(
                f"| `{_cell(item.get('asset'))}` | `{_cell(item.get('algorithm'))}` | "
                f"{_cell(item.get('usage'))} | `{_cell(cls.get('cnsa_status'))}` | {note} |"
            )
        if len(rows) > 50:
            lines.append(f"| … | {len(rows) - 50} more | | | |")
        lines.append("")

    lines += [
        "## Mapping to NSA immediate actions",
        "",
        "| # | Action (CSA PP-26-4956) | How this audit used it |",
        "| --- | --- | --- |",
        "| 1 | Inventory where cryptography is currently used | Discovery scripts + this inventory |",
        "| 2 | Move TLS services to TLS 1.3 with approved profiles | `pqc-audit tls` findings |",
        "| 3 | Stand up PQC CAs and roots of trust | Certificate inventory; flag RSA < 3K / non-P-384 roots |",
        "| 4 | Replace or reconfigure certificates, PKI, and code signing | Cert/key scan + code signing hints |",
        "| 5 | Update and upgrade software and firmware to enable PQC | Package inventory + vendor follow-up |",
        "| 6 | Triage non-upgradable systems and add live detection | Containment register below |",
        "",
        "## Quantum-vulnerable systems tracker",
        "",
        "NSA: *Track and report quantum-vulnerable systems in accordance with applicable requirements.*",
        "",
        f"Tracked items: **{len(tracker)}**",
        "",
    ]
    if tracker:
        lines += [
            "| Asset | Algorithm | Usage | Status | Source |",
            "| --- | --- | --- | --- | --- |",
        ]
        for item in tracker[:100]:
            cls = item.get("classification") or {}
            lines.append(
                f"| `{_cell(item.get('asset'))}` | `{_cell(item.get('algorithm'))}` | "
                f"{_cell(item.get('usage'))} | `{_cell(cls.get('cnsa_status'))}` | "
                f"{_cell(item.get('source'))} |"
            )
        lines.append("")
    else:
        lines.append("_No quantum-vulnerable or below-CNSA items were classified in this run._")
        lines.append("")

    lines += [
        "## Containment register (systems that cannot be remediated yet)",
        "",
        "For each remaining system, CSA §6 asks for a simple mitigation plan that includes",
        "the product, affected algorithm, mission criticality, and proposed path forward",
        "(POA&M, hardware refresh, or both). An interim solution may be CNSA 1.0 algorithms.",
        "Apply isolation where practical and deploy live traffic detection for residual weak cryptography.",
        "",
        "| Product | Algorithm | Mission critical? | Path forward | Owner |",
        "| --- | --- | --- | --- | --- |",
        "|  |  |  | POA&M / refresh / CNSA 1.0 interim |  |",
        "",
        "## Acquisition and crypto-agility notes",
        "",
        "From the NSA press release (not extra CSA appendix requirements):",
        "",
        "- Prioritize quantum-resistant firmware signatures and hardware roots of trust;",
        "  they may be difficult or impossible to update after acquisition.",
        "- Specify CNSA 2.0 requirements in acquisitions and prioritize appropriately validated products.",
        "- Develop transition plans for fielded equipment, including hardware replacement when necessary.",
        "- Ensure systems support cryptographic agility, including sufficient processing power, memory, and capacity for future algorithm updates.",
        "",
        "## Appendix A — methodology",
        "",
        "Scanners are read-only. Network probes run only against operator-supplied hosts",
        "with `--i-am-authorized`. File walks do not follow symlinks and do not exfiltrate data.",
        "Classification uses the CNSA 1.0/2.0 tables and the advisory's explicit examples",
        "(DSA, curves other than P-384 or P-521, EdDSA, deprecated DH groups, pairing-based crypto).",
        "",
        "## Appendix B — related resources cited by the CSA",
        "",
        "- CNSS Policy 15 (CNSA 2.0 / 1.0).",
        "- IETF draft *CNSA Suite 2.0 Profile for TLS 1.3* (`draft-becker-cnsa2-tls-profile`).",
        "- IETF RFC 10024, PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3.",
        "- CISA/NSA/NIST, *Strategy for Migrating to Automated PQC Discovery and Inventory Tools* (2023).",
        "- ASD ACSC / CISA / NSA, *Post-quantum questions to ask your vendors* (2026).",
        "",
    ]
    return "\n".join(lines)


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "/").replace("\n", " ")
