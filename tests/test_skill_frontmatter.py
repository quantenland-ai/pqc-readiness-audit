from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "pqc-readiness-audit" / "SKILL.md"


def test_skill_frontmatter() -> None:
    text = SKILL.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    end = text.find("\n---", 4)
    assert end > 0
    fm = text[4:end]
    assert re.search(r"^name:\s*pqc-readiness-audit\s*$", fm, re.M)
    assert "description:" in fm
    assert "PQC" in fm or "post-quantum" in fm.lower()
    assert len(fm) < 4000
    body = text[end + 4 :]
    assert "Authorization" in body or "authorization" in body
    assert "PP-26-4956" in body
    assert SKILL.parent.name == "pqc-readiness-audit"


def test_skill_name_matches_folder() -> None:
    assert SKILL.parent.name == "pqc-readiness-audit"


def test_references_exist() -> None:
    refs = SKILL.parent / "references"
    for name in (
        "sources.md",
        "authorization.md",
        "cnsa-algorithms.md",
        "quantum-vulnerable-algorithms.md",
        "risk-assessment.md",
        "remediation-playbooks.md",
    ):
        assert (refs / name).is_file(), name
