from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "pqc-readiness-audit" / "scripts"
sys.path.insert(0, str(SCRIPTS))
