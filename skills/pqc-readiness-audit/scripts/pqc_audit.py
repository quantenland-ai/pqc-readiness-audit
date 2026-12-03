#!/usr/bin/env python3
"""Entry point for the local PQC readiness audit CLI."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pqc_audit.cli import main  # noqa: E402,I001


if __name__ == "__main__":
    raise SystemExit(main())
