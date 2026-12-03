# Contributing

Thank you for helping companies inventory cryptography and plan a PQC
transition. Please read this before opening a pull request.

## What this project is

A **local, read-only** [Agent Skill](https://agentskills.io/specification) plus
small discovery helpers. It encodes NSA CSA PP-26-4956 (December 2026), the
2 December 2026 NSA press release, and the ONCD/NSA/CISA joint statement.

It is **not** a penetration-testing toolkit, a compliance certificate, or a
U.S. Government product.

## Source discipline

1. Algorithm *requirements* must be quoted from the three primary sources (see
   `skills/pqc-readiness-audit/references/sources.md`).
2. NIST FIPS 203/204/205, common TLS lore, and library version notes must be
   labeled **background**.
3. Do **not** add SLH-DSA (FIPS 205) as a CNSA 2.0 algorithm. It is not in the
   CSA appendix table.
4. Do **not** invent numeric “NSA risk scores.” The merge heuristic must keep
   its disclaimer.

## Safety

- Scripts stay stdlib Python plus `openssl` / `ssh-keyscan`.
- No telemetry, no default network ranges, no passphrase guessing.
- Network subcommands keep `--i-am-authorized`.
- Do not contribute exploit payloads, weak-crypto attacks, or exploit PoCs.

## Development

```bash
python3 -m pip install pytest ruff
python3 -m pytest -q
ruff check skills/pqc-readiness-audit/scripts tests
ruff format skills/pqc-readiness-audit/scripts tests
shellcheck skills/pqc-readiness-audit/scripts/pqc-audit
```

Python 3.9+ on Linux or macOS. Tests should not scan third-party internet
hosts; use fixtures or a locally generated certificate.

## Pull requests

- One concern per PR when practical
- Tests for new classifiers and parsers
- Update `CHANGELOG.md`
- Follow the Code of Conduct

## Adding an algorithm alias

Edit `skills/pqc-readiness-audit/scripts/pqc_audit/algorithms.py` and add a
test in `tests/test_classify.py` that cites which table or CSA sentence the
status comes from (in the assertion comments or the Classification notes).
