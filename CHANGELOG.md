# Changelog

All notable changes to this project are documented in this file.

## 1.0.0 — 2026-12-03

### Added

- Agent Skill `pqc-readiness-audit` (Agent Skills `SKILL.md` format) encoding
  NSA CSA PP-26-4956 (Dec 2026), the 2 Dec 2026 NSA press release, and the
  ONCD/NSA/CISA joint statement.
- Local CLI: TLS (`openssl s_client`), SSH (`ssh-keyscan`), certificate/key
  walk, source/config grep, package-manifest hints, CNSA-oriented classifier,
  inventory merge, Markdown report.
- Reference tables for CNSA 1.0 / 2.0, not-approved examples, remediation
  playbooks, and risk flags.
- Templates for crypto inventory (YAML/CSV/JSON Schema), risk matrix, and
  audit report.
- GitHub Actions CI (ruff, shellcheck, pytest).
