# Changelog

All notable releases of `codekiller-pragyan` are documented here.

## [1.0.0] — 2026-12-24

### Added
- **Unified PR Code Review & Security Audit Workflow** (`SKILL.md`): Before-vs-after behavioral regression review, unchanged-caller contract verification, PR-first default scope resolution (never silently triggering full-repo audits on a clean checkout), 4-question PR comment bar, concise output for clean/ambiguous PRs, and full structured audit reports with `--- a/` / `+++ b/` unified patch diffs.
- **19 Flat One-Level Reference Playbooks** (`references/`): OWASP Top 10:2025, ASVS 5.0, API Top 10, LLM Top 10:2026, Agentic Skills Top 10, CI/CD Top 10, MASVS v2, CWE Top 25, CAPEC, STRIDE, general production bugs/regressions/test-quality/UI-a11y/compat, anti-overengineering, GitHub PR thread triage, `.codekiller.yaml` config, and opt-in Stage 2 authorized fix-apply + 1-pass re-audit.
- **10 Zero-Dependency Python 3.10+ Read-Only Engines** (`scripts/`): `safe_fs.py` (symlink containment & dotfile-safe path normalization), `static_triage.py`, `code_graph.py` (Python AST + JS/TS/React/Go/Java outlier matrix, bug/perf detectors & `--callers`), `config_loader.py` (`.codekiller.yaml` + prompt-injection quarantine), `tool_fusion.py` (host-isolated local `ruff`/`semgrep`/`bandit`/`gitleaks`/`osv-scanner` fusion), `init_war_room.py`, `baseline_manager.py` (canonical nested & flat delta suppression), `validate_report.py` (unified 4-verdict mechanical gate), `coverage_ledger.py` (atomic judgment multi-run merge & spaces-safe `--audited-files`), and `export_report.py` (SARIF 2.1.0, GitHub PR Review JSON, formula-safe CSV).
- **Multi-IDE Native Packaging & 5 Native Subagents**: `plugin.json` (Antigravity), `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `gemini-extension.json`, `assets/logo.svg`, and `agents/*.md`.
- **Multi-Language Benchmark, Oracle Grader & CI**: 13 planted cases (`B1`–`B13`) + 5 safe controls (`FP-1`–`FP-5`), `run_deterministic_bench.py` (25/25 deterministic checks, 0/5 FPs), semantic 1-to-1 `grade_report.py`, worked PR examples (`examples/sample-pr-reviews.md`), and cross-platform GitHub Actions CI (Ubuntu + Windows, Python 3.10 & 3.12).
