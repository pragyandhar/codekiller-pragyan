# Contributing to `codekiller-pragyan`

Thank you for helping make `codekiller-pragyan` sharper, quieter, and more reliable for real-world PR reviews and security audits.

## Quality Rule for Every Change

- **Paired Positive + Control Examples**: Every new review rule, AST check, or playbook pattern MUST include:
  1. **One concrete example it SHOULD catch**, and
  2. **One similar safe example it SHOULD leave alone** (to prevent false-positive bloat).
- **Zero External Python Dependencies**: All files under `scripts/` and `benchmarks/` MUST remain pure Python 3.10+ standard library only.
- **Zero-Harm Static Lock**: Default audit scripts must remain 100% read-only on target repositories, enforce `safe_fs` symlink containment, refuse writing artifacts inside the target repo, and never print raw secrets.
- **Flat One-Level References**: Keep all files under `references/` strictly one level deep (`references/<file>.md` — no nested subdirectories).

## Local Verification Before Opening a PR

Run all 11 deterministic suites and rubric checks locally:

```bash
python -B scripts/safe_fs.py
python -B scripts/static_triage.py --self-test
python -B scripts/code_graph.py --self-test
python -B scripts/config_loader.py --self-test
python -B scripts/tool_fusion.py --self-test
python -B scripts/baseline_manager.py --self-test
python -B scripts/validate_report.py --self-test
python -B scripts/coverage_ledger.py --self-test
python -B scripts/export_report.py --self-test
python -B benchmarks/run_deterministic_bench.py
python -B benchmarks/grade_report.py --self-test
```

## Reporting Missed Bugs or False Positives

Use the issue templates under `.github/ISSUE_TEMPLATE/` and remove any private credentials, customer data, or proprietary source before sharing a minimal reproducible diff. Accepted reports are turned into regression fixtures under `benchmarks/`.
