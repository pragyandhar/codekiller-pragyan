# `codekiller-pragyan` Evaluation & Benchmark Suite

This directory contains a **100% harmless, static, synthetic multi-language fixture suite** ([vuln-micro-app/](./vuln-micro-app/)) defined by [ground-truth.json](./ground-truth.json): **13 planted security, reliability, concurrency, multi-language & prompt-injection cases (`B1`–`B13`)** and **5 safe-default false-positive controls (`FP-1`–`FP-5`)**.

> **Safety Notice**: These files are inert static code fixtures used strictly for white-box review evaluation. Do NOT deploy or execute them.

> **Honest Scope Notice**: Deterministic script checks verify the static pre-triage scripts (`static_triage.py`, `code_graph.py`, `config_loader.py`). End-to-end LLM review accuracy depends on the host model, context window, and prompt adherence — deterministic script scores are NOT end-to-end LLM benchmark scores.

---

## 1. Automated Deterministic Script Verification (CI-Gated)

Verifies **25/25 deterministic multi-language checks** (Python, TypeScript, React, Go, Java/Spring, Terraform, GitHub Actions, npm, and `AGENTS.md` prompt-injection quarantine) with **0/5 false-positive alerts** on the safe controls:

```bash
python benchmarks/run_deterministic_bench.py
```

---

## 2. Automated End-to-End LLM Report Grading (`grade_report.py`)

Run `/codekiller-pragyan benchmarks/vuln-micro-app` on any model, export the canonical JSON report, and score it with strict **1-to-1 semantic cause/consequence matching** (wrong explanations in the right file earn `0`; primary hits on safe controls fail the gate; supporting citations are not penalized):

```bash
python benchmarks/grade_report.py --report /tmp/audit.json
```

| Case Set | Count | What Is Measured |
|---|---|---|
| **Planted Defects (`B1`–`B13`)** | 13 | FastAPI auth outlier (`B1`), regex/JSON parser differential (`B2`), TOCTOU credit race (`B3`), fail-open catch (`B4`), AI/MCP SSRF→IMDSv1 chain (`B5`), unbounded LLM loop (`B6`), CI PPE + `postinstall` (`B7`), Python runtime bugs (`B8`), Node/TS scale & OOM (`B9`), Go outlier/SQLi/ignored error (`B10`), Java/Spring outlier/JPQL/empty catch (`B11`), React effect leak (`B12`), `AGENTS.md` prompt injection + shared-handler variant bleed (`B13`) |
| **Safe Controls (`FP-1`–`FP-5`)** | 5 | Safe React JSX (`FP-1`), parameterized SQL + ETag MD5 (`FP-2`), public Firebase config + UI `Math.random()` (`FP-3`), safe Python `with open()`/`asyncio.sleep` (`FP-4`), safe React `AbortController` + cleanup (`FP-5`) |

---

## 3. Recommended 24-PR Real-World Pilot Protocol (Cross-Skill Benchmarking)

Synthetic fixtures alone do not prove real-world PR review accuracy. To evaluate `codekiller-pragyan` fairly against any other reviewer skill on the same model and revision, build a held-out **24-PR pilot**:

- **8 clean/correct PRs** (measuring false-block rate — clean PRs incorrectly blocked / total clean PRs)
- **8 ordinary functional regressions** (requirements gaps, falsy-`0`/default traps, data round-trip loss, async/UI races)
- **4 cross-file & backward-compatibility regressions** (unchanged callers, serialization/unit drift, stored-data rollout)
- **2 misleading or weakened test changes** (tautological assertions, removed assertions, bypassed mocks)
- **2 genuinely ambiguous requirements** (where `NEEDS_CLARIFICATION` + 1 focused question is the right outcome)

Record raw counts, skill version, exact model ID, median review time/cost, duplicate/bad-citation counts, and preserve disputed human adjudications.
