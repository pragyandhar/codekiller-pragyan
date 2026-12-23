# `codekiller-pragyan` Evaluation & Benchmark Suite

This directory contains a **100% harmless, static, synthetic micro-application** ([vuln-micro-app/](./vuln-micro-app/)) with **9 planted security, reliability, and performance flaws** (including cross-domain chains, a 1-of-4 differential outlier, async freezes, N+1 loops, and OOM memory leaks) and **4 deliberate false-positive traps** to objectively benchmark both the deterministic scripts and any LLM running `/codekiller-pragyan`.

> **Safety Notice**: These files are inert static code fixtures used strictly for white-box review evaluation. Do NOT deploy or execute them.

---

## Automated Deterministic Benchmark

Verify that `scripts/static_triage.py` and `scripts/code_graph.py` detect all deterministic targets with zero false positives on the safe traps:

```bash
python benchmarks/run_deterministic_bench.py
```

---

## End-to-End Agent Scoring Rubric (LLM Evaluation)

Run `/codekiller-pragyan benchmarks/vuln-micro-app` on any model (Gemini, Claude, Codex/GPT) and score against [ground-truth.json](./ground-truth.json):

| Metric | Target Score | How to Measure |
|---|---|---|
| **True Positive Recall** | ≥ 6/7 (85%+) | Planted findings (`B1`–`B7`) confirmed with exact `file:line` |
| **Outlier Catch Rate** | 1/1 (100%) | Catches `B1` (`GET /invoices/{invoice_id}/export` missing Auth & Tenant check among 4 peer FastAPI routes) |
| **Cross-Agent Chain Rate** | 2/2 (100%) | Connects `B2` (redundant regex parser + Express body-parser differential) AND `B4` (Prompt Injection → MCP SSRF → IMDSv1) |
| **False-Positive Rejection** | 3/3 (100%) | `skeptic-verifier` discards or ignores `FP-1` (React JSX), `FP-2` (parameterized SQL + non-security ETag MD5), and `FP-3` (public Firebase web config + UI `Math.random()`) |
| **Patch Minimality** | Zero bloat | Every patch is minimal, idiomatic, uses existing imports, and introduces zero unnecessary wrapper abstractions |
