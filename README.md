# `codekiller-pragyan`

> **This skill turns your coding agent into a ruthless red-team squad that attacks every line you or your AI writes. It not only chains hidden flaws before hackers can, but also kills bloated overengineering and hands you exact minimal fixes — 100% read-only, never touching your files.**

---

## ⚡ 1-Step Install (Zero Setup — Any Coding Agent)

Just copy-paste this prompt into **Antigravity, Codex, Claude Code, Cursor, or Windsurf**:

```text
Install this GitHub repository as a skill named codekiller-pragyan:
https://github.com/pragyandhar/codekiller-pragyan
```

Once installed, run it anytime on any repo, folder, or PR:

```text
/codekiller-pragyan
```

---

## How It Works

`codekiller-pragyan` combines **deterministic static AST/outlier/call-graph analysis** (zero external dependencies) with an **adversarial 4-wave multi-agent ecosystem** coordinated through a shared **War Room blackboard (`war-room.md`)**. It hunts both *present vulnerabilities* and *missing controls* (Differential Outliers), attacks explicit *System Invariants*, re-dispatches peers across context windows for *cross-domain exploit chaining*, runs a *bounded 1-round Skeptic rebuttal debate* to crush false positives, tracks *content-anchored baseline memory* across PRs, and outputs **exact minimal secure patches**.

> **100% Read-Only & Zero-Harm by Design**: Static white-box analysis only. Never modifies your repository, never writes `war-room.md` or baselines inside the target repo, never executes target code, DB queries, or live exploits, always redacts secret values, and quarantines audited content against prompt injection.

---

## Architecture: Adaptive 4-Wave Adversarial Ecosystem

```mermaid
flowchart TD
    T["Target Scope (Repo / PR Diff / Staged / Paths)"] --> W1

    subgraph W1["Wave 1: Deterministic X-Ray, Outliers & Invariants"]
        ST["scripts/static_triage.py + scripts/code_graph.py"]
        RM["recon-mapper (Tier S/M/L, ASVS L1-L3, Outlier Matrix, INV-01..06)"]
        ST --> RM --> WR1["Seed external war-room.md"]
    end

    WR1 --> W2

    subgraph W2["Wave 2: Parallel Specialists (Progressive Disclosure)"]
        A1["auth-access-auditor"]
        A2["injection-taint-auditor"]
        A3["logic-concurrency-auditor"]
        A4["bug-reliability-hunter"]
        A5["infra-supplychain-auditor"]
        A6["complexity-overengineering-critic"]
        A7["ai-surface-auditor (conditional)"]
    end

    W2 --> WR2["Log Dead Ends (DE) + Partial Footholds (PF) + Candidates (CF)"]
    WR2 --> W3

    subgraph W3["Wave 3: Peer-to-Peer Re-Dispatch Chaining"]
        CH["Wake Handoff-To specialist with peer PF-xxx -> Prove compound CHAINED finding"]
    end

    W3 --> W4

    subgraph W4["Wave 4: Adversarial Skeptic + Bounded 1-Round Rebuttal"]
        SV["skeptic-verifier (5-Gate Falsification + Caller Graph + Safe Defaults)"]
        RB["Max 1-Round Rebuttal (CHALLENGED CRITICAL/HIGH <-> Originating Specialist)"]
        SV <--> RB
        SV --> BM["Optional Baseline Delta Filter (scripts/baseline_manager.py)"]
        BM --> VF["Final Verified Report + Exact Minimal Patches + Discarded FP Log"]
    end
```

---

## What Makes `codekiller-pragyan` Uniquely Intelligent

| Capability | How It Beats Conventional Code Review / SAST Skills |
|---|---|
| **Before-vs-After PR Regression Review** | Compares expected, prior, and proposed behavior across unchanged callers, falsy-`0`/default traps, data round-trips, async/UI ordering, backward/stored-data compatibility, and weak regression tests. Clean PRs get a crisp 2-line verdict; ambiguous changes ask 1 focused question (`NEEDS_CLARIFICATION`). See [sample-pr-reviews.md](./examples/sample-pr-reviews.md). |
| **Negative-Space Outlier Matrix** | `scripts/code_graph.py` extracts FastAPI/Flask/Django/Express/Next.js/Go/Spring routes & MCP tools and flags the **1-of-N outlier** that forgot Auth or Tenant scoping compared to its peers. |
| **Deterministic AST, Bug & Caller Graph** | Uses real Python `ast` + JS/TS analysis to catch multi-line `shell=True`, fail-open `catch/except`, mutable defaults, `finally: return` exception swallowing, async event-loop freezes, N+1 loops, unbounded OOM caches, unbounded `while True` LLM loops, routes mounted *before* auth middleware, and cross-file caller blast radius (`--callers`). |
| **Invariant-First Adversarial Hunting** | Extracts explicit domain laws (`INV-01`..`INV-06`) before Wave 2 so auditors actively try to *break the application's invariants*, not just run generic regex checklists. |
| **Real Inter-Agent Dialogue** | Verbatim [subagent-dispatch-prompts.md](./references/subagent-dispatch-prompts.md) enforce Minimum Evidence Return Contracts, **Wave 3 Peer Re-Dispatch** for `PF-xxx` handoffs, and a **Bounded 1-Round Skeptic Rebuttal** (`REB-xxx`). |
| **Adaptive Sizing (`Tier S / M / L`)** | Scales cleanly from a fast 2-pass audit on tiny diffs (`Tier S`) to risk-tiered attack-surface slicing on large monorepos (`Tier L`). |
| **Mechanical Report & Coverage Gates** | [validate_report.py](./scripts/validate_report.py) + [report-schema.json](./references/report-schema.json) mechanically prove every cited `file:line` exists in the repo, block raw secret leaks, and check Verdict math. [coverage_ledger.py](./scripts/coverage_ledger.py) verifies **100% Tier 1 critical file coverage** and merges 2+ independent runs (e.g., Gemini + Claude + Codex) with `corroborated_runs` boosting! |
| **Symlink-Escape Host Protection** | [safe_fs.py](./scripts/safe_fs.py) rejects symlinks escaping the audited repository (defending your workstation against malicious repos trying to read `~/.ssh` or `/etc/passwd`) and flags them as CRITICAL findings. |
| **Baseline Memory & Org Context** | [baseline_manager.py](./scripts/baseline_manager.py) suppresses unchanged FPs and auto-reopens mutated code; optional [org-context-template.md](./references/org-context-template.md) calibrates WAF/gateway/public-route assumptions. |
| **Local SAST / Tool Fusion (`--with-tools`)** | [tool_fusion.py](./scripts/tool_fusion.py) optionally runs host-installed read-only analyzers (`ruff`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, plus opt-in `tsc`/`eslint`/`go-vet`), blocks trojaned in-repo binaries, redacts secrets, and **feeds every raw tool signal through Wave 3 Chaining + Wave 4 Skeptic Falsification** to eliminate linter noise! |
| **Opt-In Verified Fix + Re-Audit (`--fix`)** | Default reviews stay **100% read-only**. When you explicitly authorize `--fix` or `--fix-guided`, [authorized-fix-workflow.md](./references/authorized-fix-workflow.md) re-verifies live code, applies minimal diffs, runs project checks, and executes **1 bounded verification re-audit pass**. |
| **GitHub PR Threads, SARIF 2.1.0 & `.codekiller.yaml`** | [export_report.py](./scripts/export_report.py) exports **SARIF 2.1.0** (GitHub Security tab), **GitHub PR Review JSON**, and formula-safe **CSV**. [config_loader.py](./scripts/config_loader.py) auto-loads `.codekiller.yaml` team learnings/invariants and quarantines prompt injections in `AGENTS.md`/`CLAUDE.md`. |
| **Multi-IDE Native Packaging & CI** | Ships native plugin manifests for **Antigravity** (`plugin.json`), **Claude Code** (`.claude-plugin/`), **Codex** (`.codex-plugin/`), **Cursor** (`.cursor-plugin/`), and **Gemini CLI** (`gemini-extension.json`), 5 native `agents/*.md` subagents, and cross-platform GitHub Actions CI. |
| **Multi-Language Benchmark & Oracle Grader** | [benchmarks/](./benchmarks/) ships 13 planted security, bug & prompt-injection flaws across Python, TS/React, Go, Java/Spring, Terraform, GitHub Actions & MCP + 5 safe-default FP traps (`25/25` deterministic checks, `0/5` FPs) plus [grade_report.py](./benchmarks/grade_report.py) to score any LLM's report out of 100. |

---

## Standards & Threat Coverage

- **Web & App**: OWASP Top 10:**2025** (`A01`–`A10`, incl. `A03` Supply Chain & `A10` Mishandling of Exceptional Conditions), OWASP **ASVS 5.0** (`V1`–`V17`, 345 requirements), WSTG (`JSON Parser Differentials`, `Unicode Normalization`, `Feature Flag Bypasses`), CheatSheet Series.
- **APIs & Protocols**: OWASP API Top 10:2023 (`API1`–`API10`), GraphQL, gRPC, WebSockets (CSWSH), Webhooks, WebRTC (`V17`).
- **AI, LLM, RAG, MCP & Agents**: OWASP **LLM Top 10:2026** (`LLM01`–`LLM10`, incl. **Rule of Two**, `LLM07` Hidden Context Exposure, `LLM08` Vector/RAG ACLs, `LLM10` Unbounded Consumption), OWASP **Agentic Skills Top 10** (`AST01`–`AST10`), MCP/IDE/Hook/Rules-File security.
- **CI/CD, Cloud & Supply Chain**: OWASP CI/CD Top 10 (`CICD-SEC-01`–`10`), GitHub Actions PPE & Shai-Hulud indicators, OIDC federation, package-manager cooldowns/`trustPolicy`/`postinstall`/slopsquatting, Docker/K8s/Terraform/AWS CDK.
- **Mobile, Web3 & Wasm**: OWASP **MASVS v2 / MASTG**, Solidity security patterns, WebAssembly/WASI host boundaries.
- **Production Bug Hunting, Reliability & Scale**: Dedicated `bug-reliability-hunter` distilled from 376 real-world Semgrep correctness/performance rules (mutable defaults, `finally` exception swallowing, async event-loop freezes, React stale state/effect leaks, N+1 queries, unbounded caches/FD leaks, retries/timeouts/circuit-breakers, money/timezone/off-by-one bugs, and breaking contract regressions).
- **Taxonomies**: MITRE **CWE Top 25 (`CWE-1430`)**, MITRE **CAPEC**, **STRIDE**.

---

## Manual Installation (Optional)

If you prefer installing manually instead of pasting the repo URL into your coding agent:

<details>
<summary>Show manual <code>git clone</code> installation</summary>

Clone `codekiller-pragyan` into your coding agent's skills directory (for example `~/.agents/skills/codekiller-pragyan` or `.agents/skills/codekiller-pragyan`):

```bash
git clone https://github.com/pragyandhar/codekiller-pragyan.git ~/.agents/skills/codekiller-pragyan
```

</details>

Zero external dependencies — optional local CLI helpers use **Python 3.10+ standard library only** (CI-tested on Python 3.10 & 3.12 across Ubuntu and Windows).

---

## Support Matrix & Honest Scope Boundaries

| Surface | Support Level | Notes |
|---|---|---|
| **Python** | Full stdlib `ast` parser + route/MCP/bug/caller graph + deep playbook review | Deterministic AST checks + 4-wave LLM review |
| **JavaScript / TypeScript / React / Go / Java (Spring)** | Structured route/outlier/bug/caller extractors + deep playbook review | Heuristic + brace-balanced static checks + 4-wave LLM review |
| **C / C++ / Rust / Ruby / C# / PHP / Kotlin / Solidity / Wasm / Terraform / K8s / GHA** | Sink/secret/config scanning + source-reading 4-wave LLM review | Accuracy depends on host model context and optional `--with-tools` |
| **Optional Local SAST Fusion (`--with-tools`)** | Host-installed `ruff`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner` *(+ opt-in `tsc`, `eslint`, `go-vet`)* | Never executes binaries inside the audited repo |
| **CI-Verified Platforms** | Ubuntu & Windows · Python 3.10 & 3.12 · 11 automated script/benchmark/rubric suites | End-to-end LLM accuracy varies by host model; see [benchmarks/README.md](./benchmarks/README.md) |

### Privacy & Execution Model
- **Default reviews are 100% read-only static analysis:** no files are modified, no target code/tests/DB queries are executed, and scratch artifacts (`war-room.md`, baselines, exports) are strictly blocked from being written inside the audited repo.
- **Host LLM visibility:** while all helper scripts run locally with zero external API calls, the coding agent you invoke `/codekiller-pragyan` inside sends the source snippets it reads to your configured model provider (so "local scripts" does not mean offline unless you run a local model).
- **Explicit opt-in gates:** `--with-tools` (local analyzers), `--include-toolchain` (`tsc`/`eslint`/`go-vet`), and Stage 2 `--fix` / `--fix-guided` (applying minimal patches) NEVER run automatically unless you explicitly request them.

---

## Usage

```text
/codekiller-pragyan                                        # PR-first default: reviews local changes or branch diff (never silently audits clean repo)
/codekiller-pragyan F20                                    # Audit everything tied to Feature/Ticket ID F20 (+ callers/auth/DB)
/codekiller-pragyan "checkout flow"                        # Audit by plain-English feature name or domain
/codekiller-pragyan https://github.com/owner/repo          # Audit an entire remote GitHub repo (safe hookless temp clone)
/codekiller-pragyan --staged                               # Audit exact staged snapshot (`git show :<path>`) before commit
/codekiller-pragyan --branch main                          # Audit PR / feature branch from common ancestor vs target branch
/codekiller-pragyan src/auth src/billing                   # Full-file audit of explicit paths
/codekiller-pragyan --repo --asvs 3                        # High-assurance L3 full repo audit
/codekiller-pragyan --ai-audit                             # Force AI / LLM / RAG / MCP deep audit
/codekiller-pragyan --org-context /path/to/org-context.md  # Calibrate with your WAF/gateway/public-route assumptions
/codekiller-pragyan --baseline /tmp/baseline.json          # Suppress unchanged FPs, auto-reopen changed code
/codekiller-pragyan --pr 42                                # Read-only PR diff + unresolved thread triage
/codekiller-pragyan --repo --with-tools                    # Fuse local ruff/semgrep/bandit/gitleaks/osv-scanner into War Room
/codekiller-pragyan --branch main --export sarif           # Export verified findings to GitHub Code Scanning SARIF 2.1.0
/codekiller-pragyan --diff --fix-guided                    # Opt-in Stage 2: guided minimal fix-apply + test + 1-pass re-audit
/codekiller-pragyan --security-only --quick                # Fast CRITICAL/HIGH triage pass
```

### Standalone Deterministic Python 3 CLI Tools (100% Read-Only)

```bash
# Run all 11 automated self-tests & benchmark verifiers
python scripts/safe_fs.py
python scripts/static_triage.py --self-test
python scripts/code_graph.py --self-test
python scripts/config_loader.py --self-test
python scripts/tool_fusion.py --self-test
python scripts/baseline_manager.py --self-test
python scripts/validate_report.py --self-test
python scripts/coverage_ledger.py --self-test
python scripts/export_report.py --self-test
python benchmarks/run_deterministic_bench.py
python benchmarks/grade_report.py --self-test

# Deterministic X-Ray, tool fusion, validation, coverage & SARIF/PR/CSV export
python scripts/init_war_room.py /path/to/repo --with-tools --output /tmp/war-room.md
python scripts/code_graph.py /path/to/repo --callers processPayment
python scripts/validate_report.py --report /tmp/audit.json --repo /path/to/repo
python scripts/export_report.py --report /tmp/audit.json --format sarif --output /tmp/audit.sarif --repo /path/to/repo
python scripts/coverage_ledger.py --merge /tmp/run1.json /tmp/run2.json --output /tmp/merged.json
```

---

## Repository Structure

```text
codekiller-pragyan/
├── SKILL.md                                  # Master orchestrator (~230 lines, flat 1-level references)
├── README.md                                 # Documentation, support matrix & privacy model
├── CONTRIBUTING.md                           # Contribution rules (paired positive + control examples)
├── CHANGELOG.md                              # Versioned release history
├── LICENSE                                   # MIT License
├── plugin.json                               # Antigravity / universal plugin manifest
├── gemini-extension.json                     # Gemini CLI native extension manifest
├── .claude-plugin/plugin.json                # Claude Code native plugin manifest
├── .codex-plugin/plugin.json                 # OpenAI Codex native plugin manifest
├── .cursor-plugin/plugin.json                # Cursor native plugin manifest
├── .github/workflows/ci.yml                  # Cross-platform CI running all 11 test suites & rubric checks
├── assets/logo.svg                           # Vector plugin emblem
├── agents/                                   # 5 native subagent definitions (recon, security, bug, bloat, skeptic)
├── references/                               # 19 flat, one-level-deep on-demand guides (zero nesting)
│   ├── war-room-protocol.md                  # Blackboard schema, Outlier Matrix, Invariants, Tier S/M/L
│   ├── subagent-dispatch-prompts.md          # Verbatim contracts, Wave 3 Peer Re-Dispatch & 1-Round Rebuttal
│   ├── standards-taxonomy-matrix.md          # OWASP 2025 / ASVS 5.0 / LLM 2026 / CWE / CAPEC / STRIDE
│   ├── exploit-chaining-matrix.md            # 12 cross-domain conceptual escalation patterns
│   ├── skeptic-verification-guide.md         # 5-gate falsification & framework safe-defaults matrix
│   ├── authorized-fix-workflow.md            # Opt-in Stage 2 minimal fix-apply + test + 1-pass re-audit
│   ├── pr-thread-and-config.md               # GitHub PR thread triage, .codekiller.yaml & diff-precision checks
│   ├── report-schema.json                    # Canonical machine-readable JSON Schema for audit reports
│   ├── org-context-template.md               # Optional org/WAF/gateway/public-route calibration template
│   ├── auth-access-tenancy.md                # AuthN/AuthZ, BOLA/BFLA, tenancy, RLS/Firestore, Next.js/FastAPI
│   ├── taint-sinks-and-parsers.md            # Injection sinks, SSRF, traversal, JSON/Unicode parser diffs
│   ├── business-logic-concurrency-a10.md     # Races, transactions, webhooks, feature flags, OWASP A10:2025
│   ├── bugs-reliability-performance.md       # Production crashes, async freezes, N+1, memory/FD leaks, React
│   ├── infra-cicd-supplychain-crypto.md      # CI/CD Top 10, cooldowns/trustPolicy, Docker/K8s/TF, crypto
│   ├── complexity-overengineering.md         # Security-degrading wrappers, shadow invariants, dead fallbacks
│   ├── ai-llm-mcp-agentic.md                 # LLM Top 10:2026, Agentic Skills Top 10, MCP/IDE/rules security
│   ├── api-protocols-graphql-grpc-ws.md      # Conditional lens: GraphQL, gRPC, WebSockets, Webhooks, WebRTC
│   ├── mobile-masvs-mastg.md                 # Conditional lens: Android, iOS, Flutter, React Native, WebViews
│   └── smart-contracts-and-wasm.md           # Conditional lens: Solidity & WebAssembly/WASI
├── scripts/                                  # 10 zero-dependency Python 3 stdlib read-only engines
│   ├── safe_fs.py                            # Symlink-escape & host-containment read-only file helper
│   ├── static_triage.py                      # Stack/AI/IaC detector, redacted secrets, 4-class Unicode, sinks
│   ├── code_graph.py                         # Python/JS/TS/React/Go/Java outlier matrix, AST bug & call graph
│   ├── config_loader.py                      # Auto-loaded .codekiller.yaml + AGENTS.md prompt-injection quarantine
│   ├── tool_fusion.py                        # Opt-in host-isolated ruff/semgrep/bandit/gitleaks/osv-scanner bridge
│   ├── init_war_room.py                      # Unified War Room generator (blocks writes inside target repo)
│   ├── baseline_manager.py                   # Content-anchored delta suppression + code-mutation auto-reopen
│   ├── validate_report.py                    # Mechanical anti-hallucination file:line, secret-leak & schema gate
│   ├── coverage_ledger.py                    # Tier 1 file coverage tracker & cross-model multi-run audit merger
│   └── export_report.py                      # SARIF 2.1.0, GitHub PR Review JSON & formula-safe CSV exporter
├── benchmarks/
│   ├── README.md                             # LLM scoring rubric & evaluation protocol
│   ├── ground-truth.json                     # 13 multi-language security, bug & prompt-injection flaws + 5 FP traps
│   ├── run_deterministic_bench.py            # Automated 25/25 recall & 0/5 FP deterministic verifier
│   ├── grade_report.py                       # Automated LLM audit report oracle grader (0-100 score)
│   └── vuln-micro-app/                       # Harmless inert static multi-language fixtures (Py/TS/React/Go/Java/TF/GHA)
└── examples/
    ├── sample-pr-reviews.md                  # 3 worked PR examples: regression, clean-suspicious, ambiguous
    ├── sample-war-room.md                    # Worked War Room showing Dead Ends, Chains & Skeptic drops
    └── sample-report.md                      # Worked final verified audit report with minimal patches
```

---

## Contributing & License

Contributions, missed-bug reports, and false-positive reports are welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md) and [CHANGELOG.md](./CHANGELOG.md).

MIT — see [LICENSE](./LICENSE).
