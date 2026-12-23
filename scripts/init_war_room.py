#!/usr/bin/env python3
"""
codekiller-pragyan — War Room Blackboard Initializer.

Combines `static_triage.py` + `code_graph.py` (both 100% read-only Python 3 stdlib)
to emit a pre-seeded `war-room.md` blackboard containing:
  - Adaptive Orchestration Tier (S / M / L)
  - Auto-extracted Endpoint/MCP Tool x Control Differential Outlier Matrix
  - Explicit System Invariants (`INV-01`..`INV-06`)
  - AST, Middleware-Order, Secret (redacted), Hidden-Unicode & Manifest Triage Seed
  - Bounded 1-Round Adversarial Skeptic Rebuttal Ledger (`REB-xxx`)

SAFETY LOCK:
  - By default writes ONLY to stdout (100% read-only).
  - If `--output` is passed, REFUSES to write inside the audited target repository.
"""

import argparse
import datetime
import sys
from pathlib import Path

from code_graph import build_code_graph
from config_loader import load_repo_config
from safe_fs import ensure_utf8_stdout
from static_triage import scan_target
from tool_fusion import format_markdown as format_tool_fusion_md, run_tool_fusion


def is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def build_war_room(
    target: Path,
    diff_only: bool = False,
    staged_only: bool = False,
    with_tools: bool = False,
    include_toolchain: bool = False,
) -> str:
    triage = scan_target(target, diff_only=diff_only, staged_only=staged_only)
    graph = build_code_graph(target)
    repo_cfg = load_repo_config(target)
    cfg = repo_cfg["config"]
    fusion_block = ""
    if with_tools:
        fusion = run_tool_fusion(target, include_toolchain=include_toolchain)
        fusion_block = "\n\n" + format_tool_fusion_md(fusion)

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    project_name = target.resolve().name
    langs = ", ".join(f"{k} ({v})" for k, v in triage["languages"].items()) or "unclassified"
    signals = ", ".join(triage["stack_signals"]) or "none"
    auditors = ", ".join(triage["recommended_auditors"])
    lenses = ", ".join(triage["recommended_stack_lenses"]) or "none"
    effective_tier = cfg["tier_override"] or graph["adaptive_tier"]
    effective_asvs = cfg["asvs_level"] or triage["suggested_asvs_level"]

    # Build Endpoint / MCP Tool x Control Outlier Matrix rows
    outlier_keys = {
        (o["endpoint"]["file"], o["endpoint"]["line"], o["endpoint"]["route"]): o
        for o in graph["differential_outliers"]
    }
    matrix_rows = []
    for idx, ep in enumerate(graph["endpoints"][:35], 1):
        key = (ep["file"], ep["line"], ep["route"])
        o = outlier_keys.get(key)
        auth_s = "YES" if ep["has_auth_control"] else ("PUBLIC?" if ep["is_public_hint"] else "**MISSING**")
        ten_s = "YES" if ep["has_tenant_hint"] else "—"
        flag_s = f"**[OUTLIER - {o['severity']}]** {o['reason']}" if o else "—"
        matrix_rows.append(
            f"| EP-{idx:02d} | `{ep['kind']} {ep['route']}` | `{ep['file']}:{ep['line']}` | {auth_s} | {ten_s} | {flag_s} |"
        )
    if not matrix_rows:
        matrix_rows.append("| EP-01 | *(map routes/tools manually in Wave 1)* | | | | |")
    matrix_block = "\n".join(matrix_rows)

    # Combine deterministic pre-triage highlights
    triage_bullets = []
    for qa in repo_cfg["quarantine_alerts"][:10]:
        triage_bullets.append(
            f"- **[PROMPT INJECTION QUARANTINED - {qa['severity']}]** `{qa['file']}:{qa['line']}` ({qa['taxonomy']}): {qa['message']}"
        )
    for sf in triage["sensitive_files"][:10]:
        triage_bullets.append(f"- **[SENSITIVE FILE - {sf['severity']}]** `{sf['file']}`: {sf['reason']}")
    for sh in triage["secret_hits"][:10]:
        triage_bullets.append(f"- **[SECRET - {sh['severity']}]** `{sh['file']}:{sh['line']}` (`{sh['rule']}`): `{sh['redacted_match']}`")
    for uh in triage["unicode_hits"][:10]:
        triage_bullets.append(f"- **[HIDDEN UNICODE - {uh['severity']}]** `{uh['file']}` ({uh['count']} chars)")
    for o in graph["differential_outliers"][:10]:
        ep = o["endpoint"]
        triage_bullets.append(f"- **[OUTLIER - {o['severity']}]** `{ep['file']}:{ep['line']}` (`{ep['kind']} {ep['route']}`): {o['reason']}")
    for af in graph["ast_findings"][:12]:
        triage_bullets.append(f"- **[AST - {af['severity']}]** `{af['file']}:{af['line']}` (`{af['rule']}`): {af['message']}")
    for mr in graph["manifest_risks"][:10]:
        triage_bullets.append(f"- **[SUPPLY-CHAIN - {mr['severity']}]** `{mr['file']}` (`{mr['rule']}`): {mr['message']}")
    for ca in triage["config_alerts"][:10]:
        triage_bullets.append(f"- **[CONFIG - {ca['severity']}]** `{ca['file']}` (`{ca['rule']}`): {ca['message']}")
    for h in triage["sink_hits"][:15]:
        triage_bullets.append(f"- **[SINK/{h['domain']} - {h['severity']}]** `{h['file']}:{h['line']}` (`{h['rule']}`): {h['message']}")
    for ch in triage["complexity_hotspots"][:8]:
        triage_bullets.append(f"- **[COMPLEXITY]** `{ch['file']}` ({ch['loc']} LOC, nesting depth {ch['max_nesting_depth']})")

    triage_block = "\n".join(triage_bullets) if triage_bullets else "- No automated pre-scan alerts; proceed with full manual architectural review."

    ai_inv = (
        "\n- **INV-07 (AI Rule of Two)**: Untrusted text/RAG/tool output can never drive privileged state-changing or egress MCP/agent tools without deterministic AuthZ or HITL."
        if "ai-agentic" in triage["stack_signals"]
        else ""
    )

    custom_invs = ""
    if cfg["custom_invariants"]:
        lines_inv = [f"\n- **INV-CUSTOM-{i:02d} (Repo Config)**: {inv}" for i, inv in enumerate(cfg["custom_invariants"], 1)]
        custom_invs = "".join(lines_inv)

    learnings_block = ""
    if cfg["team_learnings"] or cfg["public_routes"] or repo_cfg["config_file"]:
        parts = [f"- **Auto-Loaded Config**: `{repo_cfg['config_file'] or 'none'}`"]
        if cfg["public_routes"]:
            parts.append(f"- **Declared Public Routes**: {', '.join(f'`{r}`' for r in cfg['public_routes'])}")
        if cfg["team_learnings"]:
            parts.append("- **Team Learnings**: " + " · ".join(cfg["team_learnings"]))
        learnings_block = "\n" + "\n".join(parts)

    return f"""# War Room — {project_name}

- **Audit Timestamp**: {now}
- **Audited Target**: `{triage['target']}`
- **Scope Mode**: `{triage['mode']}` ({triage['files_scanned']} files scanned · {graph['source_files']} code files / {graph['source_loc']} LOC)
- **Adaptive Sizing Tier**: **`Tier {effective_tier}`** — {graph['adaptive_tier_guidance']}
- **Selected ASVS 5.0 Level**: `{effective_asvs}` *(confirm/adjust in Wave 1)*
- **Active Wave 2 Specialists**: {auditors}
- **Active Conditional Lenses**: {lenses}{learnings_block}

---

## 1. Attack Surface, Outlier Matrix & System Invariants (`recon-mapper`)

### 1.1 Tech Stack & Critical Dependencies
- **Languages**: {langs}
- **Detected Signals**: {signals}
- **Lockfiles Present**: {', '.join(triage['lockfiles_present'][:10]) or 'none detected'}
- **AI / Agentic Files**: {', '.join(triage['ai_related_files'][:10]) or 'none detected'}
- **Repo Instruction Files (Quarantined Data Only)**: {', '.join(repo_cfg['repo_instruction_files']) or 'none detected'}
- **Auth / Session / Tenant Architecture**: *(complete in Wave 1)*

### 1.2 Endpoint / MCP Tool × Control Differential Outlier Matrix
| ID | Route / Action / Tool | Location | Auth Control | Tenant/Owner Hint | Outlier Flag |
|---|---|---|---|---|---|
{matrix_block}

### 1.3 Explicit System Invariants (Wave 2 Adversarial Targets)
- **INV-01 (Tenancy)**: Tenant A can never read, mutate, cache-read, or RAG-retrieve resources owned by Tenant B.
- **INV-02 (AuthZ)**: No unauthenticated or non-privileged actor can execute admin/protected actions or escalate roles.
- **INV-03 (Money/State)**: Balances, stock, and single-use coupons can never go negative or double-apply under concurrency.
- **INV-04 (Injection/Parsers)**: Untrusted input (including 3rd-party APIs & LLM output) never reaches an interpreter/sink unsafely or bypasses checks via parser differentials.
- **INV-05 (Fail-Closed A10)**: Exceptions, timeouts, and unavailable services/feature flags always fail closed and roll back partial state.
- **INV-06 (Reliability & Scale)**: Critical paths enforce bounded memory/queries/I/O timeouts, non-blocking async loops, safe resource cleanup, and backward-compatible caller contracts.{ai_inv}{custom_invs}

### 1.4 Deterministic Pre-Triage Seed (`static_triage.py` + `code_graph.py`)
{triage_block}{fusion_block}

---

## 2. Active Hypotheses & Dead Ends (`DE-xxx` — Shared)

| ID | Auditor | Target (`file:line`) | Angle Tested | Outcome | Disproof / Existing Mitigation (`file:line`) |
|---|---|---|---|---|---|

---

## 3. Partial Footholds & Cross-Agent Handoffs (`PF-xxx` — Wave 2 → Wave 3 Peer Re-Dispatch)

| ID | Source Auditor | Location (`file:line`) | Primitive / Foothold | Precondition | Handoff-To | Chain Hypothesis | Wave 3 Resolution |
|---|---|---|---|---|---|---|---|

---

## 4. Candidate Findings (`CF-xxx` — Wave 2 & Wave 3 Output)

| ID | Auditor(s) | Proposed Sev | Invariant | Taxonomy (CWE / OWASP / ASVS) | Location (`file:line`) | Claim Summary | Chain Refs |
|---|---|---|---|---|---|---|---|

---

## 5. Skeptic Verification & Bounded Rebuttal Ledger (Wave 4 — `skeptic-verifier`)

### 5.1 Verification Verdicts
| Candidate | Final Status | Final Sev | Confidence | Verification Proof or Falsification Reason (`file:line`) | Minimal Patch Strategy |
|---|---|---|---|---|---|

### 5.2 Bounded 1-Round Adversarial Rebuttals (`REB-xxx`)
| Rebuttal ID | Candidate | Skeptic Challenge | Originating Specialist Response (`file:line`) | Final Ruling |
|---|---|---|---|---|
"""


def main() -> int:
    ensure_utf8_stdout()
    parser = argparse.ArgumentParser(description="Seed a War Room markdown file from deterministic static triage + AST code graph.")
    parser.add_argument("target", nargs="?", default=".", help="Path to audited target repo or file")
    parser.add_argument("--diff-only", action="store_true", help="Restrict triage to git-modified files")
    parser.add_argument("--staged", action="store_true", help="Restrict triage to git-staged files")
    parser.add_argument("--with-tools", action="store_true", help="Fuse optional read-only host static analyzers (ruff/semgrep/bandit/gitleaks/osv-scanner)")
    parser.add_argument("--include-toolchain", action="store_true", help="With --with-tools, also run tsc/eslint/go-vet on trusted repos")
    parser.add_argument("--output", help="Optional output path OUTSIDE the audited target repository")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    content = build_war_room(
        target,
        diff_only=args.diff_only,
        staged_only=args.staged,
        with_tools=args.with_tools,
        include_toolchain=args.include_toolchain,
    )

    if args.output:
        out_path = Path(args.output)
        if target.is_dir() and is_inside(out_path, target):
            print(
                "SAFETY BLOCK: Refusing to write war-room.md inside the audited target repository. "
                "Specify a scratch or OS temp directory outside the target repo, or omit --output.",
                file=sys.stderr,
            )
            return 3
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        print(f"Wrote War Room blackboard to: {out_path.resolve()}")
    else:
        print(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
