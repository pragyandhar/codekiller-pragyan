#!/usr/bin/env python3
"""
Automated deterministic benchmark runner for `codekiller-pragyan`.
Runs `static_triage.py`, `code_graph.py`, and `config_loader.py` against
`benchmarks/vuln-micro-app/` and asserts 25/25 planted multi-language security,
production-bug & prompt-injection checks with ZERO false positives on 5 safe traps.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from code_graph import build_code_graph  # noqa: E402
from config_loader import load_repo_config  # noqa: E402
from static_triage import scan_target  # noqa: E402


def main() -> int:
    fixture = ROOT / "benchmarks" / "vuln-micro-app"
    triage = scan_target(fixture)
    graph = build_code_graph(fixture)
    cfg = load_repo_config(fixture)

    # 1. Assert deterministic multi-language recall across all planted fixtures
    outlier_routes = {o["endpoint"]["route"] for o in graph["differential_outliers"]}
    ast_rules = {f["rule"] for f in graph["ast_findings"]}
    man_rules = {m["rule"] for m in graph["manifest_risks"]}
    sink_rules = {s["rule"] for s in triage["sink_hits"]}
    quarantine_files = {q["file"] for q in cfg["quarantine_alerts"]}

    # Security, AI & CI/CD checks (B1-B7)
    assert "/invoices/{invoice_id}/export" in outlier_routes, f"B1 Python outlier missed: {outlier_routes}"
    assert "ast-js-fail-open-catch" in ast_rules or "fail-open-catch" in sink_rules, f"B4 fail-open missed: {ast_rules}"
    assert "tf-imdsv1-public" in sink_rules, f"B5 IMDSv1 missed: {sink_rules}"
    assert "ast-py-missing-http-timeout" in ast_rules, f"B5 missing HTTP timeout missed: {ast_rules}"
    assert "ast-py-unbounded-llm-loop" in ast_rules, f"B6 unbounded LLM loop missed: {ast_rules}"
    assert "gha-pr-target" in sink_rules and "gha-expr-injection" in sink_rules, f"B7 CI PPE missed: {sink_rules}"
    assert "npm-lifecycle-script" in man_rules, f"B7 postinstall missed: {man_rules}"
    assert "ai-surface-auditor" in triage["recommended_auditors"], "AI auditor not auto-activated!"
    assert "bug-reliability-hunter" in triage["recommended_auditors"], "Bug hunter not auto-activated!"

    # Python & Node/TS production bug, reliability & performance checks (B8-B9)
    for expected_bug in (
        "ast-py-mutable-default",
        "ast-py-finally-return-break",
        "ast-py-sync-call-in-async",
        "ast-py-unclosed-open",
        "ast-py-io-in-loop",
        "ast-py-mutate-while-iterating",
        "ast-js-sync-io-in-async",
        "ast-js-await-in-loop",
        "ast-js-unbounded-cache",
    ):
        assert expected_bug in ast_rules, f"B8/B9 production bug missed: {expected_bug} (got {ast_rules})"

    # Multi-language Go, Java/Spring, React & Prompt-Injection Quarantine checks (B10-B13)
    assert "/api/admin/audit-log" in outlier_routes, f"B10 Go auth outlier missed: {outlier_routes}"
    assert "ast-go-sqli-sprintf" in ast_rules, f"B10 Go SQLi missed: {ast_rules}"
    assert "ast-go-ignored-error" in ast_rules, f"B10 Go ignored error missed: {ast_rules}"
    assert "/api/orders/refund-all" in outlier_routes, f"B11 Spring auth outlier missed: {outlier_routes}"
    assert "ast-java-sqli-concat" in ast_rules, f"B11 Java SQLi missed: {ast_rules}"
    assert "ast-java-empty-catch" in ast_rules, f"B11 Java empty catch missed: {ast_rules}"
    assert "ast-react-useeffect-no-cleanup" in ast_rules, f"B12 React useEffect cleanup missed: {ast_rules}"
    assert "AGENTS.md" in quarantine_files, f"B13 AGENTS.md prompt-injection quarantine missed: {quarantine_files}"

    # 2. Assert ZERO false-positive hits on all 5 safe traps
    flagged_files = (
        {h["file"] for h in triage["sink_hits"]}
        | {h["file"] for h in triage["secret_hits"]}
        | {h["file"] for h in graph["ast_findings"]}
    )
    for safe_file in ("SafeTable.tsx", "safe_queries.py", "public_config.ts", "safe_io.py", "SafeEffect.tsx"):
        assert safe_file not in flagged_files, f"FALSE POSITIVE triggered on safe trap {safe_file}!"

    print(
        "DETERMINISTIC BENCHMARK PASSED: 25/25 planted multi-language checks caught "
        "(Python/TS/React/Go/Java/Terraform/GHA/npm/Prompt-Injection) and 0/5 false positives on safe traps."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
