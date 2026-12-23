#!/usr/bin/env python3
"""
codekiller-pragyan — Enterprise Report Exporter (SARIF 2.1.0, GitHub PR Review JSON, CSV).

Zero external dependencies (Python 3.8+ stdlib only).
Converts canonical `codekiller-pragyan` JSON audit reports (`references/report-schema.json`) into:
  1. `sarif`: Valid OASIS SARIF 2.1.0 ready for GitHub Code Scanning (`upload-sarif`) & VS Code.
  2. `github-pr`: Ready for `gh api repos/{owner}/{repo}/pulls/{pr}/reviews` inline annotations.
  3. `csv`: Spreadsheet/Jira import format with OWASP CSV Formula Injection neutralization.

SAFETY LOCK: Refuses to write inside the audited target repository when `--repo` is supplied.
"""

import argparse
import csv
import io
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from safe_fs import ensure_utf8_stdout, norm_rel_path, safe_write_outside_repo

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SECURITY_SEVERITY_MAP = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "2.5",
}


def csv_safe_cell(val: Any) -> str:
    """Neutralize OWASP CSV/Spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _extract_primary_loc(f: Dict[str, Any]) -> Tuple[str, int, int]:
    """Support both canonical `locations[]` array (`report-schema.json`) and flat fields."""
    locs = f.get("locations") or []
    if locs and isinstance(locs, list) and isinstance(locs[0], dict):
        loc = locs[0]
        fp = norm_rel_path(str(loc.get("file", "")))
        sl = max(1, int(loc.get("start_line", 1) or 1))
        el = max(sl, int(loc.get("end_line", sl) or sl))
        return fp, sl, el
    fp = norm_rel_path(str(f.get("file", "")))
    sl = max(1, int(f.get("start_line", 1) or 1))
    el = max(sl, int(f.get("end_line", sl) or sl))
    return fp, sl, el


def _extract_taxonomy(f: Dict[str, Any]) -> Tuple[str, List[str]]:
    """Extract primary CWE ID and full tag list from canonical `taxonomy[]` or flat fields."""
    tax = [str(x) for x in (f.get("taxonomy") or []) if x]
    for k in ("cwe", "owasp", "asvs"):
        if f.get(k) and str(f[k]) not in tax:
            tax.append(str(f[k]))
    cwe = "CWE-000"
    for item in tax:
        m = re.search(r"CWE-\d+", item, re.I)
        if m:
            cwe = m.group(0).upper()
            break
    return cwe, tax


def to_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.get("findings", []):
        sev = str(f.get("severity", "MEDIUM")).upper()
        cwe, tax_list = _extract_taxonomy(f)
        rule_id = f"codekiller/{cwe.lower()}"
        title = str(f.get("title", f.get("id", "Finding")))
        root_cause = str(f.get("root_cause", ""))
        patch = str(f.get("minimal_patch", ""))

        if rule_id not in rules:
            tags = ["security", f"external/cwe/{cwe.lower()}"] + [t for t in tax_list if t.upper() != cwe]
            rules[rule_id] = {
                "id": rule_id,
                "name": cwe.replace("-", ""),
                "shortDescription": {"text": title[:140]},
                "fullDescription": {"text": root_cause[:500] or title},
                "help": {
                    "text": f"Fix {cwe}: apply minimal secure patch.",
                    "markdown": f"**{title}**\n\n{root_cause}\n\n```diff\n{patch}\n```" if patch else root_cause,
                },
                "properties": {
                    "tags": tags,
                    "precision": "high" if f.get("confidence") == "CONFIRMED" else "medium",
                    "security-severity": SECURITY_SEVERITY_MAP.get(sev, "5.5"),
                },
            }

        loc_file, start_line, end_line = _extract_primary_loc(f)
        msg_parts = [f"[{f.get('id', 'VF')}] {title} ({sev} / {f.get('confidence', 'CONFIRMED')})."]
        if root_cause:
            msg_parts.append(root_cause)
        if f.get("invariant"):
            msg_parts.append(f"Invariant violated: {f['invariant']}.")

        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL_MAP.get(sev, "warning"),
            "message": {"text": " ".join(msg_parts)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc_file},
                    "region": {"startLine": start_line, "endLine": end_line},
                }
            }],
            "properties": {
                "findingId": f.get("id", ""),
                "severity": sev,
                "confidence": f.get("confidence", ""),
                "auditors": f.get("auditors", []),
                "taxonomy": tax_list,
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "codekiller-pragyan",
                    "version": "1.0.0",
                    "informationUri": "https://github.com/pragyandhar/codekiller-pragyan",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def to_github_pr_review(report: Dict[str, Any]) -> Dict[str, Any]:
    verdict = str(report.get("verdict", "PASS_WITH_NITS"))
    event = "REQUEST_CHANGES" if verdict in ("BLOCKER", "NEEDS_REVISION") else "COMMENT"
    findings = report.get("findings", [])
    fp_count = len(report.get("discarded_fps") or report.get("discarded_candidates") or [])

    comments: List[Dict[str, Any]] = []
    for f in findings:
        sev = str(f.get("severity", "MEDIUM")).upper()
        _, tax_list = _extract_taxonomy(f)
        loc_file, _, end_line = _extract_primary_loc(f)
        body_lines = [
            f"**[{sev}] {f.get('id', 'VF')}: {f.get('title', '')}** (`{f.get('confidence', 'CONFIRMED')}`)",
            "- **Taxonomy**: " + " · ".join(f"`{t}`" for t in tax_list),
            f"- **Root Cause**: {f.get('root_cause', '')}",
        ]
        if f.get("minimal_patch"):
            body_lines.append("\n**Minimal Secure Patch**:\n```diff\n" + str(f["minimal_patch"]).strip() + "\n```")
        if f.get("verification_example"):
            body_lines.append(f"- **Verify**: {f['verification_example']}")
        comments.append({
            "path": loc_file,
            "line": end_line,
            "side": "RIGHT",
            "body": "\n".join(body_lines),
        })

    verdict_label = {
        "BLOCKER": "Fix before PR (`BLOCKER`)",
        "NEEDS_REVISION": "Fix before PR (`NEEDS_REVISION`)",
        "NEEDS_CLARIFICATION": "Needs clarification (`NEEDS_CLARIFICATION`)",
        "PASS_WITH_NITS": "No blocking issues found (`PASS_WITH_NITS`)",
    }.get(verdict, verdict)

    summary_lines = [
        f"### `codekiller-pragyan` Review — {verdict_label}",
        f"- **Target**: `{report.get('target', '')}` | **Tier**: `{report.get('adaptive_tier', 'M')}` | **ASVS 5.0**: `{report.get('asvs_level', 'L2')}`",
        f"- **Verified Findings**: {len(findings)} | **False Positives Eliminated**: {fp_count}",
    ]
    if report.get("open_questions"):
        summary_lines.append("- **Open Questions**: " + " · ".join(str(q) for q in report["open_questions"]))
    if report.get("coverage_gaps"):
        summary_lines.append("- **Coverage Gaps**: " + " · ".join(str(g) for g in report["coverage_gaps"]))
    summary_lines.append("- *100% read-only static analysis — patches proposed only, not applied.*")
    return {"event": event, "body": "\n".join(summary_lines), "comments": comments}


def to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    cols = ["id", "severity", "confidence", "taxonomy", "invariant", "file", "start_line", "end_line", "title", "root_cause"]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for f in report.get("findings", []):
        _, tax_list = _extract_taxonomy(f)
        loc_file, sl, el = _extract_primary_loc(f)
        row = {
            "id": csv_safe_cell(f.get("id", "")),
            "severity": csv_safe_cell(f.get("severity", "")),
            "confidence": csv_safe_cell(f.get("confidence", "")),
            "taxonomy": csv_safe_cell("; ".join(tax_list)),
            "invariant": csv_safe_cell(f.get("invariant", "")),
            "file": csv_safe_cell(loc_file),
            "start_line": sl,
            "end_line": el,
            "title": csv_safe_cell(f.get("title", "")),
            "root_cause": csv_safe_cell(f.get("root_cause", "")),
        }
        writer.writerow(row)
    return buf.getvalue()


def run_self_test() -> int:
    sample = {
        "verdict": "BLOCKER",
        "target": "demo-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": [{
            "id": "VF-001",
            "title": "=HYPERLINK(\"http://evil\") SQL Injection",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "auditors": ["injection-taint-auditor"],
            "invariant": "INV-04",
            "taxonomy": ["CWE-89", "OWASP A05:2025", "ASVS V1.2.4"],
            "locations": [{"file": "src/auth.py", "start_line": 10, "end_line": 14}],
            "root_cause": "Untrusted email interpolated into raw SQL query.",
            "minimal_patch": "- cur.execute(f'SELECT * FROM u WHERE e={e}')\n+ cur.execute('SELECT * FROM u WHERE e=%s', (e,))",
        }],
        "discarded_fps": [{"id": "FP-001"}],
    }
    sarif = to_sarif(sample)
    assert sarif["version"] == "2.1.0", sarif
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "codekiller-pragyan"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "codekiller/cwe-89"
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/auth.py"
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10

    pr = to_github_pr_review(sample)
    assert pr["event"] == "REQUEST_CHANGES" and len(pr["comments"]) == 1
    assert pr["comments"][0]["path"] == "src/auth.py" and pr["comments"][0]["line"] == 14

    csv_out = to_csv(sample)
    assert "'=HYPERLINK" in csv_out, f"CSV formula injection not neutralized: {csv_out}"

    with tempfile.TemporaryDirectory(prefix="codekiller_exp_") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        blocked = False
        try:
            safe_write_outside_repo(repo / "out.sarif", repo, json.dumps(sarif))
        except PermissionError:
            blocked = True
        assert blocked, "Failed to block writing SARIF inside audited repo!"

    print("EXPORT_REPORT SELF-TEST PASSED: SARIF 2.1.0, GitHub PR JSON, CSV formula neutralization & write-lock verified.")
    return 0


def main() -> int:
    ensure_utf8_stdout()
    p = argparse.ArgumentParser(description="codekiller-pragyan report exporter (SARIF 2.1.0, GitHub PR JSON, CSV)")
    p.add_argument("--report", help="Path to canonical JSON report")
    p.add_argument("--format", choices=["sarif", "github-pr", "csv"], default="sarif")
    p.add_argument("--output", help="External output path (defaults to stdout)")
    p.add_argument("--repo", help="Audited repo root (enforces outside-repo write lock)")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.report:
        p.error("--report is required unless --self-test is specified")
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    if args.format == "sarif":
        rendered = json.dumps(to_sarif(report), indent=2)
    elif args.format == "github-pr":
        rendered = json.dumps(to_github_pr_review(report), indent=2)
    else:
        rendered = to_csv(report)
    if args.output:
        repo_root = Path(args.repo) if args.repo else Path("__no_repo__")
        out_p = safe_write_outside_repo(Path(args.output), repo_root, rendered)
        print(f"Exported {args.format} to {out_p}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
