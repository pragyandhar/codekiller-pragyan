#!/usr/bin/env python3
"""
codekiller-pragyan — Mechanical Anti-Hallucination & Safety Report Validator.

Zero external dependencies (Python 3.8+ stdlib only).
Validates a final audit report (JSON or Markdown) against the actual target repo:
  1. Verifies EVERY cited `file:line` exists inside the repo and line <= file LOC.
  2. Rejects any unredacted raw secret accidentally pasted into the report.
  3. Validates canonical JSON schema fields, taxonomy tags, and `LIKELY` assumptions.
  4. Enforces ONE unified Verdict policy across SKILL.md, validation, coverage & exports:
     - `BLOCKER`             (Fix before PR): >=1 CRITICAL OR >=1 CONFIRMED HIGH
     - `NEEDS_REVISION`      (Fix before PR): no BLOCKER, and (>=1 LIKELY HIGH OR >=1 MEDIUM)
     - `NEEDS_CLARIFICATION` : no BLOCKER/NEEDS_REVISION, and non-empty open_questions or coverage_gaps
     - `PASS_WITH_NITS`      (No blocking issues found): LOW only or zero findings

100% read-only. Never modifies the target repository or the report.
"""

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from safe_fs import is_within_root, norm_rel_path, safe_read_bytes
from static_triage import SECRET_RULES

VALID_VERDICTS = {"BLOCKER", "NEEDS_REVISION", "NEEDS_CLARIFICATION", "PASS_WITH_NITS"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_CONFIDENCES = {"CONFIRMED", "LIKELY"}

# Accepts both security standards AND general code-review defect categories
TAXONOMY_RE = re.compile(
    r"(?:CWE-\d+|OWASP|A0[1-9]|A10|ASVS|V\d+\.\d+|API\d+|LLM\d+|AST\d+|CICD-SEC-\d+|MASVS|CAPEC-\d+|WSTG-|BUG-|"
    r"REGRESSION|CONTRACT|COMPAT|CONCURRENCY|DATA_LOSS|TEST_GAP|PERFORMANCE|UI_A11Y|SIMPLICITY|BUILD|OPERABILITY)",
    re.I,
)


def compute_expected_verdict(
    findings: List[Dict[str, Any]],
    open_questions: Optional[List[Any]] = None,
    coverage_gaps: Optional[List[Any]] = None,
) -> str:
    """Single source-of-truth Verdict computation shared by validator, merger, and exporter."""
    has_blocker = any(
        f.get("severity") == "CRITICAL"
        or (f.get("severity") == "HIGH" and f.get("confidence") == "CONFIRMED")
        for f in findings
    )
    if has_blocker:
        return "BLOCKER"
    has_revision = any(f.get("severity") in ("HIGH", "MEDIUM") for f in findings)
    if has_revision:
        return "NEEDS_REVISION"
    if (open_questions and len(open_questions) > 0) or (coverage_gaps and len(coverage_gaps) > 0):
        return "NEEDS_CLARIFICATION"
    return "PASS_WITH_NITS"


def verify_location(repo_root: Path, rel_file: str, start_line: int, end_line: int) -> List[str]:
    errs: List[str] = []
    norm = norm_rel_path(rel_file)
    fpath = (repo_root / norm).resolve()
    if not is_within_root(fpath, repo_root):
        errs.append(f"Path `{rel_file}` escapes audited repository root.")
        return errs
    if not fpath.exists() or not fpath.is_file():
        errs.append(f"Hallucinated file path: `{rel_file}` does not exist in `{repo_root}`.")
        return errs
    raw = safe_read_bytes(fpath, repo_root, max_bytes=5_000_000)
    if raw is None:
        errs.append(f"Could not safely read `{rel_file}`.")
        return errs
    line_count = len(raw.decode("utf-8", errors="replace").splitlines())
    if start_line < 1 or start_line > line_count:
        errs.append(f"Hallucinated line number: `{rel_file}:{start_line}` (file has only {line_count} lines).")
    if end_line < start_line or end_line > line_count:
        errs.append(f"Invalid line range `{rel_file}:{start_line}-{end_line}` (file has {line_count} lines).")
    return errs


def scan_report_for_raw_secrets(text: str) -> List[str]:
    leaks: List[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "****" in line or "<redacted>" in line or "[REDACTED" in line:
            continue
        for rule_id, pat in SECRET_RULES:
            if pat.search(line):
                leaks.append(f"Unredacted secret ({rule_id}) detected in report at line {lineno}! Redact before publishing.")
                break
    return leaks


def validate_json_report(report: Dict[str, Any], repo_root: Path) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    warnings: List[str] = []

    raw_text = json.dumps(report)
    errors.extend(scan_report_for_raw_secrets(raw_text))

    for req in ("verdict", "target", "asvs_level", "adaptive_tier", "findings"):
        if req not in report:
            errors.append(f"Missing required top-level field: `{req}`.")

    verdict = report.get("verdict")
    if verdict not in VALID_VERDICTS:
        errors.append(f"Invalid verdict `{verdict}`; must be one of {sorted(VALID_VERDICTS)}.")

    findings = report.get("findings", [])
    if not isinstance(findings, list):
        errors.append("`findings` must be a list.")
        return errors, warnings

    seen_ids = set()
    for idx, f in enumerate(findings):
        fid = f.get("id", f"index-{idx}")
        if fid in seen_ids:
            errors.append(f"Duplicate finding ID `{fid}`.")
        seen_ids.add(fid)

        sev = f.get("severity")
        conf = f.get("confidence")
        if sev not in VALID_SEVERITIES:
            errors.append(f"{fid}: invalid severity `{sev}`.")
        if conf not in VALID_CONFIDENCES:
            errors.append(f"{fid}: invalid confidence `{conf}`.")
        if conf == "LIKELY" and not str(f.get("external_assumption", "")).strip():
            errors.append(f"{fid}: `LIKELY` finding MUST state `external_assumption` explicitly.")

        for field in ("title", "root_cause"):
            if not str(f.get(field, "")).strip():
                errors.append(f"{fid}: missing or empty `{field}`.")

        has_patch = bool(str(f.get("minimal_patch", "")).strip())
        has_verify = bool(str(f.get("verification_example", "")).strip())
        if not has_patch and not has_verify:
            errors.append(f"{fid}: must provide at least one of `minimal_patch` or `verification_example`.")

        tax = f.get("taxonomy") or []
        if not tax or not any(TAXONOMY_RE.search(str(t)) for t in tax):
            errors.append(
                f"{fid}: `taxonomy` must contain at least one canonical security or PR defect ID "
                "(CWE/OWASP/ASVS/LLM/AST/CICD/BUG/REGRESSION/CONTRACT/COMPAT/CONCURRENCY/TEST_GAP/PERFORMANCE/UI_A11Y)."
            )

        locs = f.get("locations") or []
        if not locs:
            errors.append(f"{fid}: must cite at least one verified location.")
        for loc in locs:
            rf = str(loc.get("file", ""))
            sl = int(loc.get("start_line", 0))
            el = int(loc.get("end_line", sl))
            errors.extend(f"{fid}: {e}" for e in verify_location(repo_root, rf, sl, el))

    expected = compute_expected_verdict(
        findings,
        open_questions=report.get("open_questions"),
        coverage_gaps=report.get("coverage_gaps"),
    )
    if verdict in VALID_VERDICTS and verdict != expected:
        errors.append(f"Verdict mismatch: report states `{verdict}` but findings/gaps mathematically require `{expected}`.")

    if not report.get("discarded_fps") and len(findings) > 0:
        warnings.append("No `discarded_fps` logged — confirm `skeptic-verifier` checked framework safe defaults.")

    return errors, warnings


def validate_markdown_report(md_text: str, repo_root: Path) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    warnings: List[str] = []

    errors.extend(scan_report_for_raw_secrets(md_text))

    loc_pat = re.compile(
        r"`([A-Za-z0-9_./-]+\.(?:py|js|jsx|ts|tsx|go|java|kt|cs|php|rb|rs|c|h|cpp|sol|tf|yml|yaml|json|md|sh|sql|rules)):L?(\d+)(?:-L?(\d+))?`"
    )
    checked = 0
    for m in loc_pat.finditer(md_text):
        rf = m.group(1)
        sl = int(m.group(2))
        el = int(m.group(3)) if m.group(3) else sl
        errors.extend(verify_location(repo_root, rf, sl, el))
        checked += 1

    if checked == 0:
        warnings.append("No `path/to/file.ext:L#` citations found to verify in Markdown report.")

    return errors, warnings


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_valtest_") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("def a():\n    return 1\n\ndef b():\n    return 2\n", encoding="utf-8")
        (repo / "settings.ts").write_text("export const interval = raw || 15;\n", encoding="utf-8")

        # 1. Valid security JSON report passes cleanly
        good = {
            "verdict": "BLOCKER",
            "target": str(repo),
            "asvs_level": "L2",
            "adaptive_tier": "S",
            "findings": [{
                "id": "VF-001",
                "title": "Unauthenticated export",
                "severity": "CRITICAL",
                "confidence": "CONFIRMED",
                "auditors": ["auth-access"],
                "taxonomy": ["CWE-306", "A01:2025"],
                "locations": [{"file": "app.py", "start_line": 1, "end_line": 2}],
                "root_cause": "Missing auth guard on export route.",
                "conceptual_path": ["Call /export without cookie"],
                "minimal_patch": "+ require_auth()",
            }],
            "discarded_fps": [{"id": "FP-1", "location": "app.py:4", "reason": "Safe helper"}],
        }
        errs, _ = validate_json_report(good, repo)
        assert not errs, f"FAIL: Valid security report failed: {errs}"

        # 2. Valid general PR regression report with verification_example & REGRESSION taxonomy passes
        pr_good = {
            "verdict": "NEEDS_REVISION",
            "target": str(repo),
            "asvs_level": "L1",
            "adaptive_tier": "S",
            "findings": [{
                "id": "VF-001",
                "title": "Off (0) now falls back to 15-minute reminders",
                "severity": "MEDIUM",
                "confidence": "CONFIRMED",
                "auditors": ["bug-reliability-hunter"],
                "taxonomy": ["REGRESSION"],
                "locations": [{"file": "settings.ts", "start_line": 1, "end_line": 1}],
                "root_cause": "Using `|| 15` replaces valid 0 ('Off') with 15.",
                "verification_example": "Use `raw ?? 15`; verify 0 yields 0 and undefined yields 15.",
            }],
            "discarded_fps": [],
        }
        errs_pr, _ = validate_json_report(pr_good, repo)
        assert not errs_pr, f"FAIL: Valid PR review report failed: {errs_pr}"

        # 3. NEEDS_CLARIFICATION when zero blockers/revisions but open_questions present
        clarify = {
            "verdict": "NEEDS_CLARIFICATION",
            "target": str(repo),
            "asvs_level": "L1",
            "adaptive_tier": "S",
            "open_questions": ["Should interval=0 mean Off or use the 15-minute default?"],
            "findings": [],
        }
        errs_cl, _ = validate_json_report(clarify, repo)
        assert not errs_cl, f"FAIL: NEEDS_CLARIFICATION failed: {errs_cl}"

        # 4. Hallucinated line number must fail
        bad_line = json.loads(json.dumps(good))
        bad_line["findings"][0]["locations"][0]["start_line"] = 99
        errs2, _ = validate_json_report(bad_line, repo)
        assert any("Hallucinated line number" in e for e in errs2), f"FAIL: Did not catch line 99: {errs2}"

        # 5. Unredacted secret in report must fail
        bad_sec = json.loads(json.dumps(good))
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        bad_sec["findings"][0]["root_cause"] = f"Leaked key {fake_aws} in config."
        errs3, _ = validate_json_report(bad_sec, repo)
        assert any("Unredacted secret" in e for e in errs3), f"FAIL: Did not catch secret leak: {errs3}"

        # 6. Verdict mismatch must fail
        bad_verdict = json.loads(json.dumps(good))
        bad_verdict["verdict"] = "PASS_WITH_NITS"
        errs4, _ = validate_json_report(bad_verdict, repo)
        assert any("Verdict mismatch" in e for e in errs4), f"FAIL: Did not catch verdict mismatch: {errs4}"

        # 7. Markdown validator catches hallucinated file
        md_errs, _ = validate_markdown_report("Found bug in `ghost_file.py:L10` and `app.py:L2`.", repo)
        assert any("ghost_file.py" in e for e in md_errs), f"FAIL: MD validator missed ghost file: {md_errs}"

    print("VALIDATE_REPORT SELF-TEST PASSED: All 7 anti-hallucination, secret-leak, PR-taxonomy & unified Verdict gates verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a codekiller-pragyan report against the real target repository.")
    parser.add_argument("--report", help="Path to JSON or Markdown report file")
    parser.add_argument("--repo", help="Path to audited repository root")
    parser.add_argument("--self-test", action="store_true", help="Run isolated self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.report or not args.repo:
        parser.error("Provide --report and --repo, or --self-test.")

    rep_path = Path(args.report)
    repo_root = Path(args.repo).resolve()
    text = rep_path.read_text(encoding="utf-8", errors="replace")

    if rep_path.suffix.lower() == ".json":
        errors, warnings = validate_json_report(json.loads(text), repo_root)
    else:
        errors, warnings = validate_markdown_report(text, repo_root)

    for w in warnings:
        print(f"WARN: {w}", file=sys.stderr)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)

    if errors:
        print(f"REPORT VALIDATION FAILED ({len(errors)} error(s)).", file=sys.stderr)
        return 1

    print(f"REPORT VALIDATION PASSED ({len(warnings)} warning(s)).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
