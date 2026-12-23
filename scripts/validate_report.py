#!/usr/bin/env python3
"""
codekiller-pragyan — Mechanical Anti-Hallucination & Report Schema Validator.

Zero external dependencies (Python 3.8+ stdlib only).
Mechanically enforces 4 strict gates on final JSON or Markdown audit reports:
  1. Real File & Line Proof: Every cited `file:line` MUST exist inside the audited repo
     and fall within the file's real line count (eliminates LLM path/line hallucinations).
  2. Zero Raw Secret Leakage: Scans the entire report for unredacted live credentials.
  3. Schema & Evidence Completeness: Enforces required fields, valid severities/taxonomies,
     non-empty patches, and explicit external assumptions on `LIKELY` findings.
  4. Verdict Consistency: Mathematically checks that Verdict matches finding severities.
"""

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from safe_fs import is_within_root, norm_rel_path, safe_read_bytes
from static_triage import SECRET_RULES

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_CONFIDENCES = {"CONFIRMED", "LIKELY"}
VALID_VERDICTS = {"BLOCKER", "NEEDS_REVISION", "PASS_WITH_NITS"}
TAXONOMY_RE = re.compile(
    r"\b(?:CWE-\d+|A\d{2}:2025|V\d+\.\d+(?:\.\d+)?|API\d{1,2}|LLM\d{2}(?::2026)?|"
    r"AST\d{2}|CICD-SEC-\d{2}|MASVS-[A-Z]+|WSTG-[A-Z]+-\d+|CAPEC-\d+|BUG-[A-Z]+)\b"
)


def compute_expected_verdict(findings: List[Dict[str, Any]]) -> str:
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
        # Allow explicitly redacted placeholders (`****`)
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

        for field in ("title", "root_cause", "minimal_patch"):
            if not str(f.get(field, "")).strip():
                errors.append(f"{fid}: missing or empty `{field}`.")

        tax = f.get("taxonomy") or []
        if not tax or not any(TAXONOMY_RE.search(str(t)) for t in tax):
            errors.append(f"{fid}: `taxonomy` must contain at least one canonical ID (CWE/OWASP/ASVS/LLM/AST/CICD/BUG).")

        locs = f.get("locations") or []
        if not locs:
            errors.append(f"{fid}: must cite at least one verified location.")
        for loc in locs:
            rf = str(loc.get("file", ""))
            sl = int(loc.get("start_line", 0))
            el = int(loc.get("end_line", sl))
            errors.extend(f"{fid}: {e}" for e in verify_location(repo_root, rf, sl, el))

    expected = compute_expected_verdict(findings)
    if verdict in VALID_VERDICTS and verdict != expected:
        errors.append(f"Verdict mismatch: report states `{verdict}` but findings mathematically require `{expected}`.")

    if not report.get("discarded_fps") and len(findings) > 0:
        warnings.append("No `discarded_fps` logged — confirm `skeptic-verifier` actually checked framework safe defaults.")

    return errors, warnings


def validate_markdown_report(md_text: str, repo_root: Path) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    warnings: List[str] = []

    errors.extend(scan_report_for_raw_secrets(md_text))

    # Verify every `path/to/file.ext:L42` or `path/to/file.ext:42` or `:L42-L68` citation inside backticks
    loc_pat = re.compile(
        r"`([A-Za-z0-9_./-]+\.(?:py|js|jsx|ts|tsx|go|java|kt|cs|php|rb|rs|c|h|cpp|sol|tf|yml|yaml|json|md|sh|sql|rules)):L?(\d+)(?:-L?(\d+))?`"
    )
    checked = 0
    for m in loc_pat.finditer(md_text):
        rf = m.group(1)
        sl = int(m.group(2))
        el = int(m.group(3)) if m.group(3) else sl
        checked += 1
        errors.extend(verify_location(repo_root, rf, sl, el))

    if checked == 0:
        warnings.append("No backticked `file:line` citations found in Markdown report.")
    if "Safety Attestation" not in md_text and "read-only" not in md_text.lower():
        warnings.append("Report missing Zero-Harm read-only safety attestation.")

    return errors, warnings


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_valtest_") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "auth.py").write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")

        # 1. Valid report MUST pass
        good = {
            "verdict": "BLOCKER",
            "target": str(repo),
            "asvs_level": "L2",
            "adaptive_tier": "S",
            "findings": [
                {
                    "id": "VF-001",
                    "title": "Missing auth on export endpoint",
                    "severity": "CRITICAL",
                    "confidence": "CONFIRMED",
                    "auditors": ["auth-access-auditor"],
                    "taxonomy": ["CWE-306", "A01:2025", "V8.2.1"],
                    "locations": [{"file": "auth.py", "start_line": 2, "end_line": 4}],
                    "root_cause": "Route omits authentication dependency.",
                    "conceptual_path": ["Caller invokes GET /export without token."],
                    "minimal_patch": "+ user=Depends(get_current_user)",
                }
            ],
            "discarded_fps": [{"id": "FP-001", "location": "auth.py:1", "reason": "Safe default"}],
        }
        errs, _ = validate_json_report(good, repo)
        assert not errs, f"FAIL: Valid report rejected: {errs}"

        # 2. Hallucinated line number & non-existent file MUST fail
        bad_loc = json.loads(json.dumps(good))
        bad_loc["findings"][0]["locations"] = [{"file": "auth.py", "start_line": 999}]
        errs, _ = validate_json_report(bad_loc, repo)
        assert any("Hallucinated line number" in e for e in errs), f"FAIL: Hallucinated line not caught: {errs}"

        # 3. Unredacted raw secret MUST fail
        bad_sec = json.loads(json.dumps(good))
        bad_sec["findings"][0]["root_cause"] = "Leaked key sk_live_" + "1234567890abcdef123456"
        errs, _ = validate_json_report(bad_sec, repo)
        assert any("Unredacted secret" in e for e in errs), f"FAIL: Raw secret leak not caught: {errs}"

        # 4. Verdict mismatch MUST fail
        bad_verdict = json.loads(json.dumps(good))
        bad_verdict["verdict"] = "PASS_WITH_NITS"
        errs, _ = validate_json_report(bad_verdict, repo)
        assert any("Verdict mismatch" in e for e in errs), f"FAIL: Verdict mismatch not caught: {errs}"

        # 5. LIKELY without external_assumption MUST fail
        bad_likely = json.loads(json.dumps(good))
        bad_likely["findings"][0]["confidence"] = "LIKELY"
        errs, _ = validate_json_report(bad_likely, repo)
        assert any("external_assumption" in e for e in errs), f"FAIL: Missing external_assumption not caught: {errs}"

    print("VALIDATE_REPORT SELF-TEST PASSED: All 5 anti-hallucination, secret-leak & schema gates verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Mechanically validate a codekiller-pragyan audit report against the real repo.")
    parser.add_argument("--report", help="Path to JSON or Markdown report file")
    parser.add_argument("--repo", help="Path to audited repository root")
    parser.add_argument("--self-test", action="store_true", help="Run isolated verification tests")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.report or not args.repo:
        parser.error("Provide --report and --repo (or run --self-test).")

    report_path = Path(args.report)
    repo_root = Path(args.repo).resolve()
    text = report_path.read_text(encoding="utf-8")

    if report_path.suffix.lower() == ".json":
        errors, warnings = validate_json_report(json.loads(text), repo_root)
    else:
        errors, warnings = validate_markdown_report(text, repo_root)

    for w in warnings:
        print(f"WARNING: {w}")
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"VALIDATION FAILED ({len(errors)} error(s)).", file=sys.stderr)
        return 1
    print("VALIDATION PASSED: 0 errors (all cited files/lines verified, zero raw secrets).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
