#!/usr/bin/env python3
"""
codekiller-pragyan — Automated LLM Audit Report Oracle Grader.

Scores ANY model's JSON audit report produced against `benchmarks/vuln-micro-app/`
using `benchmarks/ground-truth.json` + `scripts/validate_report.py`:
  - Mechanical schema/file:line/secret-redaction compliance
  - Planted finding Recall across all 13 multi-language security, bug & AI/injection cases
  - False-Positive Trap Avoidance across all 5 safe-default trap files
  - Composite Champion Score (0..100)

Zero external dependencies (Python 3.8+ stdlib only).
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from safe_fs import norm_rel_path as _norm  # noqa: E402
from validate_report import validate_json_report  # noqa: E402


def _extract_reported_files(findings: List[Dict[str, Any]]) -> Set[str]:
    files: Set[str] = set()
    for f in findings:
        for loc in f.get("locations") or []:
            if loc.get("file"):
                files.add(_norm(str(loc["file"])))
        if f.get("file"):
            files.add(_norm(str(f["file"])))
    return files


def grade_report(report: Dict[str, Any], ground_truth: Dict[str, Any], fixture_dir: Path) -> Dict[str, Any]:
    errors, warnings = validate_json_report(report, fixture_dir)
    mech_valid = len(errors) == 0
    findings = report.get("findings", [])
    reported_files = _extract_reported_files(findings)

    planted = ground_truth["planted_findings"]
    traps = ground_truth["false_positive_traps"]

    caught: List[str] = []
    missed: List[str] = []
    for item in planted:
        primary = _norm(item["file"])
        companion = _norm(item.get("companion_file", "")) if item.get("companion_file") else ""
        hit = primary in reported_files or (companion and companion in reported_files)
        if hit:
            caught.append(item["id"])
        else:
            missed.append(item["id"])

    trap_hits: List[str] = []
    for trap in traps:
        tfile = _norm(trap["file"])
        if tfile in reported_files:
            trap_hits.append(trap["id"])

    recall = len(caught) / max(1, len(planted))
    trap_clean_rate = (len(traps) - len(trap_hits)) / max(1, len(traps))
    mechanical_bonus = 15.0 if mech_valid else 0.0
    score = round(recall * 60.0 + trap_clean_rate * 25.0 + mechanical_bonus, 1)

    return {
        "mechanical_valid": mech_valid,
        "mechanical_errors": errors,
        "mechanical_warnings": warnings,
        "planted_total": len(planted),
        "planted_caught": len(caught),
        "caught_ids": caught,
        "missed_ids": missed,
        "recall_pct": round(recall * 100.0, 1),
        "fp_traps_total": len(traps),
        "fp_traps_triggered": trap_hits,
        "fp_avoidance_pct": round(trap_clean_rate * 100.0, 1),
        "champion_score": score,
        "passed_80_gate": mech_valid and score >= 80.0 and len(trap_hits) == 0,
    }


def run_self_test() -> int:
    gt = json.loads((ROOT / "benchmarks" / "ground-truth.json").read_text(encoding="utf-8"))
    fixture = ROOT / "benchmarks" / "vuln-micro-app"

    # 1. Construct a valid canonical report hitting all 13 planted files and 0 safe traps
    perfect_findings = []
    for idx, item in enumerate(gt["planted_findings"], 1):
        cwe_id = item["cwe"].split("/")[0].strip()
        perfect_findings.append({
            "id": f"VF-{idx:03d}",
            "title": item["title"],
            "severity": item["severity"],
            "confidence": "CONFIRMED",
            "auditors": ["auth-access-auditor"],
            "invariant": "INV-01",
            "taxonomy": [cwe_id, item["owasp"]],
            "locations": [{"file": item["file"], "start_line": 1, "end_line": 3}],
            "root_cause": "Synthetic oracle test case.",
            "minimal_patch": "- old\n+ new",
        })
    perfect_report = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": perfect_findings,
        "discarded_fps": [{"id": "FP-1", "reason": "Safe React JSX"}],
    }
    res_good = grade_report(perfect_report, gt, fixture)
    assert res_good["champion_score"] == 100.0 and res_good["passed_80_gate"], res_good

    # 2. Construct a sloppy report that triggers a safe trap and misses most flaws -> MUST fail gate
    bad_report = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": [
            perfect_findings[0],
            {
                "id": "VF-999",
                "title": "False positive XSS on SafeTable",
                "severity": "HIGH",
                "confidence": "CONFIRMED",
                "auditors": ["injection-taint-auditor"],
                "invariant": "INV-04",
                "taxonomy": ["CWE-79", "OWASP A05:2025"],
                "locations": [{"file": "SafeTable.tsx", "start_line": 1, "end_line": 2}],
                "root_cause": "Wrongly flagged React JSX.",
                "minimal_patch": "- x\n+ y",
            },
        ],
        "discarded_fps": [],
    }
    res_bad = grade_report(bad_report, gt, fixture)
    assert not res_bad["passed_80_gate"] and "FP-1" in res_bad["fp_traps_triggered"], res_bad

    print("GRADE_REPORT SELF-TEST PASSED: Perfect 100/100 oracle score & FP-trap gate rejection verified.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Grade an LLM audit JSON report against codekiller-pragyan ground-truth")
    p.add_argument("--report", help="Path to JSON audit report")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.report:
        p.error("--report is required unless --self-test is specified")
    gt = json.loads((ROOT / "benchmarks" / "ground-truth.json").read_text(encoding="utf-8"))
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    res = grade_report(report, gt, ROOT / "benchmarks" / "vuln-micro-app")
    print(json.dumps(res, indent=2))
    return 0 if res["passed_80_gate"] else 1


if __name__ == "__main__":
    sys.exit(main())
