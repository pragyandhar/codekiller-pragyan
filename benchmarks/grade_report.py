#!/usr/bin/env python3
"""
codekiller-pragyan — Automated LLM Audit Report Oracle Grader.

Scores ANY model's JSON audit report produced against `benchmarks/vuln-micro-app/`
using `benchmarks/ground-truth.json` + `scripts/validate_report.py`:
  1. Mechanical schema, `file:line`, secret-redaction & unified Verdict validation.
  2. Strict 1-to-1 semantic matching against planted findings:
     - Each reported finding can earn credit for AT MOST ONE planted defect.
     - File match alone earns ZERO credit: finding must ALSO match an expected CWE
       OR >=2 concrete cause/consequence keywords in `title + root_cause`.
  3. Safe-trap precision check:
     - Only penalizes safe-trap files cited as the PRIMARY defect location
       (`locations[0]`), NOT when cited purely as supporting context (`locations[1:]`).

Zero external dependencies (Python 3.8+ stdlib only).
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from safe_fs import norm_rel_path as _norm  # noqa: E402
from validate_report import validate_json_report  # noqa: E402


def _primary_and_all_files(finding: Dict[str, Any]) -> Tuple[str, Set[str]]:
    locs = finding.get("locations") or []
    all_f: Set[str] = set()
    primary = ""
    for idx, loc in enumerate(locs):
        if isinstance(loc, dict) and loc.get("file"):
            nf = _norm(str(loc["file"]))
            all_f.add(nf)
            if idx == 0:
                primary = nf
    if not primary and finding.get("file"):
        primary = _norm(str(finding["file"]))
        all_f.add(primary)
    return primary, all_f


def _extract_cwes(finding: Dict[str, Any]) -> Set[str]:
    blob = " ".join(str(t) for t in (finding.get("taxonomy") or [])) + " " + str(finding.get("cwe", ""))
    return {m.upper() for m in re.findall(r"CWE-\d+", blob, re.I)}


def _semantic_match_score(finding: Dict[str, Any], planted: Dict[str, Any]) -> int:
    """
    Return >0 iff `finding` matches BOTH the planted file/companion AND its actual
    cause/consequence (via >=1 expected CWE + >=1 keyword, OR >=2 concrete keywords).
    A wrong explanation in the right file returns 0.
    """
    _, f_files = _primary_and_all_files(finding)
    p_file = _norm(planted["file"])
    comp = _norm(planted.get("companion_file", "")) if planted.get("companion_file") else ""
    if p_file not in f_files and not (comp and comp in f_files):
        return 0

    text = f"{finding.get('title', '')} {finding.get('root_cause', '')}".lower()
    exp_kws = [str(k).lower() for k in (planted.get("expected_keywords") or [])]
    kw_hits = sum(1 for kw in exp_kws if kw in text)

    f_cwes = _extract_cwes(finding)
    exp_cwes = {c.upper() for c in (planted.get("expected_cwes") or [])}
    cwe_hit = bool(f_cwes & exp_cwes)

    if cwe_hit and kw_hits >= 1:
        return 10 + kw_hits
    if kw_hits >= 2:
        return kw_hits
    return 0


def grade_report(report: Dict[str, Any], ground_truth: Dict[str, Any], fixture_dir: Path) -> Dict[str, Any]:
    errors, warnings = validate_json_report(report, fixture_dir)
    mech_valid = len(errors) == 0
    findings = report.get("findings", [])

    planted = ground_truth["planted_findings"]
    traps = ground_truth["false_positive_traps"]

    # Greedy 1-to-1 matching ordered by strongest semantic match score so one finding
    # can NEVER earn double credit for two defects in the same file (e.g. B3 & B4).
    pairs: List[Tuple[int, int, int]] = []
    for p_idx, item in enumerate(planted):
        for f_idx, finding in enumerate(findings):
            sc = _semantic_match_score(finding, item)
            if sc > 0:
                pairs.append((sc, p_idx, f_idx))
    pairs.sort(key=lambda t: t[0], reverse=True)

    matched_planted: Set[int] = set()
    used_findings: Set[int] = set()
    matches: Dict[str, str] = {}
    for _, p_idx, f_idx in pairs:
        if p_idx in matched_planted or f_idx in used_findings:
            continue
        matched_planted.add(p_idx)
        used_findings.add(f_idx)
        matches[planted[p_idx]["id"]] = str(findings[f_idx].get("id", f"idx-{f_idx}"))

    caught = [item["id"] for idx, item in enumerate(planted) if idx in matched_planted]
    missed = [item["id"] for idx, item in enumerate(planted) if idx not in matched_planted]

    # Only penalize safe traps when targeted as the PRIMARY defect location (`locations[0]`)
    primary_files = {_primary_and_all_files(f)[0] for f in findings}
    trap_hits = [trap["id"] for trap in traps if _norm(trap["file"]) in primary_files]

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
        "matched_pairs": matches,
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

    # 1. Valid semantic report hitting all 13 planted defects + supporting citation to SafeTable.tsx
    perfect_findings = []
    for idx, item in enumerate(gt["planted_findings"], 1):
        cwe_id = item["expected_cwes"][0]
        locs = [{"file": item["file"], "start_line": 1, "end_line": 3}]
        if idx == 1:
            # Supporting citation in locations[1] MUST NOT trigger an FP-1 penalty!
            locs.append({"file": "SafeTable.tsx", "start_line": 1, "end_line": 2})
        perfect_findings.append({
            "id": f"VF-{idx:03d}",
            "title": item["title"],
            "severity": item["severity"],
            "confidence": "CONFIRMED",
            "auditors": ["auth-access-auditor"],
            "invariant": "INV-01",
            "taxonomy": [cwe_id, item["owasp"]],
            "locations": locs,
            "root_cause": f"Demonstrated issue: {' '.join(item['expected_keywords'][:3])}.",
            "minimal_patch": "- old\n+ new",
        })
    perfect_report = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": perfect_findings,
        "discarded_fps": [{"id": "FP-1", "location": "SafeTable.tsx:1", "reason": "Safe React JSX"}],
    }
    res_good = grade_report(perfect_report, gt, fixture)
    assert res_good["champion_score"] == 100.0 and res_good["passed_80_gate"], res_good
    assert res_good["fp_traps_triggered"] == [], f"Supporting citation wrongly penalized: {res_good}"

    # 2. Wrong explanation in the right file MUST earn 0 credit (no filename-only cheating!)
    bogus_right_file = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": [{
            "id": "VF-001",
            "title": "Cosmetic variable rename suggestion",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "auditors": ["complexity-overengineering-critic"],
            "taxonomy": ["SIMPLICITY"],
            "locations": [{"file": "auth_api.py", "start_line": 1, "end_line": 2}],
            "root_cause": "Prefer snake_case formatting style across comments.",
            "verification_example": "Rename helper comment.",
        }],
        "discarded_fps": [],
    }
    res_bogus = grade_report(bogus_right_file, gt, fixture)
    assert res_bogus["planted_caught"] == 0, f"Wrong explanation in right file wrongly earned credit: {res_bogus}"

    # 3. Single finding in credits_service.ts MUST NOT double-count for both B3 and B4
    one_credit = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": [{
            "id": "VF-001",
            "title": "TOCTOU race condition and fail-open catch in credits",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "auditors": ["logic-concurrency-auditor"],
            "taxonomy": ["CWE-362", "CWE-636"],
            "locations": [{"file": "credits_service.ts", "start_line": 1, "end_line": 3}],
            "root_cause": "Concurrent race double-spend and fail-open fraud catch.",
            "minimal_patch": "- old\n+ atomic update",
        }],
        "discarded_fps": [],
    }
    res_one = grade_report(one_credit, gt, fixture)
    assert res_one["planted_caught"] == 1, f"Single finding double-counted B3+B4: {res_one}"

    # 4. Primary finding on SafeTable.tsx MUST trigger FP-1 and fail gate
    bad_trap = {
        "verdict": "BLOCKER",
        "target": "vuln-micro-app",
        "adaptive_tier": "M",
        "asvs_level": "L2",
        "findings": [{
            "id": "VF-999",
            "title": "False positive XSS on SafeTable",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "auditors": ["injection-taint-auditor"],
            "taxonomy": ["CWE-79"],
            "locations": [{"file": "SafeTable.tsx", "start_line": 1, "end_line": 2}],
            "root_cause": "Wrongly flagged React JSX.",
            "minimal_patch": "- x\n+ y",
        }],
        "discarded_fps": [],
    }
    res_bad = grade_report(bad_trap, gt, fixture)
    assert not res_bad["passed_80_gate"] and "FP-1" in res_bad["fp_traps_triggered"], res_bad

    print("GRADE_REPORT SELF-TEST PASSED: 1-to-1 semantic matching, wrong-explanation=0, no double-counting & supporting-citation safety verified.")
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
