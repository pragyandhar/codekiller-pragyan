#!/usr/bin/env python3
"""
codekiller-pragyan — Coverage Ledger & Multi-Run Audit Merger.

Zero external dependencies (Python 3.8+ stdlib only).
Inspired by enterprise audit harness rigor:
  1. Coverage Ledger: Risk-tiers every file in the audited repo (Tier 1 Critical / Tier 2 Logic / Tier 3 UI-Tests),
     tracks which files were actually AUDITED vs UNAUDITED, and flags any missed Tier 1 security file.
  2. Multi-Run Merger: Merges 2+ independent JSON audit runs (same model or cross-model: Gemini + Claude + Codex),
     deduplicates by stable content fingerprint, tags findings confirmed by >=2 runs as MULTI_RUN_CORROBORATED,
     and recomputes the canonical Verdict.
"""

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from baseline_manager import compute_fingerprint
from safe_fs import norm_rel_path, safe_iter_files, safe_read_bytes, safe_write_outside_repo
from static_triage import LOCKFILE_NAMES, MAX_FILE_BYTES, SKIP_DIRS
from validate_report import compute_expected_verdict

TIER1_PAT = re.compile(
    r"(?:auth|login|session|jwt|oauth|oidc|saml|rbac|acl|tenant|guard|middleware|policy|"
    r"payment|billing|credit|wallet|stripe|razorpay|webhook|checkout|mcp|agent|prompt|llm|rag|"
    r"dockerfile|docker-compose|\.github/workflows|\.gitlab-ci|terraform|\.tf$|k8s|kubernetes|"
    r"firestore\.rules|storage\.rules|nginx\.conf|vercel\.json|next\.config|permissions|"
    r"\.cursorrules|CLAUDE\.md|AGENTS\.md|SKILL\.md)",
    re.I,
)
TIER3_PAT = re.compile(
    r"(?:^|/)(?:test|tests|__tests__|spec|specs|fixtures|mocks|docs|storybook)/|"
    r"\.(?:test|spec)\.[a-z]+$|\.(?:css|scss|less|svg|png|jpg|md)$",
    re.I,
)

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def classify_risk_tier(rel_posix: str) -> str:
    if TIER1_PAT.search(rel_posix):
        return "TIER_1_CRITICAL"
    if TIER3_PAT.search(rel_posix):
        return "TIER_3_LOW"
    return "TIER_2_CORE"


def build_coverage_ledger(repo_root: Path, audited_files: Optional[Set[str]] = None) -> Dict[str, Any]:
    root = repo_root.resolve()
    files, symlink_alerts = safe_iter_files(root, skip_dirs=SKIP_DIRS)
    audited_norm = {norm_rel_path(f) for f in (audited_files or set())}

    entries: List[Dict[str, Any]] = []
    tier_totals = {"TIER_1_CRITICAL": 0, "TIER_2_CORE": 0, "TIER_3_LOW": 0}
    tier_audited = {"TIER_1_CRITICAL": 0, "TIER_2_CORE": 0, "TIER_3_LOW": 0}

    for fpath in files:
        if fpath.name in LOCKFILE_NAMES:
            continue
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        raw = safe_read_bytes(fpath, root, MAX_FILE_BYTES)
        if raw is None or b"\x00" in raw[:4096]:
            continue
        loc = len(raw.decode("utf-8", errors="replace").splitlines())
        tier = classify_risk_tier(rel)
        status = "AUDITED" if rel in audited_norm else "UNAUDITED"
        tier_totals[tier] += 1
        if status == "AUDITED":
            tier_audited[tier] += 1
        entries.append({"file": rel, "tier": tier, "loc": loc, "status": status})

    t1_tot = tier_totals["TIER_1_CRITICAL"]
    t1_cov = round((tier_audited["TIER_1_CRITICAL"] / t1_tot) * 100, 1) if t1_tot else 100.0
    all_tot = sum(tier_totals.values())
    all_cov = round((sum(tier_audited.values()) / all_tot) * 100, 1) if all_tot else 100.0
    missed_t1 = [e["file"] for e in entries if e["tier"] == "TIER_1_CRITICAL" and e["status"] != "AUDITED"]

    return {
        "target": str(root),
        "total_files": all_tot,
        "overall_coverage_pct": all_cov,
        "tier1_coverage_pct": t1_cov,
        "missed_tier1_files": missed_t1,
        "escaping_symlinks": symlink_alerts,
        "entries": entries,
    }


def merge_audit_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge 2+ independent JSON audit reports into one deduplicated, corroborated report."""
    if not runs:
        raise ValueError("At least one run report is required.")

    merged_by_fp: Dict[str, Dict[str, Any]] = {}
    discarded_fps: List[Dict[str, Any]] = []
    seen_fp_keys: Set[str] = set()
    models: List[str] = []

    for r_idx, run in enumerate(runs, 1):
        if run.get("model"):
            models.append(str(run["model"]))
        for fp_item in run.get("discarded_fps") or []:
            key = f"{fp_item.get('location')}|{fp_item.get('reason')}"
            if key not in seen_fp_keys:
                seen_fp_keys.add(key)
                discarded_fps.append(fp_item)

        for finding in run.get("findings") or []:
            locs = finding.get("locations") or [{}]
            primary_file = str(locs[0].get("file", ""))
            primary_excerpt = str(locs[0].get("code_excerpt", f"L{locs[0].get('start_line', 0)}"))
            primary_tax = str((finding.get("taxonomy") or ["unknown"])[0])
            fp = compute_fingerprint(primary_tax, primary_file, primary_excerpt)

            if fp not in merged_by_fp:
                copy_f = json.loads(json.dumps(finding))
                copy_f["corroborated_runs"] = 1
                copy_f["source_runs"] = [run.get("run_id", f"run-{r_idx}")]
                merged_by_fp[fp] = copy_f
            else:
                existing = merged_by_fp[fp]
                run_label = run.get("run_id", f"run-{r_idx}")
                if run_label not in existing["source_runs"]:
                    existing["corroborated_runs"] += 1
                    existing["source_runs"].append(run_label)
                # Keep higher severity & CONFIRMED over LIKELY
                if SEV_RANK.get(finding.get("severity", "LOW"), 0) > SEV_RANK.get(existing.get("severity", "LOW"), 0):
                    existing["severity"] = finding["severity"]
                if finding.get("confidence") == "CONFIRMED":
                    existing["confidence"] = "CONFIRMED"
                # Union auditors & taxonomy tags
                existing["auditors"] = sorted(set(existing.get("auditors", [])) | set(finding.get("auditors", [])))
                existing["taxonomy"] = sorted(set(existing.get("taxonomy", [])) | set(finding.get("taxonomy", [])))

    merged_findings = sorted(
        merged_by_fp.values(),
        key=lambda f: (SEV_RANK.get(f.get("severity", "LOW"), 0), f.get("corroborated_runs", 1)),
        reverse=True,
    )
    for idx, f in enumerate(merged_findings, 1):
        f["id"] = f"VF-{idx:03d}"

    base = runs[0]
    return {
        "verdict": compute_expected_verdict(merged_findings),
        "target": base.get("target", ""),
        "asvs_level": base.get("asvs_level", "L2"),
        "adaptive_tier": base.get("adaptive_tier", "M"),
        "merged_run_count": len(runs),
        "models_used": sorted(set(models)),
        "findings": merged_findings,
        "discarded_fps": discarded_fps,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_covtest_") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "auth_mw.py").write_text("def require_auth(): pass\n", encoding="utf-8")
        (repo / "billing.py").write_text("def charge(): pass\n", encoding="utf-8")
        (repo / "ui.css").write_text("body{}\n", encoding="utf-8")

        # 1. Coverage ledger must flag missed Tier 1 file (`billing.py`)
        ledger = build_coverage_ledger(repo, audited_files={"auth_mw.py"})
        assert ledger["tier1_coverage_pct"] == 50.0, f"FAIL: Expected 50% Tier1 cov, got {ledger}"
        assert ledger["missed_tier1_files"] == ["billing.py"], f"FAIL: Missed Tier1 wrong: {ledger['missed_tier1_files']}"

        # 2. Multi-run merger must deduplicate overlapping finding -> corroborated_runs == 2 AND keep unique finding
        f_shared = {
            "id": "VF-001", "title": "IDOR on export", "severity": "HIGH", "confidence": "LIKELY",
            "auditors": ["auth-access"], "taxonomy": ["CWE-639"],
            "locations": [{"file": "billing.py", "start_line": 1, "code_excerpt": "def charge(): pass"}],
            "root_cause": "Missing tenant filter.", "conceptual_path": ["Call export"], "minimal_patch": "+ tenant filter",
        }
        f_shared_r2 = json.loads(json.dumps(f_shared))
        f_shared_r2["severity"] = "CRITICAL"
        f_shared_r2["confidence"] = "CONFIRMED"
        f_unique_r2 = {
            "id": "VF-002", "title": "Auth bypass", "severity": "MEDIUM", "confidence": "CONFIRMED",
            "auditors": ["auth-access"], "taxonomy": ["CWE-306"],
            "locations": [{"file": "auth_mw.py", "start_line": 1, "code_excerpt": "def require_auth(): pass"}],
            "root_cause": "Bypass.", "conceptual_path": ["Call route"], "minimal_patch": "+ check",
        }
        merged = merge_audit_runs([
            {"run_id": "run-gemini", "model": "gemini", "target": str(repo), "findings": [f_shared]},
            {"run_id": "run-claude", "model": "claude", "target": str(repo), "findings": [f_shared_r2, f_unique_r2]},
        ])
        assert len(merged["findings"]) == 2, f"FAIL: Expected 2 merged findings, got {len(merged['findings'])}"
        assert merged["findings"][0]["corroborated_runs"] == 2 and merged["findings"][0]["severity"] == "CRITICAL"
        assert merged["verdict"] == "BLOCKER"

    print("COVERAGE_LEDGER SELF-TEST PASSED: Tier 1 coverage enforcement & 2-run cross-model corroboration verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build coverage ledgers or merge multiple codekiller-pragyan JSON runs.")
    parser.add_argument("--repo", help="Audited repository root (for --build-ledger)")
    parser.add_argument("--audited", nargs="*", default=[], help="List of audited relative file paths")
    parser.add_argument("--merge", nargs="+", help="Paths to 2+ JSON audit reports to merge")
    parser.add_argument("--output", help="Optional output path OUTSIDE the audited target repo")
    parser.add_argument("--self-test", action="store_true", help="Run isolated self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.merge:
        runs = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.merge]
        out_obj = merge_audit_runs(runs)
        out_str = json.dumps(out_obj, indent=2)
        if args.output:
            target = Path(out_obj.get("target") or ".")
            safe_write_outside_repo(Path(args.output), target, out_str)
            print(f"Wrote merged report to: {args.output}")
        else:
            print(out_str)
        return 0

    if args.repo:
        repo = Path(args.repo)
        ledger = build_coverage_ledger(repo, audited_files=set(args.audited))
        out_str = json.dumps(ledger, indent=2)
        if args.output:
            safe_write_outside_repo(Path(args.output), repo, out_str)
            print(f"Wrote coverage ledger to: {args.output}")
        else:
            print(out_str)
        return 0

    parser.error("Provide --repo, --merge, or --self-test.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
