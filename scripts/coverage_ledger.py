#!/usr/bin/env python3
"""
codekiller-pragyan — Risk-Tiered File Coverage Ledger & Cross-Model Multi-Run Merger.

Zero external dependencies (Python 3.8+ stdlib only).
  1. Coverage Ledger (`--repo` + `--audited` / `--audited-files`): tracks audited vs
     unaudited files across Tier 1 (Critical), Tier 2 (Core), and Tier 3 (Low).
     Empty denominators return `null` (never a misleading 100%).
  2. Multi-Run Merger (`--merge`): merges 2+ JSON reports from independent runs on the
     SAME revision, preserves atomic `(severity, confidence)` judgments (never inflating
     HIGH/LIKELY + MEDIUM/CONFIRMED into HIGH/CONFIRMED), and boosts `corroborated_runs`.

100% read-only on target repository; refuses writing artifacts inside the target repo.
"""

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from baseline_manager import compute_fingerprint
from safe_fs import norm_rel_path, safe_iter_files, safe_read_bytes, safe_write_outside_repo
from static_triage import LOCKFILE_NAMES, MAX_FILE_BYTES, SKIP_DIRS
from validate_report import compute_expected_verdict

TIER1_PAT = re.compile(
    r"(?:auth|login|session|jwt|oauth|oidc|saml|rbac|acl|tenant|guard|middleware|policy|"
    r"payment|billing|credit|wallet|stripe|razorpay|webhook|checkout|mcp|agent|prompt|llm|rag|"
    r"dockerfile|docker-compose|\.github/workflows|\.gitlab-ci|terraform|\.tf$|k8s|kubernetes|"
    r"firestore\.rules|storage\.rules|rls|migration|schema\.prisma|models\.py|routes?\.|api/)",
    re.I,
)
TIER3_PAT = re.compile(r"(?:^|/|\\)(?:test|tests|__tests__|spec|docs|examples|stories|mocks|fixtures)(?:/|\\)|(?:\.css|\.scss|\.md|\.svg|\.txt)$", re.I)

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
CONF_RANK = {"CONFIRMED": 1, "LIKELY": 0}


def judgment_rank(severity: str, confidence: str) -> Tuple[int, int]:
    """Rank an atomic `(severity, confidence)` judgment without mixing fields across runs."""
    return (SEV_RANK.get(severity, 0), CONF_RANK.get(confidence, 0))


def classify_risk_tier(rel_posix: str) -> str:
    if TIER1_PAT.search(rel_posix):
        return "TIER_1_CRITICAL"
    if TIER3_PAT.search(rel_posix):
        return "TIER_3_LOW"
    return "TIER_2_CORE"


def load_audited_list_file(list_path: Path) -> Set[str]:
    """Read newline-delimited file paths (supports UTF-8 BOM on Windows and paths with spaces)."""
    out: Set[str] = set()
    for raw in list_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.add(line)
    return out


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
    t1_aud = tier_audited["TIER_1_CRITICAL"]
    t1_cov: Optional[float] = round((t1_aud / t1_tot) * 100, 1) if t1_tot > 0 else None

    all_tot = sum(tier_totals.values())
    all_aud = sum(tier_audited.values())
    all_cov: Optional[float] = round((all_aud / all_tot) * 100, 1) if all_tot > 0 else None

    if all_tot == 0:
        scope_status = "empty"
    elif all_aud == all_tot:
        scope_status = "complete"
    else:
        scope_status = "partial"

    missed_t1 = [e["file"] for e in entries if e["tier"] == "TIER_1_CRITICAL" and e["status"] != "AUDITED"]

    return {
        "target": str(root),
        "scope_status": scope_status,
        "total_files": all_tot,
        "audited_files": all_aud,
        "overall_coverage_pct": all_cov,
        "tier1_total": t1_tot,
        "tier1_audited": t1_aud,
        "tier1_coverage_pct": t1_cov,
        "missed_tier1_files": missed_t1,
        "escaping_symlinks": symlink_alerts,
        "entries": entries,
    }


def merge_audit_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Merge 2+ independent JSON audit reports from the SAME revision into one deduplicated,
    corroborated report without ever synthesizing unproved `(severity, confidence)` pairs.
    """
    if not runs:
        raise ValueError("At least one run report is required.")

    revisions = {str(r["revision"]).strip() for r in runs if str(r.get("revision", "")).strip()}
    if len(revisions) > 1:
        raise ValueError(
            f"Refusing to merge audit runs from different revisions: {sorted(revisions)}. "
            "All merged runs must inspect the exact same revision."
        )

    merged_by_fp: Dict[str, Dict[str, Any]] = {}
    discarded_fps: List[Dict[str, Any]] = []
    seen_fp_keys: Set[str] = set()
    open_questions: List[str] = []
    coverage_gaps: List[str] = []
    models: List[str] = []

    for r_idx, run in enumerate(runs, 1):
        run_label = str(run.get("run_id") or f"run-{r_idx}")
        if run.get("model"):
            models.append(str(run["model"]))
        for q in run.get("open_questions") or []:
            if str(q) not in open_questions:
                open_questions.append(str(q))
        for g in run.get("coverage_gaps") or []:
            if str(g) not in coverage_gaps:
                coverage_gaps.append(str(g))
        for fp_item in run.get("discarded_fps") or []:
            key = f"{fp_item.get('location')}|{fp_item.get('reason')}"
            if key not in seen_fp_keys:
                seen_fp_keys.add(key)
                discarded_fps.append(fp_item)

        for finding in run.get("findings") or []:
            locs = finding.get("locations") or [{}]
            primary_file = norm_rel_path(str(locs[0].get("file", "")))
            primary_excerpt = str(locs[0].get("code_excerpt") or f"L{locs[0].get('start_line', 0)}:{finding.get('title', '')}")
            primary_tax = str((finding.get("taxonomy") or ["unknown"])[0])
            fp = compute_fingerprint(primary_tax, primary_file, primary_excerpt)

            f_sev = str(finding.get("severity", "LOW"))
            f_conf = str(finding.get("confidence", "LIKELY"))
            judgment = {"run_id": run_label, "severity": f_sev, "confidence": f_conf}

            if fp not in merged_by_fp:
                copy_f = json.loads(json.dumps(finding))
                copy_f["corroborated_runs"] = 1
                copy_f["source_runs"] = [run_label]
                copy_f["supporting_judgments"] = [judgment]
                merged_by_fp[fp] = copy_f
            else:
                existing = merged_by_fp[fp]
                if run_label not in existing["source_runs"]:
                    existing["corroborated_runs"] += 1
                    existing["source_runs"].append(run_label)
                existing.setdefault("supporting_judgments", []).append(judgment)

                # Atomic judgment comparison: keep the stronger `(severity, confidence)` pair
                # intact — NEVER combine HIGH from one run with CONFIRMED from another!
                ex_rank = judgment_rank(existing.get("severity", "LOW"), existing.get("confidence", "LIKELY"))
                new_rank = judgment_rank(f_sev, f_conf)
                if new_rank > ex_rank:
                    existing["severity"] = f_sev
                    existing["confidence"] = f_conf
                    if f_conf == "LIKELY" and finding.get("external_assumption"):
                        existing["external_assumption"] = finding["external_assumption"]
                    elif f_conf == "CONFIRMED":
                        existing.pop("external_assumption", None)

                existing["auditors"] = sorted(set(existing.get("auditors", [])) | set(finding.get("auditors", [])))
                existing["taxonomy"] = sorted(set(existing.get("taxonomy", [])) | set(finding.get("taxonomy", [])))

    merged_findings = sorted(
        merged_by_fp.values(),
        key=lambda f: (judgment_rank(f.get("severity", "LOW"), f.get("confidence", "LIKELY")), f.get("corroborated_runs", 1)),
        reverse=True,
    )
    for idx, f in enumerate(merged_findings, 1):
        f["id"] = f"VF-{idx:03d}"

    base = runs[0]
    out: Dict[str, Any] = {
        "verdict": compute_expected_verdict(merged_findings, open_questions=open_questions, coverage_gaps=coverage_gaps),
        "target": base.get("target", ""),
        "asvs_level": base.get("asvs_level", "L2"),
        "adaptive_tier": base.get("adaptive_tier", "M"),
        "merged_run_count": len(runs),
        "models_used": sorted(set(models)),
        "findings": merged_findings,
        "discarded_fps": discarded_fps,
    }
    if revisions:
        out["revision"] = next(iter(revisions))
    if open_questions:
        out["open_questions"] = open_questions
    if coverage_gaps:
        out["coverage_gaps"] = coverage_gaps
    return out


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_covtest_") as tmp:
        root_tmp = Path(tmp)
        repo = root_tmp / "repo"
        repo.mkdir()
        (repo / "auth mw.py").write_text("def require_auth(): pass\n", encoding="utf-8")
        (repo / "billing.py").write_text("def charge(): pass\n", encoding="utf-8")
        (repo / "ui.css").write_text("body{}\n", encoding="utf-8")

        # 1. Coverage ledger supports --audited-files list with spaces in paths
        aud_list = root_tmp / "audited.txt"
        aud_list.write_text("auth mw.py\n# comment\n", encoding="utf-8")
        ledger = build_coverage_ledger(repo, audited_files=load_audited_list_file(aud_list))
        assert ledger["tier1_coverage_pct"] == 50.0, f"FAIL: Expected 50% Tier1 cov, got {ledger}"
        assert ledger["missed_tier1_files"] == ["billing.py"], f"FAIL: Missed Tier1 wrong: {ledger['missed_tier1_files']}"
        assert ledger["scope_status"] == "partial"

        # 2. Empty repo must report `scope_status == 'empty'` and `None` (NOT 100.0%)
        empty_repo = root_tmp / "empty_repo"
        empty_repo.mkdir()
        empty_ledger = build_coverage_ledger(empty_repo)
        assert empty_ledger["scope_status"] == "empty"
        assert empty_ledger["tier1_coverage_pct"] is None and empty_ledger["overall_coverage_pct"] is None, empty_ledger

        # 3. Atomic judgment merge: HIGH/LIKELY + MEDIUM/CONFIRMED MUST NOT become HIGH/CONFIRMED!
        f_r1 = {
            "id": "VF-001", "title": "IDOR on export", "severity": "HIGH", "confidence": "LIKELY",
            "external_assumption": "Assumes gateway does not enforce tenant scope.",
            "auditors": ["auth-access"], "taxonomy": ["CWE-639"],
            "locations": [{"file": "billing.py", "start_line": 1, "code_excerpt": "def charge(): pass"}],
            "root_cause": "Missing tenant filter.", "minimal_patch": "+ tenant filter",
        }
        f_r2 = json.loads(json.dumps(f_r1))
        f_r2["severity"] = "MEDIUM"
        f_r2["confidence"] = "CONFIRMED"
        f_r2.pop("external_assumption", None)

        merged = merge_audit_runs([
            {"run_id": "run-1", "revision": "abc123", "model": "gemini", "target": str(repo), "findings": [f_r1]},
            {"run_id": "run-2", "revision": "abc123", "model": "claude", "target": str(repo), "findings": [f_r2]},
        ])
        assert len(merged["findings"]) == 1
        mf = merged["findings"][0]
        assert mf["corroborated_runs"] == 2
        assert (mf["severity"], mf["confidence"]) == ("HIGH", "LIKELY"), f"Illegal synthetic confidence inflation: {mf}"
        assert len(mf["supporting_judgments"]) == 2
        assert merged["verdict"] == "NEEDS_REVISION"

        # 4. Refusing to merge different revisions
        mismatch_blocked = False
        try:
            merge_audit_runs([
                {"run_id": "r1", "revision": "abc123", "findings": []},
                {"run_id": "r2", "revision": "def456", "findings": []},
            ])
        except ValueError:
            mismatch_blocked = True
        assert mismatch_blocked, "FAIL: Allowed merging two different git revisions!"

    print("COVERAGE_LEDGER SELF-TEST PASSED: Spaces in --audited-files, null empty-scope, atomic judgments & revision lock verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build coverage ledgers or merge multiple codekiller-pragyan JSON runs.")
    parser.add_argument("--repo", help="Audited repository root")
    parser.add_argument("--audited", nargs="*", default=[], help="Audited relative file paths")
    parser.add_argument("--audited-files", help="Path to newline-delimited list of audited relative file paths")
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
        audited_set: Set[str] = set(args.audited or [])
        if args.audited_files:
            audited_set |= load_audited_list_file(Path(args.audited_files))
        ledger = build_coverage_ledger(repo, audited_files=audited_set)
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
