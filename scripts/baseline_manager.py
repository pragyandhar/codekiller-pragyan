#!/usr/bin/env python3
"""
codekiller-pragyan — Audit Baseline & Delta Memory Manager.

Zero external dependencies (Python 3.8+ stdlib only).
Purpose:
  - Persists sanitized Architecture Facts and content-anchored fingerprints of
    previously adjudicated False Positives (FP) / Accepted Risks OUTSIDE the audited repo.
  - Suppresses unchanged FPs on recurring PR audits while AUTOMATICALLY RE-OPENING
    any suppressed item if the underlying code snippet changes!
"""

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List


def is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def compute_fingerprint(rule_or_cwe: str, rel_file: str, code_excerpt: str) -> str:
    """Stable content-anchored hash that automatically invalidates if the code changes."""
    norm_path = rel_file.replace("\\", "/").strip()
    norm_code = " ".join(code_excerpt.strip().split())
    payload = f"{rule_or_cwe.strip().lower()}|{norm_path}|{norm_code}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:20]


def load_baseline(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"version": "1.0.0", "architecture_facts": {}, "adjudications": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def save_baseline(path: Path, data: Dict[str, Any], target_repo: Path, allow_in_repo: bool = False) -> None:
    if not allow_in_repo and target_repo.is_dir() and is_inside(path, target_repo):
        raise PermissionError(
            "SAFETY BLOCK: Refusing to write baseline inside the audited target repo. "
            "Store outside the repo or pass --allow-in-repo explicitly."
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def filter_against_baseline(findings: List[Dict[str, Any]], baseline: Dict[str, Any]) -> Dict[str, Any]:
    """Classify incoming findings into NEW/REOPENED vs SUPPRESSED_UNCHANGED."""
    adjudications = baseline.get("adjudications", {})
    active: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    reopened: List[Dict[str, Any]] = []

    # Index prior records by (rule, file) to detect code-mutation reopenings
    prior_by_loc = {}
    for fp, rec in adjudications.items():
        prior_by_loc[(rec.get("rule"), rec.get("file"))] = (fp, rec)

    for item in findings:
        rule = str(item.get("rule", item.get("cwe", "unknown")))
        rel_file = str(item.get("file", "")).replace("\\", "/")
        excerpt = str(item.get("code_excerpt", ""))
        fp = compute_fingerprint(rule, rel_file, excerpt)
        enriched = dict(item, fingerprint=fp)

        if fp in adjudications:
            rec = adjudications[fp]
            enriched["baseline_status"] = rec.get("status", "SUPPRESSED")
            enriched["baseline_reason"] = rec.get("reason", "")
            suppressed.append(enriched)
        elif (rule, rel_file) in prior_by_loc:
            enriched["baseline_status"] = "REOPENED_CODE_CHANGED"
            reopened.append(enriched)
            active.append(enriched)
        else:
            enriched["baseline_status"] = "NEW"
            active.append(enriched)

    return {
        "architecture_facts": baseline.get("architecture_facts", {}),
        "active_findings": active,
        "reopened_findings": reopened,
        "suppressed_unchanged": suppressed,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_baseline_test_") as tmp:
        root = Path(tmp)
        repo = root / "target_repo"
        repo.mkdir()
        baseline_file = root / "external_baseline.json"

        # 1. Verify safety block refuses writing inside audited repo
        blocked = False
        try:
            save_baseline(repo / "baseline.json", {}, repo, allow_in_repo=False)
        except PermissionError:
            blocked = True
        assert blocked, "FAIL: Safety block did not refuse in-repo baseline write!"

        # 2. Record an adjudicated False Positive
        fp1 = compute_fingerprint("CWE-79", "web/Row.tsx", "<td>{row.name}</td>")
        base = {
            "version": "1.0.0",
            "architecture_facts": {"auth_middleware": "src/mw/auth.ts:14", "db_rls": "enabled"},
            "adjudications": {
                fp1: {"rule": "CWE-79", "file": "web/Row.tsx", "status": "FALSE_POSITIVE", "reason": "React JSX auto-escapes"}
            },
        }
        save_baseline(baseline_file, base, repo)
        loaded = load_baseline(baseline_file)

        # 3. Same code -> suppressed; mutated code -> automatically REOPENED!
        res_same = filter_against_baseline(
            [{"rule": "CWE-79", "file": "web/Row.tsx", "code_excerpt": "<td>{row.name}</td>"}],
            loaded,
        )
        assert len(res_same["suppressed_unchanged"]) == 1 and len(res_same["active_findings"]) == 0, "FAIL: Unchanged FP not suppressed!"

        res_mutated = filter_against_baseline(
            [{"rule": "CWE-79", "file": "web/Row.tsx", "code_excerpt": "<td dangerouslySetInnerHTML={{__html: row.name}} />"}],
            loaded,
        )
        assert len(res_mutated["reopened_findings"]) == 1 and len(res_mutated["active_findings"]) == 1, "FAIL: Mutated code did not re-open suppressed finding!"

    print("BASELINE_MANAGER SELF-TEST PASSED: Safety block, suppression, and code-change auto-reopen verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage codekiller-pragyan audit baselines and delta suppression.")
    parser.add_argument("--baseline", help="Path to external baseline JSON file")
    parser.add_argument("--findings", help="Path to JSON file containing candidate findings list")
    parser.add_argument("--self-test", action="store_true", help="Run isolated self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.baseline or not args.findings:
        parser.error("Provide --baseline and --findings (or run --self-test).")

    base = load_baseline(Path(args.baseline))
    incoming = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings_list = incoming if isinstance(incoming, list) else incoming.get("findings", [])
    result = filter_against_baseline(findings_list, base)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
