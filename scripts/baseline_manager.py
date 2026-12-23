#!/usr/bin/env python3
"""
codekiller-pragyan — Content-Anchored Audit Baseline & Delta Memory Manager.

Zero external dependencies (Python 3.8+ stdlib only).
Supports BOTH canonical nested `report-schema.json` findings (`locations[]`, `taxonomy[]`)
AND flat finding dictionaries. Never collapses two distinct issues in the same file, and
never silently suppresses an item with missing location fields.

SAFETY LOCK: Refuses writing baseline files inside the audited target repository.
"""

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from safe_fs import is_within_root, norm_rel_path, safe_write_outside_repo


def is_inside(child: Path, parent: Path) -> bool:
    return is_within_root(child, parent)


def compute_fingerprint(rule: str, rel_file: str, code_excerpt: str) -> str:
    """Content-anchored SHA-256 fingerprint (first 16 hex chars) immune to line-number drift."""
    normalized_code = " ".join(code_excerpt.strip().split())
    payload = f"{rule.strip().lower()}|{norm_rel_path(rel_file)}|{normalized_code}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def extract_finding_identity(item: Dict[str, Any]) -> Tuple[str, str, str]:
    """
    Extract `(rule, rel_file, anchor_excerpt)` from either canonical nested
    `report-schema.json` structure or flat dicts without losing distinctness.
    """
    # Rule / taxonomy
    tax = item.get("taxonomy") or []
    rule = str(item.get("rule") or item.get("cwe") or (tax[0] if tax else "") or "unknown").strip()

    # File + excerpt (canonical nested `locations[]` takes precedence)
    locs = item.get("locations") or []
    rel_file = ""
    excerpt = ""
    start_line = ""
    if locs and isinstance(locs, list) and isinstance(locs[0], dict):
        loc0 = locs[0]
        rel_file = norm_rel_path(str(loc0.get("file", "")))
        excerpt = str(loc0.get("code_excerpt", "")).strip()
        if loc0.get("start_line") is not None:
            start_line = str(loc0.get("start_line"))
    else:
        rel_file = norm_rel_path(str(item.get("file", "")))
        excerpt = str(item.get("code_excerpt", "")).strip()
        if item.get("start_line") is not None:
            start_line = str(item.get("start_line"))

    # If code_excerpt is omitted, disambiguate using start_line + title so two
    # distinct findings in the same file never collide into one fingerprint.
    if not excerpt:
        title = str(item.get("title", "")).strip()
        parts = [p for p in (f"L{start_line}" if start_line else "", title) if p]
        excerpt = "|".join(parts)

    return rule, rel_file, excerpt


def load_baseline(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"version": "1.0.0", "architecture_facts": {}, "adjudications": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def save_baseline(path: Path, data: Dict[str, Any], target_repo: Path, allow_in_repo: bool = False) -> None:
    safe_write_outside_repo(path, target_repo, json.dumps(data, indent=2, sort_keys=True), allow_in_repo=allow_in_repo)


def filter_against_baseline(findings: List[Dict[str, Any]], baseline: Dict[str, Any]) -> Dict[str, Any]:
    """Classify incoming findings into NEW/REOPENED vs SUPPRESSED_UNCHANGED."""
    adjudications = baseline.get("adjudications", {})
    active: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    reopened: List[Dict[str, Any]] = []

    prior_by_loc = {}
    for fp, rec in adjudications.items():
        prior_by_loc[(str(rec.get("rule", "")).strip().lower(), norm_rel_path(str(rec.get("file", ""))))] = (fp, rec)

    for item in findings:
        rule, rel_file, excerpt = extract_finding_identity(item)
        # Missing location/content fields must NEVER silently hide an issue
        if not rel_file or not excerpt:
            enriched = dict(item, fingerprint="", baseline_status="NEW_UNFINGERPRINTED")
            active.append(enriched)
            continue

        fp = compute_fingerprint(rule, rel_file, excerpt)
        enriched = dict(item, fingerprint=fp)

        if fp in adjudications:
            rec = adjudications[fp]
            enriched["baseline_status"] = rec.get("status", "SUPPRESSED")
            enriched["baseline_reason"] = rec.get("reason", "")
            suppressed.append(enriched)
        elif (rule.lower(), rel_file) in prior_by_loc:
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

        # 1. Safety block refuses writing inside audited repo
        blocked = False
        try:
            save_baseline(repo / "baseline.json", {}, repo, allow_in_repo=False)
        except PermissionError:
            blocked = True
        assert blocked, "FAIL: Safety block did not refuse in-repo baseline write!"

        # 2. Canonical nested finding suppression + distinctness of 2 issues in same file
        fp1 = compute_fingerprint("CWE-79", "web/Row.tsx", "<td>{row.name}</td>")
        base = {
            "version": "1.0.0",
            "architecture_facts": {"auth_middleware": "src/mw/auth.ts:14"},
            "adjudications": {
                fp1: {"rule": "CWE-79", "file": "web/Row.tsx", "status": "FALSE_POSITIVE", "reason": "React JSX auto-escapes"}
            },
        }
        save_baseline(baseline_file, base, repo)
        loaded = load_baseline(baseline_file)

        res1 = filter_against_baseline(
            [
                {
                    "id": "VF-001",
                    "title": "JSX table cell",
                    "taxonomy": ["CWE-79"],
                    "locations": [{"file": "web/Row.tsx", "start_line": 12, "code_excerpt": "<td>{row.name}</td>"}],
                },
                {
                    "id": "VF-002",
                    "title": "Second distinct issue in same file without excerpt",
                    "taxonomy": ["CWE-89"],
                    "locations": [{"file": "web/Row.tsx", "start_line": 40}],
                },
                {
                    "id": "VF-003",
                    "title": "Third distinct issue in same file without excerpt",
                    "taxonomy": ["CWE-89"],
                    "locations": [{"file": "web/Row.tsx", "start_line": 55}],
                },
                {
                    "id": "VF-004",
                    "title": "Missing file must never be silently suppressed",
                    "taxonomy": ["CWE-79"],
                    "locations": [],
                },
            ],
            loaded,
        )
        assert len(res1["suppressed_unchanged"]) == 1, f"Expected canonical nested FP suppressed: {res1}"
        assert len(res1["active_findings"]) == 3, f"Expected 3 active findings: {res1}"
        fps_active = [f["fingerprint"] for f in res1["active_findings"][:2]]
        assert fps_active[0] != fps_active[1], f"Distinct findings in same file collided: {fps_active}"
        assert res1["active_findings"][2]["baseline_status"] == "NEW_UNFINGERPRINTED"

        # 3. Mutated code automatically reopens previously suppressed finding
        res2 = filter_against_baseline(
            [{
                "id": "VF-001",
                "title": "Changed to innerHTML",
                "taxonomy": ["CWE-79"],
                "locations": [{"file": "web/Row.tsx", "start_line": 12, "code_excerpt": "dangerouslySetInnerHTML={{__html: row.name}}"}],
            }],
            loaded,
        )
        assert len(res2["reopened_findings"]) == 1 and len(res2["suppressed_unchanged"]) == 0, f"FAIL: Did not reopen mutated code: {res2}"

    print("BASELINE_MANAGER SELF-TEST PASSED: Safety block, nested canonical findings, same-file distinctness & code-change reopen verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage external codekiller-pragyan audit baselines.")
    parser.add_argument("--baseline", help="Path to external baseline JSON file")
    parser.add_argument("--repo", default=".", help="Path to audited target repo (used for safety write-block)")
    parser.add_argument("--filter", dest="findings_json", help="Filter incoming findings JSON file against baseline")
    parser.add_argument("--self-test", action="store_true", help="Run isolated self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.baseline:
        parser.error("--baseline is required unless --self-test is used.")

    base = load_baseline(Path(args.baseline))
    if args.findings_json:
        raw_in = json.loads(Path(args.findings_json).read_text(encoding="utf-8"))
        incoming = raw_in.get("findings", raw_in) if isinstance(raw_in, dict) else raw_in
        result = filter_against_baseline(incoming, base)
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(base, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
