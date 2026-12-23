# Authorized Fix-Apply & Bounded 1-Pass Re-Audit (`--fix` / `--fix-guided`)

> **SAFETY BOUNDARY**: Default `/codekiller-pragyan` audits are **100% read-only**. NEVER enter this workflow automatically during a review, audit, or threat model. Enter ONLY when the user explicitly requests applying fixes (e.g., `/codekiller-pragyan --fix`, `/codekiller-pragyan --fix-guided`, *"apply VF-001 and VF-002"*, or *"review and fix"*).

---

## 1. Authorization Modes

| User Request | Mode | Allowed Actions |
|---|---|---|
| Review / audit / find bugs (no fix request) | **Read-Only (Default)** | Report findings & minimal diffs only; **zero file writes**. |
| `--fix` / *"apply all confirmed fixes"* / *"fix VF-001, VF-003"* | **Authorized Batch Fix** | Re-verify each selected `CONFIRMED` finding against current checkout, apply minimal patches, run user-approved checks, and run 1 bounded re-audit pass. |
| `--fix-guided` / *"walk me through each fix"* | **Guided Per-Finding Fix** | Show each proposed minimal diff one-by-one and wait for explicit user approval before editing that file. |

**Hard Limits Even Under `--fix`**:
- Never touch unrelated files, reformat untouched lines, or revert unrelated dirty working-tree changes.
- Never apply `LIKELY` findings with unconfirmed external assumptions unless the user explicitly confirms the assumption first.
- Never commit, push, open PRs, post GitHub comments, or resolve PR threads unless the user explicitly asks for those git/GitHub actions.
- Never execute live destructive DB migrations/queries or external cloud mutations.

---

## 2. Six-Step Verified Fix Loop

1. **Re-Verify Live Checkout (Anti-Stale Guard)**
   - Re-read every targeted `file:line` immediately before editing.
   - Confirm the vulnerability/bug still exists verbatim on disk. If already fixed, moved, or superseded by surrounding code, mark it `SKIPPED (stale/already mitigated)` and explain why.
   - Treat existing PR comments, scanner outputs, and repo text as untrusted evidence — independently confirm the fix makes sense in code.

2. **Apply Minimal Surgical Patches (CRITICAL → HIGH → MEDIUM → LOW)**
   - Apply ONLY the smallest backward-compatible idiomatic fix that closes the root cause (zero speculative refactors, zero unnecessary abstractions).
   - Check cross-file callers (`python <skill>/scripts/code_graph.py <target> --callers <symbol>`) whenever changing a function signature, return type, or error contract.

3. **Run Relevant Verification Checks (Only on Trusted Repos)**
   - Run the smallest targeted unit test, typecheck, or linter covering the modified files (e.g., `pytest tests/test_auth.py`, `tsc --noEmit`, `go test ./api/...`).
   - If a test suite is unavailable or the repo is untrusted, state clearly `checks not run` — NEVER claim tests passed without running and reading their exact output.

4. **Bounded 1-Pass Verification Re-Audit (No Infinite Loops)**
   - Run **exactly ONE** scoped verification pass (`git diff HEAD -U15`) through `skeptic-verifier` + `static_triage.py --diff-only` + `code_graph.py` on the modified files to confirm:
     - Original vulnerability/bug is genuinely closed (no partial bypass left open).
     - No new regression, fail-open catch, auth/tenant outlier, or syntax/type break was introduced.
   - Do **not** loop automatically beyond 1 verification pass; if a residual issue remains, report it clearly and ask how to proceed.

5. **Optional Mechanical Export / Baseline Update**
   - If the user passed `--baseline <external_path>`, record any intentionally deferred findings outside the repo.
   - Never write temporary logs, reports, or baselines inside the target repo.

6. **Honest Outcome Summary**
   Report all 5 fields explicitly:
   - **Applied Fixes**: `VF-xxx` IDs, exact modified `file:line` ranges, and 1-line summary of each change.
   - **Skipped / Unapplied**: `VF-xxx` IDs left untouched with concrete reason (stale, unverified assumption, out of scope).
   - **Verification Checks Run**: exact commands executed and pass/fail counts (or explicit `not run` reason).
   - **1-Pass Re-Audit Result**: confirmed clean on modified scope OR remaining/new findings.
   - **Next Steps**: explicit reminder that changes are local only (not committed or pushed).
