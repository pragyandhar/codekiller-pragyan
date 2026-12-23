# Worked PR Review Examples (`codekiller-pragyan`)

Three concise, realistic PR review examples showing how `codekiller-pragyan` handles a **real regression**, a **clean change that looks suspicious**, and an **ambiguous requirement** — keeping output proportionate, evidence-backed, and honest about static-review limits.

---

## Example 1 — Real Functional Regression (Falsy `0` Default Trap)

**Diff snippet (`src/settings.ts`):**
```diff
- const interval = cfg.reminderMinutes !== undefined ? cfg.reminderMinutes : 15;
+ const interval = cfg.reminderMinutes || 15;
```

**Expected `codekiller-pragyan` Output:**
> **Verdict**: `NEEDS_REVISION` *(Fix before PR — 1 regression)*
> **Target & Scope**: Branch `feat/settings-cleanup` vs `main` (`a1b2c3d..f9e8d7c`) · Reviewed `src/settings.ts`, `src/scheduler.ts`, `tests/settings.test.ts` · *Static review only; tests not run.*
>
> ### [VF-001] Setting reminder interval to `0` ("Off") now schedules reminders every 15 minutes
> - **Severity**: `MEDIUM` | **Confidence**: `CONFIRMED` | **Auditor(s)**: `bug-reliability-hunter`
> - **Taxonomy**: `REGRESSION` · `BUG-FALSY-DEFAULT`
> - **Location**: `src/settings.ts:L42` *(supporting consumer: `src/scheduler.ts:L18`)*
> - **Root Cause & Trigger**: `src/scheduler.ts:L18` treats `0` as "reminders disabled." Changing the explicit `undefined` check to `cfg.reminderMinutes || 15` coerces falsy `0` to `15`, silently turning reminders back on for users who disabled them.
> - **How to Verify**: Pass `{ reminderMinutes: 0 }` (must yield `0`, no job scheduled) and `{}` (must yield `15`). The existing test in `tests/settings.test.ts:L24` only checks `30`, so it passes under both implementations.
> - **Minimal Secure Patch**:
>   ```diff
>   --- a/src/settings.ts
>   +++ b/src/settings.ts
>   - const interval = cfg.reminderMinutes || 15;
>   + const interval = cfg.reminderMinutes ?? 15;
>   ```

---

## Example 2 — Clean Change That Looks Suspicious (False-Positive Restraint)

**Diff snippet (`src/web/CustomerRow.tsx` + `src/api/cache.py`):**
- Renders untrusted `customer.displayName` inside JSX `<td>{customer.displayName}</td>`.
- Computes `hashlib.md5(serialized_body).hexdigest()` strictly as a non-security HTTP `ETag` cache validator.

**Expected `codekiller-pragyan` Output:**
> **Verdict**: `PASS_WITH_NITS` *(No blocking issues found)*
>
> Reviewed both changed files (`src/web/CustomerRow.tsx`, `src/api/cache.py`) and 2 unchanged callers (`src/web/CustomerTable.tsx`, `src/api/routes.py`). JSX text interpolation auto-escapes HTML entities (no XSS), and MD5 is used strictly for an HTTP cache ETag rather than credentials or integrity signing. Existing contracts preserved. Static review only; tests not run.

*(Why this matters: Zero empty tables, zero invented nitpicks, zero false blocks on safe framework defaults.)*

---

## Example 3 — Ambiguous Requirement (`NEEDS_CLARIFICATION`, No Speculative Patch)

**Diff snippet (`src/billing/retry.ts`):**
```diff
- const maxRetries = opts.maxRetries ?? 3;
+ const maxRetries = opts.maxRetries || 3;
```
*(Suppose neither the PR description, existing tests, nor callers establish whether `maxRetries: 0` intentionally disables retries or is reserved for "use default".)*

**Expected `codekiller-pragyan` Output:**
> **Verdict**: `NEEDS_CLARIFICATION`
>
> **Open Question:** In `src/billing/retry.ts:L14`, changing `?? 3` to `|| 3` causes `opts.maxRetries = 0` to retry 3 times instead of 0. Should `0` disable retries (making this a regression), or does a new requirement reserve `0` for "use the default of 3"?
>
> Reviewed `src/billing/retry.ts` and callers in `src/billing/checkout.ts` and `src/billing/webhooks.ts`. No other blocking issues identified. Static review only; tests not run.
