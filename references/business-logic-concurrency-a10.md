# Domain Playbook: Business Logic, Concurrency & OWASP A10:2025

**Assigned Auditor**: `logic-concurrency-auditor`  
**Standards Grounding**: OWASP `A06:2025`, `A08:2025`, **`A10:2025` (Mishandling of Exceptional Conditions)** · ASVS 5.0 `V2`, `V15.3`–`V15.4`, `V16.5` · API `API4`, `API6` · WSTG `CONF-13`, `BUSL-01`–`11` · CAPEC `26`, `74`, `554`

---

## 1. Re-Derive Security-Relevant Values Server-Side (`V2.2`, `A06:2025`)

Apply the **"Dishonest User" exercise** to every workflow: assume the caller modifies every parameter, skips any UI step, replays any request, and fires 50 concurrent requests simultaneously.

- **Prices, Totals, Quantities & Discounts (`V2.2.1`, `V1.4.2`)**:
  - NEVER accept `price`, `total`, `discountAmount`, `fee`, `tax`, `currency`, `planTier`, or `queuePriority` from client payloads. Look up authoritative catalog prices server-side by `itemId`.
  - Bound EVERY numeric input: `quantity > 0 && quantity <= MAX_QTY`, `Number.isSafeInteger` / `isFinite`, reject `NaN`, `Infinity`, negative quantities (negative-qty cart/refund arbitrage!), and floating-point drift on money (use integer minor units / `Decimal`, never IEEE-754 `float` for currency!).
- **Cross-Field & Business-Meaning Invariants (`V2.2.3`)**:
  - Enforce `startDate <= endDate`, `refundAmount <= capturedAmount - alreadyRefunded`, `discount <= subtotal`, currency match between order and payment intent, and non-self-referral (`referrerId !== userId`).
- **Strict Type Discipline (`V15.3.5`)**:
  - Reject loose equality/truthiness on security flags (`if (req.body.verified)` where `"false"` is truthy in JS/Python!), validate `JSON.parse` output shapes, and guard against HTTP Parameter Pollution (`?id=1&id=2` becoming an array in Express/Node or merged `req.param()` / `request.values`, `V15.3.7`).

---

## 2. Explicit State Machines & Workflow Integrity (`V2.3.1`, `API6`)

- **Step Skipping**: Every transition MUST validate the current persisted server state (`WHERE id = :id AND status = 'PENDING_PAYMENT'`), never rely on UI step flow or client-supplied hidden state (`step=3`, `isPaid=true`).
- **Payment & Webhook Verification (`A08:2025`, `V2.3.1`)**:
  - NEVER mark orders paid or grant entitlements from client redirect URLs (`?payment_status=success`). Confirm exclusively via server-side payment provider API lookup OR verified signed webhook.
  - **Inbound Webhooks**: Verify HMAC signature over the **raw unparsed request body** using constant-time comparison (`crypto.timingSafeEqual`, `hmac.compare_digest`) **before** any side effect; enforce timestamp replay window (e.g., ≤ 5 min) AND persist processed `event_id` with a `UNIQUE` constraint for idempotency.
- **Replay & Partial-State Expiry**: Reject replays of already-completed one-time steps (checkout confirm, voucher redeem, invite accept, withdrawal approve) and expire abandoned partial states (checkout holds, pending reservations — Denial of Inventory `WSTG-BUSL-11`).

---

## 3. Concurrency, TOCTOU Races & Atomicity (`V2.3.3`–`V2.3.4`, `V15.4`, `CWE-362`, `CAPEC-26`)

Hunt every **Read → Check → Write** sequence operating on a scarce or stateful resource (credits, wallet balance, inventory stock, seats, coupons, referral bonuses, withdrawal limits, MFA attempt counters, API quotas):

- **Vulnerable Pattern (Flag as HIGH/CRITICAL)**:
  ```text
  1. balance = db.getBalance(userId)
  2. if (balance < amount) throw InsufficientFunds
  3. db.updateBalance(userId, balance - amount)   // Race window: parallel requests all pass step 2!
  ```
- **Required Minimal Fixes**:
  - **Atomic conditional update**: `UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1 RETURNING balance` (check affected rows == 1), MongoDB `findOneAndUpdate({ _id, balance: { $gte: amt } }, { $inc: { balance: -amt } })`, Django `F('balance')` inside `filter(balance__gte=amt)`, or optimistic locking with a `version` column (`WHERE id = ? AND version = ?`).
  - **Row locks / Transactions**: Wrap multi-step state transitions (debit → credit → ledger entry; deduct credits → create job) inside a single DB transaction (`prisma.$transaction`, `SELECT ... FOR UPDATE`, Django `transaction.atomic()` + `select_for_update()`, Firestore `runTransaction`).
  - **Idempotency Keys**: External side-effecting calls (charges, payouts, emails, queue publishes) MUST carry an idempotency key persisted atomically so retries / duplicate webhook deliveries never double-charge or double-credit.
  - **In-process concurrency**: Check shared mutable module-level globals/dicts/caches across async requests (Node/FastAPI/Go goroutines without mutex) causing cross-request state bleeding.

---

## 4. Abuse-Friendly Flows & Resource Limits (`V2.4.1`, `API4`, `API6`)

- **Per-user & global business caps (`V2.3.2`)**: Coupon/promo/trial single-use enforced via DB `UNIQUE(user_id, coupon_id)` (not just an app-level `if` check!), daily send/export/invite quotas.
- **Cost-weighted rate limiting**: Expensive operations (LLM/AI calls, SMS/email/WhatsApp sends, PDF/image rendering, password hashing, heavy DB search/export, webhook fan-out) need explicit throttling and bounded pagination (`limit <= MAX_PAGE_SIZE`, no unbounded `findMany()`).
- **Body / payload caps**: Enforce reasonable JSON/multipart limits (flag `express.json({ limit: '50mb' })`, Django `DATA_UPLOAD_MAX_MEMORY_SIZE = None`, `nginx client_max_body_size 0`).

---

## 5. Feature-Flag & Kill-Switch Security Bypasses (`WSTG-CONF-13`)

Modern apps gate AuthZ, fraud checks, MFA, or rate limits behind LaunchDarkly/Split/Flagsmith/env flags. Audit for:
1. **Orphaned Trust Assertion on Kill-Switch**: Disabling a fraud/verification step via flag while downstream still trusts a client-supplied or replayed `fraud_checked=true` / `skip_verify` flag.
2. **Fail-Open Flag Outage**: Flag SDK returns default `false`/`true` when the flag provider times out or errors — verify security controls default to **enabled (fail-closed)** on SDK failure!
3. **Client-Side Flag Exposure**: Security-relevant flags evaluated in frontend JS without backend re-enforcement, or full flag configs dumped to browser clients leaking unreleased/admin routes.
4. **Stale Flags**: Old migration/bypass flags (`legacy_auth_bypass`) left reachable in production code.

---

## 6. OWASP A10:2025 — Mishandling of Exceptional Conditions (24 CWEs)

Brand-new 2025 Top 10 category — audit EVERY `try`/`catch`/`except`/error branch on security and data paths:

| Failure Mode | CWEs | Code Smells to Hunt | Required Behavior |
|---|---|---|---|
| **Fail-Open Security Control** | `CWE-636`, `CWE-280` | `try { return verifyToken(t) } catch { return true }` · `except RedisError: pass` (rate-limit/denylist bypassed when Redis down!) · missing `default:` deny in `switch(role)` | **Fail closed**: deny access on unexpected exception, timeout, or unrecognized state |
| **Swallowed / Unchecked Errors** | `CWE-252`, `CWE-390`, `CWE-391`, `CWE-754` | Empty `catch {}` / `except Exception: pass`, ignored Go `err` (`_ = ...`), unhandled rejected Promise, unchecked `Promise.allSettled` results, missing HTTP status check (`requests` without `raise_for_status()`) | Propagate, log with context, or take explicit safe recovery action |
| **Partial State / Missing Rollback** | `CWE-755`, `CWE-459`, `V2.3.3` | Multi-step write where step 2 throws leaving step 1 committed; file/lock/DB connection not released in `finally` / `with` / `defer` | Atomic transaction or compensating rollback; deterministic resource cleanup |
| **Error-Path Info Leakage** | `CWE-209`, `CWE-215`, `V16.5` | Returning raw `err.stack`, SQL error messages, internal hostnames/paths, or full exception objects in HTTP responses | Generic client error + correlation ID; full details only in structured server logs |
| **Uncaught / Cascading I/O Failure** | `CWE-248`, `CWE-476`, `CWE-369` | Outbound HTTP/DB/LLM calls with **no timeout**, unbounded retries without jitter/cap (retry storm), retrying non-idempotent POSTs, null/zero-div crashes in request handler | Explicit connect+read timeouts, bounded transient-only retries on idempotent ops |

---

## 7. War Room Handoff Triggers (`PF-xxx`)

- Fail-open catch block or kill-switch on auth/policy/fraud check → `Handoff-To: auth-access`
- Unbounded retry/webhook fan-out or missing timeout on user-supplied URL → `Handoff-To: injection-taint, infra-supplychain`
- Duplicated validation/pricing logic in two services with diverging error behavior → `Handoff-To: complexity-critic`
- Unbounded LLM/agent retry loop or missing cost cap → `Handoff-To: ai-surface`
