# Domain Playbook: Production Bug Hunting, Reliability & Scale

**Assigned Auditor**: `bug-reliability-hunter`  
**Grounding**: Distilled from 376 real-world Semgrep `correctness` / `performance` / `maintainability` / `best-practice` rules + OWASP `A10:2025` + ASVS `V15.3`–`V15.4` + Cloud Resilience Patterns

> **Mission**: Hunt **ordinary software regressions, broken contracts, runtime crashes, silent data loss, async/UI state races, weak tests, memory leaks, N+1 scale killers, and distributed resilience failures** — comparing behavior **before vs. after the change** with the same strict falsification bar as security findings. Zero style/lint noise.

---

## 0. Before-vs-After Correctness, Regressions & Compatibility (Highest Priority)

For EVERY changed behavior, compare **expected**, **previous**, and **proposed** outcomes across consumers. These are judgment triggers (not a mandatory checklist — never force irrelevant sections onto a small change):

| Defect Class | Required Reviewer Behavior | Concrete Example Worth Reporting | Stay Quiet When |
|---|---|---|---|
| **Requirements & Partial Changes** | Compare expected, prior, and proposed behavior for every changed promise; spot half-implemented features. | A new table filter updates visible rows while CSV export still includes unfiltered rows despite the requirement covering both. | The omission is explicitly deferred in the task/spec or out of scope. |
| **Defaults & Falsy Boundaries** | Distinguish missing/`null`/`undefined` vs valid `0`, `0.0`, `false`, `""`; inspect first/last items, equality, units, precision, timezone & rounding. | `interval \|\| 15` replaces `0` ("Off") with 15-minute reminders where only missing values previously got the default. | A documented contract intentionally treats `0` as "use default" (if unclear, ask 1 focused question instead of guessing). |
| **Data Correctness & Round-Trips** | Trace data through read → edit → save → reload; check partial updates, ordering, duplicates & stale caches. | Saving one changed user preference overwrites/resets an unrelated existing preference. | The store merges partial patches safely at the persistence layer. |
| **Error, Cancel, Retry & UI Feedback** | Trace success, failure, cancellation, retry & cleanup; verify failed operations are never shown as succeeded. | A save modal closes and clears the user's draft before the async save resolves or fails. | Error state preserves input and exposes retry cleanly. |
| **Concurrency & Async Ordering** | State the exact event sequence causing wrong final state; check out-of-order responses, double clicks & cleanup. | Search A starts → Search B finishes → slow Search A arrives and overwrites B's results. | Requests cancel via `AbortController` or ignore stale request IDs/tokens. |
| **Shared Code & Unchanged Callers** | Run `code_graph.py --callers <sym>` and read unchanged callers + enum/mode variants sharing the code. | Helper changes return value from `null` to `[]`, silently disabling an unchanged caller's empty-setup prompt. | All statically discoverable callers handle the new contract safely. |
| **Backward Compatibility** | Compare public signatures, error types, JSON field names, units, serialization, config defaults & old clients. | API starts returning seconds while an existing client formats the field as milliseconds. | Breaking change is versioned (`/v2`) or all consumers are updated atomically. |
| **Deployment & Stored Data** | Check existing persisted rows, rolling/mixed-version deploys, rollback safety & generated artifacts. | New reader requires a field absent in previously saved DB rows or adds `NOT NULL` without a default during rolling deploy. | Migration backfills safely or reader defaults missing legacy fields. |

---

## 1. Language-Specific Runtime Crash & Correctness Traps

### Python
- **Mutable Default Arguments**: `def f(items=[], cfg={}):` or `@attr.s` mutable class field — mutates shared state across unrelated requests/users!
- **Exception Swallowing in `finally`**: `return`, `break`, or `continue` inside a `finally:` block **silently discards any active exception**!
- **Async Event-Loop Freezes**: Calling blocking `time.sleep(...)`, synchronous `requests.*`, or blocking DB/disk I/O inside `async def` stalls every concurrent coroutine on the worker. Use `asyncio.sleep` / `httpx.AsyncClient`.
- **Silent No-Ops & Lost Exceptions**:
  - `ThreadPoolExecutor.map(...)` silently drops worker exceptions unless the returned iterator is consumed.
  - `subprocess.call(...)` ignores non-zero exit codes (use `subprocess.run(..., check=True)`).
  - `requests.get/post(...)` without `response.raise_for_status()` silently treats 4xx/5xx as success.
  - SQLAlchemy `.delete().where(...)` is a no-op unless executed; using Python `is`/`and`/`or` inside `.filter(...)` instead of `==`/`and_`/`or_` breaks queries silently.
  - `if obj.is_valid:` (missing `()` on method) is always truthy!
  - Caching a generator (`@lru_cache` on `yield`) returns an exhausted empty iterator on the 2nd hit.
- **Truthiness, Mutation & Resource Bugs**:
  - `if val:` treating legitimate `0`, `0.0`, `False`, or `""` as missing (require `is not None`).
  - Mutating a `dict` or `list` while iterating over it (`RuntimeError` / skipped items).
  - `open(...)` outside `with`, or `socket.shutdown()` raising before `socket.close()` (FD leaks).
  - Django `Model.save()` override forgetting `super().save()`; `FloatField` used for currency (require `DecimalField`); `item.user.id` triggering extra FK query instead of `item.user_id`.

### JavaScript / TypeScript / React
- **Async & Event-Loop Pitfalls**:
  - **Missing `await`** (floating promise — errors vanish or auth/write finishes after HTTP response is sent!), `Array.prototype.forEach(async ...)` (does NOT await iterations!), and `new Promise` executors swallowing errors without `reject`.
  - **Blocking the Node Event Loop**: `fs.readFileSync`, `writeFileSync`, `execSync`, `crypto.pbkdf2Sync`, or heavy synchronous JSON/zlib loops inside `async` HTTP handlers.
- **React & Frontend State Bugs**:
  - **Stale Closures & Non-Functional `setState`**: `setCount(count + 1)` inside callbacks/timers/effects instead of `setCount(c => c + 1)`; calling `setState(currentValue)` no-op; missing or unstable `useEffect` dependency arrays causing infinite re-render/API fetch loops; missing `AbortController` cleanup on async `fetch` inside `useEffect` (out-of-order race overwriting fresh UI state!).
  - Missing `useEffect` cleanup for `setInterval`, `addEventListener`, WebSocket, or subscriptions (memory leak on unmount).
- **Subtle JS/TS Logic Traps**:
  - `"{var}"` missing `$` in template string; `JSON.stringify(obj)` relied on as deterministic cache/hash key (key insertion order varies!); `Array.sort()` without numeric comparator (`[10, 2].sort()` → `[10, 2]`!); `parseInt(x)` without radix; `NaN === NaN` (`false` — use `Number.isNaN`); `typeof null === "object"`; silent `BigInt`/safe-integer precision loss (`> 2^53 - 1`) on 64-bit DB/Snowflake IDs.

### Go / Java / C# / C / Ruby / Rust / Elixir
- **Go**: Exporting loop-variable pointer (`&v` in older Go / shared struct pointer), `defer` inside a `for` loop (resources stay open until function returns!), mutex guarding a channel (deadlock), leaked goroutines with unbuffered channels & no `context.Context` cancellation, ignored `err`, `path.Join` instead of `filepath.Join` breaking Windows, `strconv.Atoi` → `int16` overflow.
- **Java / Kotlin / C#**: Java `String ==` reference comparison instead of `.equals()`; unclosed `InputStream`/`Connection` outside try-with-resources; `HashMap`/`SimpleDateFormat` shared across threads; C# `async void` crashing process; `Double.Epsilon` non-zero float equality; `.Result`/`.Wait()` deadlock on sync context.
- **C / C++ / Rust**: C `char* ==` pointer compare, `atoi`/`sscanf` UB, duplicate `goto` (`goto fail`), signed integer overflow; Rust `.unwrap()` / `.expect()` on untrusted input in server handlers causing panics/DoS.
- **Ruby / Rails / Elixir**: Rails `render` after `save` (browser refresh resubmits mutation — use `redirect_to`); missing DB index on foreign keys; Elixir `String.to_atom(user_input)` exhausting the non-GC'd global atom table (crash/OOM).

---

## 2. Data, Money, Date/Time & Boundary Bugs

- **Currency & Math**: IEEE-754 `float`/`number` arithmetic on money (`0.1 + 0.2 !== 0.3`, rounding leaks) — require integer minor units (cents/paise) or `Decimal`. Division by zero on empty sets (`total / items.length`).
- **Date, Timezone & DST**: Naive local datetimes (`datetime.now()` instead of timezone-aware UTC `datetime.now(timezone.utc)`), assuming every day has 86,400 seconds (breaks across DST!), leap-year Feb 29 date arithmetic crashes, mixing Unix seconds vs milliseconds.
- **Pagination, Cursors & Off-by-One**: `OFFSET` pagination skipping/duplicating rows when items are inserted/deleted; `indexOf(x) > 0` skipping index `0` (must be `>= 0` or `!== -1`); inclusive/exclusive range bugs (`<` vs `<=` on expiry timestamps or quota caps).

---

## 3. Distributed Resilience & Failure Modes (Per External I/O Call)

Audit EVERY outbound HTTP, DB, Redis, queue, email, payment, and LLM call:
1. **Timeouts**: Explicit connect + read/request timeout set? (Default `requests`, `http.Client`, and many SDKs hang forever → worker pool exhaustion!)
2. **Retries**: Retrying **only transient errors** (429/502/503/504/network timeout — NEVER 400/401/403/404!), with **exponential backoff + jitter**, hard max attempts, total deadline, and **only on idempotent operations** (or with an idempotency key)!
3. **Failure Containment**: Circuit breaker or bounded fallback when non-critical dependency (analytics, cache, recommendations) is down — never let a secondary dependency take down checkout/login.
4. **Partial Writes & Rollback**: Multi-step mutations across DB/queue/storage leave orphaned state if step 2 fails (use outbox pattern, DB transaction, or compensating rollback).
5. **Duplicate & Out-of-Order Delivery**: Queue consumers and webhooks receive messages *at least once* and *out of order* — require idempotency key deduplication and monotonic version/timestamp guards.

---

## 4. Performance, Memory & Scale Killers

- **N+1 Queries & Loops**: DB query, ORM lazy-load (`item.user.id`, missing `select_related`/`prefetch_related`/`include`), or sequential `await fetch(...)` inside a `for`/`while` loop → batch query / `IN (...)` / `Promise.all` with bounded concurrency!
- **Unbounded Queries & Payloads**: `SELECT *` / `findMany()` / `.all()` with no `LIMIT` / pagination cap, or `len(query.all())` instead of SQL `COUNT(*)`. Buffering entire uploaded files/streams into RAM instead of streaming.
- **Memory & Connection Leaks**:
  - Module-level `Map`/`Set`/`dict`/`list` caches that grow forever with no LRU/TTL eviction cap.
  - Creating a brand-new DB connection pool, PrismaClient, Redis client, or HTTP `Session`/`Agent` **inside** a request handler instead of reusing a singleton pool!
  - Unremoved event listeners (`EventEmitter` leak), unclosed streams/cursors/timers.
- **Catastrophic Backtracking & Hot-Path Bloat**: Nested quantifiers in regexes (`(a+)+`) on user input; O(N²) array `.includes()`/`.find()` inside loops over large collections (use `Set`/`Map`).

---

## 5. Test Quality, UI/Accessibility, Build & Operability (Conditional on Changed Code)

Inspect only when relevant to the proposed change; stay quiet when no credible failure exists:

| Area | What to Establish | Stay Quiet When |
|---|---|---|
| **Regression Tests** | Give one concrete input/example separating correct vs. broken behavior and verify whether current assertions would actually fail on the bug. | An existing test already covers that exact behavior (even in another file). |
| **Test Reliability** | Check unawaited async assertions, wall-clock/time-dependent flakiness, mocks bypassing the actual unit under test, shared mutable fixtures, and assertions deleted by the PR. | A test merely uses a different but equivalent assertion style. |
| **UI & Accessibility** | For changed UI, check loading, empty & error states, keyboard access, focus management, accessible names, stale state, localization & responsive breakage. | A claim requires visual/device interaction not observed statically (note what remains unverified if material). |
| **Build, Delivery & Operability** | Check modified imports, package exports, env assumptions, generated files & setup docs against the proposed snapshot; when failure handling changes, verify operators/users can detect failure, retry safely & recover work. | Concern depends on an unknown environment (state assumption rather than claiming broken build), or adding generic logging would only create noise. |

*(Performance findings must compare work per request, collection size, repeated reads, memory growth, or cleanup with stated workload assumptions — never invent measured latency numbers.)*

---

## 6. War Room Handoff Triggers (`PF-xxx`)

- Unbounded cache / N+1 / missing timeout / event-loop block on a public route → `Handoff-To: logic-concurrency, infra-supplychain` (Denial-of-Service / availability escalation!)
- Mutable default arg or shared module-level state storing user/tenant data → `Handoff-To: auth-access` (cross-user/cross-tenant data bleed!)
- Swallowed exception / `finally: return` on a security or payment path → `Handoff-To: logic-concurrency, auth-access` (`A10:2025` fail-open bypass!)
- Overengineered wrapper or mega-function hiding resource leaks / broken error paths → `Handoff-To: complexity-critic`
