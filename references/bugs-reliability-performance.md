# Domain Playbook: Production Bug Hunting, Reliability & Scale

**Assigned Auditor**: `bug-reliability-hunter`  
**Grounding**: Distilled from 376 real-world Semgrep `correctness` / `performance` / `maintainability` / `best-practice` rules + OWASP `A10:2025` + ASVS `V15.3`–`V15.4` + Cloud Resilience Patterns

> **Mission**: Hunt **real, triggerable runtime bugs, crashes, silent data corruption, async/event-loop freezes, memory leaks, N+1 scale killers, distributed resilience failures, and breaking contract regressions** — with the same strict proof standard as security findings. Zero style/lint noise.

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

## 5. Boundary Contracts & Breaking Regressions (Diff / PR Audits)

When auditing a diff or PR, use `scripts/code_graph.py <target> --callers <symbol>` to check EVERY modified exported function, API response shape, DB column, env var, or event payload:
- Did a function signature, return type, or error type change without updating all callers?
- Does a DB migration drop/rename a column or add `NOT NULL` without a default while old app instances are still running (zero-downtime deploy crash)?
- Does a new required `process.env.X` / `os.environ["X"]` lack a startup validation check or `.env.example` entry?

---

## 6. War Room Handoff Triggers (`PF-xxx`)

- Unbounded cache / N+1 / missing timeout / event-loop block on a public route → `Handoff-To: logic-concurrency, infra-supplychain` (Denial-of-Service / availability escalation!)
- Mutable default arg or shared module-level state storing user/tenant data → `Handoff-To: auth-access` (cross-user/cross-tenant data bleed!)
- Swallowed exception / `finally: return` on a security or payment path → `Handoff-To: logic-concurrency, auth-access` (`A10:2025` fail-open bypass!)
- Overengineered wrapper or mega-function hiding resource leaks / broken error paths → `Handoff-To: complexity-critic`
