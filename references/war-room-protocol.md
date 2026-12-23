# War Room Blackboard Protocol (`war-room.md`)

The War Room is the single shared memory coordinating all specialist auditors across Waves 1–4. It tracks the **Endpoint × Control Outlier Matrix**, **Explicit System Invariants**, **Dead Ends**, **Partial Foothold Handoffs**, and **Skeptic Adversarial Rebuttals**.

## Storage & Zero-Harm Placement Rule
- **NEVER** create `war-room.md` inside the audited target repository (`scripts/init_war_room.py` programmatically enforces this lock).
- Write `war-room.md` strictly inside the agent's scratch/artifact or OS temp directory outside the repo.
- Always redact secret values to `<prefix>****<last4>`.

---

## Adaptive Orchestration Sizing (`Tier S` / `M` / `L`)

`scripts/code_graph.py` recommends the sizing tier during Wave 1 so token spend scales intelligently with codebase risk:

| Tier | Footprint | Execution Strategy |
|---|---|---|
| **Tier S** | ≤ 3 code files & < 150 LOC | Fast 2-pass audit: `recon-mapper` + single unified security/complexity specialist pass → independent `skeptic-verifier`. |
| **Tier M** *(Default)* | 4–25 code files (≤ 2,000 LOC) | Full 4-Wave Parallel Specialist Suite + Peer Re-Dispatch Chaining + Skeptic + 1-Round Rebuttal. |
| **Tier L** | > 25 code files or > 2,000 LOC | Risk-Tiered Attack-Surface Slicing: deep 4-Wave audit on **Tier 1** (Auth, Payments, Webhooks, AI/MCP, CI/IaC, Security Rules) & **Tier 2** (Data Access, Business Logic); targeted scan on **Tier 3** (UI, tests, docs). Document coverage explicitly. |

---

## Canonical `war-room.md` Schema

```markdown
# War Room — <Project / Diff Name>

- **Audit Timestamp**: YYYY-MM-DD HH:MM
- **Scope Mode**: `full-repo` | `diff` | `staged` | `explicit-paths`
- **Adaptive Sizing Tier**: `Tier S` | `Tier M` | `Tier L`
- **Selected ASVS 5.0 Level**: `L1` | `L2` | `L3` (Rationale: ...)
- **Baseline Loaded**: `none` | `<path>` (Architecture facts reused + N unchanged FPs suppressed)
- **Active Wave 2 Specialists**: auth-access, injection-taint, logic-concurrency, bug-reliability-hunter, infra-supplychain, complexity-critic [, ai-surface]
- **Active Conditional Lenses**: [none | api-protocols | mobile-masvs | smart-contracts-wasm]

---

## 1. Attack Surface, Outlier Matrix & System Invariants (`recon-mapper`)

### 1.1 Tech Stack & Critical Dependencies
- Languages / Frameworks / ORMs / Auth / Datastores / AI-MCP / CI-IaC:

### 1.2 Endpoint / MCP Tool × Control Differential Outlier Matrix
*(Negative-Space Bug Hunting: any row breaking the app's own control baseline is flagged `[OUTLIER]`!)*

| ID | Route / Server Action / MCP Tool | Location | Exposure | AuthN | Role/AuthZ | Tenant Scope | Input Schema | Rate Limit | Tx / Idemp | Outlier Flag |
|---|---|---|---|---|---|---|---|---|---|---|
| EP-01 | `GET /api/orders/:id` | `api.py:22` | Auth | `Depends` | Member | `tenant_id` | Pydantic | Global | Read | — |
| EP-02 | `GET /api/orders/:id/export` | `api.py:38` | Auth? | **MISSING** | **MISSING** | **MISSING** | None | None | Read | **[OUTLIER - CRITICAL]** |

### 1.3 Explicit System Invariants (Wave 2 Adversarial Targets)
- **INV-01 (Tenancy)**: Tenant A can never read, mutate, cache-read, or RAG-retrieve data owned by Tenant B.
- **INV-02 (AuthZ)**: No non-owner/unauthenticated actor can invoke privileged actions or escalate roles.
- **INV-03 (Money/Quota)**: Balances, stock, and single-use coupons can never go negative or double-apply under concurrency.
- **INV-04 (Injection/Integrity)**: Untrusted input (including 3rd-party API & LLM outputs) never reaches an interpreter/sink unparameterized.
- **INV-05 (Fail-Closed A10)**: Exceptions, timeouts, and unavailable dependencies/flag services always deny access and roll back partial writes.
- **INV-06 (Reliability & Scale)**: Critical paths enforce bounded memory/queries/I/O timeouts, non-blocking async loops, safe resource cleanup, and backward-compatible caller contracts.
- **INV-07 (AI Rule of Two)** *(if AI present)*: Untrusted data cannot drive privileged/egress tools without deterministic AuthZ or HITL.

### 1.4 STRIDE Snapshot & Deterministic Pre-Triage Seed (`static_triage.py` + `code_graph.py`)
- STRIDE highlights, redacted secret alerts, invisible Unicode alerts, AST/middleware-order alerts, manifest risks, complexity hotspots.

---

## 2. Active Hypotheses & Dead Ends (`DE-xxx` — Shared)

| ID | Auditor | Target (`file:line`) | Angle Tested | Outcome | Disproof / Existing Mitigation (`file:line`) |
|---|---|---|---|---|---|

---

## 3. Partial Footholds & Cross-Agent Handoffs (`PF-xxx` — Wave 2 → Wave 3 Peer Re-Dispatch)

| ID | Source Auditor | Location (`file:line`) | Primitive / Foothold | Precondition | Handoff-To | Chain Hypothesis | Wave 3 Resolution |
|---|---|---|---|---|---|---|---|

---

## 4. Candidate Findings (`CF-xxx` — Wave 2 & Wave 3 Output)

| ID | Auditor(s) | Proposed Sev | Invariant Broken | Taxonomy (CWE / OWASP / ASVS) | Location (`file:line`) | Claim Summary | Chain Refs |
|---|---|---|---|---|---|---|---|

---

## 5. Skeptic Verification & Bounded Rebuttal Ledger (Wave 4 — `skeptic-verifier`)

### 5.1 Verification Verdicts
| Candidate | Final Status | Final Sev | Confidence | Verification Proof or Falsification Reason (`file:line`) | Minimal Patch Strategy |
|---|---|---|---|---|---|

### 5.2 Bounded 1-Round Adversarial Rebuttals (`REB-xxx`)
| Rebuttal ID | Candidate | Skeptic Challenge | Originating Specialist Response (`file:line`) | Final Ruling |
|---|---|---|---|---|
```

---

## Wave Exit Gates

1. **Wave 1 → 2**: Section 1 complete (`static_triage.py` + `code_graph.py` executed, Outlier Matrix populated, `INV-01`..`INV-xx` stated, Tier S/M/L & ASVS level set).
2. **Wave 2 → 3**: Every active specialist fulfilled the Minimum Evidence Return Contract (`Files Read`, `DE-xxx`, `PF-xxx`, `CF-xxx`).
3. **Wave 3 → 4**: Every `PF-xxx` with a `Handoff-To` tag was explicitly investigated by the receiving specialist (or peer pass) and marked either `CHAINED (CF-xxx)` or `DE-xxx`.
4. **Wave 4 → Report**: Every `CF-xxx` is resolved in §5.1 (`VF-xxx` or `FP-xxx`), any `CHALLENGED` CRITICAL/HIGH completed its max-1-round rebuttal in §5.2, and zero raw secrets appear anywhere.
