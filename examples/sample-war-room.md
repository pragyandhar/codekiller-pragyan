# War Room — acme-saas-billing (Worked Example)

> Illustrates how `codekiller-pragyan` uses a shared War Room blackboard (stored in scratch space outside the repo) to prevent duplicated work (`DE-xxx`), hand off weak footholds (`PF-xxx`) for Wave 3 chaining, and eliminate false positives in Wave 4 (`FP-xxx`).

- **Audit Timestamp**: 2026-12-23 22:00
- **Scope Mode**: `branch-diff` (`feature/ai-support-billing` vs `main`, 14 files)
- **Selected ASVS 5.0 Level**: `L3` (Rationale: multi-tenant SaaS handling payments, credits, and an LLM support agent with MCP tools)
- **Active Wave 2 Specialists**: `auth-access`, `injection-taint`, `logic-concurrency`, `infra-supplychain`, `complexity-critic`, `ai-surface`
- **Active Conditional Lenses**: `references/api-protocols-graphql-grpc-ws.md` (inbound Stripe webhooks)

---

## 1. Attack Surface Map (`recon-mapper`)

### 1.1 Tech Stack & Critical Dependencies
- **Languages**: TypeScript (Node 22, Express 5, Prisma 6), Python 3.12 (FastMCP sidecar)
- **Auth / Sessions**: JWT (`jsonwebtoken`) in `HttpOnly` cookies; tenant derived from `req.user.tenantId`
- **Datastores**: PostgreSQL (Prisma), Redis (cache & rate limits)
- **AI / MCP**: Anthropic SDK + internal FastMCP tool server (`mcp/support_tools.py`)

### 1.2 Entry Points & Trust Boundaries
| Boundary ID | Surface / Route / Tool | Exposure | AuthN & AuthZ Mechanism (`file:line`) | Key Sinks / External Calls |
|---|---|---|---|---|
| TB-01 | `POST /api/v2/credits/redeem` | Authenticated user | `requireAuth` (`src/mw/auth.ts:14`) | Prisma `wallet` update |
| TB-02 | `PATCH /api/v2/org/members/:id` | Authenticated user | `requireOrgAdmin` (`src/mw/orgGuard.ts:22`) | Prisma `membership.update` |
| TB-03 | `MCP tool: fetch_kb_article(url)` | LLM Agent (indirect user input) | Local stdio MCP (runs with service env) | `requests.get(url)` + return to LLM |

---

## 2. Active Hypotheses & Dead Ends (Shared)

| ID | Auditor | Target (`file:line`) | Angle Tested | Outcome | Disproof / Existing Mitigation (`file:line`) |
|---|---|---|---|---|---|
| DE-001 | `injection-taint` | `src/routes/invoices.ts:51` | SQLi in `search` query param | Dead End | Uses Prisma typed `where: { title: { contains: search } }` — fully parameterized (`src/routes/invoices.ts:54`) |
| DE-002 | `auth-access` | `src/routes/webhooks.ts:19` | Forged Stripe webhook | Dead End | Raw body verified with `stripe.webhooks.constructEvent` before any DB write (`src/routes/webhooks.ts:23`) |

---

## 3. Partial Footholds & Cross-Agent Handoffs (Wave 2 → Wave 3)

| ID | Source Auditor | Location (`file:line`) | Primitive / Foothold | Precondition | Handoff-To | Potential Chain Hypothesis |
|---|---|---|---|---|---|---|
| PF-001 | `complexity-critic` | `src/mw/orgGuard.ts:31` | Redundant custom regex pre-parser extracts first `"role"` field from raw JSON string before `express.json()` parses body (last-wins!) | Request body contains duplicate `"role"` keys | `auth-access`, `injection-taint` | **JSON Parser Differential AuthZ Bypass**: pass `{"role":"viewer","role":"owner"}` so guard sees `"viewer"` while handler applies `"owner"` |
| PF-002 | `ai-surface` | `mcp/support_tools.py:42` | MCP tool `fetch_kb_article` returns raw external HTTP response directly into LLM context without sanitization | User submits a ticket containing a link to external content | `injection-taint` | Indirect prompt injection into support agent |
| PF-003 | `injection-taint` | `mcp/support_tools.py:39` | `requests.get(url, allow_redirects=True)` has no scheme/host allowlist or private-IP block | Reachable whenever LLM invokes `fetch_kb_article(url)` | `ai-surface`, `infra-supplychain` | **Prompt Injection → MCP SSRF → Cloud Metadata**: check Terraform EC2 IMDSv1 config |
| PF-004 | `infra-supplychain` | `infra/ec2.tf:28` | `metadata_options { http_tokens = "optional" }` enables IMDSv1 on worker host | Requires SSRF from worker/MCP host | `injection-taint`, `ai-surface` | Completes chain with PF-002 + PF-003 → AWS IAM credential exposure |

---

## 4. Candidate Findings (Wave 2 & Wave 3 Output)

| ID | Auditor(s) | Proposed Sev | Taxonomy (CWE / OWASP / ASVS) | Location (`file:line`) | Claim Summary | Chain Refs |
|---|---|---|---|---|---|---|
| CF-001 | `CHAINED: complexity-critic + auth-access` | CRITICAL | CWE-436 / A01:2025 / WSTG-INJT-11 / V8.3.1 | `src/mw/orgGuard.ts:31`, `src/routes/org.ts:64` | Redundant raw-body regex pre-parser creates duplicate-key JSON differential bypassing admin role guard | `PF-001` |
| CF-002 | `CHAINED: ai-surface + injection-taint + infra-supplychain` | CRITICAL | CWE-918 / LLM01:2026 / LLM06:2026 / A01:2025 | `mcp/support_tools.py:39-42`, `infra/ec2.tf:28` | Indirect prompt injection via support ticket drives unvalidated MCP `requests.get` SSRF to IMDSv1 host metadata | `PF-002`, `PF-003`, `PF-004` |
| CF-003 | `logic-concurrency` | HIGH | CWE-362 / A06:2025 / V2.3.4 | `src/routes/credits.ts:44-53` | Non-atomic read-check-write on credit balance allows concurrent double-spend | — |
| CF-004 | `injection-taint` | HIGH | CWE-79 / A05:2025 / V3.2.2 | `web/src/InvoiceRow.tsx:22` | Potential XSS rendering `invoice.customerName` | — |

---

## 5. Skeptic Verification Ledger (Wave 4 — `skeptic-verifier`)

| Candidate | Final Status | Final Sev | Confidence | Verification Proof or Falsification Reason (`file:line`) | Patch Strategy |
|---|---|---|---|---|---|
| CF-001 | **`VF-001`** | CRITICAL | CONFIRMED | Re-opened `orgGuard.ts:31` & `org.ts:64`: regex matches first `"role"` on raw buffer; `express.json()` overwrites with second `"role"`. No WAF/schema dedup middleware exists (`src/app.ts:1-48`). | Delete custom regex wrapper; mount `orgGuard` *after* `express.json()` and read `req.body.role` from the single parsed object. |
| CF-002 | **`VF-002`** | CRITICAL | CONFIRMED | Verified ticket text flows to LLM prompt (`src/ai/triage.ts:27`), MCP tool `fetch_kb_article` accepts arbitrary `url` with `allow_redirects=True` (`mcp/support_tools.py:39`), and `infra/ec2.tf:28` sets `http_tokens = "optional"`. Breaks OWASP 2026 Rule of Two `[A+B+C]`. | Enforce exact KB host allowlist + `allow_redirects=False` + timeout in MCP tool, AND set `http_tokens = "required"` in `infra/ec2.tf`. |
| CF-003 | **`VF-003`** | HIGH | CONFIRMED | `credits.ts:44-53` runs `findUnique` → `if (balance < amt)` → separate `update` outside a transaction; Prisma schema has no `CHECK (balance >= 0)` constraint (`prisma/schema.prisma:88`). | Single atomic conditional `updateMany({ where: { userId, balance: { gte: amt } }, data: { balance: { decrement: amt } } })` + verify `count === 1`. |
| CF-004 | **`FP-001`** | — | **DISCARDED** | Re-opened `web/src/InvoiceRow.tsx:22`: renders `<td>{invoice.customerName}</td>` via standard React JSX text interpolation, which auto-escapes HTML entities. No `dangerouslySetInnerHTML` used. | Dropped (false positive). |
