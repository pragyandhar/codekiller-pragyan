# Security & Code Quality Audit Report (`codekiller-pragyan`)

> Worked example demonstrating the standardized output produced after Wave 4 (`skeptic-verifier`).

- **Verdict**: `BLOCKER`
- **Target & Scope**: `feature/ai-support-billing` vs `main` | **Files Audited**: 14 | **ASVS 5.0 Target**: `L3`
- **Active Auditors**: `recon-mapper`, `auth-access-auditor`, `injection-taint-auditor`, `logic-concurrency-auditor`, `infra-supplychain-auditor`, `complexity-overengineering-critic`, `ai-surface-auditor`, `skeptic-verifier` *(+ `api-protocols` lens)*
- **Summary Counts**: `2` Critical · `1` High · `0` Medium · `0` Low · `2` Chains · `1` False Positive Eliminated

---

## 1. Executive Summary & Attack Surface Map
- Two **CRITICAL cross-domain chains** block release: (1) a redundant raw-body JSON pre-parser in `orgGuard.ts` creates a duplicate-key JSON parser differential that bypasses organization role escalation checks; (2) an LLM support agent breaks the OWASP 2026 Rule of Two (`[A+B+C]`), allowing untrusted ticket text to invoke an unallowlisted MCP HTTP fetch tool (`allow_redirects=True`) on an EC2 host still permitting IMDSv1.
- One **HIGH concurrency flaw** in credit redemption permits concurrent double-spending via a non-atomic read-check-write sequence.
- **Uninspected External Assumptions**: Cloud VPC egress security groups and AWS IAM instance-profile role permissions attached to the EC2 worker were outside the diff; `VF-002` assumes the EC2 instance profile holds non-trivial IAM permissions.

---

## 2. Prioritized Findings Table

| ID | Severity | Confidence | Category / Chain | Standards (CWE / OWASP / ASVS / CAPEC) | Location | Summary |
|---|---|---|---|---|---|---|
| `VF-001` | **CRITICAL** | `CONFIRMED` | `CHAINED: Complexity + AuthZ` | `CWE-436` · `A01:2025` · `V8.3.1` · `WSTG-INJT-11` · `CAPEC-554` | `src/mw/orgGuard.ts:31`, `src/routes/org.ts:64` | Redundant regex JSON pre-parser creates duplicate-key differential bypassing admin role guard |
| `VF-002` | **CRITICAL** | `CONFIRMED` | `CHAINED: AI + SSRF + Infra` | `CWE-918` · `LLM01:2026` · `LLM06:2026` · `A01:2025` · `A02:2025` | `mcp/support_tools.py:39`, `infra/ec2.tf:28` | Indirect prompt injection drives unallowlisted MCP SSRF on IMDSv1-enabled host |
| `VF-003` | **HIGH** | `CONFIRMED` | `Concurrency / TOCTOU` | `CWE-362` · `A06:2025` · `V2.3.4` · `CAPEC-26` | `src/routes/credits.ts:44-53` | Non-atomic read-check-write on credit redemption enables concurrent double-spend |

---

## 3. Detailed Verified Findings

### [VF-001] Duplicate-Key JSON Parser Differential Bypasses Role Escalation Guard
- **Severity**: `CRITICAL` | **Confidence**: `CONFIRMED` | **Auditor(s)**: `CHAINED: complexity-overengineering-critic + auth-access-auditor` (`PF-001`)
- **Taxonomy**: `CWE-436` · `OWASP A01:2025` · `ASVS V8.3.1` · `WSTG-INJT-11` · `CAPEC-554`
- **Location**: `src/mw/orgGuard.ts:L28-L39`, `src/routes/org.ts:L60-L68`
- **Root Cause**: `orgGuard.ts` implements an unnecessary custom regex pre-check (`/"role"\s*:\s*"([^"]+)"/`) against the raw request string before `express.json()` runs. Regex matching returns the **first** `"role"` occurrence, whereas Node's `JSON.parse` (inside `express.json()`) retains the **last** duplicate key.
- **Source-to-Sink / Conceptual Attack Path** *(100% static, non-destructive)*:
  1. Authenticated non-owner member sends `PATCH /api/v2/org/members/:id` with duplicate JSON keys (`{"role": "viewer", "role": "owner"}`).
  2. `src/mw/orgGuard.ts:31` regex extracts `"viewer"` and permits the request to pass the non-owner restriction.
  3. `express.json()` parses the body keeping the final `"role": "owner"`, and `src/routes/org.ts:64` persists the caller as organization owner.
- **Minimal Secure Patch** *(exact diff — deletes the redundant pre-parser)*:
  ```diff
  --- a/src/mw/orgGuard.ts
  +++ b/src/mw/orgGuard.ts
  @@ -28,11 +28,7 @@
  -export function guardRoleEscalation(req: Request, res: Response, next: NextFunction) {
  -  const raw = (req as any).rawBody?.toString("utf8") ?? "";
  -  const match = raw.match(/"role"\s*:\s*"([^"]+)"/);
  -  if (match && match[1] === "owner" && req.user.orgRole !== "owner") {
  +export function guardRoleEscalation(req: Request, res: Response, next: NextFunction) {
  +  const requestedRole = typeof req.body?.role === "string" ? req.body.role : undefined;
  +  if (requestedRole === "owner" && req.user.orgRole !== "owner") {
       return res.status(403).json({ error: "Forbidden" });
     }
     return next();
   }
  ```
  *(Ensure `app.use(express.json())` is mounted before `guardRoleEscalation` in `src/app.ts`.)*

---

### [VF-002] Indirect Prompt Injection Chains with Unallowlisted MCP SSRF and EC2 IMDSv1
- **Severity**: `CRITICAL` | **Confidence**: `CONFIRMED` | **Auditor(s)**: `CHAINED: ai-surface-auditor + injection-taint-auditor + infra-supplychain-auditor` (`PF-002`, `PF-003`, `PF-004`)
- **Taxonomy**: `CWE-918` · `OWASP LLM01:2026` · `OWASP LLM06:2026` · `OWASP A01:2025` · `OWASP A02:2025` · `ASVS V1.3.6`
- **Location**: `mcp/support_tools.py:L36-L44`, `infra/ec2.tf:L26-L31`
- **Root Cause**: The support triage agent violates the OWASP 2026 Rule of Two (`[A]` untrusted support ticket text + `[B]` access to host cloud identity + `[C]` unrestricted outbound HTTP tool). `fetch_kb_article(url)` performs `requests.get(url)` with default redirects enabled and zero host/scheme validation, while `infra/ec2.tf:28` permits IMDSv1 (`http_tokens = "optional"`).
- **Source-to-Sink / Conceptual Attack Path** *(100% static, non-destructive)*:
  1. External user submits a support ticket containing indirect prompt-injection instructions (`src/ai/triage.ts:27`).
  2. Model invokes MCP tool `fetch_kb_article` with an internal link-local or metadata URL (or an external redirect to one) (`mcp/support_tools.py:39`).
  3. Because `infra/ec2.tf:28` leaves IMDSv1 optional and `mcp/support_tools.py:42` returns the raw HTTP response body back into the LLM context, internal service responses or temporary IAM credentials can be read into the agent response.
- **Minimal Secure Patch** *(exact diff)*:
  ```diff
  --- a/mcp/support_tools.py
  +++ b/mcp/support_tools.py
  @@ -1,4 +1,5 @@
  +from urllib.parse import urlparse
   import requests
  +ALLOWED_KB_HOSTS = frozenset({"docs.acme.example"})

   @server.tool()
   def fetch_kb_article(url: str) -> str:
  -    resp = requests.get(url)
  -    return resp.text
  +    parsed = urlparse(url)
  +    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_KB_HOSTS:
  +        raise ValueError("URL host not permitted")
  +    resp = requests.get(url, allow_redirects=False, timeout=(3, 5))
  +    resp.raise_for_status()
  +    return resp.text[:16_000]
  ```
  ```diff
  --- a/infra/ec2.tf
  +++ b/infra/ec2.tf
  @@ -26,5 +26,5 @@
     metadata_options {
       http_endpoint = "enabled"
  -    http_tokens   = "optional"
  +    http_tokens   = "required"
     }
  ```

---

### [VF-003] Non-Atomic Read-Check-Write Enables Concurrent Credit Double-Spend
- **Severity**: `HIGH` | **Confidence**: `CONFIRMED` | **Auditor(s)**: `logic-concurrency-auditor`
- **Taxonomy**: `CWE-362` · `OWASP A06:2025` · `ASVS V2.3.4` · `CAPEC-26`
- **Location**: `src/routes/credits.ts:L44-L53`
- **Root Cause**: Credit balance is fetched, compared in JavaScript memory, and decremented in a separate `prisma.wallet.update` outside a transaction or conditional predicate, with no DB `CHECK (balance >= 0)` constraint.
- **Source-to-Sink / Conceptual Attack Path** *(100% static, non-destructive)*:
  1. Authenticated user with 100 credits sends concurrent `POST /api/v2/credits/redeem` requests for 100 credits each.
  2. Both requests read `balance = 100` at line 45 before either write commits, pass `balance >= amount` at line 47, and both grant the redeemed benefit while driving balance negative or overwriting each other.
- **Minimal Secure Patch** *(exact diff)*:
  ```diff
  --- a/src/routes/credits.ts
  +++ b/src/routes/credits.ts
  @@ -44,10 +44,12 @@
  -const wallet = await prisma.wallet.findUnique({ where: { userId } });
  -if (!wallet || wallet.balance < amount) {
  -  return res.status(400).json({ error: "Insufficient credits" });
  -}
  -await prisma.wallet.update({
  -  where: { userId },
  -  data: { balance: wallet.balance - amount },
  -});
  +const updated = await prisma.wallet.updateMany({
  +  where: { userId, balance: { gte: amount } },
  +  data: { balance: { decrement: amount } },
  +});
  +if (updated.count !== 1) {
  +  return res.status(400).json({ error: "Insufficient credits" });
  +}
  ```

---

## 4. Complexity & Overengineering Cleanup Queue
- **`src/mw/orgGuard.ts:28-39`**: Resolved inside `VF-001` above — removing the speculative raw-body regex wrapper removes 4 lines of code while closing a CRITICAL parser differential.

---

## 5. Skeptic Verification & Coverage Notes
- **Discarded Candidates (`FP-xxx`)**:
  - `FP-001`: `web/src/InvoiceRow.tsx:22` (claimed XSS on `invoice.customerName`) — **DISCARDED** because React JSX `{invoice.customerName}` auto-escapes HTML entities.
- **Dead Ends Pruned**:
  - `DE-001`: `src/routes/invoices.ts:51` — Prisma typed `where` filter safely parameterized.
  - `DE-002`: `src/routes/webhooks.ts:19` — Stripe raw-body HMAC verification enforced before DB mutation.
- **Verification Safety Attestation**: 100% read-only static analysis; zero repository mutations, live queries, or exploit executions performed.
