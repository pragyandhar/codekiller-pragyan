# Domain Playbook: Authentication, Access Control & Multi-Tenancy

**Assigned Auditor**: `auth-access-auditor`  
**Standards Grounding**: OWASP `A01:2025`, `A07:2025` · ASVS 5.0 `V6`–`V10`, `V14` · API `API1`, `API2`, `API3`, `API5`, `API9` · CWE `287`, `306`, `384`, `639`, `862`, `863`

---

## 1. Access Control, BOLA/IDOR, BFLA & Tenant Isolation (`V8`, `API1`, `API3`, `API5`)

1. **Deny-by-Default Function-Level AuthZ (BFLA — `V8.2.1`, `API5`, `CWE-862`)**:
   - Verify EVERY route, controller, RPC, GraphQL resolver, Server Action, webhook, and scheduled/admin endpoint explicitly enforces **server-side** AuthN + AuthZ.
   - **Middleware ordering bug**: Global `app.use(authMiddleware)` registered *after* route mounts leaves earlier routes unauthenticated.
   - **Shadow / zombie API routes (`API9`)**: Check `/v1/`, `/legacy/`, `/mobile/`, `/internal/`, `/graphql`, `/debug/`, or alternate HTTP verb handlers (`HEAD`, `OPTIONS`, `PATCH`, `PUT`) that bypass the primary router's auth middleware.
   - **Framework Auth Traps**:
     - **Next.js**: NEVER rely on `middleware.ts` / proxy alone for AuthZ; audit every `"use server"` Server Action, App Router `route.ts`, Pages API route, and **Draft Mode** toggle as an independent public server endpoint. Verify caches (`unstable_cache`, ISR, CDN) are scoped to their authorized audience.
     - **FastAPI**: `OAuth2PasswordBearer` ONLY extracts the bearer string—it does **not** verify JWT signatures or expiry! Verify the dependency actually validates signatures/claims and prefer router-level `APIRouter(dependencies=[Depends(require_auth)])`.
     - **Django / DRF**: Watch for default `AllowAny`, missing `@login_required` / `permission_classes`, or custom `get_permissions()` failing open.
     - **WordPress / PHP**: Missing `current_user_can()` or nonce checks in `wp_ajax_*` / `wp_ajax_nopriv_*` hooks.

2. **Object-Level Authorization (IDOR / BOLA — `V8.2.2`, `API1`, `CWE-639`)**:
   - Every read/update/delete by identifier (`id`, `slug`, `uuid`, `filename`) MUST scope the query by verified caller ownership or ACL (`WHERE id = :id AND owner_id = :callerId` or `tenant_id = :verifiedTenantId`).
   - Caller identity MUST come solely from verified session/token state — NEVER from `req.body.userId`, `req.params.orgId`, `?account=`, `X-User-Id`, `X-Tenant-ID`, `X-Forwarded-For`, or `Referer` (`V4.1.3`).
   - Prefer returning `404` rather than `403` when hiding cross-tenant object existence.

3. **Multi-Tenant Isolation (`V8.4.1`, OWASP Multi-Tenant Cheat Sheet)**:
   - **Context propagation**: In async runtimes (`AsyncLocalStorage`, Python `ContextVar`), verify tenant context is restored in `finally` blocks and **fails closed** (throws/denies) when missing — NEVER falls back to an unscoped query.
   - **Every layer must carry `tenant_id`**: DB queries/RLS, Redis/in-memory cache keys (`tenant:{tid}:user:{uid}:stats`, never global `dashboard:stats`), S3/GCS/Blob paths, search/vector indexes, and background queue job payloads (re-verify membership inside the worker!).
   - **Tenant scoping ≠ object AuthZ**: Even inside the same tenant, verify caller role/ownership on the specific resource.

4. **Field-Level AuthZ (BOPLA / Mass Assignment — `V8.2.3`, `V15.3.1`, `API3`)**:
   - **Write path**: Require explicit per-action allowlists (Zod `.strict()`, Pydantic `ConfigDict(extra="forbid")`, explicit DTO mapping). Flag `Model.create(req.body)`, `Object.assign(entity, req.body)`, `{ ...req.body }`, DRF `fields = "__all__"`, or reusing DB models as input schemas containing `role`, `isAdmin`, `plan`, `balance`, `tenantId`, `isVerified`.
   - **Read path**: Require explicit response DTOs. Flag raw `res.json(user)`, `doc.data()`, `.toObject()`, `.model_dump()` leaking `passwordHash`, tokens, MFA secrets, internal flags, or other users' PII.

5. **Datastore Security Rules & External PDP/PEP (`AuthZEN`)**:
   - **Firestore / Storage**: Flag `allow read, write: if true`, `if request.auth != null` without `request.auth.uid == userId`, wildcard `match /{document=**}`, expired test-mode date rules, and missing `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])`. Remember: **Firebase Admin SDK bypasses all security rules**.
   - **Supabase**: Flag tables without `ENABLE ROW LEVEL SECURITY`, policies with `USING (true)` on private tables, or `service_role` key exposed to client bundles.
   - **Batch Authorization (`AuthZEN`)**: When evaluating batch access decisions, verify every response maps 1-to-1 to its item and **denies** any missing, invalid, or errored item — never apply one `permit` to the whole batch.

---

## 2. Authentication, Credentials & Account Recovery (`V6`, `A07:2025`, `API2`)

- **Hardcoded / Backdoor Auth (`V6.3.2`, `CWE-798`)**: Flag literal passwords, `|| "dev-secret"` fallbacks, `if (NODE_ENV !== 'production') return next()`, magic bypass emails/headers, or unguarded `/dev-login` routes.
- **Password Storage (`V11.4.2`)**: Require adaptive salted KDF (`Argon2id` m ≥ 19 MiB t ≥ 2, `scrypt`, `bcrypt` cost ≥ 10, or `PBKDF2-HMAC-SHA256` ≥ 600k iterations). Flag MD5/SHA-1/SHA-256 password hashing, static salts, plaintext storage, or silent bcrypt 72-byte truncation / `.trim()` / `.toLowerCase()` mutations (`V6.2`).
- **Password Policy (`V6.2.1`–`V6.2.12`)**: Minimum ≥ 8 chars (15 recommended), allow ≥ 64 chars, no rigid composition regexes blocking passphrases, check breached/common passwords.
- **Brute Force & Enumeration (`V6.3.1`, `V6.6.3`)**: Per-account AND per-IP rate limiting / progressive delay on `/login`, `/token`, `/forgot-password`, `/reset`, `/verify-otp`, `/signup`. Avoid permanent lockout (DoS vector). Generic error messages and consistent timing to prevent user enumeration.
- **Recovery, Reset & OTP (`V6.4`, `V6.5`, `V6.6`)**:
  - Reset/invite tokens: CSPRNG ≥ 128 bits, stored hashed, single-use, short TTL, never auto-login bypassing MFA, never build reset URLs from untrusted `Host` / `X-Forwarded-Host` header (Password Reset Poisoning).
  - OTP/TOTP: CSPRNG ≥ 6 digits, OOB TTL ≤ 10 min, single-use (track last TOTP timestep), **bound to `(user_id, purpose, request)`** (never `findOne({ code })`), attempt-limited.
  - Sensitive account changes (password, email, phone, MFA disable, payout settings) require **step-up re-authentication** or recent `auth_time` (`V6.2.3`, `V6.8.4`, `V7.5.1`).
- **Multi-IdP & Account Linking (`V6.8.1`, `V10.5.2`)**: Bind federated accounts by `(iss, sub)` — NEVER link accounts by unverified `email` (`allowDangerousEmailAccountLinking: true` → pre-account takeover).

---

## 3. Sessions, Cookies, JWTs, OAuth 2.1/OIDC & SAML (`V3.3`, `V7`, `V9`, `V10`)

- **Sessions & Cookies (`V7`, `V3.3`)**:
  - CSPRNG ≥ 128-bit session IDs (not UUIDv1, `Date.now()`, or `md5(uid+time)`).
  - **Rotate session ID** on login and privilege escalation (`req.session.regenerate()`, Django `cycle_key()`, `V7.2.4`, `CWE-384`).
  - **Server-side revocation** on logout, password change, and account disable (`session.destroy()`, denylist, `tokenVersion`, Firebase `revokeRefreshTokens` + `verifyIdToken(tok, true)`). Clearing only browser cookies/localStorage is insufficient (`V7.4.1`).
  - Enforce **both** idle timeout and absolute max lifetime (`V7.3`).
  - Cookie attributes: `Secure`, `HttpOnly`, `SameSite=Lax|Strict` (`None` requires justification + CSRF defense), `__Host-` prefix where feasible. Flag tokens exposed in URLs/query strings (`V14.2.1`) or `localStorage`/`sessionStorage` (`V10.1.1`).
- **Self-Contained Tokens / JWT (`V9`)**:
  - Always verify cryptographic signature (`jwt.verify`, never `jwt.decode` / `get_unverified_claims` / `ParseUnverified` / `verify_signature: False`).
  - Pin explicit `algorithms` allowlist (reject `none`, prevent HS256/RS256 key confusion).
  - Enforce `exp`, `nbf`, `iss`, `aud`, and explicit token **purpose/type** (`typ` or `purpose` claim so refresh/reset/ID tokens cannot be replayed as access tokens, `V9.2.2`).
  - Never load verification keys dynamically from untrusted `jku`, `x5u`, `jwk` headers or unsanitized `kid` (path traversal / SQLi via `kid`, `V9.1.3`).
- **OAuth 2.1 & OIDC (`V10`)**:
  - Clients: require **PKCE S256** (reject `plain`), CSPRNG `state` & OIDC `nonce` bound to session and cleared on callback; validate `iss` against expected AS (mix-up defense, `V10.5.4`) and `aud == client_id`.
  - Authorization Servers: **exact-string `redirect_uri` matching** (zero wildcards/prefixes/regexes); single-use auth codes ≤ 10 min; NO Implicit (`response_type=token`) or ROPC (`grant_type=password`); refresh token rotation with reuse detection or sender-constraining (DPoP/mTLS).
- **SAML (`V6.8.2`–`V6.8.3`)**: Require signed assertions (`wantAssertionsSigned: true`), single-use assertion ID replay cache, XML Signature Wrapping (XSW) & XML comment canonicalization protection, and XXE disabled.

---

## 4. War Room Handoff Triggers (`PF-xxx`)

Log a **Partial Foothold** whenever you see:
- Session/JWT accessible to JS (`localStorage` or missing `HttpOnly`) → `Handoff-To: injection-taint` (XSS → ATO chain)
- Middleware parses body/path differently from handler → `Handoff-To: injection-taint, complexity-critic` (Parser-differential AuthZ bypass)
- Reset/invite token or internal IDs leaked in response/logs/URL → `Handoff-To: logic-concurrency, infra-supplychain`
- Unscoped cache key or async worker missing tenant context → `Handoff-To: logic-concurrency`
- Missing AuthZ on an LLM/MCP tool handler running with Admin/service privileges → `Handoff-To: ai-surface`
