# Unified Security Standards & Taxonomy Matrix

Every verified finding in `codekiller-pragyan` MUST map to canonical identifiers across OWASP, ASVS 5.0, CWE, and CAPEC where applicable. Use this matrix during Wave 1 (ASVS scoping & STRIDE) and Wave 2–4 (standardized tagging).

---

## 1. OWASP Top 10:2025 (Primary Web/App Taxonomy)

| ID | 2025 Category | Key Shifts vs. 2021 & High-Signal CWEs | Primary Specialist |
|---|---|---|---|
| **A01:2025** | **Broken Access Control** | Still #1 (40 CWEs). **Absorbs SSRF (`CWE-918`)** & CSRF (`CWE-352`), plus path traversal (`CWE-22`), info exposure (`CWE-200/201`), missing/incorrect AuthZ (`CWE-862/863`), IDOR (`CWE-639`). | `auth-access`, `injection-taint` |
| **A02:2025** | **Security Misconfiguration** | Rose #5 → #2 (16 CWEs). **Absorbs XXE (`CWE-611`)**, debug/default configs (`CWE-16/489`), insecure cookies (`CWE-614/1004`), permissive CORS (`CWE-942`). | `infra-supplychain`, `injection-taint` |
| **A03:2025** | **Software Supply Chain Failures** | Expanded beyond known CVEs to full dependency, lockfile, build, registry, SBOM, and CI/CD pipeline integrity (`CWE-1104/1357/1395/477`). | `infra-supplychain` |
| **A04:2025** | **Cryptographic Failures** | 32 CWEs: broken algorithms (`CWE-327`), weak PRNG/entropy (`CWE-331/338/1241`), cleartext transport (`CWE-319`), hardcoded keys (`CWE-321`), static IV/nonce (`CWE-323`). | `infra-supplychain`, `auth-access` |
| **A05:2025** | **Injection** | 37 CWEs: XSS (`CWE-79`), SQLi (`CWE-89`), OS command (`CWE-78`), code injection (`CWE-94`), NoSQL/LDAP/XPath/SSTI/CRLF/LLM prompt-to-sink (`CWE-74/77/90/91/93`). | `injection-taint`, `ai-surface` |
| **A06:2025** | **Insecure Design** | 39 CWEs: missing threat-model controls, race conditions (`CWE-362`), unrestricted file upload (`CWE-434`), trust-boundary violations (`CWE-501`), privilege design flaws (`CWE-269`). | `logic-concurrency`, `auth-access` |
| **A07:2025** | **Authentication Failures** | 36 CWEs: improper AuthN (`CWE-287`), missing AuthN (`CWE-306`), session fixation (`CWE-384`), hardcoded credentials (`CWE-259/798`), cert hostname mismatch (`CWE-297`). | `auth-access` |
| **A08:2025** | **Software or Data Integrity Failures** | 14 CWEs: untrusted deserialization (`CWE-502`), mass assignment/prototype pollution (`CWE-915`), unsigned updates/download-exec (`CWE-494/829`), missing signature/HMAC checks (`CWE-345/353`). | `injection-taint`, `logic-concurrency`, `infra-supplychain` |
| **A09:2025** | **Security Logging & Alerting Failures** | 5 CWEs: log injection (`CWE-117`), secrets/PII in logs (`CWE-532`), insufficient logging of auth/authz/validation failures (`CWE-778`), omitted security events (`CWE-221/223`). | `infra-supplychain`, `logic-concurrency` |
| **A10:2025** | **Mishandling of Exceptional Conditions** | **Brand-new 2025 category (24 CWEs)**: fail-open auth/logic (`CWE-636`), unchecked errors/returns (`CWE-252/390/391`), uncaught exceptions (`CWE-248`), null deref (`CWE-476`), stack-trace/error leaks (`CWE-209/215`), improper privilege drop on error (`CWE-274/280`), partial rollback corruption. | `logic-concurrency`, `complexity-critic` |

---

## 2. OWASP ASVS 5.0 Scoping & Chapter Map (345 Requirements: 70 L1 / 183 L2 / 92 L3)

### Selecting the ASVS Target Level (Wave 1)
- **Level 1 (`L1` — 70 reqs)**: Low-risk public brochures, internal prototypes, non-sensitive tools. Baseline defense against automated/common attacks.
- **Level 2 (`L2` — +183 reqs, DEFAULT)**: Production web apps, B2B/B2C APIs, SaaS apps handling user accounts, PII, auth tokens, or external integrations.
- **Level 3 (`L3` — +92 reqs)**: Financial/payment systems, healthcare/regulated data, multi-tenant high-value platforms, cryptographic services, identity providers, critical infra, or high-privilege AI agents.

### ASVS 5.0 Chapters (`V1`–`V17`)
| Ch. | Domain | Key Verification Areas | Owner Auditor |
|---|---|---|---|
| **V1** | Encoding & Sanitization (30) | Context-aware output encoding, parameterized queries, OS cmd/HTML/SVG/SSRF sanitization, safe deserialization | `injection-taint` |
| **V2** | Validation & Business Logic (13) | Schema positive validation, trusted-layer enforcement, sequential workflow integrity, anti-automation, race guards | `logic-concurrency` |
| **V3** | Web Frontend Security (31) | Safe DOM rendering, `Secure`/`HttpOnly`/`SameSite`/`__Host-` cookies, HSTS/CSP/CORS, CSRF, SRI, `postMessage`, open redirects | `injection-taint`, `infra-supplychain` |
| **V4** | API & Web Service (16) | `Content-Type` enforcement, HTTP smuggling/structure, trusted header boundaries, GraphQL depth/introspection, WSS | `auth-access`, `api-protocols` |
| **V5** | File Handling (13) | Size caps, magic-byte + archive/Zip-Slip validation, non-executable storage, server-generated paths, RFC 6266 downloads | `injection-taint` |
| **V6** | Authentication (47) | Password KDF/length/HIBP/no-composition-rules, brute-force limits, recovery tokens, MFA/TOTP/OOB, IdP `iss+sub` binding | `auth-access` |
| **V7** | Session Management (19) | Backend verification, ≥128-bit CSPRNG, rotation on login/priv change, idle+absolute timeouts, server-side revocation | `auth-access` |
| **V8** | Authorization (13) | Deny-by-default function (`V8.2.1`), object (`V8.2.2`), field (`V8.2.3`) checks, server-side enforcement, multi-tenant isolation (`V8.4.1`) | `auth-access` |
| **V9** | Self-Contained Tokens (7) | Signature verification, strict algorithm allowlist, trusted key source (`jku`/`kid` safety), `exp`/`nbf`/`typ` purpose validation | `auth-access` |
| **V10** | OAuth & OIDC (36) | PKCE S256, `state`/`nonce` binding, exact `redirect_uri`, no Implicit/ROPC, refresh rotation + reuse detection, mix-up defense | `auth-access` |
| **V11** | Cryptography (24) | Approved AEAD (AES-GCM/ChaCha20-Poly1305), no ECB/PKCS#1 v1.5/MD5/SHA-1, CSPRNG ≥128-bit, RSA≥3072/ECC≥256, KDFs | `infra-supplychain` |
| **V12** | Secure Communication (12) | TLS 1.2/1.3 only, certificate/hostname verification (never disabled), encrypted DB/cache/queue/internal links, mTLS | `infra-supplychain` |
| **V13** | Configuration (21) | Least-privilege backend creds, secret managers, no `.git`/debug/Swagger/Actuator exposure, SSRF egress controls | `infra-supplychain` |
| **V14** | Data Protection (13) | No secrets/PII in URLs/query strings, client storage cleanup on logout, data classification & retention | `auth-access`, `infra-supplychain` |
| **V15** | Secure Coding & Architecture (21) | Risky component inventory, minimal DTO returns, mass-assignment/proto-pollution/HPP defense, safe concurrency (`V15.4`) | `logic-concurrency`, `complexity-critic` |
| **V16** | Security Logging & Error Handling (17) | Structured security event logs (AuthN/AuthZ/validation), no secrets/PII in logs, log injection defense, fail-closed errors | `logic-concurrency`, `infra-supplychain` |
| **V17** | WebRTC (12) | TURN server auth/SSRF isolation, DTLS-SRTP media security, authenticated signaling | `api-protocols` |

---

## 3. Domain-Specific Top 10 Standards Crosswalk

- **OWASP API Security Top 10:2023**: `API1` BOLA · `API2` Broken Auth · `API3` BOPLA (Excessive Data Exposure + Mass Assignment) · `API4` Unrestricted Resource Consumption · `API5` BFLA · `API6` Unrestricted Access to Sensitive Business Flows · `API7` SSRF · `API8` Security Misconfiguration · `API9` Improper Inventory Management (shadow/zombie `/v1/` routes) · `API10` Unsafe Consumption of Third-Party APIs.
- **OWASP LLM Top 10:2026**: `LLM01` Prompt Injection (Rule of Two + Unicode smuggling) · `LLM02` Sensitive Info Disclosure · `LLM03` Supply Chain (models/LoRA/provenance) · `LLM04` Data & Model Poisoning · `LLM05` Improper Output Handling · `LLM06` Excessive Agency · `LLM07` **Hidden Context Exposure** · `LLM08` **Vector & Embedding Weaknesses** · `LLM09` Misinformation (unverified state/decisions) · `LLM10` Unbounded Consumption (DoW / thinking-token loops).
- **OWASP Agentic Skills Top 10 (`AST01`–`AST10`)**: `AST01` Malicious Skills · `AST02` Supply Chain Compromise · `AST03` Over-Privileged Skills (LPCI) · `AST04` Insecure Metadata · `AST05` Untrusted External Instructions (URL rug-pull) · `AST06` Weak Isolation · `AST07` Update Drift (SkillJacking) · `AST08` Poor Scanning · `AST09` No Governance · `AST10` Cross-Platform Reuse.
- **OWASP CI/CD Top 10 (`CICD-SEC-01`–`10`)**: `01` Flow Control · `02` IAM · `03` Dependency Chain Abuse · `04` Poisoned Pipeline Execution (PPE) · `05` PBAC · `06` Credential Hygiene · `07` System Config · `08` 3rd-Party Services · `09` Artifact Integrity · `10` Logging & Visibility.
- **OWASP MASVS v2 (Mobile)**: `MASVS-STORAGE` · `MASVS-CRYPTO` · `MASVS-AUTH` · `MASVS-NETWORK` · `MASVS-PLATFORM` · `MASVS-CODE` · `MASVS-RESILIENCE` · `MASVS-PRIVACY`.

---

## 4. MITRE CWE Top 25 (`CWE-1430`) & High-Impact CAPEC Meta Anchors

**CWE-1430 (Top 25)**: `CWE-20` Input Validation · `CWE-22` Path Traversal · `CWE-77` Command Injection · `CWE-78` OS Cmd Injection · `CWE-79` XSS · `CWE-89` SQLi · `CWE-94` Code Injection · `CWE-119/125/787` Buffer Bounds · `CWE-190` Int Overflow · `CWE-200` Info Exposure · `CWE-269` Privilege Mgmt · `CWE-287` Improper AuthN · `CWE-306` Missing AuthN · `CWE-352` CSRF · `CWE-400` Resource Consumption · `CWE-416` Use After Free · `CWE-434` Dangerous Upload · `CWE-476` NULL Deref · `CWE-502` Untrusted Deser · `CWE-798` Hardcoded Creds · `CWE-862` Missing AuthZ · `CWE-863` Incorrect AuthZ · `CWE-918` SSRF.

**High-Impact CAPEC Meta Patterns** (use for conceptual attack path labeling): `CAPEC-21` Exploitation of Trusted Identifiers · `CAPEC-22` Exploiting Trust in Client · `CAPEC-26` Leveraging Race Conditions · `CAPEC-74` Manipulating State · `CAPEC-94` Adversary in the Middle · `CAPEC-112` Brute Force · `CAPEC-173` Action Spoofing · `CAPEC-175` Code Inclusion · `CAPEC-240` Resource Injection · `CAPEC-242` Code Injection · `CAPEC-248` Command Injection · `CAPEC-441` Malicious Logic Insertion · `CAPEC-554` Functionality Bypass · `CAPEC-586` Object Injection · `CAPEC-690` Metadata Spoofing.

---

## 5. STRIDE Per Trust Boundary (Wave 1 Mapping)

| STRIDE | Core Static Question at Every Trust Boundary | Primary Domain Guide |
|---|---|---|
| **S**poofing | Can caller forge identity, JWT, OAuth state, webhook HMAC, `X-Forwarded-*`/`X-User-Id` header, or agent identity? | `auth-access-tenancy.md` |
| **T**ampering | Can untrusted input alter queries, ASTs, templates, JSON/Unicode parsing, DB fields, CI artifacts, RAG vectors, or memory? | `taint-sinks-and-parsers.md`, `ai-llm-mcp-agentic.md` |
| **R**epudiation | Are AuthN/AuthZ denials, billing mutations, admin actions, and agent tool invocations logged tamper-evidently without log injection? | `infra-cicd-supplychain-crypto.md` |
| **I**nformation Disclosure | Can unauthorized callers read cross-tenant rows, hidden context/tool schemas, stack traces, secrets, PII in URLs/logs, or ORM relations? | `auth-access-tenancy.md`, `ai-llm-mcp-agentic.md` |
| **D**enial of Service | Can low-cost requests trigger ReDoS, zip bombs, GraphQL batch/depth floods, unbounded queries, or LLM thinking-token/agent-loop DoW? | `business-logic-concurrency-a10.md`, `ai-llm-mcp-agentic.md` |
| **E**levation of Privilege | Can a user escalate via BFLA, mass assignment, fail-open exceptions (`A10:2025`), feature-flag drift, CI PPE, or over-privileged MCP/skills? | `auth-access-tenancy.md`, `business-logic-concurrency-a10.md` |
