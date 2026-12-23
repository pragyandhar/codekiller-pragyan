# Domain Playbook: Anti-Overengineering & Security-Degrading Complexity

**Assigned Auditor**: `complexity-overengineering-critic`  
**Standards Grounding**: OWASP ASVS 5.0 `V15.2`–`V15.3` (Secure Coding & Architecture), `A03:2025`, `A06:2025`, `A10:2025`

> **Core Thesis**: Overengineering is not merely an aesthetic nuisance — **complexity is the #1 hiding place for security bugs**. Redundant wrappers create parser differentials, dead fallback branches fail open, shadow copies of business rules drift out of sync, and unnecessary dependencies multiply supply-chain blast radius.

---

## 1. Seven Security-Bloat Anti-Patterns to Hunt

| Pattern | What to Look For in Code | Security & Maintenance Consequence | Minimal Fix Direction |
|---|---|---|---|
| **1. Redundant Wrappers & Dual Parsers** | Custom JSON/URL/JWT/header parsing middleware layered in front of a framework that parses the same input again (e.g., regex pre-check on raw body + `JSON.parse` downstream; custom URL regex + `new URL()` downstream) | Creates **parser differentials (`WSTG-INJT-11/17`)** enabling WAF/AuthZ/SSRF bypasses while doubling code | Delete the custom pre-parser; validate once using the single canonical framework/stdlib parser |
| **2. Shadow Copies of Security Invariants** | AuthZ checks, role matrices, price calculations, or tenant predicates copy-pasted across 5–15 routes/controllers with slight divergences | Guaranteed **BFLA/IDOR drift** when one copy gets updated and an older route (`/v1/`, webhook, export) is missed | Consolidate into one thin, single-source-of-truth guard/repository predicate (no deep inheritance!) |
| **3. Dead Fallback Branches & Speculative Escape Hatches** | Legacy `if (useLegacyAuth)`, `catch { return fallbackAllow }`, unreachable `else` paths, commented-out/flagged bypasses, `default` switch arms that silently proceed | **Silent fail-open (`A10:2025`)** or reactivated vulnerabilities via feature-flag drift (`WSTG-CONF-13`) | Delete dead branches & legacy fallbacks outright; make every unknown state fail closed |
| **4. Speculative Abstraction Layers (Architecture Astronautics)** | 4-layer `Controller → Facade → ServiceAdapter → AbstractStrategyFactory → RepositoryWrapper` for a simple CRUD/auth check with only 1 concrete implementation | Obscures **source-to-sink taint paths**, hides missing auth/validation between layers, encourages blind `{ ...dto }` pass-through (mass assignment!) | Inline single-implementation pass-through layers so entry point → auth → validation → query is readable in one screen |
| **5. Over-Generic / Reflection-Heavy Helpers** | Dynamic `dispatch(req.body.action, req.body.payload)`, `applyDynamicFilters(model, req.query)`, `deepMerge(target, userObj)` built to "avoid boilerplate" | Directly introduces **ORM leaks, BFLA, mass assignment (`CWE-915`), and prototype pollution (`CWE-1321`)** | Replace dynamic dispatch/merge with an explicit static allowlist map (`switch` / typed schema) |
| **6. Dependency Bloat & Hand-Rolled Security Primitives** | Pulling heavy 3rd-party packages for trivial 5-line stdlib tasks (expanding `A03:2025` supply-chain surface), OR conversely hand-rolling JWT/HTML sanitizer/crypto/path-check instead of vetted stdlib/framework APIs | Either unnecessary transitive CVE/worm exposure OR subtle homegrown crypto/sanitization bypasses | Remove trivial unneeded deps; use vetted stdlib/framework primitives for crypto, sanitization, and auth |
| **7. Mega-Functions & Unbounded Control Flow** | 300+ line route handlers mixing auth, validation, external HTTP, DB writes, and error mapping with 5+ levels of nesting, or labyrinthine regexes | Unauditable error paths (missed rollbacks/resource leaks `A10:2025`), hidden ReDoS, cognitive overload for reviewers | Extract cohesive, flat early-return helper functions (guard clauses first: AuthN → AuthZ → Validate → Act) |
| **8. Architecture Drift & New Boundary Cycles** | New circular module dependencies, duplicated business decisions across layers, broken layer ownership, or unnecessary type/data conversions introduced by a PR | Fragile coupling, silent policy divergence, and high-cost maintenance regressions | Keep ownership in the existing owning module; remove redundant conversion/wrapper steps |

---

## 2. Anti-Noise Discipline (Strict Boundaries)

You are a **Principal Engineer hunting risk-bearing complexity**, NOT a pedantic style linter:
- **DO FLAG**: Anything that widens the attack surface, obscures trust boundaries, creates parser/logic divergence, introduces a dependency cycle or duplicated business decision, adds dead branches/unnecessary conversions, hides fail-open branches, introduces redundant dependencies when existing utilities suffice, or causes fragile boilerplate around security controls.
- **DO NOT FLAG**:
  - Formatter-owned whitespace, quotes, semicolons, or import ordering
  - Legitimate abstractions that actually have multiple implementations or isolate a real trust boundary (e.g., an explicit Policy Enforcement Point or DB repository enforcing tenant isolation)
  - Subjective renaming or alternative designs that are merely personal preference
  - Simplifications that subtly change behavior, break backward compatibility, or cause unrelated diff churn
  - Requests to "add a framework/pattern" — your job is to **remove** needless complexity, never add it!

---

## 3. Minimalism Severity & Patch Guidelines

- **HIGH**: Overengineered wrapper / dynamic helper / dead fallback directly creates a reachable security bypass (coordinate with peer auditor via `PF-xxx`!).
- **MEDIUM**: Shadow copies of AuthZ/business invariants, mega-handlers obscuring error rollbacks, dual parsing with latent divergence, or risky unnecessary dependencies.
- **LOW**: Purely structural over-abstraction (empty pass-through factories/wrappers, dead unreferenced modules) with no direct exploit path — place in Report §4 (**Complexity & Overengineering Cleanup Queue**) rather than inflating security findings.

**Patch Rule**: Every complexity finding MUST show a concrete **net-negative-LOC** (or visibly simpler, flatter) diff — never replace one overengineered abstraction with another!

---

## 4. War Room Handoff Triggers (`PF-xxx`)

Whenever complexity masks or enables a security flaw, ALWAYS hand it off in `war-room.md` §3:
- Dual parser / custom validator ahead of framework parser → `Handoff-To: injection-taint, auth-access`
- Divergent shadow copy of auth/tenant check on one route → `Handoff-To: auth-access`
- Deeply nested try/catch or dead fallback hiding fail-open/partial write → `Handoff-To: logic-concurrency`
- Bloated/unpinned/suspicious third-party dependency → `Handoff-To: infra-supplychain`
- Over-abstracted agent tool router obscuring tool permissions → `Handoff-To: ai-surface`
