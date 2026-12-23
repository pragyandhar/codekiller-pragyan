# Organization Context & Threat-Model Calibration Template (`org-context.md`)

> Copy this template outside (or into your internal security docs) and pass `--org-context <path>` when invoking `/codekiller-pragyan`. `recon-mapper` and `skeptic-verifier` use it to eliminate repeat false positives caused by out-of-repo infrastructure while enforcing organization-specific security invariants.

---

## 1. Deployment & Perimeter Controls (Out-of-Repo)
- **Cloud / Hosting**: *(e.g., AWS ECS behind CloudFront + AWS WAF, Cloudflare Workers, Vercel, GKE)*
- **API Gateway / Edge Auth**: *(e.g., Kong / Envoy validates JWT on `/api/*` and strips untrusted `X-User-*` headers before forwarding)*
- **Network / Egress Isolation**: *(e.g., outbound egress restricted via NAT/proxy allowlist; IMDSv2 enforced account-wide via AWS SCP)*
- **Database / Storage Enforcement**: *(e.g., Postgres RLS enforced on all `public.*` tables; S3 Block Public Access enabled account-wide)*

## 2. Intentionally Public Surfaces (Explicit Allowlist)
List routes/assets that are **intentionally unauthenticated** so `auth-access-auditor` and the Differential Outlier Matrix do not false-positive on them:
- `GET /healthz`, `GET /readyz`
- `GET /api/v1/public/catalog/*`
- `POST /webhooks/stripe` *(authenticated via Stripe HMAC signature, not user JWT)*

## 3. Compliance & Target Assurance Level
- **Target ASVS 5.0 Level**: `L1` | `L2` | `L3`
- **Regulated Data Handled**: *(e.g., PCI-DSS payment flows, HIPAA PHI, GDPR PII, multi-tenant B2B secrets)*

## 4. Custom Organization Invariants (Appended to War Room §1.3)
- **ORG-INV-01**: *(e.g., Every billing write MUST record an immutable row in `ledger_entries` inside the same DB transaction.)*
- **ORG-INV-02**: *(e.g., No background job may call external LLM providers with raw customer PII without redaction.)*

## 5. Known Accepted Risks / Intentional Design Patterns
- *(e.g., `src/legacy/report.ts` is internal-VPC admin only and scheduled for deprecation Q3 — downgrade missing rate-limit findings to LOW.)*
