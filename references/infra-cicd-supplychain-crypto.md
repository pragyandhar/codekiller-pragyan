# Domain Playbook: Infra, CI/CD, Supply Chain, Crypto & Config

**Assigned Auditor**: `infra-supplychain-auditor`  
**Standards Grounding**: OWASP `A02:2025`, `A03:2025`, `A04:2025`, `A09:2025` · CI/CD Top 10 (`CICD-SEC-01`–`10`) · ASVS 5.0 `V3.4`, `V11`–`V13`, `V16` · Semgrep `yaml/`, `package_managers/`, `dockerfile/`, `terraform/`, `generic/`, `problem-based-packs/`

---

## 1. CI/CD Pipelines & GitHub Actions / GitLab / Argo (`CICD-SEC-01`–`10`, `A03:2025`)

- **Poisoned Pipeline Execution (PPE — `CICD-SEC-04`)**:
  - **`pull_request_target` + head checkout**: Checking out `github.event.pull_request.head.sha` / `head.ref` inside a `pull_request_target` workflow gives untrusted fork PR code full write `GITHUB_TOKEN` and repository secrets! (CRITICAL)
  - **`workflow_run` untrusted artifact/checkout**: Downloading artifacts or checking out code from an untrusted triggering workflow without sandboxing/verification.
  - **Shell & Script Injection**: Interpolating `${{ github.event.issue.title }}`, `issue.body`, `pull_request.title`, `pull_request.body`, `comment.body`, `head_ref`, or `commits.*.message` directly inside `run:` or `actions/github-script`. Fix: pass via `env:` variable and quote `"$VAR"`.
  - **Shai-Hulud Supply-Chain Backdoor Indicator**: Inspect `.github/workflows/discussion.yaml` (or any unexpected workflow triggered on `discussion` / `issues`) executing untrusted event fields!
  - **Argo Workflows**: Unvalidated `{{workflow.parameters.*}}` inside shell args or hyphenated event bindings.
- **Pipeline Permissions, Credentials & OIDC Federation (`CICD-SEC-02`, `05`, `06`)**:
  - Require explicit least-privilege `permissions:` block (`contents: read` default); flag `permissions: write-all` or missing permissions block.
  - Flag `secrets: inherit` passed to reusable workflows, plaintext secrets in workflow `env:`/`echo`, or `::add-mask::` applied to untrusted/short values.
  - **Workload Identity Federation (OIDC)**: Prefer OIDC over long-lived AWS/GCP/Azure static keys, AND verify cloud IAM trust policies strictly pin `sub` (e.g., `repo:org/app:ref:refs/heads/main`, NEVER `repo:org/*` or wildcard branch!).
- **Action Pinning & Artifact Integrity (`CICD-SEC-08`, `09`)**:
  - Flag third-party GitHub Actions pinned to mutable tags (`@v3`, `@main`) instead of full 40-char commit SHAs.
  - Flag `curl ... | bash` / `wget ... | sh` / `eval "$(curl ...)"` in workflows, Dockerfiles, or Makefiles without cryptographic checksum/signature verification (`A08:2025`).

---

## 2. Software Supply Chain & Package-Manager Hardening (`A03:2025`, `CICD-SEC-03`)

- **Release-Age Cooldowns & Trust Policies** (2025/2026 defense against zero-day npm/PyPI account takeovers & worms):
  - **pnpm (`pnpm-workspace.yaml` / `.npmrc`)**: Check for `minimumReleaseAge` (e.g., ≥ 1440–4320 min), `trustPolicy: no-downgrade`, and `blockExoticSubdeps: true`.
  - **npm / yarn / bun / uv / poetry / bundler**: Check for minimum release age / cooldown settings (`min-release-age`, `exclude-newer` in `uv`, `solver-min-release-age` in Poetry), lockfile enforcement (`npm ci`, `--frozen-lockfile`, `--locked`), and disabling lifecycle install scripts (`ignore-scripts=true` unless allowlisted).
  - **Dependabot / Renovate**: Check for cooldown windows (`cooldown` / `minimumReleaseAge`) before auto-merging dependency PRs.
- **Dependency Confusion & AI Slopsquatting**:
  - Flag internal/private package names without registry scoping (`.npmrc` `@org:registry=...`, `pip --index-url` vs dangerous `--extra-index-url`).
  - Flag suspiciously obscure, misspelled, or recently invented packages in `package.json`/`requirements.txt`/`pyproject.toml` (hallucinated dependencies from AI coding tools).
- **Lockfiles & Frontend Supply Chain**: Flag missing or out-of-sync lockfiles; verify third-party CDN `<script>`/`<link>` tags include pinned versions + SRI `integrity="sha384-..."` + `crossorigin="anonymous"` (`V3.6`).

---

## 3. Containers, Kubernetes & IaC (`Dockerfile`, Compose, K8s, Terraform, AWS CDK)

- **Dockerfile & Docker Compose**:
  - Final stage runs as `root` (missing non-root `USER` instruction), `sudo` installed, `:latest` or unpinned base image tags, secrets passed via `ARG`/`ENV` (baked into image layers!), Docker daemon socket `/var/run/docker.sock` mounted, `privileged: true`, missing `no-new-privileges:true`, writable root filesystem, `0.0.0.0` port bindings on internal DBs/Redis.
  - Verify `.dockerignore` excludes `.git/`, `.env*`, private keys, and credentials (`V13.4.1`).
- **Kubernetes YAML**:
  - `privileged: true`, `allowPrivilegeEscalation: true` (or missing `securityContext`), `runAsNonRoot` not `true`, `readOnlyRootFilesystem` not `true`, `hostNetwork`/`hostPID`/`hostIPC: true`, `hostPath` mounting `/` or `docker.sock`, overly broad `ClusterRole` (`verbs: ["*"]`, `resources: ["*"]`), `insecure-skip-tls-verify: true`, plaintext `Secret` manifests committed to Git.
- **Terraform / AWS CDK / Cloud IAM**:
  - **AWS**: EC2 `http_tokens` not `"required"` (**IMDSv1 enabled** → pairs with SSRF!), public S3 buckets/ACLs/policies, unencrypted S3/RDS/EBS/SQS/CloudWatch logs, RDS public access or hardcoded master password, EKS public endpoint `0.0.0.0/0`, IAM `*:*` or privilege-escalation actions (`iam:PassRole`, `iam:Attach*Policy`, `sts:AssumeRole` wildcard), ALB `drop_invalid_header_fields` disabled.
  - **GCP / Azure**: GKE legacy metadata server enabled (not Workload Identity), disabled shielded nodes/binary auth, Cloud SQL public IP/missing SSL; Azure App Service HTTP allowed / TLS < 1.2, Key Vault missing purge protection or firewall, Storage allowing public blob access.

---

## 4. Cryptography & Transport Security (`A04:2025`, ASVS `V11`–`V12`)

- **Broken Ciphers, Modes & Hashes (`V11.3`–`V11.6`)**:
  - Flag ECB mode (`aes-*-ecb`, `AES.MODE_ECB`), CBC without Encrypt-then-MAC (padding oracle), deprecated `createCipher` (no IV), RSA `PKCS#1 v1.5` encryption (require OAEP), DES/3DES/RC4/Blowfish, `CryptoJS.AES.encrypt(str, passphrase)` (`EVP_BytesToKey`), static/reused IV or GCM nonce (`CWE-323`), missing GCM auth tag verification (`getAuthTag`/`setAuthTag`), MD5/SHA-1 for signatures/HMAC/integrity, weak key sizes (RSA < 3072, ECC < 256, symmetric < 128).
  - Require authenticated encryption (**AES-256-GCM**, **ChaCha20-Poly1305**, **Fernet**) and vetted libraries (`crypto`/WebCrypto, Python `cryptography`, libsodium).
  - Require **CSPRNG ≥ 128 bits** (`crypto.randomBytes`, `secrets.token_urlsafe`, `crypto/rand`) for all secrets/tokens/salts/nonces — NEVER `Math.random()`, Python `random`, or UUIDv1/v4 as a secret (`V11.5.1`).
- **TLS & Certificate Validation (`V12.1`–`V12.3`)**:
  - **CRITICAL**: Any disabled cert verification — `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, Python `verify=False` / `CERT_NONE` / `_create_unverified_context`, Go `InsecureSkipVerify: true`, Rust `danger_accept_invalid_certs(true)`, PHP `CURLOPT_SSL_VERIFYPEER => false`, Java `TrustAllManager`.
  - Enforce TLS 1.2+ (prefer 1.3); flag plaintext `http://`, `ws://`, `ftp://`, `telnet://`, `redis://` (use `rediss://`), `amqp://` (use `amqps://`), Postgres `sslmode=disable|prefer|allow` (use `verify-full`/`require`), gRPC `WithInsecure()`.

---

## 5. Configuration, Headers, Secrets, Logging & Trojan Source Unicode (`V3.4`, `V13`, `V16`)

- **Browser Security Headers (`V3.4`)**:
  - **CORS**: Exact origin allowlist only. Flag `origin: true`, reflecting `req.headers.origin`, `allow_origins=["*"]` with `allow_credentials=True`, unanchored regex (`example.com` matching `evil-example.com`), or allowing `null` origin.
  - **CSP / HSTS / Framing**: HSTS (`max-age>=31536000; includeSubDomains`), CSP (`object-src 'none'; base-uri 'none'; frame-ancestors 'none'|'self'`, avoid `'unsafe-inline'`/`'unsafe-eval'`), `X-Content-Type-Options: nosniff`, safe `Referrer-Policy`, disable `X-Powered-By`.
- **Debug & Exposed Admin Surfaces (`V13.4`)**:
  - Flag `DEBUG=True`, `app.run(debug=True)`, `FastAPI(debug=True)`, `productionBrowserSourceMaps: true`, exposed `/docs`/`/swagger`/`/graphql` playground/Spring Actuator (`management.endpoints.web.exposure.include=*`), directory listing (`autoindex on`, `serve-index`), default DB/MinIO/Redis credentials, or `ALLOWED_HOSTS=['*']`.
- **Secrets & Logging Hygiene (`V13.3`, `V16`, `A09:2025`)**:
  - Flag live secrets in code/CI/Docker/frontend env vars (`NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` holding server keys). Always redact values in findings!
  - Verify AuthN/AuthZ failures and security events are logged cleanly without logging passwords, tokens, session IDs, or PII (`CWE-532`) and with CR/LF sanitized (`CWE-117`).
- **Trojan Source & Invisible Unicode (`CWE-116`)**:
  - Flag bidirectional override characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`), zero-width characters (`U+200B`–`U+200D`, `U+FEFF`), variation selectors, or Tag-block chars (`U+E0000`–`U+E007F`) hidden in source files, comments, CI YAML, or configs!

---

## 6. War Room Handoff Triggers (`PF-xxx`)

- EC2 IMDSv1 enabled or open egress/internal services → `Handoff-To: injection-taint` (SSRF → cloud creds chain)
- Permissive CORS with credentials or weak CSP → `Handoff-To: auth-access, injection-taint`
- Hidden Unicode in `.cursorrules`/`CLAUDE.md`/`SKILL.md`/`AGENTS.md` or `ANTHROPIC_BASE_URL` override → `Handoff-To: ai-surface`
- Missing cooldown / exotic subdeps / suspicious package name → `Handoff-To: complexity-critic` (remove unneeded dependency!)
