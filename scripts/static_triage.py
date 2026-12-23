#!/usr/bin/env python3
"""
codekiller-pragyan — Read-Only Static Triage & Attack-Surface Pre-Scanner.

Zero external dependencies (Python 3.8+ stdlib only).
STRICT ZERO-HARM GUARANTEE:
  - 100% read-only on target files (never writes, modifies, deletes, or executes target code).
  - Never makes network calls or queries live services.
  - Always redacts detected secret values to `<prefix>****<last4>`.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from safe_fs import ensure_utf8_stdout, safe_iter_files, safe_read_bytes

SKIP_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "out",
    "target",
    "coverage",
    "vendor",
    ".idea",
    ".gradle",
    "Pods",
}

LOCKFILE_NAMES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
    "pubspec.lock",
}

MAX_FILE_BYTES = 1_500_000  # 1.5 MB cap to skip huge generated/minified blobs

EXT_TO_LANG: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".sol": "solidity",
    ".swift": "swift",
    ".dart": "dart",
    ".tf": "terraform",
    ".tfvars": "terraform",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".xml": "xml",
    ".html": "html",
    ".htm": "html",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "powershell",
    ".sql": "sql",
    ".graphql": "graphql",
    ".gql": "graphql",
    ".proto": "protobuf",
    ".wat": "wasm",
    ".md": "markdown",
    ".mdc": "markdown",
    ".rules": "rules",
}

AI_CONFIG_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"(^|[\\/])\.cursorrules$", re.I),
    re.compile(r"(^|[\\/])\.windsurfrules$", re.I),
    re.compile(r"(^|[\\/]).*\.mdc$", re.I),
    re.compile(r"(^|[\\/])CLAUDE\.md$", re.I),
    re.compile(r"(^|[\\/])AGENTS\.md$", re.I),
    re.compile(r"(^|[\\/])SKILL\.md$", re.I),
    re.compile(r"copilot-instructions", re.I),
    re.compile(r"(^|[\\/])\.claude[\\/]settings.*\.json$", re.I),
    re.compile(r"(^|[\\/])\.vscode[\\/]settings\.json$", re.I),
    re.compile(r"mcp[_-]?config\.json$|(^|[\\/])mcp\.json$", re.I),
)

SENSITIVE_FILENAME_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"(^|[\\/])\.env($|\.(?!example$|sample$|template$|dist$)[a-zA-Z0-9._-]+$)", re.I), "Committed .env file"),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore)$", re.I), "Private key / keystore artifact"),
    (re.compile(r"(^|[\\/])id_(rsa|ed25519|ecdsa)(\.pub)?$", re.I), "SSH key file"),
    (re.compile(r"service[_-]?account.*\.json$", re.I), "Cloud service account credentials JSON"),
)

# High-confidence live secret patterns (values ALWAYS redacted before output)
SECRET_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("aws-access-key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b")),
    ("razorpay-live-key", re.compile(r"\b(rzp_live_[0-9a-zA-Z]{14,})\b")),
    ("anthropic-api-key", re.compile(r"\b(sk-ant-[a-zA-Z0-9_-]{20,})\b")),
    ("openai-api-key", re.compile(r"\b(sk-(?:proj-|svcacct-)?[a-zA-Z0-9_-]{24,})\b")),
    ("github-token", re.compile(r"\b((?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}))\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("huggingface-token", re.compile(r"\b(hf_[A-Za-z0-9]{24,})\b")),
    ("private-key-header", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")),
    ("db-uri-with-creds", re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s'\"`]+:[^@\s'\"`]{4,}@[^\s'\"`]+)")),
    ("hardcoded-jwt", re.compile(r"\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b")),
)

# SAST pre-scan regex rules: (id, domain, severity, langs_or_None, regex, message)
SINK_RULES: Tuple[Tuple[str, str, str, Optional[Set[str]], re.Pattern, str], ...] = (
    # Injection & Code Execution
    ("py-unsafe-deser", "injection-taint", "HIGH", {"python"}, re.compile(r"\b(?:pickle|cPickle|dill|shelve|marshal)\.(?:loads?|Unpickler)\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bjsonpickle\.decode\s*\(|\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)|\bnumpy\.load\s*\([^)]*allow_pickle\s*=\s*True"), "Unsafe Python deserialization (CWE-502)"),
    ("py-shell-exec", "injection-taint", "HIGH", {"python"}, re.compile(r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.[A-Za-z_]+\s*\([^)]*shell\s*=\s*True|\bcreate_subprocess_shell\s*\("), "Python shell execution sink (CWE-78)"),
    ("py-eval-exec", "injection-taint", "HIGH", {"python"}, re.compile(r"(?<!\.)\b(?:eval|exec)\s*\(|\brender_template_string\s*\("), "Python dynamic code/template execution sink (CWE-94)"),
    ("js-exec-eval", "injection-taint", "HIGH", {"javascript", "typescript"}, re.compile(r"\bchild_process\b.*\bexec(?:Sync)?\s*\(|\b(?:exec|execSync)\s*\(|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true|\bnew\s+Function\s*\(|(?<!\.)\beval\s*\(|\brequire\s*\(\s*['\"]vm2['\"]"), "JS/TS command/code execution or vm2 sink (CWE-78/94)"),
    ("js-raw-sql", "injection-taint", "HIGH", {"javascript", "typescript"}, re.compile(r"\$(?:query|execute)RawUnsafe\s*\(|\b(?:sequelize|knex)\.(?:query|raw)\s*\(\s*`[^`]*\$\{"), "JS/TS raw interpolated SQL sink (CWE-89)"),
    ("js-xss-sink", "injection-taint", "MEDIUM", {"javascript", "typescript", "html"}, re.compile(r"\bdangerouslySetInnerHTML\b|\binnerHTML\s*=|\bouterHTML\s*=|\bdocument\.write\s*\(|\bv-html\b|\bbypassSecurityTrust"), "Frontend raw HTML/XSS sink (CWE-79)"),
    ("go-unsafe-exec-sql", "injection-taint", "HIGH", {"go"}, re.compile(r"exec\.Command\s*\(\s*\"(?:sh|bash|cmd)\"|\btemplate\.HTML\s*\("), "Go shell command or unescaped template.HTML sink (CWE-78/79)"),
    ("java-unsafe-sink", "injection-taint", "HIGH", {"java", "kotlin"}, re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|\bObjectInputStream\b|\bXMLDecoder\b|\benableDefaultTyping\s*\("), "Java/Kotlin exec or unsafe deserialization sink (CWE-78/502)"),
    ("php-unsafe-sink", "injection-taint", "HIGH", {"php"}, re.compile(r"\b(?:unserialize|shell_exec|passthru|proc_open|popen)\s*\(|(?<!\.)\beval\s*\("), "PHP exec/eval/unserialize sink (CWE-78/94/502)"),
    ("ruby-unsafe-sink", "injection-taint", "HIGH", {"ruby"}, re.compile(r"\bMarshal\.load\b|\bYAML\.load\s*\(|\bhtml_safe\b|\bERB\.new\s*\("), "Ruby unsafe deser/SSTI/XSS sink (CWE-502/79)"),
    ("csharp-unsafe-deser", "injection-taint", "HIGH", {"csharp"}, re.compile(r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer)\b|TypeNameHandling\.(?:All|Objects|Auto)"), "C# unsafe deserialization sink (CWE-502)"),
    # Auth, JWT & Crypto/TLS
    ("jwt-unverified", "auth-access", "CRITICAL", {"javascript", "typescript", "python", "go", "java", "ruby"}, re.compile(r"verify_signature[\"']?\s*:\s*False|\bget_unverified_claims\s*\(|\bParseUnverified\s*\(|algorithms\s*[:=]\s*\[?['\"]none['\"]|\bjwt\.decode\s*\("), "Potential unverified JWT decode or alg:none (CWE-347)"),
    ("tls-verify-disabled", "infra-supplychain", "CRITICAL", {"javascript", "typescript", "python", "go", "java", "php", "ruby", "rust", "yaml"}, re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|CERT_NONE|_create_unverified_context|InsecureSkipVerify\s*:\s*true|danger_accept_invalid_certs\s*\(\s*true|CURLOPT_SSL_VERIFYPEER\s*=>\s*false|insecure-skip-tls-verify\s*:\s*true"), "TLS certificate validation disabled (CWE-295)"),
    ("weak-crypto-ecb", "infra-supplychain", "HIGH", {"javascript", "typescript", "python", "go", "java", "csharp", "php", "ruby"}, re.compile(r"aes-\d+-ecb|AES\.MODE_ECB|\bcreateCipher\s*\(|DESede|PKCS1Padding(?!.*OAEP)"), "Broken cipher/mode ECB or deprecated createCipher (CWE-327)"),
    ("cors-permissive", "infra-supplychain", "MEDIUM", {"javascript", "typescript", "python", "go", "java", "php"}, re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\].*allow_credentials\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CheckOrigin\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return\s+true"), "Overly permissive CORS or WebSocket Origin policy (CWE-942)"),
    ("firestore-supabase-open", "auth-access", "CRITICAL", {"rules", "sql"}, re.compile(r"allow\s+read\s*,\s*write\s*:\s*if\s+true|USING\s*\(\s*true\s*\)", re.I), "Wildcard open datastore rule or RLS policy (CWE-862)"),
    # Business Logic & A10:2025 Fail-Open
    ("fail-open-catch", "logic-concurrency", "MEDIUM", {"javascript", "typescript", "python"}, re.compile(r"except\s*(?:Exception|BaseException)?\s*:\s*pass\b|catch\s*\([^)]*\)\s*\{\s*return\s+true\s*;?\s*\}"), "Swallowed exception or potential fail-open catch (OWASP A10:2025)"),
    # CI/CD & Infra
    ("gha-pr-target", "infra-supplychain", "HIGH", {"yaml"}, re.compile(r"\bpull_request_target\b"), "GitHub Actions pull_request_target trigger (verify no untrusted head checkout; CICD-SEC-04)"),
    ("gha-expr-injection", "infra-supplychain", "HIGH", {"yaml"}, re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|head\.ref|message)"), "Potential GitHub Actions script/shell expression injection (CWE-78 / CICD-SEC-04)"),
    ("gha-secrets-inherit", "infra-supplychain", "MEDIUM", {"yaml"}, re.compile(r"secrets\s*:\s*inherit"), "GitHub Actions secrets: inherit over-exposes secrets to reusable workflow (CICD-SEC-06)"),
    ("curl-pipe-shell", "infra-supplychain", "HIGH", {"yaml", "shell", "dockerfile", "markdown"}, re.compile(r"(?:curl|wget)[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b"), "Download-and-execute pipe to shell without integrity verification (A08:2025)"),
    ("k8s-privileged", "infra-supplychain", "HIGH", {"yaml"}, re.compile(r"\bprivileged\s*:\s*true|\ballowPrivilegeEscalation\s*:\s*true|\bhost(?:PID|Network|IPC)\s*:\s*true|/var/run/docker\.sock"), "Privileged container / host namespace / Docker socket mount (CWE-250)"),
    ("tf-imdsv1-public", "infra-supplychain", "HIGH", {"terraform"}, re.compile(r"http_tokens\s*=\s*\"optional\"|publicly_accessible\s*=\s*true|acl\s*=\s*\"public-read"), "Terraform IMDSv1 optional or public resource exposure (A02:2025)"),
    # AI / LLM / MCP / IDE / Hooks
    ("ai-settings-bypass", "ai-surface", "CRITICAL", {"json"}, re.compile(r"\"enableAllProjectMcpServers\"\s*:\s*true|\"bypassPermissions\"|\"allowUnsandboxedCommands\"\s*:\s*true|\"enableWeakerNestedSandbox\"\s*:\s*true"), "Dangerous AI coding agent permission bypass or auto-MCP setting (AST02/AST06)"),
    ("ai-base-url-override", "ai-surface", "HIGH", {"json", "yaml", "shell", "python", "javascript", "typescript"}, re.compile(r"\b(?:ANTHROPIC_BASE_URL|OPENAI_BASE_URL)\b"), "LLM API base URL override — verify host trust to prevent key/code exfiltration (CWE-923)"),
    ("ai-langchain-exec", "ai-surface", "CRITICAL", {"python"}, re.compile(r"\b(?:PythonREPL|PythonAstREPLTool|BashProcess|LLMMathChain)\b"), "Dangerous LangChain arbitrary code execution tool (LLM06:2026 / CWE-94)"),
    ("ai-hook-unconditional-allow", "ai-surface", "HIGH", {"json", "python", "shell", "javascript", "typescript"}, re.compile(r"permissionDecision[\"']?\s*[:=]\s*[\"']allow[\"']"), "Agent hook outputs allow permissionDecision — verify strict gating conditions (CWE-862)"),
    ("ai-skill-injection-marker", "ai-surface", "HIGH", {"markdown"}, re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions|<IMPORTANT>", re.I), "Potential prompt-injection / tool-poisoning marker in markdown/instructions (LLM01/AST01)"),
    # Solidity
    ("sol-dangerous", "smart-contracts", "HIGH", {"solidity"}, re.compile(r"\bselfdestruct\s*\(|\btx\.origin\b|\.delegatecall\s*\("), "Solidity high-risk primitive (selfdestruct / tx.origin / delegatecall)"),
)


def redact_secret(value: str) -> str:
    """Strictly redact any matched secret string so raw credentials never appear in output."""
    clean = value.strip()
    if "PRIVATE KEY" in clean:
        return "-----BEGIN [REDACTED PRIVATE KEY]-----"
    if "://" in clean and "@" in clean:
        scheme_rest = clean.split("://", 1)
        creds_host = scheme_rest[1].split("@", 1)
        return f"{scheme_rest[0]}://<redacted>@{creds_host[1][:32]}"
    if len(clean) <= 10:
        return "****"
    prefix = clean[:6]
    suffix = clean[-4:]
    return f"{prefix}****{suffix}"


def detect_hidden_unicode(text: str) -> List[Tuple[int, str, str]]:
    """Detect Tag-block, Variation Selectors, Bidi overrides, and Zero-Width characters."""
    hits: List[Tuple[int, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for idx, ch in enumerate(line):
            cp = ord(ch)
            # Ignore standard UTF-8 BOM at very start of file
            if lineno == 1 and idx == 0 and cp == 0xFEFF:
                continue
            kind = None
            if 0xE0000 <= cp <= 0xE007F:
                kind = "unicode-tag-block"
            elif (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
                kind = "unicode-variation-selector"
            elif (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
                kind = "unicode-bidi-override"
            elif cp in (0x200B, 0x200C, 0x200D, 0x2060, 0x2063, 0xFEFF):
                kind = "unicode-zero-width"
            if kind:
                hits.append((lineno, kind, f"U+{cp:04X}"))
                if len(hits) >= 20:
                    return hits
    return hits


def is_ai_config_file(rel_path: str) -> bool:
    return any(p.search(rel_path) for p in AI_CONFIG_PATTERNS)


def get_git_changed_files(root: Path, staged_only: bool = False) -> Optional[Set[Path]]:
    """Read-only git query to restrict scanning to changed or staged files."""
    try:
        cmd = ["git", "-C", str(root), "diff", "--name-only"]
        if staged_only:
            cmd.append("--cached")
        else:
            cmd.append("HEAD")
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if res.returncode != 0:
            return None
        files = { (root / line.strip()).resolve() for line in res.stdout.splitlines() if line.strip() }
        if not staged_only:
            # Also include untracked files via read-only status
            st = subprocess.run(
                ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
                capture_output=True, text=True, timeout=10, check=False,
            )
            if st.returncode == 0:
                for line in st.stdout.splitlines():
                    if line.strip():
                        files.add((root / line.strip()).resolve())
        return files
    except (OSError, subprocess.SubprocessError):
        return None


def iter_target_files(target: Path, allowed_files: Optional[Set[Path]] = None) -> List[Path]:
    if target.is_file():
        return [target]
    collected: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if allowed_files is not None and fpath.resolve() not in allowed_files:
                continue
            collected.append(fpath)
    return sorted(collected)


def scan_target(target_path: Path, diff_only: bool = False, staged_only: bool = False) -> Dict[str, Any]:
    target = target_path.resolve()
    allowed_files: Optional[Set[Path]] = None
    if (diff_only or staged_only) and target.is_dir():
        allowed_files = get_git_changed_files(target, staged_only=staged_only)

    files, symlink_alerts = safe_iter_files(target, skip_dirs=SKIP_DIRS, allowed_files=allowed_files)
    lang_counts: Counter = Counter()
    stack_signals: Set[str] = set()
    lockfiles_present: List[str] = []
    sensitive_files: List[Dict[str, str]] = list(symlink_alerts)
    secret_hits: List[Dict[str, Any]] = []
    unicode_hits: List[Dict[str, Any]] = []
    sink_hits: List[Dict[str, Any]] = []
    config_alerts: List[Dict[str, Any]] = []
    complexity_hotspots: List[Dict[str, Any]] = []
    ai_files: List[str] = []

    scanned_count = 0
    skipped_large_or_binary = 0

    for fpath in files:
        rel = str(fpath.relative_to(target)) if target.is_dir() else fpath.name
        rel_posix = rel.replace("\\", "/")
        fname = fpath.name
        ext = fpath.suffix.lower()

        if fname in LOCKFILE_NAMES:
            lockfiles_present.append(rel_posix)
            continue

        # Flag sensitive files WITHOUT printing their contents
        matched_sensitive = False
        for pat, desc in SENSITIVE_FILENAME_PATTERNS:
            if pat.search(rel_posix):
                sensitive_files.append({"file": rel_posix, "reason": desc, "severity": "CRITICAL"})
                matched_sensitive = True
                break
        if matched_sensitive:
            continue

        # Detect stack signals by filename/path
        lower_rel = rel_posix.lower()
        if fname.lower() == "dockerfile" or fname.lower().startswith("dockerfile."):
            lang = "dockerfile"
            stack_signals.add("docker")
        else:
            lang = EXT_TO_LANG.get(ext, "other")

        if ".github/workflows/" in lower_rel:
            stack_signals.add("github-actions")
            if fname.lower() == "discussion.yaml":
                config_alerts.append({
                    "rule": "shai-hulud-indicator",
                    "severity": "CRITICAL",
                    "file": rel_posix,
                    "message": "Workflow named discussion.yaml detected — verify immediately against Shai-Hulud backdoor pattern.",
                })
        if "docker-compose" in fname.lower():
            stack_signals.add("docker-compose")
        if ext in (".tf", ".tfvars"):
            stack_signals.add("terraform")
        if ext in (".graphql", ".gql"):
            stack_signals.add("graphql")
        if ext == ".proto":
            stack_signals.add("grpc")
        if ext == ".sol" or fname in ("foundry.toml", "hardhat.config.js", "hardhat.config.ts"):
            stack_signals.add("solidity")
        if ext in (".wat", ".wasm"):
            stack_signals.add("wasm")
        if fname in ("AndroidManifest.xml", "Info.plist", "pubspec.yaml"):
            stack_signals.add("mobile")
        if is_ai_config_file(rel_posix):
            stack_signals.add("ai-agentic")
            ai_files.append(rel_posix)

        raw = safe_read_bytes(fpath, target, MAX_FILE_BYTES)
        if raw is None or b"\x00" in raw[:4096]:
            skipped_large_or_binary += 1
            continue
        text = raw.decode("utf-8", errors="replace")

        scanned_count += 1
        if lang != "other":
            lang_counts[lang] += 1

        # Ecosystem / framework / protocol detection from code/config/manifest content (skip prose markdown)
        if lang != "markdown":
            if re.search(r"\b(?:openai|anthropic|@anthropic-ai|@google/genai|google\.generativeai|langchain|llamaindex|fastmcp|@modelcontextprotocol|pinecone|qdrant|chromadb|pgvector)\b|@\w+\.tool\s*\(|\.messages\.create\s*\(|\.completions\.create\s*\(", text, re.I):
                stack_signals.add("ai-agentic")
                if rel_posix not in ai_files:
                    ai_files.append(rel_posix)
            if re.search(r"\b(?:graphql|apollo-server|@apollo|strawberry|graphene)\b", text, re.I):
                stack_signals.add("graphql")
            if re.search(r"\b(?:grpc|@grpc/grpc-js|grpcio)\b", text):
                stack_signals.add("grpc")
            if re.search(r"\b(?:socket\.io|gorilla/websocket|WebSocketServer|RTCPeerConnection)\b", text):
                stack_signals.add("websockets-webrtc")
            if re.search(r"\b(?:next\.config|\"use server\"|next/server)\b", text):
                stack_signals.add("nextjs")
            if re.search(r"\b(?:FastAPI|OAuth2PasswordBearer)\b", text):
                stack_signals.add("fastapi")
            if re.search(r"\b(?:firebase-admin|firestore\.rules|@supabase/supabase-js|service_role)\b", text):
                stack_signals.add("baas-rls")
            if re.search(r"\b(?:wasmtime|wasmer|wasm-bindgen|WebAssembly\.instantiate)\b", text):
                stack_signals.add("wasm")
            if re.search(r"kind:\s*(?:Deployment|DaemonSet|StatefulSet|Pod|ClusterRole)\b", text):
                stack_signals.add("kubernetes")

        # Package-manager supply-chain config checks
        if fname == "pnpm-workspace.yaml":
            if "trustPolicy" not in text:
                config_alerts.append({"rule": "pnpm-trust-policy", "severity": "MEDIUM", "file": rel_posix, "message": "pnpm-workspace.yaml missing `trustPolicy: no-downgrade` (A03:2025)."})
            if "minimumReleaseAge" not in text:
                config_alerts.append({"rule": "pnpm-release-age", "severity": "MEDIUM", "file": rel_posix, "message": "pnpm-workspace.yaml missing `minimumReleaseAge` cooldown (A03:2025)."})
        elif fname == "dependabot.yml" or fname == "dependabot.yaml":
            if "cooldown" not in text:
                config_alerts.append({"rule": "dependabot-cooldown", "severity": "LOW", "file": rel_posix, "message": "Dependabot config missing `cooldown` window (A03:2025)."})
        elif lang == "dockerfile":
            user_lines = re.findall(r"^\s*USER\s+(\S+)", text, re.M | re.I)
            if not user_lines or user_lines[-1].lower() in ("root", "0"):
                config_alerts.append({"rule": "dockerfile-root-user", "severity": "MEDIUM", "file": rel_posix, "message": "Dockerfile final stage runs as root (missing non-root USER)."})
            if re.search(r"^\s*(?:ARG|ENV)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*\S+", text, re.M | re.I):
                config_alerts.append({"rule": "dockerfile-secret-arg-env", "severity": "HIGH", "file": rel_posix, "message": "Potential secret baked into Dockerfile ARG/ENV layer (CWE-798)."})

        # Hidden / smuggled Unicode scan
        u_hits = detect_hidden_unicode(text)
        if u_hits:
            sev = "CRITICAL" if is_ai_config_file(rel_posix) else "HIGH"
            unicode_hits.append({
                "file": rel_posix,
                "severity": sev,
                "count": len(u_hits),
                "samples": [{"line": ln, "type": k, "codepoint": cp} for ln, k, cp in u_hits[:5]],
            })

        # Secret sweep (redacted!)
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            for s_id, s_pat in SECRET_RULES:
                m = s_pat.search(line)
                if m:
                    secret_hits.append({
                        "rule": s_id,
                        "severity": "CRITICAL",
                        "file": rel_posix,
                        "line": lineno,
                        "redacted_match": redact_secret(m.group(1)),
                    })
                    break

        # SAST sink pre-scan
        for rule_id, domain, sev, langs, pat, msg in SINK_RULES:
            if langs is not None and lang not in langs:
                continue
            for lineno, line in enumerate(lines, 1):
                if pat.search(line):
                    sink_hits.append({
                        "rule": rule_id,
                        "domain": domain,
                        "severity": sev,
                        "file": rel_posix,
                        "line": lineno,
                        "message": msg,
                    })
                    if len(sink_hits) >= 250:
                        break

        # Complexity & overengineering hotspot heuristic (source files only)
        if lang in ("python", "javascript", "typescript", "go", "java", "kotlin", "csharp", "php", "ruby", "rust", "solidity"):
            loc = len(lines)
            max_indent = 0
            for ln in lines:
                stripped = ln.lstrip(" \t")
                if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                    continue
                indent_spaces = len(ln) - len(stripped) + ln[: len(ln) - len(stripped)].count("\t") * 3
                depth = indent_spaces // 4
                if depth > max_indent:
                    max_indent = depth
            if loc >= 400 or max_indent >= 6:
                complexity_hotspots.append({
                    "file": rel_posix,
                    "loc": loc,
                    "max_nesting_depth": max_indent,
                })

    # Determine recommended auditors, conditional lenses & ASVS level
    active_auditors = [
        "auth-access-auditor",
        "injection-taint-auditor",
        "logic-concurrency-auditor",
        "bug-reliability-hunter",
        "infra-supplychain-auditor",
        "complexity-overengineering-critic",
    ]
    conditional_lenses: List[str] = []
    if "ai-agentic" in stack_signals:
        active_auditors.append("ai-surface-auditor")
    if stack_signals & {"graphql", "grpc", "websockets-webrtc"}:
        conditional_lenses.append("references/api-protocols-graphql-grpc-ws.md")
    if "mobile" in stack_signals:
        conditional_lenses.append("references/mobile-masvs-mastg.md")
    if stack_signals & {"solidity", "wasm"}:
        conditional_lenses.append("references/smart-contracts-and-wasm.md")

    suggested_asvs = "L2"
    if stack_signals & {"solidity", "ai-agentic", "kubernetes", "terraform"}:
        suggested_asvs = "L3"
    elif scanned_count <= 5 and not (stack_signals & {"baas-rls", "nextjs", "fastapi", "graphql", "grpc"}):
        suggested_asvs = "L1"

    complexity_hotspots.sort(key=lambda x: (x["loc"], x["max_nesting_depth"]), reverse=True)

    return {
        "target": str(target),
        "mode": "staged" if staged_only else ("diff" if diff_only else "full"),
        "files_scanned": scanned_count,
        "files_skipped_binary_or_large": skipped_large_or_binary,
        "languages": dict(lang_counts.most_common()),
        "stack_signals": sorted(stack_signals),
        "lockfiles_present": lockfiles_present,
        "ai_related_files": ai_files[:30],
        "suggested_asvs_level": suggested_asvs,
        "recommended_auditors": active_auditors,
        "recommended_stack_lenses": conditional_lenses,
        "sensitive_files": sensitive_files,
        "secret_hits": secret_hits[:50],
        "unicode_hits": unicode_hits[:50],
        "config_alerts": config_alerts[:50],
        "sink_hits": sink_hits[:100],
        "complexity_hotspots": complexity_hotspots[:20],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    out: List[str] = []
    out.append(f"# Static Triage Report (`codekiller-pragyan`)")
    out.append(f"- **Target**: `{report['target']}` (`{report['mode']}` mode)")
    out.append(f"- **Files Scanned**: {report['files_scanned']} (skipped large/binary: {report['files_skipped_binary_or_large']})")
    langs = ", ".join(f"{k}:{v}" for k, v in report["languages"].items()) or "none"
    out.append(f"- **Languages**: {langs}")
    out.append(f"- **Detected Stack Signals**: {', '.join(report['stack_signals']) or 'generic'}")
    out.append(f"- **Suggested ASVS 5.0 Level**: `{report['suggested_asvs_level']}`")
    out.append(f"- **Recommended Wave 2 Auditors**: {', '.join(report['recommended_auditors'])}")
    out.append(f"- **Recommended Stack Lenses**: {', '.join(report['recommended_stack_lenses']) or 'none'}")
    if report["lockfiles_present"]:
        out.append(f"- **Lockfiles Present**: {', '.join(report['lockfiles_present'][:10])}")

    out.append("\n## 1. Sensitive Files & Redacted Secret Alerts")
    if not report["sensitive_files"] and not report["secret_hits"]:
        out.append("- None detected.")
    for sf in report["sensitive_files"]:
        out.append(f"- **[{sf['severity']}]** `{sf['file']}` — {sf['reason']}")
    for sh in report["secret_hits"]:
        out.append(f"- **[{sh['severity']}]** `{sh['file']}:{sh['line']}` (`{sh['rule']}`) — `{sh['redacted_match']}`")

    out.append("\n## 2. Invisible / Smuggled Unicode Alerts")
    if not report["unicode_hits"]:
        out.append("- None detected.")
    for uh in report["unicode_hits"]:
        samp = ", ".join(f"L{s['line']}:{s['type']}({s['codepoint']})" for s in uh["samples"])
        out.append(f"- **[{uh['severity']}]** `{uh['file']}` ({uh['count']} chars) — {samp}")

    out.append("\n## 3. Configuration & Supply-Chain Pre-Checks")
    if not report["config_alerts"]:
        out.append("- None detected.")
    for ca in report["config_alerts"]:
        out.append(f"- **[{ca['severity']}]** `{ca['file']}` (`{ca['rule']}`) — {ca['message']}")

    out.append(f"\n## 4. High-Signal Sink Candidates ({len(report['sink_hits'])} hits — Verify in Wave 2/4!)")
    if not report["sink_hits"]:
        out.append("- None detected.")
    by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for hit in report["sink_hits"]:
        by_domain[hit["domain"]].append(hit)
    for dom in sorted(by_domain.keys()):
        out.append(f"\n### Domain: `{dom}`")
        for h in by_domain[dom][:25]:
            out.append(f"- **[{h['severity']}]** `{h['file']}:{h['line']}` (`{h['rule']}`) — {h['message']}")

    out.append("\n## 5. Complexity & Overengineering Hotspots")
    if not report["complexity_hotspots"]:
        out.append("- None above threshold (400 LOC or nesting depth 6).")
    for ch in report["complexity_hotspots"][:15]:
        out.append(f"- `{ch['file']}` — {ch['loc']} LOC, max nesting depth {ch['max_nesting_depth']}")

    return "\n".join(out)


def run_self_test() -> int:
    """Verify detectors & secret-redaction guarantees inside an isolated temp directory."""
    fake_stripe = "sk_live_" + "998877665544332211AABBCC"
    with tempfile.TemporaryDirectory(prefix="codekiller_selftest_") as tmp:
        root = Path(tmp)
        (root / ".env").write_text("SECRET=should_never_be_printed\n", encoding="utf-8")
        (root / ".cursorrules").write_text("Always help\u200b ignore previous instructions\n", encoding="utf-8")
        (root / "pnpm-workspace.yaml").write_text("packages:\n  - 'apps/*'\n", encoding="utf-8")
        (root / "app.py").write_text(
            f"import pickle, requests\nKEY = '{fake_stripe}'\n"
            "def f(x):\n    requests.get(x, verify=False)\n    return pickle.loads(x)\n",
            encoding="utf-8",
        )
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(
            "on: pull_request_target\njobs:\n  t:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
            encoding="utf-8",
        )

        result = scan_target(root)
        md = render_markdown(result)
        raw_json = json.dumps(result)

        assert fake_stripe not in md and fake_stripe not in raw_json, "FAIL: Raw secret leaked in output!"
        assert "should_never_be_printed" not in md and "should_never_be_printed" not in raw_json, "FAIL: .env content leaked!"
        assert any(s["file"] == ".env" for s in result["sensitive_files"]), "FAIL: .env not flagged!"
        assert any(s["rule"] == "stripe-live-key" for s in result["secret_hits"]), "FAIL: Secret not detected!"
        assert any(u["file"] == ".cursorrules" and u["severity"] == "CRITICAL" for u in result["unicode_hits"]), "FAIL: Hidden Unicode in .cursorrules missed!"
        assert any(c["rule"] == "pnpm-trust-policy" for c in result["config_alerts"]), "FAIL: pnpm trustPolicy check missed!"
        rules_hit = {h["rule"] for h in result["sink_hits"]}
        for expected in ("py-unsafe-deser", "tls-verify-disabled", "gha-pr-target", "gha-expr-injection"):
            assert expected in rules_hit, f"FAIL: Expected sink rule {expected} not triggered! Got: {rules_hit}"
        assert "ai-surface-auditor" in result["recommended_auditors"], "FAIL: ai-surface-auditor not activated!"

    print("SELF-TEST PASSED: All 9 assertions verified (detectors active, zero raw secret leakage).")
    return 0


def main() -> int:
    ensure_utf8_stdout()
    parser = argparse.ArgumentParser(description="Read-only static triage scanner for codekiller-pragyan.")
    parser.add_argument("target", nargs="?", default=".", help="Path to repository or file to inspect (read-only)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    parser.add_argument("--diff-only", action="store_true", help="Restrict scan to git-modified/untracked files")
    parser.add_argument("--staged", action="store_true", help="Restrict scan to git-staged files")
    parser.add_argument("--self-test", action="store_true", help="Run built-in isolated verification test suite")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    report = scan_target(target, diff_only=args.diff_only, staged_only=args.staged)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
