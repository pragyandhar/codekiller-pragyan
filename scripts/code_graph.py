#!/usr/bin/env python3
"""
codekiller-pragyan — Deterministic AST, Route/Middleware Outlier & Call-Graph Engine.

Zero external dependencies (Python 3.8+ stdlib only).
STRICT ZERO-HARM GUARANTEE:
  - 100% read-only static parsing (Python `ast` + structured JS/TS/Go/Java extractors).
  - Never imports, evaluates, or executes target code.
  - Extracts endpoints/MCP tools, detects auth/decorator outliers, middleware ordering bugs,
    cross-file caller blast radius, and package manifest supply-chain risks.
"""

import argparse
import ast
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from safe_fs import ensure_utf8_stdout, safe_iter_files, safe_read_bytes

SKIP_DIRS: Set[str] = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", "dist", "build", ".next", ".nuxt",
    "out", "target", "coverage", "vendor", ".idea", ".gradle", "Pods",
}

MAX_FILE_BYTES = 1_500_000

AUTH_HINT_RE = re.compile(
    r"(?:auth|login_required|permission|require_?auth|current_user|get_user|verify_?token|"
    r"verify_?jwt|session|guard|UseGuards|PreAuthorize|Secured|RolesAllowed|"
    r"authenticate|isAuthenticated|authorize|requireRole|requireAdmin|checkAuth|clerk|getServerSession)",
    re.I,
)

TENANT_HINT_RE = re.compile(
    r"(?:tenant_?id|org_?id|organization_?id|workspace_?id|owner_?id|account_?id|user_?id)",
    re.I,
)

PUBLIC_ROUTE_HINT_RE = re.compile(
    r"(?:^|/)(?:health|healthz|ready|readyz|live|metrics|ping|status|login|signin|signup|"
    r"register|logout|refresh|oauth|callback|webhook|public|docs|openapi|swagger)\b",
    re.I,
)

HTTP_DECORATORS = {"get", "post", "put", "patch", "delete", "options", "head", "route", "api_route", "websocket"}
MCP_DECORATORS = {"tool", "resource", "prompt"}


def iter_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            out.append(Path(dirpath) / fn)
    return sorted(out)


def _attr_chain(node: ast.AST) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _first_str_arg(call: ast.Call) -> str:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    for kw in call.keywords:
        if kw.arg in ("path", "rule", "name") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return ""


def _unparse_safe(node: ast.AST) -> str:
    if hasattr(ast, "unparse"):
        try:
            return ast.unparse(node)
        except Exception:
            pass
    return _attr_chain(node)


def analyze_python_file(rel: str, text: str) -> Dict[str, Any]:
    endpoints: List[Dict[str, Any]] = []
    ast_findings: List[Dict[str, Any]] = []
    func_defs: List[Dict[str, Any]] = []
    calls_made: Dict[str, Set[str]] = defaultdict(set)

    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return {"endpoints": [], "ast_findings": [], "func_defs": [], "calls_made": {}}

    # Check router-level dependencies (e.g., APIRouter(dependencies=[Depends(...)]))
    router_has_auth: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cname = _attr_chain(node.value.func)
            if cname.endswith("APIRouter") or cname.endswith("FastAPI"):
                call_src = _unparse_safe(node.value)
                if "dependencies" in call_src and AUTH_HINT_RE.search(call_src):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            router_has_auth.add(t.id)

    # Helper: identify calls inside a `with` statement so we don't false-positive on `with open(...)`
    with_open_lines: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call) and _attr_chain(item.context_expr.func) == "open":
                    with_open_lines.add(item.context_expr.lineno)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_name = node.name
            is_async_fn = isinstance(node, ast.AsyncFunctionDef)
            func_defs.append({"name": fn_name, "file": rel, "line": node.lineno})

            # 1. Mutable default arguments: def f(a=[], b={}, c=set())
            all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for dflt in all_defaults:
                if isinstance(dflt, (ast.List, ast.Dict, ast.Set)):
                    ast_findings.append({
                        "rule": "ast-py-mutable-default",
                        "severity": "HIGH",
                        "file": rel,
                        "line": node.lineno,
                        "message": f"Mutable default argument (`list`/`dict`/`set`) in `{fn_name}` shares state across calls.",
                    })
                    break

            # 2. High cyclomatic branch complexity & single-line pass-through wrapper detection
            branch_count = 1
            for sub in ast.walk(node):
                if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
                    branch_count += 1
                elif isinstance(sub, ast.BoolOp):
                    branch_count += max(0, len(sub.values) - 1)
            if branch_count >= 14:
                ast_findings.append({
                    "rule": "ast-py-high-branch-complexity",
                    "severity": "MEDIUM",
                    "file": rel,
                    "line": node.lineno,
                    "message": f"Function `{fn_name}` has high cyclomatic complexity ({branch_count} branches) — review for hidden error paths / bloat.",
                })

            # Single-line pass-through wrapper (non-decorated, 1 return forwarding exact same args)
            if not node.decorator_list and len(node.body) == 1 and isinstance(node.body[0], ast.Return) and isinstance(node.body[0].value, ast.Call):
                arg_names = [a.arg for a in node.args.args if a.arg != "self"]
                call_args = [a.id for a in node.body[0].value.args if isinstance(a, ast.Name)]
                if arg_names and arg_names == call_args and not node.body[0].value.keywords and not fn_name.startswith("_"):
                    ast_findings.append({
                        "rule": "ast-py-passthrough-wrapper",
                        "severity": "LOW",
                        "file": rel,
                        "line": node.lineno,
                        "message": f"Function `{fn_name}` is a pure 1-line pass-through wrapper forwarding identical args to `{_attr_chain(node.body[0].value.func)}`.",
                    })

            # 3. `return`/`break`/`continue` inside `finally:` silently swallows exceptions
            for sub in ast.walk(node):
                if isinstance(sub, ast.Try) and sub.finalbody:
                    for fstmt in sub.finalbody:
                        for inner in ast.walk(fstmt):
                            if isinstance(inner, (ast.Return, ast.Break, ast.Continue)):
                                ast_findings.append({
                                    "rule": "ast-py-finally-return-break",
                                    "severity": "HIGH",
                                    "file": rel,
                                    "line": inner.lineno,
                                    "message": f"`return`/`break`/`continue` inside `finally:` in `{fn_name}` silently swallows raised exceptions (A10:2025).",
                                })
                                break

            # 4. N+1 DB/HTTP calls inside loops & mutating iterated collection
            for sub in ast.walk(node):
                if isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                    iter_var = sub.iter.id if isinstance(sub, (ast.For, ast.AsyncFor)) and isinstance(sub.iter, ast.Name) else None
                    for lnode in ast.walk(sub):
                        if isinstance(lnode, ast.Call):
                            lcc = _attr_chain(lnode.func)
                            if re.search(r"(?:^|\.)(?:execute|fetchone|fetchall|query|filter|objects\.get|objects\.filter|requests\.(?:get|post)|httpx\.(?:get|post))$", lcc):
                                ast_findings.append({
                                    "rule": "ast-py-io-in-loop",
                                    "severity": "MEDIUM",
                                    "file": rel,
                                    "line": lnode.lineno,
                                    "message": f"Potential N+1 / serial I/O call `{lcc}` inside loop in `{fn_name}`.",
                                })
                            if iter_var and isinstance(lnode.func, ast.Attribute) and isinstance(lnode.func.value, ast.Name) and lnode.func.value.id == iter_var and lnode.func.attr in ("append", "remove", "pop", "clear"):
                                ast_findings.append({
                                    "rule": "ast-py-mutate-while-iterating",
                                    "severity": "HIGH",
                                    "file": rel,
                                    "line": lnode.lineno,
                                    "message": f"Collection `{iter_var}` mutated via `.{lnode.func.attr}()` while iterating in `{fn_name}`.",
                                })
                        elif iter_var and isinstance(lnode, ast.Delete):
                            for tgt in lnode.targets:
                                if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id == iter_var:
                                    ast_findings.append({
                                        "rule": "ast-py-mutate-while-iterating",
                                        "severity": "HIGH",
                                        "file": rel,
                                        "line": lnode.lineno,
                                        "message": f"Dictionary/list `{iter_var}` modified via `del` while iterating in `{fn_name}` (RuntimeError).",
                                    })

            # Collect calls inside function for blast-radius graph & multi-line AST sinks
            body_calls: Set[str] = set()
            has_auth_in_body = False
            has_tenant_in_body = False
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    cc = _attr_chain(sub.func)
                    if cc:
                        short = cc.split(".")[-1]
                        body_calls.add(short)
                        calls_made[fn_name].add(short)
                        if AUTH_HINT_RE.search(cc):
                            has_auth_in_body = True

                    # Blocking sync I/O or sleep inside async def (freezes asyncio event loop)
                    if is_async_fn and cc in ("time.sleep", "requests.get", "requests.post", "requests.put", "requests.delete", "requests.request"):
                        ast_findings.append({
                            "rule": "ast-py-sync-call-in-async",
                            "severity": "HIGH",
                            "file": rel,
                            "line": sub.lineno,
                            "message": f"Blocking synchronous `{cc}` inside `async def {fn_name}` stalls the event loop.",
                        })

                    # Unclosed open() outside `with` statement
                    if cc == "open" and sub.lineno not in with_open_lines:
                        ast_findings.append({
                            "rule": "ast-py-unclosed-open",
                            "severity": "MEDIUM",
                            "file": rel,
                            "line": sub.lineno,
                            "message": f"`open()` called outside a `with` context manager in `{fn_name}` (potential FD leak).",
                        })

                    # Multi-line AST sink detection
                    if cc.startswith("subprocess.") or cc in ("os.system", "os.popen", "asyncio.create_subprocess_shell"):
                        for kw in sub.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                ast_findings.append({
                                    "rule": "ast-py-shell-true",
                                    "severity": "HIGH",
                                    "file": rel,
                                    "line": sub.lineno,
                                    "message": f"Multi-line AST: `{cc}(..., shell=True)` in `{fn_name}` (CWE-78).",
                                })
                    if cc in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "httpx.get", "httpx.post"):
                        kw_names = {kw.arg for kw in sub.keywords}
                        if "timeout" not in kw_names:
                            ast_findings.append({
                                "rule": "ast-py-missing-http-timeout",
                                "severity": "MEDIUM",
                                "file": rel,
                                "line": sub.lineno,
                                "message": f"Outbound `{cc}` in `{fn_name}` missing explicit `timeout=` (OWASP A10:2025).",
                            })
                        for kw in sub.keywords:
                            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                                ast_findings.append({
                                    "rule": "ast-py-tls-verify-false",
                                    "severity": "CRITICAL",
                                    "file": rel,
                                    "line": sub.lineno,
                                    "message": f"TLS certificate verification disabled (`verify=False`) in `{fn_name}` (CWE-295).",
                                })
                    if cc == "torch.load":
                        has_safe = any(
                            kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in sub.keywords
                        )
                        if not has_safe:
                            ast_findings.append({
                                "rule": "ast-py-torch-load-unsafe",
                                "severity": "HIGH",
                                "file": rel,
                                "line": sub.lineno,
                                "message": f"`torch.load` in `{fn_name}` missing `weights_only=True` (CWE-502 / LLM03:2026).",
                            })

                elif isinstance(sub, ast.Name) and TENANT_HINT_RE.search(sub.id):
                    has_tenant_in_body = True
                elif isinstance(sub, ast.Attribute) and TENANT_HINT_RE.search(sub.attr):
                    has_tenant_in_body = True
                elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and len(sub.value) <= 32 and TENANT_HINT_RE.search(sub.value):
                    has_tenant_in_body = True
                elif isinstance(sub, ast.ExceptHandler):
                    # Detect silent `except ...: pass` or fail-open `return True`
                    if len(sub.body) == 1:
                        stmt = sub.body[0]
                        if isinstance(stmt, ast.Pass):
                            ast_findings.append({
                                "rule": "ast-py-swallowed-exception",
                                "severity": "MEDIUM",
                                "file": rel,
                                "line": sub.lineno,
                                "message": f"Swallowed exception (`except: pass`) inside `{fn_name}` (OWASP A10:2025).",
                            })
                        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                            ast_findings.append({
                                "rule": "ast-py-fail-open-except",
                                "severity": "HIGH",
                                "file": rel,
                                "line": sub.lineno,
                                "message": f"Potential fail-open exception handler (`return True`) inside `{fn_name}` (CWE-636 / A10:2025).",
                            })
                elif isinstance(sub, ast.While):
                    if isinstance(sub.test, ast.Constant) and sub.test.value is True:
                        loop_src = _unparse_safe(sub)
                        has_break = any(isinstance(x, (ast.Break, ast.Return)) for x in ast.walk(sub))
                        if re.search(r"completions\.create|messages\.create|generate_content", loop_src) and not has_break:
                            ast_findings.append({
                                "rule": "ast-py-unbounded-llm-loop",
                                "severity": "HIGH",
                                "file": rel,
                                "line": sub.lineno,
                                "message": f"Unbounded `while True` LLM loop without break/return in `{fn_name}` (LLM10:2026 / CWE-835).",
                            })

            # Inspect decorators for HTTP routes / MCP tools / auth
            dec_strs = [_unparse_safe(d) for d in node.decorator_list]
            arg_defaults_src = " ".join(_unparse_safe(d) for d in (node.args.defaults + [x for x in node.args.kw_defaults if x]))
            arg_annots_src = " ".join(_unparse_safe(a.annotation) for a in (node.args.args + node.args.kwonlyargs) if a.annotation)
            sig_blob = " ".join(dec_strs) + " " + arg_defaults_src + " " + arg_annots_src

            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                dchain = _attr_chain(dec.func)
                parts = dchain.split(".")
                if len(parts) < 2:
                    continue
                obj_name, method = parts[0], parts[-1].lower()
                if method in HTTP_DECORATORS or method in MCP_DECORATORS:
                    kind = "mcp-tool" if method in MCP_DECORATORS else f"HTTP {method.upper()}"
                    route_path = _first_str_arg(dec) or fn_name
                    has_auth = bool(AUTH_HINT_RE.search(sig_blob)) or (obj_name in router_has_auth) or has_auth_in_body
                    has_csrf_exempt = any("csrf_exempt" in ds for ds in dec_strs)
                    # Check OAuth2PasswordBearer trap (extracts token without verifying signature)
                    oauth_bearer_only = "OAuth2PasswordBearer" in sig_blob and not re.search(r"verify|decode|current_user", sig_blob, re.I)
                    endpoints.append({
                        "ecosystem": "python-mcp" if method in MCP_DECORATORS else "python",
                        "kind": kind,
                        "route": route_path,
                        "handler": fn_name,
                        "file": rel,
                        "line": node.lineno,
                        "has_auth_control": has_auth and not oauth_bearer_only,
                        "has_tenant_hint": has_tenant_in_body or bool(TENANT_HINT_RE.search(sig_blob)),
                        "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(route_path)),
                        "notes": (["csrf_exempt"] if has_csrf_exempt else []) + (["oauth2_bearer_only"] if oauth_bearer_only else []),
                    })

    return {
        "endpoints": endpoints,
        "ast_findings": ast_findings,
        "func_defs": func_defs,
        "calls_made": {k: sorted(v) for k, v in calls_made.items()},
    }


def analyze_js_ts_file(rel: str, text: str) -> Dict[str, Any]:
    endpoints: List[Dict[str, Any]] = []
    ast_findings: List[Dict[str, Any]] = []
    func_defs: List[Dict[str, Any]] = []
    calls_made: Dict[str, Set[str]] = defaultdict(set)

    lines = text.splitlines()
    rel_posix = rel.replace("\\", "/")

    # Extract function names for blast-radius graph
    for idx, ln in enumerate(lines, 1):
        fm = re.search(r"\b(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(", ln)
        if fm:
            func_defs.append({"name": fm.group(1), "file": rel_posix, "line": idx})

    # Detect Next.js App Router API routes (app/api/**/route.ts)
    if re.search(r"(^|/)app/.+/route\.(?:ts|tsx|js|jsx)$", rel_posix):
        for idx, ln in enumerate(lines, 1):
            hm = re.search(r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b", ln)
            if hm:
                window = "\n".join(lines[idx - 1 : min(len(lines), idx + 45)])
                endpoints.append({
                    "ecosystem": "nextjs-route",
                    "kind": f"HTTP {hm.group(1)}",
                    "route": "/" + re.sub(r"/route\.\w+$", "", rel_posix.split("app/", 1)[-1]),
                    "handler": hm.group(1),
                    "file": rel_posix,
                    "line": idx,
                    "has_auth_control": bool(AUTH_HINT_RE.search(window)),
                    "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
                    "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(rel_posix)),
                    "notes": [],
                })

    # Detect Next.js Server Actions ("use server")
    if re.search(r"""['"]use server['"]""", text[:400]):
        for idx, ln in enumerate(lines, 1):
            sm = re.search(r"\bexport\s+async\s+function\s+([A-Za-z_]\w*)\s*\(", ln)
            if sm:
                window = "\n".join(lines[idx - 1 : min(len(lines), idx + 40)])
                has_auth = bool(AUTH_HINT_RE.search(window))
                endpoints.append({
                    "ecosystem": "nextjs-server-action",
                    "kind": "SERVER_ACTION",
                    "route": f"action:{sm.group(1)}",
                    "handler": sm.group(1),
                    "file": rel_posix,
                    "line": idx,
                    "has_auth_control": has_auth,
                    "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
                    "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(sm.group(1))),
                    "notes": ["server-action-public-post-endpoint"],
                })

    # Detect Express / Fastify / Hono routes + global auth middleware mount order
    global_auth_line: Optional[int] = None
    express_routes: List[Tuple[int, str, str, str]] = []
    for idx, ln in enumerate(lines, 1):
        if re.search(r"\b(?:app|router)\.use\s*\([^)]*" + AUTH_HINT_RE.pattern, ln, re.I):
            if global_auth_line is None:
                global_auth_line = idx
        rm = re.search(r"\b(?:app|router|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`]([^'\"`]+)['\"`](.*)", ln, re.I)
        if rm:
            express_routes.append((idx, rm.group(1).upper(), rm.group(2), rm.group(3)))

        # MCP TypeScript tool registration
        mcp_m = re.search(r"\.(?:tool|registerTool)\s*\(\s*['\"`]([^'\"`]+)['\"`]", ln)
        if mcp_m:
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 35)])
            endpoints.append({
                "ecosystem": "mcp-ts",
                "kind": "mcp-tool",
                "route": mcp_m.group(1),
                "handler": mcp_m.group(1),
                "file": rel_posix,
                "line": idx,
                "has_auth_control": bool(AUTH_HINT_RE.search(window)),
                "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
                "is_public_hint": False,
                "notes": [],
            })

    for lineno, method, rpath, rest in express_routes:
        # Stop route body window before the next top-level route or middleware registration
        end_idx = min(len(lines), lineno + 35)
        for scan_idx in range(lineno, end_idx):
            if re.match(r"^\s*(?:app|router|fastify)\.(?:use|get|post|put|patch|delete|all)\s*\(", lines[scan_idx]):
                end_idx = scan_idx
                break
        window = "\n".join(lines[lineno - 1 : end_idx])
        protected_by_order = (global_auth_line is not None and global_auth_line < lineno)
        inline_auth = bool(AUTH_HINT_RE.search(rest)) or bool(AUTH_HINT_RE.search(window))
        notes: List[str] = []
        if global_auth_line is not None and lineno < global_auth_line and not inline_auth and not PUBLIC_ROUTE_HINT_RE.search(rpath):
            notes.append(f"mounted-before-auth-middleware-L{global_auth_line}")
            ast_findings.append({
                "rule": "js-route-before-auth-middleware",
                "severity": "CRITICAL",
                "file": rel_posix,
                "line": lineno,
                "message": f"Route `{method} {rpath}` mounted at L{lineno} BEFORE global auth middleware at L{global_auth_line} (CWE-306 / V8.2.1).",
            })
        endpoints.append({
            "ecosystem": "express-like",
            "kind": f"HTTP {method}",
            "route": rpath,
            "handler": f"{method} {rpath}",
            "file": rel_posix,
            "line": lineno,
            "has_auth_control": protected_by_order or inline_auth,
            "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
            "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(rpath)),
            "notes": notes,
        })

    # Detect multi-line JS/TS fail-open catch blocks returning true
    for m in re.finditer(r"\bcatch\s*(?:\([^)]*\))?\s*\{([^{}]{0,260})\}", text, re.S):
        body_no_comments = re.sub(r"//[^\n]*|/\*.*?\*/", "", m.group(1), flags=re.S).strip()
        if re.fullmatch(r"return\s+true\s*;?", body_no_comments):
            line_no = text.count("\n", 0, m.start()) + 1
            ast_findings.append({
                "rule": "ast-js-fail-open-catch",
                "severity": "HIGH",
                "file": rel_posix,
                "line": line_no,
                "message": "Multi-line JS/TS fail-open catch block (`return true`) detected (CWE-636 / OWASP A10:2025).",
            })

    # Detect blocking sync fs/crypto calls inside async functions (Node event-loop freeze)
    for m in re.finditer(r"\basync\s+(?:function\b[^{]*|\([^)]*\)\s*=>\s*)\{", text):
        start_line = text.count("\n", 0, m.start()) + 1
        chunk = text[m.start() : min(len(text), m.start() + 2500)]
        sm = re.search(r"\b(?:readFileSync|writeFileSync|readdirSync|appendFileSync|pbkdf2Sync)\s*\(", chunk)
        if sm:
            hit_line = start_line + chunk[: sm.start()].count("\n")
            ast_findings.append({
                "rule": "ast-js-sync-io-in-async",
                "severity": "HIGH",
                "file": rel_posix,
                "line": hit_line,
                "message": f"Blocking synchronous `{sm.group(0)[:-1]}` inside `async` function stalls the Node.js event loop.",
            })

    # Detect serial await I/O inside for/while loops (brace-balanced so nested ${...} / {obj} work cleanly)
    for m in re.finditer(r"\b(?:for|while)\s*\([^)]*\)\s*\{", text):
        pos = m.end()
        depth = 1
        limit = min(len(text), pos + 2000)
        while pos < limit and depth > 0:
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        loop_body = text[m.end() : pos]
        if re.search(r"\bawait\s+(?:fetch|axios|db\.|prisma\.|pool\.|client\.)", loop_body):
            line_no = text.count("\n", 0, m.start()) + 1
            ast_findings.append({
                "rule": "ast-js-await-in-loop",
                "severity": "MEDIUM",
                "file": rel_posix,
                "line": line_no,
                "message": "Serial `await` I/O/DB call inside loop (N+1 latency amplification — batch or bound concurrency).",
            })

    # Detect unbounded module-level Map/Set caches with .set/.add and zero eviction (.delete/.clear)
    for m in re.finditer(r"^(?:export\s+)?const\s+([A-Za-z_]\w*)\s*=\s*new\s+(Map|Set)\b", text, re.M):
        var_name, kind = m.group(1), m.group(2)
        writes = re.search(rf"\b{re.escape(var_name)}\.(?:set|add)\s*\(", text)
        evicts = re.search(rf"\b{re.escape(var_name)}\.(?:delete|clear)\s*\(", text)
        if writes and not evicts:
            line_no = text.count("\n", 0, m.start()) + 1
            ast_findings.append({
                "rule": "ast-js-unbounded-cache",
                "severity": "MEDIUM",
                "file": rel_posix,
                "line": line_no,
                "message": f"Module-level `{var_name} = new {kind}()` grows without `.delete()`/`.clear()` eviction (unbounded OOM risk).",
            })

    # Detect React useEffect attaching listeners/intervals/fetches without cleanup or AbortController
    if rel_posix.endswith((".tsx", ".jsx")):
        for m in re.finditer(r"\buseEffect\s*\(\s*\(\s*\)\s*=>\s*\{", text):
            brace_start = m.end() - 1
            depth = 0
            end_pos = brace_start
            for pos in range(brace_start, min(len(text), brace_start + 1500)):
                ch = text[pos]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end_pos = pos
                        break
            body = text[brace_start : end_pos + 1]
            has_resource = bool(re.search(r"\b(?:addEventListener|setInterval|subscribe|fetch)\s*\(", body))
            has_cleanup = bool(re.search(r"\breturn\s*\(\s*\)\s*=>|\bAbortController\b|\bcleanup\b", body))
            if has_resource and not has_cleanup:
                line_no = text.count("\n", 0, m.start()) + 1
                ast_findings.append({
                    "rule": "ast-react-useeffect-no-cleanup",
                    "severity": "MEDIUM",
                    "file": rel_posix,
                    "line": line_no,
                    "message": "`useEffect` registers listener/interval/fetch without a cleanup function or AbortController (leak/stale-update risk).",
                })

    # Record coarse call-site symbols for cross-file caller search
    all_called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", text))
    calls_made["<module>"] = all_called

    return {
        "endpoints": endpoints,
        "ast_findings": ast_findings,
        "func_defs": func_defs,
        "calls_made": {k: sorted(v) for k, v in calls_made.items()},
    }


def analyze_go_java_file(rel: str, text: str, ext: str) -> Dict[str, Any]:
    endpoints: List[Dict[str, Any]] = []
    ast_findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    rel_posix = rel.replace("\\", "/")

    if ext == ".go":
        route_lines = []
        for idx, ln in enumerate(lines, 1):
            gm = re.search(r"\.(GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\s*\(\s*\"([^\"]+)\"", ln)
            if gm:
                route_lines.append((idx, gm.group(1), gm.group(2)))
        for pos, (idx, verb, route) in enumerate(route_lines):
            next_idx = route_lines[pos + 1][0] - 1 if pos + 1 < len(route_lines) else len(lines)
            end_idx = min(len(lines), next_idx, idx + 25)
            # Only inspect same line and body lines belonging to this route registration
            window = "\n".join(lines[idx - 1 : end_idx])
            endpoints.append({
                "ecosystem": "go",
                "kind": f"HTTP {verb}",
                "route": route,
                "handler": route,
                "file": rel_posix,
                "line": idx,
                "has_auth_control": bool(AUTH_HINT_RE.search(window)),
                "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
                "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(route)),
                "notes": [],
            })
        for idx, ln in enumerate(lines, 1):
            if re.search(r"\.(?:Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf\s*\(", ln):
                ast_findings.append({
                    "rule": "ast-go-sqli-sprintf",
                    "severity": "CRITICAL",
                    "file": rel_posix,
                    "line": idx,
                    "message": "SQL query built via `fmt.Sprintf` passed to `Query`/`Exec` (SQL injection; CWE-89).",
                })
            if re.search(r"(?:^|\s)(?:_,\s*)?_\s*=\s*(?:[A-Za-z_]\w*\.)?(?:Exec|Commit|Rollback|Close|Remove|Write|Unmarshal|Verify)\s*\(", ln):
                ast_findings.append({
                    "rule": "ast-go-ignored-error",
                    "severity": "HIGH",
                    "file": rel_posix,
                    "line": idx,
                    "message": "Critical Go error return explicitly discarded with `_ =` (fail-open / silent corruption; CWE-252 / A10:2025).",
                })
    elif ext in (".java", ".kt"):
        mapping_lines = []
        for idx, ln in enumerate(lines, 1):
            jm = re.search(r"@(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*\(([^)]*)\)", ln)
            if jm:
                rpath = re.search(r'"([^"]+)"', jm.group(2))
                route = rpath.group(1) if rpath else jm.group(1)
                mapping_lines.append((idx, jm.group(1), route))
        for pos, (idx, mkind, route) in enumerate(mapping_lines):
            # Look at annotations immediately preceding this method (stop at previous method/brace)
            start_idx = idx - 1
            while start_idx > 0 and lines[start_idx - 1].strip().startswith("@"):
                start_idx -= 1
            next_idx = mapping_lines[pos + 1][0] - 1 if pos + 1 < len(mapping_lines) else len(lines)
            end_idx = min(len(lines), next_idx, idx + 25)
            # Stop end_idx before next method's preceding annotations
            while end_idx > idx and lines[end_idx - 1].strip().startswith("@"):
                end_idx -= 1
            window = "\n".join(lines[start_idx:end_idx])
            endpoints.append({
                "ecosystem": "spring",
                "kind": mkind,
                "route": route,
                "handler": route,
                "file": rel_posix,
                "line": idx,
                "has_auth_control": bool(AUTH_HINT_RE.search(window)),
                "has_tenant_hint": bool(TENANT_HINT_RE.search(window)),
                "is_public_hint": bool(PUBLIC_ROUTE_HINT_RE.search(route)),
                "notes": [],
            })
        for idx, ln in enumerate(lines, 1):
            if re.search(r"(?:executeQuery|executeUpdate|createQuery|createNativeQuery)\s*\([^)]*\+", ln):
                ast_findings.append({
                    "rule": "ast-java-sqli-concat",
                    "severity": "CRITICAL",
                    "file": rel_posix,
                    "line": idx,
                    "message": "String concatenation inside SQL/JPQL execution sink (SQL injection; CWE-89).",
                })
        for m in re.finditer(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*)?\s*\}", text):
            line_no = text.count("\n", 0, m.start()) + 1
            ast_findings.append({
                "rule": "ast-java-empty-catch",
                "severity": "HIGH",
                "file": rel_posix,
                "line": line_no,
                "message": "Empty `catch` block silently swallows exception (fail-open / A10:2025 / CWE-390).",
            })
    return {"endpoints": endpoints, "ast_findings": ast_findings, "func_defs": [], "calls_made": {}}


def analyze_manifests(target: Path, files: List[Path]) -> List[Dict[str, Any]]:
    risks: List[Dict[str, Any]] = []
    for fpath in files:
        rel = str(fpath.relative_to(target)).replace("\\", "/") if target.is_dir() else fpath.name
        fname = fpath.name.lower()
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if fname == "package.json":
            try:
                pkg = json.loads(text)
            except json.JSONDecodeError:
                continue
            scripts = pkg.get("scripts") or {}
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                if hook in scripts:
                    risks.append({
                        "rule": "npm-lifecycle-script",
                        "severity": "HIGH" if hook in ("preinstall", "postinstall") else "MEDIUM",
                        "file": rel,
                        "message": f"Lifecycle script `{hook}` present (`{str(scripts[hook])[:80]}`) — verify supply-chain safety (A03:2025).",
                    })
            for dep_sec in ("dependencies", "devDependencies"):
                deps = pkg.get(dep_sec) or {}
                if len(deps) >= 60:
                    risks.append({
                        "rule": "npm-dependency-bloat",
                        "severity": "LOW",
                        "file": rel,
                        "message": f"High dependency count ({len(deps)} in `{dep_sec}`) — review for supply-chain sprawl.",
                    })
                for dname, dver in deps.items():
                    v = str(dver)
                    if v in ("*", "latest") or v.startswith(("http://", "git://", "git+http://")):
                        risks.append({
                            "rule": "npm-unpinned-or-insecure-dep",
                            "severity": "HIGH",
                            "file": rel,
                            "message": f"Dependency `{dname}: {v}` uses wildcard/unencrypted URL (A03:2025).",
                        })
        elif fname.startswith("requirements") and fname.endswith(".txt"):
            for idx, ln in enumerate(text.splitlines(), 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if "--extra-index-url" in s:
                    risks.append({
                        "rule": "pip-extra-index-confusion",
                        "severity": "HIGH",
                        "file": f"{rel}:{idx}",
                        "message": "`--extra-index-url` enables Python dependency confusion attacks (CICD-SEC-03 / A03:2025).",
                    })
    return risks


def compute_differential_outliers(endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Negative-Space Bug Hunting:
    Within each ecosystem, if >= 50% of non-public endpoints enforce auth or tenant scoping,
    flag the minority routes that OMIT it as high-confidence differential outliers!
    """
    outliers: List[Dict[str, Any]] = []
    by_eco: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ep in endpoints:
        if not ep["is_public_hint"]:
            by_eco[ep["ecosystem"]].append(ep)

    for eco, eps in by_eco.items():
        if len(eps) < 2:
            # Still flag standalone unprotected Server Actions or routes mounted before auth middleware
            for ep in eps:
                if ep["notes"] or (eco == "nextjs-server-action" and not ep["has_auth_control"]):
                    outliers.append({
                        "type": "control-gap",
                        "severity": "CRITICAL" if any("before-auth" in n for n in ep["notes"]) else "HIGH",
                        "endpoint": ep,
                        "reason": f"Unprotected `{ep['kind']} {ep['route']}` ({', '.join(ep['notes']) or 'no auth control detected'}).",
                    })
            continue

        auth_yes = sum(1 for e in eps if e["has_auth_control"])
        tenant_yes = sum(1 for e in eps if e["has_tenant_hint"])

        for ep in eps:
            reasons: List[str] = []
            if auth_yes >= max(1, len(eps) // 2) and not ep["has_auth_control"]:
                reasons.append(f"Auth Outlier ({auth_yes}/{len(eps)} peer `{eco}` endpoints enforce auth, this one does not)")
            if tenant_yes >= max(2, len(eps) // 2) and not ep["has_tenant_hint"]:
                reasons.append(f"Tenant-Scope Outlier ({tenant_yes}/{len(eps)} peer `{eco}` endpoints reference tenant/owner scope, this one does not)")
            if ep["notes"]:
                reasons.extend(ep["notes"])
            if reasons:
                outliers.append({
                    "type": "differential-outlier",
                    "severity": "CRITICAL" if any("Auth Outlier" in r or "before-auth" in r for r in reasons) else "HIGH",
                    "endpoint": ep,
                    "reason": "; ".join(reasons),
                })
    return outliers


def build_code_graph(target_path: Path, query_symbol: Optional[str] = None) -> Dict[str, Any]:
    target = target_path.resolve()
    files, _symlink_alerts = safe_iter_files(target, skip_dirs=SKIP_DIRS)

    all_endpoints: List[Dict[str, Any]] = []
    all_ast_findings: List[Dict[str, Any]] = []
    all_func_defs: List[Dict[str, Any]] = []
    call_sites_by_file: Dict[str, Set[str]] = {}
    source_loc = 0
    source_files = 0

    for fpath in files:
        ext = fpath.suffix.lower()
        if ext not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt"):
            continue
        raw = safe_read_bytes(fpath, target, MAX_FILE_BYTES)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")

        rel = str(fpath.relative_to(target)).replace("\\", "/") if target.is_dir() else fpath.name
        source_files += 1
        source_loc += len(text.splitlines())

        if ext == ".py":
            res = analyze_python_file(rel, text)
        elif ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            res = analyze_js_ts_file(rel, text)
        else:
            res = analyze_go_java_file(rel, text, ext)

        all_endpoints.extend(res["endpoints"])
        all_ast_findings.extend(res["ast_findings"])
        all_func_defs.extend(res["func_defs"])
        flat_calls: Set[str] = set()
        for cs in res["calls_made"].values():
            flat_calls.update(cs)
        call_sites_by_file[rel] = flat_calls

    outliers = compute_differential_outliers(all_endpoints)
    manifest_risks = analyze_manifests(target, files)

    # Adaptive sizing recommendation (Tier S / M / L — aligned with SKILL.md)
    if source_files <= 3 and source_loc < 150:
        tier = "S"
        tier_note = "Small scope (<=3 code files & <150 LOC): Fast 2-pass audit (Unified Specialist + Skeptic); always expand to unchanged callers if a public contract/default/shared helper changed."
    elif source_files <= 25 and source_loc <= 2000:
        tier = "M"
        tier_note = "Medium scope (4-25 code files & <=2000 LOC): Full 4-Wave Parallel Specialist Suite + Peer Chaining + Skeptic."
    else:
        tier = "L"
        tier_note = "Large scope (>25 code files or >2000 LOC): Risk-Tiered Slicing (deep audit Tier 1-2, targeted scan Tier 3)."

    # Optional cross-file caller blast-radius lookup
    caller_hits: List[Dict[str, Any]] = []
    if query_symbol:
        defs = [d for d in all_func_defs if d["name"] == query_symbol]
        callers = sorted(f for f, syms in call_sites_by_file.items() if query_symbol in syms)
        caller_hits.append({"symbol": query_symbol, "definitions": defs, "referenced_in_files": callers})

    return {
        "target": str(target),
        "source_files": source_files,
        "source_loc": source_loc,
        "adaptive_tier": tier,
        "adaptive_tier_guidance": tier_note,
        "endpoints": all_endpoints[:120],
        "differential_outliers": outliers[:50],
        "ast_findings": all_ast_findings[:80],
        "manifest_risks": manifest_risks[:40],
        "symbol_count": len(all_func_defs),
        "caller_lookup": caller_hits,
    }


def render_markdown(g: Dict[str, Any]) -> str:
    out: List[str] = []
    out.append("# Deterministic AST, Outlier & Call-Graph Report (`codekiller-pragyan`)")
    out.append(f"- **Target**: `{g['target']}`")
    out.append(f"- **Code Footprint**: {g['source_files']} source files · {g['source_loc']} LOC · {g['symbol_count']} functions indexed")
    out.append(f"- **Adaptive Orchestration Tier**: **`Tier {g['adaptive_tier']}`** — {g['adaptive_tier_guidance']}")

    out.append(f"\n## 1. Differential Outliers — Negative-Space Alerts ({len(g['differential_outliers'])})")
    if not g["differential_outliers"]:
        out.append("- No differential control outliers detected.")
    for o in g["differential_outliers"]:
        ep = o["endpoint"]
        out.append(f"- **[{o['severity']}]** `{ep['file']}:{ep['line']}` (`{ep['kind']} {ep['route']}`) — {o['reason']}")

    out.append(f"\n## 2. Endpoint / MCP Tool × Control Matrix ({len(g['endpoints'])} discovered)")
    if not g["endpoints"]:
        out.append("- No HTTP routes or MCP tools auto-extracted.")
    else:
        out.append("| Ecosystem | Kind | Route / Tool | Location | Auth Control | Tenant/Owner Hint | Notes |")
        out.append("|---|---|---|---|---|---|---|")
        for ep in g["endpoints"][:40]:
            auth_s = "YES" if ep["has_auth_control"] else ("PUBLIC?" if ep["is_public_hint"] else "**MISSING**")
            ten_s = "YES" if ep["has_tenant_hint"] else "—"
            notes_s = ", ".join(ep["notes"]) or "—"
            out.append(f"| `{ep['ecosystem']}` | `{ep['kind']}` | `{ep['route']}` | `{ep['file']}:{ep['line']}` | {auth_s} | {ten_s} | {notes_s} |")

    out.append(f"\n## 3. Multi-Line AST & Middleware-Order Findings ({len(g['ast_findings'])})")
    if not g["ast_findings"]:
        out.append("- None detected.")
    for af in g["ast_findings"]:
        out.append(f"- **[{af['severity']}]** `{af['file']}:{af['line']}` (`{af['rule']}`) — {af['message']}")

    out.append(f"\n## 4. Supply-Chain Manifest Risks ({len(g['manifest_risks'])})")
    if not g["manifest_risks"]:
        out.append("- None detected.")
    for mr in g["manifest_risks"]:
        out.append(f"- **[{mr['severity']}]** `{mr['file']}` (`{mr['rule']}`) — {mr['message']}")

    if g["caller_lookup"]:
        out.append("\n## 5. Cross-File Caller Blast Radius")
        for cl in g["caller_lookup"]:
            defs = ", ".join(f"{d['file']}:{d['line']}" for d in cl["definitions"]) or "not found"
            refs = ", ".join(cl["referenced_in_files"]) or "none"
            out.append(f"- Symbol `{cl['symbol']}` | Defined: `{defs}` | Referenced in: `{refs}`")

    return "\n".join(out)


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_graph_test_") as tmp:
        root = Path(tmp)
        # 1. Python FastAPI 1-of-3 auth & tenant outlier + multi-line shell=True + fail-open except + unbounded LLM loop
        (root / "api.py").write_text(
            "from fastapi import APIRouter, Depends\n"
            "import subprocess, requests\n"
            "router = APIRouter()\n"
            "def helper_exec(cmd):\n"
            "    return subprocess.run(\n        cmd,\n        shell=True\n    )\n"
            "@router.get('/orders/{id}')\n"
            "def get_order(id: str, user=Depends(get_current_user)):\n"
            "    return db.get(id, tenant_id=user.tenant_id)\n"
            "@router.delete('/orders/{id}')\n"
            "def del_order(id: str, user=Depends(get_current_user)):\n"
            "    return db.delete(id, tenant_id=user.tenant_id)\n"
            "@router.get('/orders/{id}/export')\n"
            "def export_order(id: str):\n"
            "    try:\n"
            "        requests.get('https://example.com')\n"
            "    except Exception:\n"
            "        return True\n"
            "    return helper_exec(id)\n",
            encoding="utf-8",
        )
        # 2. Express route mounted BEFORE global auth middleware
        (root / "server.ts").write_text(
            "import express from 'express';\n"
            "const app = express();\n"
            "app.get('/api/secret-export', (req, res) => res.json({}));\n"
            "app.use(requireAuth);\n"
            "app.get('/api/profile', (req, res) => res.json({}));\n",
            encoding="utf-8",
        )
        # 3. Manifest with postinstall lifecycle hook & wildcard version
        (root / "package.json").write_text(
            json.dumps({"scripts": {"postinstall": "node evil.js"}, "dependencies": {"foo": "*"}}),
            encoding="utf-8",
        )

        res = build_code_graph(root, query_symbol="helper_exec")
        outlier_routes = {o["endpoint"]["route"] for o in res["differential_outliers"]}
        ast_rules = {f["rule"] for f in res["ast_findings"]}
        man_rules = {m["rule"] for m in res["manifest_risks"]}

        assert "/orders/{id}/export" in outlier_routes, f"FAIL: FastAPI outlier missed! Got: {outlier_routes}"
        assert "/api/secret-export" in outlier_routes, f"FAIL: Express pre-auth route outlier missed! Got: {outlier_routes}"
        assert "ast-py-shell-true" in ast_rules, f"FAIL: Multi-line shell=True missed! Got: {ast_rules}"
        assert "ast-py-fail-open-except" in ast_rules, f"FAIL: Fail-open except missed! Got: {ast_rules}"
        assert "ast-py-missing-http-timeout" in ast_rules, f"FAIL: Missing HTTP timeout missed! Got: {ast_rules}"
        assert "js-route-before-auth-middleware" in ast_rules, f"FAIL: Route-before-auth missed! Got: {ast_rules}"
        assert "npm-lifecycle-script" in man_rules and "npm-unpinned-or-insecure-dep" in man_rules, f"FAIL: Manifest risks missed! Got: {man_rules}"
        assert res["caller_lookup"][0]["referenced_in_files"] == ["api.py"], "FAIL: Caller lookup failed!"

    print("CODE_GRAPH SELF-TEST PASSED: All 8 AST, outlier, middleware-order, manifest & caller assertions verified.")
    return 0


def main() -> int:
    ensure_utf8_stdout()
    parser = argparse.ArgumentParser(description="Deterministic AST, route-outlier & call-graph analyzer for codekiller-pragyan.")
    parser.add_argument("target", nargs="?", default=".", help="Target file or repo directory (read-only)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    parser.add_argument("--callers", help="Optional function symbol name to compute cross-file caller blast radius")
    parser.add_argument("--self-test", action="store_true", help="Run built-in isolated AST/outlier verification tests")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    graph = build_code_graph(target, query_symbol=args.callers)
    if args.format == "json":
        print(json.dumps(graph, indent=2))
    else:
        print(render_markdown(graph))
    return 0


if __name__ == "__main__":
    sys.exit(main())
