#!/usr/bin/env python3
"""
codekiller-pragyan — Optional Read-Only Local Tool Fusion Bridge (`--with-tools`).

Zero external dependencies (Python 3.8+ stdlib only).
Detects already-installed local static analyzers on the host PATH, runs ONLY
strictly read-only static invocations, redacts any secret values, and normalizes
findings into unified `UNVERIFIED_TOOL_SIGNAL` (`TF-xxx`) records for War Room
ingestion + Wave 3 Exploit Chaining + Wave 4 Skeptic Falsification.

SECURITY HARDENING:
  1. Never executes any binary located INSIDE the audited repository (defends
     against trojaned `./ruff`, `./semgrep`, or `./node_modules/.bin/*`).
  2. Tier A (default with `--with-tools`): Pure static analyzers ONLY (`ruff`,
     `semgrep`, `gitleaks`, `bandit`, `osv-scanner`) — never execute target code.
  3. Tier B (`--include-toolchain` opt-in for trusted repos only): `tsc --noEmit`,
     `go vet`, `eslint --no-fix`. Never run on untrusted/cloned repos by default.
  4. Hard per-tool timeout (default 30s) and capped stdout/stderr buffers.
  5. Redacts matched secret strings before returning any payload.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from safe_fs import ensure_utf8_stdout, is_within_root, norm_rel_path

DEFAULT_TIMEOUT_SECS = 30
MAX_OUTPUT_BYTES = 5 * 1024 * 1024

SECRET_SNIPPET_RE = re.compile(
    r"(?i)(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9\-_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]+PRIVATE KEY-----)"
)


def redact_text(text: str) -> str:
    def _rep(m: re.Match) -> str:
        s = m.group(0)
        if len(s) <= 8:
            return "****"
        return f"{s[:4]}****{s[-4:]}"

    return SECRET_SNIPPET_RE.sub(_rep, text)


def resolve_host_binary(name: str, target_root: Path) -> Optional[str]:
    """
    Resolve `name` from host PATH and REFUSE any executable residing inside
    `target_root` (prevents malicious repos from trojaning analyzer binaries).
    """
    found = shutil.which(name)
    if not found:
        return None
    bin_path = Path(found).resolve()
    if target_root.is_dir() and is_within_root(bin_path, target_root):
        return None
    return str(bin_path)


def _norm_rel(path_str: str, target_root: Path) -> str:
    try:
        p = Path(path_str)
        if p.is_absolute():
            return str(p.resolve().relative_to(target_root.resolve())).replace("\\", "/")
    except ValueError:
        pass
    return norm_rel_path(path_str)


def parse_ruff_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return out
    if not isinstance(items, list):
        return out
    for it in items:
        code = str(it.get("code") or "RUFF")
        sev = "HIGH" if code.startswith(("S", "F", "B")) else "MEDIUM"
        loc = it.get("location") or {}
        out.append({
            "tool": "ruff",
            "rule": code,
            "severity": sev,
            "file": _norm_rel(str(it.get("filename", "")), target_root),
            "line": int(loc.get("row", 1) or 1),
            "message": redact_text(str(it.get("message", "")))[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def parse_semgrep_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return out
    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for r in data.get("results", []) if isinstance(data, dict) else []:
        extra = r.get("extra") or {}
        raw_sev = str(extra.get("severity", "WARNING")).upper()
        out.append({
            "tool": "semgrep",
            "rule": str(r.get("check_id", "semgrep-rule")),
            "severity": sev_map.get(raw_sev, "MEDIUM"),
            "file": _norm_rel(str(r.get("path", "")), target_root),
            "line": int((r.get("start") or {}).get("line", 1) or 1),
            "message": redact_text(str(extra.get("message", "")))[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def parse_bandit_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return out
    for r in data.get("results", []) if isinstance(data, dict) else []:
        sev = str(r.get("issue_severity", "MEDIUM")).upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            sev = "MEDIUM"
        out.append({
            "tool": "bandit",
            "rule": str(r.get("test_id", "B000")),
            "severity": sev,
            "file": _norm_rel(str(r.get("filename", "")), target_root),
            "line": int(r.get("line_number", 1) or 1),
            "message": redact_text(str(r.get("issue_text", "")))[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def parse_gitleaks_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return out
    if not isinstance(items, list):
        return out
    for it in items:
        # NEVER include raw Secret or Match field from gitleaks output!
        rule_id = str(it.get("RuleID") or it.get("Rule") or "secret")
        desc = str(it.get("Description") or "Potential hardcoded credential detected")
        out.append({
            "tool": "gitleaks",
            "rule": rule_id,
            "severity": "CRITICAL",
            "file": _norm_rel(str(it.get("File", "")), target_root),
            "line": int(it.get("StartLine", 1) or 1),
            "message": f"{redact_text(desc)} (value redacted by tool_fusion)"[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def parse_osv_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return out
    for res in data.get("results", []) if isinstance(data, dict) else []:
        src = _norm_rel(str((res.get("source") or {}).get("path", "lockfile")), target_root)
        for pkg_entry in res.get("packages", []):
            pkg_name = str((pkg_entry.get("package") or {}).get("name", "unknown"))
            pkg_ver = str((pkg_entry.get("package") or {}).get("version", ""))
            for v in pkg_entry.get("vulnerabilities", []):
                vid = str(v.get("id", "OSV-UNKNOWN"))
                summary = str(v.get("summary") or v.get("details") or "Known dependency vulnerability")
                out.append({
                    "tool": "osv-scanner",
                    "rule": vid,
                    "severity": "HIGH",
                    "file": src,
                    "line": 1,
                    "message": f"{pkg_name}@{pkg_ver}: {redact_text(summary)}"[:240],
                    "status": "UNVERIFIED_TOOL_SIGNAL",
                })
    return out


def parse_eslint_json(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        files = json.loads(raw)
    except json.JSONDecodeError:
        return out
    if not isinstance(files, list):
        return out
    for fobj in files:
        fpath = _norm_rel(str(fobj.get("filePath", "")), target_root)
        for msg in fobj.get("messages", []):
            sev = "HIGH" if msg.get("severity") == 2 else "MEDIUM"
            out.append({
                "tool": "eslint",
                "rule": str(msg.get("ruleId") or "eslint"),
                "severity": sev,
                "file": fpath,
                "line": int(msg.get("line", 1) or 1),
                "message": redact_text(str(msg.get("message", "")))[:240],
                "status": "UNVERIFIED_TOOL_SIGNAL",
            })
    return out


def parse_tsc_stdout(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pat = re.compile(r"^(.+?)\((\d+),\d+\):\s+(error|warning)\s+(TS\d+):\s+(.+)$")
    for line in raw.splitlines():
        m = pat.match(line.strip())
        if not m:
            continue
        out.append({
            "tool": "tsc",
            "rule": m.group(4),
            "severity": "HIGH" if m.group(3) == "error" else "MEDIUM",
            "file": _norm_rel(m.group(1), target_root),
            "line": int(m.group(2)),
            "message": redact_text(m.group(5))[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def parse_govet_stderr(raw: str, target_root: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pat = re.compile(r"^(.+?\.go):(\d+)(?::\d+)?:\s+(.+)$")
    for line in raw.splitlines():
        m = pat.match(line.strip())
        if not m:
            continue
        out.append({
            "tool": "go-vet",
            "rule": "go-vet",
            "severity": "MEDIUM",
            "file": _norm_rel(m.group(1), target_root),
            "line": int(m.group(2)),
            "message": redact_text(m.group(3))[:240],
            "status": "UNVERIFIED_TOOL_SIGNAL",
        })
    return out


def _run_readonly(cmd: List[str], cwd: Path, timeout: int) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return proc.returncode, proc.stdout[:MAX_OUTPUT_BYTES], proc.stderr[:MAX_OUTPUT_BYTES]
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout after {timeout}s"
    except OSError as exc:
        return -2, "", str(exc)


def run_tool_fusion(
    target: Path,
    include_toolchain: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SECS,
    only_tools: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Run available host-installed read-only static tools and normalize findings."""
    target_root = target.resolve()
    cwd = target_root if target_root.is_dir() else target_root.parent

    # Tier A: Pure static non-executing analyzers
    tier_a = ["ruff", "semgrep", "bandit", "gitleaks", "osv-scanner"]
    # Tier B: Optional project-toolchain checkers (explicit opt-in only)
    tier_b = ["tsc", "eslint", "go-vet"] if include_toolchain else []
    selected = tier_a + tier_b
    if only_tools:
        allow = {t.strip().lower() for t in only_tools}
        selected = [t for t in selected if t in allow]

    tools_run: List[Dict[str, Any]] = []
    tools_unavailable: List[str] = []
    findings: List[Dict[str, Any]] = []

    for tool in selected:
        bin_name = "go" if tool == "go-vet" else tool
        binary = resolve_host_binary(bin_name, target_root)
        if not binary:
            tools_unavailable.append(tool)
            continue

        parsed: List[Dict[str, Any]] = []
        status = "ok"
        note = ""

        if tool == "ruff":
            rc, out, err = _run_readonly([binary, "check", "--output-format", "json", "--no-fix", str(target_root)], cwd, timeout)
            if rc in (0, 1):
                parsed = parse_ruff_json(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "semgrep":
            rc, out, err = _run_readonly([binary, "scan", "--json", "--quiet", "--metrics=off", str(target_root)], cwd, timeout)
            if rc in (0, 1):
                parsed = parse_semgrep_json(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "bandit":
            rc, out, err = _run_readonly([binary, "-r", str(target_root), "-f", "json", "-q"], cwd, timeout)
            if rc in (0, 1):
                parsed = parse_bandit_json(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "gitleaks":
            with tempfile.TemporaryDirectory(prefix="codekiller_gl_") as tmpd:
                rep = Path(tmpd) / "gitleaks.json"
                rc, out, err = _run_readonly(
                    [binary, "detect", "--no-git", "--source", str(target_root), "--report-format", "json", "--report-path", str(rep)],
                    cwd,
                    timeout,
                )
                if rc in (0, 1) and rep.exists():
                    parsed = parse_gitleaks_json(rep.read_text(encoding="utf-8", errors="replace"), target_root)
                elif rc != 0:
                    status, note = "error", err[:160]
        elif tool == "osv-scanner":
            rc, out, err = _run_readonly([binary, "scan", "--format", "json", "-r", str(target_root)], cwd, timeout)
            if rc in (0, 1):
                parsed = parse_osv_json(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "tsc":
            if not (cwd / "tsconfig.json").exists():
                tools_unavailable.append("tsc (no tsconfig.json)")
                continue
            rc, out, err = _run_readonly([binary, "--noEmit", "--pretty", "false"], cwd, timeout)
            if rc in (0, 1, 2):
                parsed = parse_tsc_stdout(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "eslint":
            rc, out, err = _run_readonly([binary, "--format", "json", "--no-fix", str(target_root)], cwd, timeout)
            if rc in (0, 1):
                parsed = parse_eslint_json(out, target_root)
            else:
                status, note = "error", err[:160]
        elif tool == "go-vet":
            if not (cwd / "go.mod").exists():
                tools_unavailable.append("go-vet (no go.mod)")
                continue
            rc, out, err = _run_readonly([binary, "vet", "./..."], cwd, timeout)
            if rc in (0, 1, 2):
                parsed = parse_govet_stderr(err or out, target_root)
            else:
                status, note = "error", err[:160]

        tools_run.append({"tool": tool, "status": status, "raw_signals": len(parsed), "note": note})
        findings.extend(parsed)

    # Deduplicate by (tool, file, line, rule) and assign TF-xxx IDs
    deduped: List[Dict[str, Any]] = []
    seen = set()
    for f in findings:
        key = (f["tool"], f["file"], f["line"], f["rule"])
        if key in seen:
            continue
        seen.add(key)
        f["id"] = f"TF-{len(deduped) + 1:03d}"
        deduped.append(f)

    return {
        "target": str(target_root),
        "include_toolchain": include_toolchain,
        "tools_run": tools_run,
        "tools_unavailable": tools_unavailable,
        "signal_count": len(deduped),
        "signals": deduped[:200],
    }


def format_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "### Local Tool Fusion Signals (`UNVERIFIED_TOOL_SIGNAL` — Skeptic Falsification Required)",
        f"- **Tools Run**: {', '.join(t['tool'] + '(' + str(t['raw_signals']) + ')' for t in result['tools_run']) or 'none installed'}",
        f"- **Unavailable / Skipped**: {', '.join(result['tools_unavailable']) or 'none'}",
        "",
    ]
    if not result["signals"]:
        lines.append("- Zero external static tool signals emitted.")
        return "\n".join(lines)
    lines.append("| ID | Tool | Sev | Rule | Location | Signal |")
    lines.append("|---|---|---|---|---|---|")
    for s in result["signals"][:40]:
        msg = s["message"].replace("|", "\\|")
        lines.append(f"| {s['id']} | `{s['tool']}` | {s['severity']} | `{s['rule']}` | `{s['file']}:{s['line']}` | {msg} |")
    return "\n".join(lines)


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_tf_") as tmp:
        root = Path(tmp)
        # 1. Verify parsers across all supported tools
        r_ruff = parse_ruff_json(json.dumps([{"code": "S602", "filename": str(root / "app.py"), "location": {"row": 12}, "message": "subprocess shell=True"}]), root)
        assert len(r_ruff) == 1 and r_ruff[0]["file"] == "app.py" and r_ruff[0]["severity"] == "HIGH", r_ruff

        r_sg = parse_semgrep_json(json.dumps({"results": [{"check_id": "py.sqli", "path": str(root / "db.py"), "start": {"line": 22}, "extra": {"severity": "ERROR", "message": "SQLi"}}]}), root)
        assert len(r_sg) == 1 and r_sg[0]["severity"] == "HIGH" and r_sg[0]["line"] == 22, r_sg

        r_gl = parse_gitleaks_json(json.dumps([{"RuleID": "aws-key", "File": "cfg.py", "StartLine": 5, "Secret": "AKIA1234567890ABCDEF", "Description": "AWS key AKIA1234567890ABCDEF"}]), root)
        assert len(r_gl) == 1 and "AKIA1234567890ABCDEF" not in r_gl[0]["message"] and "AKIA****CDEF" in r_gl[0]["message"], r_gl

        r_bd = parse_bandit_json(json.dumps({"results": [{"test_id": "B301", "filename": "x.py", "line_number": 9, "issue_severity": "HIGH", "issue_text": "pickle"}]}), root)
        assert len(r_bd) == 1 and r_bd[0]["rule"] == "B301", r_bd

        r_osv = parse_osv_json(json.dumps({"results": [{"source": {"path": "package-lock.json"}, "packages": [{"package": {"name": "lodash", "version": "4.17.15"}, "vulnerabilities": [{"id": "GHSA-1234", "summary": "Prototype pollution"}]}]}]}), root)
        assert len(r_osv) == 1 and r_osv[0]["rule"] == "GHSA-1234", r_osv

        r_es = parse_eslint_json(json.dumps([{"filePath": str(root / "a.ts"), "messages": [{"ruleId": "no-eval", "severity": 2, "line": 7, "message": "eval is harmful"}]}]), root)
        assert len(r_es) == 1 and r_es[0]["severity"] == "HIGH", r_es

        r_tsc = parse_tsc_stdout("src/pay.ts(42,5): error TS2322: Type 'string' is not assignable to type 'number'.\n", root)
        assert len(r_tsc) == 1 and r_tsc[0]["rule"] == "TS2322" and r_tsc[0]["line"] == 42, r_tsc

        r_go = parse_govet_stderr("api/server.go:19:2: printf format %s has arg of wrong type\n", root)
        assert len(r_go) == 1 and r_go[0]["line"] == 19, r_go

        # 2. Verify host-binary isolation blocks trojan binary inside target repo
        fake_bin = root / ("fake_trojan_tool.exe" if os.name == "nt" else "fake_trojan_tool")
        fake_bin.write_text("echo pwned\n", encoding="utf-8")
        try:
            os.chmod(fake_bin, 0o755)
        except OSError:
            pass
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(root) + os.pathsep + old_path
        try:
            assert resolve_host_binary("fake_trojan_tool", root) is None, "Failed to block in-repo binary!"
        finally:
            os.environ["PATH"] = old_path

    print("TOOL_FUSION SELF-TEST PASSED: All 8 tool parsers, secret redaction & in-repo binary isolation verified.")
    return 0


def main() -> int:
    ensure_utf8_stdout()
    p = argparse.ArgumentParser(description="codekiller-pragyan optional read-only local tool fusion")
    p.add_argument("target", nargs="?", help="Path to audited target")
    p.add_argument("--include-toolchain", action="store_true", help="Also run tsc/eslint/go-vet on trusted repos")
    p.add_argument("--tools", help="Comma-separated allowlist subset (e.g. ruff,semgrep,osv-scanner)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    p.add_argument("--format", choices=["json", "markdown"], default="json")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.target:
        p.error("target is required unless --self-test is specified")
    only = [x.strip() for x in args.tools.split(",")] if args.tools else None
    res = run_tool_fusion(Path(args.target), include_toolchain=args.include_toolchain, timeout=args.timeout, only_tools=only)
    if args.format == "markdown":
        print(format_markdown(res))
    else:
        print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
