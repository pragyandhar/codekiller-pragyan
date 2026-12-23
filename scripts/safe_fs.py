#!/usr/bin/env python3
"""
codekiller-pragyan — Symlink-Safe, Containment-Enforced Read-Only File Helper.

Zero external dependencies (Python 3.8+ stdlib only).
Defends static audit scripts against malicious repositories containing symlinks
pointing to sensitive host files (e.g., ~/.ssh/id_rsa, ~/.aws/credentials, /etc/passwd)
or special device files (FIFOs/sockets).
"""

import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


def ensure_utf8_stdout() -> None:
    """Reconfigure stdout/stderr to UTF-8 on Windows cp1252 pipes to prevent UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def norm_rel_path(path_str: str) -> str:
    """Normalize a relative repo path without stripping leading dots on dotfiles (e.g. `.github/`)."""
    s = path_str.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def is_within_root(path: Path, root: Path) -> bool:
    """Return True iff `path` resolves strictly inside (or equal to) `root`."""
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def safe_iter_files(
    target: Path,
    skip_dirs: Set[str],
    allowed_files: Optional[Set[Path]] = None,
) -> Tuple[List[Path], List[Dict[str, str]]]:
    """
    Walk `target` with `followlinks=False` and reject any symlink escaping `target`.
    Returns `(safe_files, escaping_symlink_alerts)`.
    """
    root = target.resolve()
    safe_files: List[Path] = []
    symlink_alerts: List[Dict[str, str]] = []

    if target.is_file():
        if os.path.islink(target):
            symlink_alerts.append({
                "file": target.name,
                "reason": "Target file is a symlink; skipped for host isolation.",
                "severity": "HIGH",
            })
            return [], symlink_alerts
        return [target], []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        kept_dirs: List[str] = []
        for d in dirnames:
            if d in skip_dirs:
                continue
            cand_dir = dp / d
            if os.path.islink(cand_dir):
                rel = str(cand_dir.relative_to(root)).replace("\\", "/")
                if not is_within_root(cand_dir, root):
                    symlink_alerts.append({
                        "file": rel,
                        "reason": "Symlink directory escapes audited repository root (potential host-file exfiltration trap; CWE-59).",
                        "severity": "HIGH",
                    })
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in filenames:
            fpath = dp / fn
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            if os.path.islink(fpath):
                if not is_within_root(fpath, root):
                    symlink_alerts.append({
                        "file": rel,
                        "reason": "Symlink file escapes audited repository root (potential host-file exfiltration trap; CWE-59).",
                        "severity": "CRITICAL",
                    })
                continue
            if not is_within_root(fpath, root):
                continue
            if allowed_files is not None and fpath.resolve() not in allowed_files:
                continue
            safe_files.append(fpath)

    return sorted(safe_files), symlink_alerts


def safe_read_bytes(fpath: Path, root: Path, max_bytes: int) -> Optional[bytes]:
    """Safely read a regular file strictly contained inside `root`, rejecting symlinks/special files."""
    try:
        if os.path.islink(fpath):
            return None
        if root.is_dir() and not is_within_root(fpath, root):
            return None
        st = os.lstat(fpath)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size == 0 or st.st_size > max_bytes:
            return None
        return fpath.read_bytes()
    except OSError:
        return None


def safe_write_outside_repo(out_path: Path, target_repo: Path, content: str, allow_in_repo: bool = False) -> Path:
    """Write an artifact (war-room, ledger, baseline) ONLY outside the audited repository."""
    if not allow_in_repo and target_repo.is_dir() and is_within_root(out_path, target_repo):
        raise PermissionError(
            "SAFETY BLOCK: Refusing to write audit artifacts inside the audited target repository. "
            "Use an external scratch/temp path."
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    return out_path.resolve()


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="codekiller_safefs_") as tmp:
        base = Path(tmp)
        outside_secret = base / "host_secret.txt"
        outside_secret.write_text("TOP_SECRET_HOST_DATA", encoding="utf-8")

        repo = base / "repo"
        repo.mkdir()
        normal = repo / "app.py"
        normal.write_text("print('ok')\n", encoding="utf-8")

        # Attempt symlink creation (on Windows without Developer Mode, os.symlink may raise OSError)
        link_created = False
        escape_link = repo / "evil_link.txt"
        try:
            os.symlink(outside_secret, escape_link)
            link_created = True
        except OSError:
            link_created = False

        files, alerts = safe_iter_files(repo, skip_dirs={".git"})
        assert [f.name for f in files] == ["app.py"], f"FAIL: Unexpected files: {files}"
        data = safe_read_bytes(normal, repo, 1024)
        assert data is not None and data.replace(b"\r\n", b"\n") == b"print('ok')\n"
        assert safe_read_bytes(outside_secret, repo, 1024) is None, "FAIL: Read outside root allowed!"

        if link_created:
            assert any(a["file"] == "evil_link.txt" and a["severity"] == "CRITICAL" for a in alerts), f"FAIL: Escaping symlink not alerted! {alerts}"
            assert safe_read_bytes(escape_link, repo, 1024) is None, "FAIL: Symlink read was not blocked!"

        blocked = False
        try:
            safe_write_outside_repo(repo / "war-room.md", repo, "nope")
        except PermissionError:
            blocked = True
        assert blocked, "FAIL: In-repo write was not blocked!"

    mode_note = "including live escaping-symlink trap" if link_created else "containment + write-lock verified (OS symlink privilege restricted)"
    print(f"SAFE_FS SELF-TEST PASSED ({mode_note}).")
    return 0


if __name__ == "__main__":
    sys.exit(run_self_test())
