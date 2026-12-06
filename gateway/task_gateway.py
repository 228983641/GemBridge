#!/usr/bin/env python3
"""
Hardened Local Task REST Gateway (127.0.0.1:8787) for Tailscale Funnel + Cloud Agents.

Security guarantees:
- Binds strictly to 127.0.0.1:<TASK_GATEWAY_PORT> (never 0.0.0.0).
- Every /v1/* and /jobs* endpoint requires Authorization: Bearer <TASK_GATEWAY_TOKEN>
  (constant-time compare + per-IP brute-force rate limiter).
- Workspace hard-jailed to TASK_GATEWAY_WORKSPACE_ROOT: blocks `..`, escaping symlinks,
  hardlinks (st_nlink > 1), write-protected governance files, and sensitive filenames/paths.
- Dedicated Obsidian/Markdown retrospectives endpoints (/v1/retro/*) hard-jailed to
  TASK_GATEWAY_RETRO_ROOT (.md files only, index write-protected, secret redaction on read & write).
- Zero arbitrary shell execution: 11 allowlisted structured tools with dangerous-flag blocking
  and stripped subprocess env.
- SQLite WAL async job queue (<LAGK_HOME>/state/task_jobs.db) with process-tree termination.
"""

from __future__ import annotations

import asyncio
import collections
import fnmatch
import hmac
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import config as cfg  # noqa: E402

HOME_DIR = cfg.resolve_home()
ENV_FILE = cfg.resolve_env_file(HOME_DIR)
STATE_DIR = HOME_DIR / "state"
LOG_DIR = HOME_DIR / "logs"
BIN_DIR = HOME_DIR / "bin"
JOBS_DB = STATE_DIR / "task_jobs.db"
AUDIT_LOG = LOG_DIR / "task_gateway_audit.jsonl"

STATE_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

BIND_HOST = "127.0.0.1"
BIND_PORT = cfg.get_bind_port(HOME_DIR)
WORKSPACE_ROOT = cfg.get_workspace_root(HOME_DIR)
RETRO_ROOT = cfg.get_retro_root(HOME_DIR)
RETRO_ROOT.mkdir(parents=True, exist_ok=True)
RETRO_INDEX_LOWER = "retrospectives index.md"

MAX_READ_LINES = 400
MAX_FILE_WRITE_BYTES = 512 * 1024
RETRO_MAX_WRITE_BYTES = 256 * 1024
MAX_OUTPUT_CHARS = 32000
MAX_SYNC_TIMEOUT = 30
MAX_JOB_TIMEOUT = 600
MAX_CONCURRENT_JOBS = 3

AUTH_WINDOW_S = 300.0
AUTH_MAX_FAILS = 10
_AUTH_FAILS: dict[str, collections.deque[float]] = {}
_AUTH_LOCK = threading.Lock()

log = logging.getLogger("task-gateway")
log.setLevel(logging.INFO)
if not log.handlers:
    _fh = RotatingFileHandler(LOG_DIR / "task_gateway.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    _fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    log.addHandler(_fh)

_audit_logger = logging.getLogger("task-gateway-audit")
_audit_logger.setLevel(logging.INFO)
if not _audit_logger.handlers:
    _afh = RotatingFileHandler(AUDIT_LOG, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    _afh.setFormatter(logging.Formatter("%(message)s"))
    _audit_logger.addHandler(_afh)


def _load_token() -> str:
    tok = cfg.get_setting("TASK_GATEWAY_TOKEN", "", home=HOME_DIR)
    if len(tok) < 24:
        raise RuntimeError(f"TASK_GATEWAY_TOKEN missing or too short (<24 chars) in {ENV_FILE}")
    return tok


API_TOKEN = _load_token()

DENIED_DIR_NAMES = {
    ".local-agent-gateway",
    ".lsm-gateway",
    ".local-shell-mcp",
    "lsm-gateway",
    ".cloudflared",
    ".ssh",
    ".aws",
    ".kube",
    ".docker",
    ".gnupg",
}
DENIED_REL_SUBPATHS = (".git/config", ".git-credentials", "mcp_config.json")
DENIED_NAME_GLOBS = (
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    "*.pem",
    "*.key",
    "*.ppk",
    "*.p12",
    "*.pfx",
    "*secret*",
    "*credential*",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    "hosts.yml",
    "config.local.json",
)
WRITE_PROTECTED_ROOT_FILES = {"agents.md", "active_sessions.md"}


def redact(text: str) -> str:
    return cfg.redact_secrets(text, (API_TOKEN,))


def audit_event(client_ip: str, method: str, path: str, status: int, detail: dict[str, Any] | None = None) -> None:
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ip": client_ip,
        "method": method,
        "path": path,
        "status": status,
        "detail": detail or {},
    }
    _audit_logger.info(json.dumps(rec, ensure_ascii=False))


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if xff:
        return xff
    return request.client.host if request.client else "unknown"


def _check_auth(request: Request) -> tuple[bool, JSONResponse | None]:
    ip = _client_ip(request)
    now = time.monotonic()
    with _AUTH_LOCK:
        dq = _AUTH_FAILS.setdefault(ip, collections.deque())
        while dq and now - dq[0] > AUTH_WINDOW_S:
            dq.popleft()
        if len(dq) >= AUTH_MAX_FAILS:
            audit_event(ip, request.method, request.url.path, 429, {"reason": "auth_rate_limited"})
            return False, JSONResponse({"ok": False, "error": "Too many failed auth attempts"}, status_code=429)

    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip(), API_TOKEN):
        return True, None

    with _AUTH_LOCK:
        _AUTH_FAILS.setdefault(ip, collections.deque()).append(now)
    audit_event(ip, request.method, request.url.path, 401, {"reason": "unauthorized"})
    return False, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})


def _is_sensitive_path(resolved: Path, rel_posix: str) -> bool:
    low_rel = rel_posix.lower().strip("/")
    parts = [p.lower() for p in resolved.parts]
    if any(d in parts for d in DENIED_DIR_NAMES):
        return True
    if any(low_rel == sub or low_rel.endswith("/" + sub) for sub in DENIED_REL_SUBPATHS):
        return True
    name_low = resolved.name.lower()
    return any(fnmatch.fnmatch(name_low, pat) for pat in DENIED_NAME_GLOBS)


def resolve_workspace_path(raw_path: str, *, for_write: bool = False, must_exist: bool = False) -> tuple[Path, str]:
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    cleaned = raw_path.replace("\x00", "").strip()
    cand = WORKSPACE_ROOT if cleaned in ("", ".") else (Path(cleaned) if Path(cleaned).is_absolute() else WORKSPACE_ROOT / cleaned)
    resolved = cand.resolve(strict=False)
    try:
        rel = resolved.relative_to(WORKSPACE_ROOT)
    except ValueError as exc:
        raise PermissionError(f"Path escapes workspace root: {raw_path}") from exc

    rel_posix = rel.as_posix() if str(rel) != "." else ""
    if _is_sensitive_path(resolved, rel_posix):
        raise PermissionError(f"Access denied for sensitive path: {raw_path}")

    if for_write:
        if rel_posix == "" or rel_posix.lower() in WRITE_PROTECTED_ROOT_FILES:
            raise PermissionError(f"Write protected path: {raw_path}")
        if resolved.exists() and resolved.is_symlink():
            raise PermissionError(f"Refusing to write symlink: {raw_path}")

    if resolved.exists() and resolved.is_file() and os.stat(resolved).st_nlink > 1:
        raise PermissionError(f"Refusing hardlinked file: {raw_path}")

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path not found: {raw_path}")
    return resolved, (rel_posix or ".")


def resolve_retro_path(
    raw_path: str,
    *,
    expect_file: bool = False,
    for_write: bool = False,
    must_exist: bool = False,
) -> tuple[Path, str]:
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    cleaned = raw_path.replace("\x00", "").strip()
    if cleaned in ("", "."):
        if expect_file:
            raise ValueError("file path is required")
        cand = RETRO_ROOT
    else:
        p = Path(cleaned)
        cand = p if p.is_absolute() else (RETRO_ROOT / p)

    resolved = cand.resolve(strict=False)
    try:
        rel = resolved.relative_to(RETRO_ROOT)
    except ValueError as exc:
        raise PermissionError(f"Path escapes Retrospectives root: {raw_path}") from exc

    rel_posix = rel.as_posix() if str(rel) != "." else ""
    if any(part.startswith(".") for part in rel.parts if part not in ("", ".")):
        raise PermissionError(f"Hidden path denied in Retrospectives: {raw_path}")
    if _is_sensitive_path(resolved, rel_posix):
        raise PermissionError(f"Access denied for sensitive path: {raw_path}")
    if expect_file and (not rel_posix or resolved.suffix.lower() != ".md"):
        raise PermissionError(f"Only .md notes are allowed in Retrospectives: {raw_path}")
    if for_write:
        if not rel_posix or rel_posix.lower() == RETRO_INDEX_LOWER:
            raise PermissionError(f"Write protected Retrospectives path: {raw_path}")
        if resolved.exists() and resolved.is_symlink():
            raise PermissionError(f"Refusing to write symlink: {raw_path}")
    if resolved.exists() and resolved.is_file() and os.stat(resolved).st_nlink > 1:
        raise PermissionError(f"Refusing hardlinked file: {raw_path}")
    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Retrospective path not found: {raw_path}")
    return resolved, (rel_posix or ".")


BLOCKED_ENV_PREFIXES = (
    "TASK_GATEWAY_TOKEN",
    "LOCAL_SHELL_MCP_",
    "CLOUDFLARE_",
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_API_",
    "GH_TOKEN",
    "GITHUB_TOKEN",
)


def _safe_subprocess_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not any(k.upper().startswith(p) for p in BLOCKED_ENV_PREFIXES)}
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["LAGK_HOME"] = str(HOME_DIR)
    env["LAGK_ENV_FILE"] = str(ENV_FILE)
    env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(WORKSPACE_ROOT)
    env["TASK_GATEWAY_RETRO_ROOT"] = str(RETRO_ROOT)

    real_rg = cfg.find_real_rg(BIN_DIR)
    if real_rg:
        env["LAGK_REAL_RG_PATH"] = real_rg
    shim_rg = BIN_DIR / ("rg.exe" if os.name == "nt" else "rg")
    if shim_rg.is_file():
        env["PATH"] = f"{BIN_DIR}{os.pathsep}{env.get('PATH', '')}"
    rg_cfg = HOME_DIR / ".ripgreprc"
    if rg_cfg.is_file():
        env["RIPGREP_CONFIG_PATH"] = str(rg_cfg)
    return env


GIT_ALLOWED_SUBCOMMANDS = {
    "status", "diff", "log", "show", "branch", "rev-parse", "ls-files",
    "add", "commit", "checkout", "switch", "restore", "stash", "merge", "worktree",
}
GIT_FORBIDDEN_FLAGS = {
    "-c", "--config-env", "--exec-path", "--git-dir", "--work-tree", "--upload-pack", "--receive-pack", "--force", "-f",
}
NPM_BUN_ALLOWED_SCRIPTS = {"test", "build", "typecheck", "lint", "check", "verify", "verify:js", "verify:all"}


def _resolve_rg_exec() -> str:
    shim = BIN_DIR / ("rg.exe" if os.name == "nt" else "rg")
    if shim.is_file():
        return str(shim)
    found = cfg.find_real_rg(BIN_DIR)
    if found:
        return found
    raise RuntimeError("ripgrep (rg) not found on PATH")


def _build_allowlisted_argv(tool: str, args: list[str], cwd_resolved: Path) -> list[str]:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")
    if len(args) > 40:
        raise ValueError("too many arguments (max 40)")
    for a in args:
        if "\x00" in a or len(a) > 1000:
            raise ValueError("invalid argument content or length")

    py_exe = sys.executable

    if tool == "git":
        if not args or args[0] not in GIT_ALLOWED_SUBCOMMANDS:
            raise PermissionError(f"git subcommand not allowed: {args[0] if args else '(missing)'}")
        for a in args:
            low = a.lower()
            if low in GIT_FORBIDDEN_FLAGS or low in ("--global", "--system") or low.startswith(("--force", "--exec-path=", "--git-dir=", "--work-tree=")):
                raise PermissionError(f"git flag not allowed: {a}")
        return [shutil.which("git") or "git", "-c", "core.quotepath=false", *args]

    if tool == "rg":
        for a in args:
            if a in ("--pre", "--pre-glob") or a.startswith("--pre="):
                raise PermissionError(f"rg flag not allowed: {a}")
            if not a.startswith("-") and (":" in a or a.startswith("\\\\") or ".." in a.replace("\\", "/").split("/")):
                raise PermissionError(f"rg path escapes cwd: {a}")
        return [_resolve_rg_exec(), "--no-heading", "--line-number", "--max-columns=2048", "--max-columns-preview", *args]

    if tool == "pytest":
        for a in args:
            if a.startswith("-o") or ".." in a.replace("\\", "/").split("/"):
                raise PermissionError(f"pytest arg not allowed: {a}")
        return [py_exe, "-m", "pytest", *args]

    if tool == "python_check":
        if not args or args[0] not in ("py_compile", "unittest"):
            raise PermissionError("python_check requires args[0] in {'py_compile', 'unittest'}")
        for a in args[1:]:
            if not a.startswith("-"):
                resolve_workspace_path(str(cwd_resolved / a))
        return [py_exe, "-m", *args]

    if tool in ("npm_test", "bun_test"):
        script = args[0] if args else "test"
        extra = args[1:] if args else []
        if script not in NPM_BUN_ALLOWED_SCRIPTS:
            raise PermissionError(f"script not allowed: {script}")
        if tool == "npm_test":
            npm_bin = shutil.which("npm.cmd") or shutil.which("npm") or "npm"
            return [npm_bin, "run", script, *extra] if script != "test" else [npm_bin, "test", *extra]
        bun_bin = shutil.which("bun") or str(Path.home() / ".bun" / "bin" / ("bun.exe" if os.name == "nt" else "bun"))
        return [bun_bin, "run", script, *extra] if script != "test" else [bun_bin, "test", *extra]

    if tool == "go_test":
        if not args or args[0] not in ("test", "vet", "build"):
            raise PermissionError("go_test requires args[0] in {'test', 'vet', 'build'}")
        return [shutil.which("go") or "go", *args]

    if tool == "cargo_check":
        if not args or args[0] not in ("check", "test", "clippy"):
            raise PermissionError("cargo_check requires args[0] in {'check', 'test', 'clippy'}")
        return [shutil.which("cargo") or "cargo", *args]

    if tool == "session_sync":
        if not args or args[0] not in ("list", "resume", "report", "start", "finish", "render"):
            raise PermissionError("session_sync subcommand not allowed")
        return [py_exe, str(SCRIPT_DIR / "session_sync.py"), *args]

    if tool == "wt":
        if not args or args[0] not in ("list", "create", "diff", "merge", "clean"):
            raise PermissionError("wt subcommand not allowed")
        return [py_exe, str(SCRIPT_DIR / "wt.py"), *args]

    if tool == "retro_export":
        if not args or args[0] not in ("export-session", "collect", "index", "checked"):
            raise PermissionError("retro_export subcommand not allowed")
        for a in args[1:]:
            if ".." in a.replace("\\", "/").split("/") or ":" in a or a.startswith("\\\\"):
                raise PermissionError(f"retro_export arg not allowed: {a}")
        return [py_exe, str(SCRIPT_DIR / "retro_export.py"), *args]

    raise PermissionError(
        f"Unsupported tool '{tool}'. Allowed: git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt, retro_export"
    )


def _kill_proc_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _decode_bytes(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("gb18030", errors="replace")


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    head = limit // 3
    tail = limit - head
    return text[:head] + f"\n... [truncated {len(text) - limit} chars] ...\n" + text[-tail:], True


def _init_jobs_db() -> None:
    conn = sqlite3.connect(str(JOBS_DB), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                args_json TEXT NOT NULL,
                cwd TEXT NOT NULL,
                status TEXT NOT NULL,
                pid INTEGER DEFAULT 0,
                exit_code INTEGER,
                stdout TEXT DEFAULT '',
                stderr TEXT DEFAULT '',
                truncated INTEGER DEFAULT 0,
                created_at REAL NOT NULL,
                started_at REAL,
                finished_at REAL,
                timeout_sec INTEGER NOT NULL,
                error TEXT DEFAULT ''
            )
            """
        )
        conn.execute(
            "UPDATE jobs SET status='failed', error='gateway restarted', finished_at=? WHERE status IN ('queued','running')",
            (time.time(),),
        )
        conn.commit()
    finally:
        conn.close()


_init_jobs_db()

_RUNNING_PROCS: dict[str, subprocess.Popen] = {}
_JOBS_LOCK = threading.Lock()
_JOB_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_JOBS)


def _db_exec(sql: str, params: tuple = (), *, fetchone: bool = False, fetchall: bool = False):
    conn = sqlite3.connect(str(JOBS_DB), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        cur = conn.execute(sql, params)
        if fetchone:
            row = cur.fetchone()
            return dict(row) if row else None
        if fetchall:
            return [dict(r) for r in cur.fetchall()]
        conn.commit()
        return None
    finally:
        conn.close()


def _run_job_worker(job_id: str, argv: list[str], cwd_resolved: Path, timeout_sec: int) -> None:
    if not _JOB_SEMAPHORE.acquire(timeout=30.0):
        _db_exec("UPDATE jobs SET status='failed', error='concurrency queue timeout', finished_at=? WHERE job_id=?", (time.time(), job_id))
        return
    try:
        row = _db_exec("SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row or row["status"] == "cancelled":
            return
        kwargs: dict[str, Any] = {
            "cwd": str(cwd_resolved),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": _safe_subprocess_env(),
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **kwargs)
        with _JOBS_LOCK:
            _RUNNING_PROCS[job_id] = proc
        _db_exec("UPDATE jobs SET status='running', pid=?, started_at=? WHERE job_id=?", (proc.pid, time.time(), job_id))

        timed_out = False
        try:
            out_b, err_b = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_proc_tree(proc.pid)
            try:
                out_b, err_b = proc.communicate(timeout=5)
            except Exception:
                out_b, err_b = b"", b""

        out_s, tr1 = _truncate(redact(_decode_bytes(out_b or b"")))
        err_s, tr2 = _truncate(redact(_decode_bytes(err_b or b"")))
        row_after = _db_exec("SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if row_after and row_after["status"] == "cancelled":
            _db_exec(
                "UPDATE jobs SET stdout=?, stderr=?, truncated=?, exit_code=?, finished_at=? WHERE job_id=?",
                (out_s, err_s, int(tr1 or tr2), proc.returncode, time.time(), job_id),
            )
            return

        final_status = "timed_out" if timed_out else ("succeeded" if proc.returncode == 0 else "failed")
        err_msg = f"Timed out after {timeout_sec}s" if timed_out else ""
        _db_exec(
            "UPDATE jobs SET status=?, exit_code=?, stdout=?, stderr=?, truncated=?, error=?, finished_at=? WHERE job_id=?",
            (final_status, proc.returncode, out_s, err_s, int(tr1 or tr2), err_msg, time.time(), job_id),
        )
    except Exception as exc:
        log.exception("Job %s error", job_id)
        _db_exec("UPDATE jobs SET status='failed', error=?, finished_at=? WHERE job_id=?", (str(exc), time.time(), job_id))
    finally:
        with _JOBS_LOCK:
            _RUNNING_PROCS.pop(job_id, None)
        _JOB_SEMAPHORE.release()


async def handle_health(request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "")
    authed = auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip(), API_TOKEN)
    return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": authed})


async def handle_spec(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    return JSONResponse(
        {
            "ok": True,
            "workspace_root": str(WORKSPACE_ROOT),
            "retro_root": str(RETRO_ROOT),
            "endpoints": {
                "GET /health": "Minimal liveness check",
                "GET /v1/spec": "Authenticated API specification",
                "GET /v1/files/list": "Query params: path (default '.'), depth (1..4)",
                "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50}",
                "POST /v1/files/read": "JSON: {path, start_line=1, end_line=200}",
                "POST /v1/files/patch": "JSON: {path, edits:[{target, replacement}]}",
                "POST /v1/files/write": "JSON: {path, content, overwrite=false}",
                "GET /v1/retro/list": "List retrospective .md notes (?path=.&depth=3)",
                "POST /v1/retro/read": "Read a retrospective .md note: {path, start_line=1, end_line=400}",
                "POST /v1/retro/write": "Write a retrospective .md note (auto-rebuilds index): {path, content, overwrite=true}",
                "GET /v1/retro/collect": "Collect sanitized digest (sessions/jobs/audit/git/checked rules) (?days=7&limit=30)",
                "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
                "POST /jobs": "Async allowlisted job (<=600s): {tool, args:[], cwd='.', timeout_sec=300}",
                "GET /jobs": "List recent jobs (?limit=20)",
                "GET /jobs/{job_id}": "Poll async job status & redacted output",
                "POST /jobs/{job_id}/cancel": "Terminate running async job",
            },
            "allowed_tools": [
                "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
                "go_test", "cargo_check", "session_sync", "wt", "retro_export",
            ],
        }
    )


async def handle_files_list(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
        resolved, rel = resolve_workspace_path(request.query_params.get("path", "."), must_exist=True)
        if not resolved.is_dir():
            return JSONResponse({"ok": False, "error": "Target path is not a directory"}, status_code=400)
        entries: list[dict[str, str]] = []
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target"}

        def _walk(cur: Path, d: int) -> None:
            if len(entries) >= 300:
                return
            try:
                children = sorted(cur.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
            except OSError:
                return
            for child in children:
                if len(entries) >= 300:
                    return
                c_res = child.resolve(strict=False)
                try:
                    c_rel = c_res.relative_to(WORKSPACE_ROOT).as_posix()
                except ValueError:
                    continue
                if _is_sensitive_path(c_res, c_rel):
                    continue
                is_dir = child.is_dir() and not child.is_symlink()
                entries.append({"path": c_rel, "type": "dir" if is_dir else "file"})
                if is_dir and d < depth and child.name not in skip_dirs:
                    _walk(child, d + 1)

        _walk(resolved, 1)
        audit_event(ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
        return JSONResponse({"ok": True, "path": rel, "count": len(entries), "truncated": len(entries) >= 300, "entries": entries})
    except PermissionError as e:
        audit_event(ip, "GET", "/v1/files/list", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_files_search(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        pattern = str(body.get("pattern", "")).strip()
        if not pattern:
            return JSONResponse({"ok": False, "error": "pattern is required"}, status_code=400)
        glob_pat = str(body.get("glob", "")).strip()
        max_results = max(1, min(200, int(body.get("max_results", 50))))
        resolved, rel = resolve_workspace_path(str(body.get("path", ".")), must_exist=True)

        cmd = [
            _resolve_rg_exec(),
            "--no-heading", "--line-number", "--max-columns=2048", "--max-columns-preview",
            "--max-count", "20",
            "--glob", "!.env*", "--glob", "!*.pem", "--glob", "!*.key",
            "--glob", "!.git/**", "--glob", "!node_modules/**",
        ]
        if glob_pat:
            cmd.extend(["--glob", glob_pat])
        cmd.extend(["--", pattern, str(resolved)])

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            env=_safe_subprocess_env(),
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        lines = [redact(ln) for ln in _decode_bytes(proc.stdout).splitlines() if ln.strip()][:max_results]
        audit_event(ip, "POST", "/v1/files/search", 200, {"path": rel, "matches": len(lines)})
        return JSONResponse({"ok": True, "path": rel, "count": len(lines), "matches": lines})
    except PermissionError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_files_read(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        start_line = max(1, int(body.get("start_line", 1)))
        end_line = max(start_line, min(start_line + MAX_READ_LINES - 1, int(body.get("end_line", start_line + 199))))
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), must_exist=True)
        if not resolved.is_file():
            return JSONResponse({"ok": False, "error": "Not a file"}, status_code=400)
        raw_bytes = resolved.read_bytes()
        if b"\x00" in raw_bytes[:4096]:
            return JSONResponse({"ok": False, "error": "Binary file refused"}, status_code=400)
        lines = _decode_bytes(raw_bytes).splitlines()
        total = len(lines)
        content = redact("\n".join(lines[start_line - 1 : end_line]))
        audit_event(ip, "POST", "/v1/files/read", 200, {"path": rel, "lines": f"{start_line}-{min(end_line, total)}"})
        return JSONResponse({"ok": True, "path": rel, "total_lines": total, "start_line": start_line, "end_line": min(end_line, total), "content": content})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/read", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except FileNotFoundError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=404)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_files_patch(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        edits = body.get("edits")
        if not isinstance(edits, list) or not edits:
            return JSONResponse({"ok": False, "error": "edits must be a non-empty list"}, status_code=400)
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), for_write=True, must_exist=True)
        text = _decode_bytes(resolved.read_bytes())
        for idx, ed in enumerate(edits):
            target, replacement = ed.get("target"), ed.get("replacement")
            if not isinstance(target, str) or not isinstance(replacement, str) or not target:
                return JSONResponse({"ok": False, "error": f"invalid edit at index {idx}"}, status_code=400)
            cnt = text.count(target)
            if cnt == 0:
                return JSONResponse({"ok": False, "error": f"target not found at index {idx}"}, status_code=409)
            if cnt > 1 and not ed.get("replace_all", False):
                return JSONResponse({"ok": False, "error": f"target matched {cnt} times at index {idx}"}, status_code=409)
            text = text.replace(target, replacement) if ed.get("replace_all", False) else text.replace(target, replacement, 1)
        out_bytes = text.encode("utf-8")
        if len(out_bytes) > MAX_FILE_WRITE_BYTES:
            return JSONResponse({"ok": False, "error": "Resulting file exceeds 512KB limit"}, status_code=413)
        tmp = resolved.with_name(f".{resolved.name}.tmp.{os.getpid()}")
        tmp.write_bytes(out_bytes)
        os.replace(tmp, resolved)
        audit_event(ip, "POST", "/v1/files/patch", 200, {"path": rel, "edits": len(edits)})
        return JSONResponse({"ok": True, "path": rel, "edits_applied": len(edits), "bytes": len(out_bytes)})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/patch", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except FileNotFoundError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=404)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_files_write(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        content = body.get("content")
        if not isinstance(content, str):
            return JSONResponse({"ok": False, "error": "content must be a string"}, status_code=400)
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), for_write=True)
        if resolved.exists() and not bool(body.get("overwrite", False)):
            return JSONResponse({"ok": False, "error": "File already exists (pass overwrite:true)"}, status_code=409)
        out_bytes = content.encode("utf-8")
        if len(out_bytes) > MAX_FILE_WRITE_BYTES:
            return JSONResponse({"ok": False, "error": "Content exceeds 512KB limit"}, status_code=413)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        tmp = resolved.with_name(f".{resolved.name}.tmp.{os.getpid()}")
        tmp.write_bytes(out_bytes)
        os.replace(tmp, resolved)
        audit_event(ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
        return JSONResponse({"ok": True, "path": rel, "bytes": len(out_bytes)})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/write", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_retro_list(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "3"))))
        resolved, rel = resolve_retro_path(request.query_params.get("path", "."), expect_file=False, must_exist=True)
        if not resolved.is_dir():
            return JSONResponse({"ok": False, "error": "Target path is not a directory"}, status_code=400)
        entries: list[dict[str, Any]] = []

        def _walk(cur: Path, d: int) -> None:
            if len(entries) >= 300:
                return
            for child in sorted(cur.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
                if len(entries) >= 300 or child.name.startswith("."):
                    continue
                c_res = child.resolve(strict=False)
                try:
                    c_rel = c_res.relative_to(RETRO_ROOT).as_posix()
                except ValueError:
                    continue
                if child.is_dir() and not child.is_symlink():
                    entries.append({"path": c_rel, "type": "dir"})
                    if d < depth:
                        _walk(child, d + 1)
                elif child.is_file() and child.suffix.lower() == ".md":
                    entries.append({"path": c_rel, "type": "file", "size": child.stat().st_size})

        _walk(resolved, 1)
        audit_event(ip, "GET", "/v1/retro/list", 200, {"path": rel, "count": len(entries)})
        return JSONResponse({"ok": True, "retro_root": str(RETRO_ROOT), "path": rel, "count": len(entries), "entries": entries})
    except PermissionError as e:
        audit_event(ip, "GET", "/v1/retro/list", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_retro_read(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        start_line = max(1, int(body.get("start_line", 1)))
        end_line = max(start_line, min(start_line + MAX_READ_LINES - 1, int(body.get("end_line", start_line + 399))))
        resolved, rel = resolve_retro_path(str(body.get("path", "")), expect_file=True, must_exist=True)
        lines = _decode_bytes(resolved.read_bytes()).splitlines()
        total = len(lines)
        content = redact("\n".join(lines[start_line - 1 : end_line]))
        audit_event(ip, "POST", "/v1/retro/read", 200, {"path": rel, "lines": f"{start_line}-{min(end_line, total)}"})
        return JSONResponse({"ok": True, "path": rel, "total_lines": total, "start_line": start_line, "end_line": min(end_line, total), "content": content})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/retro/read", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except FileNotFoundError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=404)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_retro_write(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        content = body.get("content")
        if not isinstance(content, str):
            return JSONResponse({"ok": False, "error": "content must be a string"}, status_code=400)
        resolved, rel = resolve_retro_path(str(body.get("path", "")), expect_file=True, for_write=True)
        if resolved.exists() and not bool(body.get("overwrite", True)):
            return JSONResponse({"ok": False, "error": "Retrospective note already exists (pass overwrite:true)"}, status_code=409)
        out_bytes = redact(content).encode("utf-8")
        if len(out_bytes) > RETRO_MAX_WRITE_BYTES:
            return JSONResponse({"ok": False, "error": "Retrospective note exceeds 256KB limit"}, status_code=413)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        tmp = resolved.with_name(f".{resolved.name}.tmp.{os.getpid()}")
        tmp.write_bytes(out_bytes)
        os.replace(tmp, resolved)

        import retro_export

        idx_path = await asyncio.to_thread(retro_export.rebuild_index)
        audit_event(ip, "POST", "/v1/retro/write", 200, {"path": rel, "bytes": len(out_bytes)})
        return JSONResponse({"ok": True, "path": rel, "bytes": len(out_bytes), "index_updated": idx_path.name})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/retro/write", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_retro_collect(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        days = max(1, min(90, int(request.query_params.get("days", "7"))))
        limit = max(1, min(100, int(request.query_params.get("limit", "30"))))
        import retro_export

        digest = await asyncio.to_thread(retro_export.collect_retro_data, days=days, limit=limit)
        safe_digest = json.loads(redact(json.dumps(digest, ensure_ascii=False)))
        audit_event(ip, "GET", "/v1/retro/collect", 200, {"days": days, "sessions": len(safe_digest.get("sessions", []))})
        return JSONResponse(safe_digest)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_exec(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        timeout_sec = max(1, min(MAX_SYNC_TIMEOUT, int(body.get("timeout_sec", 20))))
        cwd_resolved, rel_cwd = resolve_workspace_path(str(body.get("cwd", ".")), must_exist=True)
        if not cwd_resolved.is_dir():
            return JSONResponse({"ok": False, "error": "cwd is not a directory"}, status_code=400)
        argv = _build_allowlisted_argv(tool, args, cwd_resolved)

        t0 = time.monotonic()
        proc = await asyncio.to_thread(
            subprocess.run,
            argv,
            cwd=str(cwd_resolved),
            capture_output=True,
            env=_safe_subprocess_env(),
            timeout=timeout_sec,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        elapsed = round(time.monotonic() - t0, 2)
        out_s, tr1 = _truncate(redact(_decode_bytes(proc.stdout or b"")))
        err_s, tr2 = _truncate(redact(_decode_bytes(proc.stderr or b"")))
        audit_event(ip, "POST", "/v1/exec", 200, {"tool": tool, "cwd": rel_cwd, "rc": proc.returncode, "elapsed_s": elapsed})
        return JSONResponse({"ok": proc.returncode == 0, "tool": tool, "cwd": rel_cwd, "exit_code": proc.returncode, "elapsed_sec": elapsed, "truncated": bool(tr1 or tr2), "stdout": out_s, "stderr": err_s})
    except subprocess.TimeoutExpired:
        return JSONResponse({"ok": False, "error": "Sync command timed out; use POST /jobs for long tasks"}, status_code=504)
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/exec", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_jobs_create(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    try:
        body = await request.json()
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        timeout_sec = max(5, min(MAX_JOB_TIMEOUT, int(body.get("timeout_sec", 300))))
        cwd_resolved, rel_cwd = resolve_workspace_path(str(body.get("cwd", ".")), must_exist=True)
        if not cwd_resolved.is_dir():
            return JSONResponse({"ok": False, "error": "cwd is not a directory"}, status_code=400)
        argv = _build_allowlisted_argv(tool, args, cwd_resolved)

        job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
        _db_exec(
            "INSERT INTO jobs (job_id, tool, args_json, cwd, status, created_at, timeout_sec) VALUES (?,?,?,?,?,?,?)",
            (job_id, tool, json.dumps(args, ensure_ascii=False), rel_cwd, "queued", time.time(), timeout_sec),
        )
        threading.Thread(target=_run_job_worker, args=(job_id, argv, cwd_resolved, timeout_sec), daemon=True).start()
        audit_event(ip, "POST", "/jobs", 202, {"job_id": job_id, "tool": tool, "cwd": rel_cwd})
        return JSONResponse({"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}"}, status_code=202)
    except PermissionError as e:
        audit_event(ip, "POST", "/jobs", 403, {"error": str(e)})
        return JSONResponse({"ok": False, "error": str(e)}, status_code=403)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


async def handle_jobs_list(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    limit = max(1, min(100, int(request.query_params.get("limit", "20"))))
    rows = _db_exec(
        "SELECT job_id, tool, cwd, status, exit_code, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
        (limit,),
        fetchall=True,
    )
    return JSONResponse({"ok": True, "count": len(rows), "jobs": rows})


async def handle_jobs_get(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    job_id = request.path_params["job_id"]
    row = _db_exec("SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return JSONResponse({"ok": False, "error": f"Unknown job_id: {job_id}"}, status_code=404)
    row["args"] = json.loads(row.pop("args_json", "[]"))
    row["truncated"] = bool(row["truncated"])
    if row["started_at"]:
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    return JSONResponse({"ok": True, "job": row})


async def handle_jobs_cancel(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        return err
    ip = _client_ip(request)
    job_id = request.path_params["job_id"]
    row = _db_exec("SELECT status, pid FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return JSONResponse({"ok": False, "error": f"Unknown job_id: {job_id}"}, status_code=404)
    if row["status"] not in ("queued", "running"):
        return JSONResponse({"ok": True, "job_id": job_id, "status": row["status"], "note": "already finished"})
    _db_exec("UPDATE jobs SET status='cancelled', error='cancelled by client', finished_at=? WHERE job_id=?", (time.time(), job_id))
    with _JOBS_LOCK:
        proc = _RUNNING_PROCS.get(job_id)
    if proc and proc.poll() is None:
        _kill_proc_tree(proc.pid)
    audit_event(ip, "POST", f"/jobs/{job_id}/cancel", 200, {})
    return JSONResponse({"ok": True, "job_id": job_id, "status": "cancelled"})


routes = [
    Route("/health", handle_health, methods=["GET"]),
    Route("/v1/spec", handle_spec, methods=["GET"]),
    Route("/v1/files/list", handle_files_list, methods=["GET"]),
    Route("/v1/files/search", handle_files_search, methods=["POST"]),
    Route("/v1/files/read", handle_files_read, methods=["POST"]),
    Route("/v1/files/patch", handle_files_patch, methods=["POST"]),
    Route("/v1/files/write", handle_files_write, methods=["POST"]),
    Route("/v1/retro/list", handle_retro_list, methods=["GET"]),
    Route("/v1/retro/read", handle_retro_read, methods=["POST"]),
    Route("/v1/retro/write", handle_retro_write, methods=["POST"]),
    Route("/v1/retro/collect", handle_retro_collect, methods=["GET"]),
    Route("/v1/exec", handle_exec, methods=["POST"]),
    Route("/jobs", handle_jobs_create, methods=["POST"]),
    Route("/jobs", handle_jobs_list, methods=["GET"]),
    Route("/jobs/{job_id}", handle_jobs_get, methods=["GET"]),
    Route("/jobs/{job_id}/cancel", handle_jobs_cancel, methods=["POST"]),
]

app = Starlette(debug=False, routes=routes)


def main() -> None:
    import uvicorn

    log.info("Starting Task Gateway on http://%s:%d (workspace=%s, retro=%s)", BIND_HOST, BIND_PORT, WORKSPACE_ROOT, RETRO_ROOT)
    uvicorn.run(app, host=BIND_HOST, port=BIND_PORT, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
