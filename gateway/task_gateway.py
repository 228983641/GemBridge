#!/usr/bin/env python3
"""
Hardened Local Task REST Gateway (127.0.0.1:8787) for Tailscale Funnel + Cloud Agents.

Security & UX guarantees:
- Binds strictly to 127.0.0.1:<TASK_GATEWAY_PORT> (never 0.0.0.0).
- Every /v1/* and /jobs* endpoint (and /health when Authorization is supplied) requires
  Authorization: Bearer <TASK_GATEWAY_TOKEN> (strong non-placeholder token gate,
  constant-time compare, rightmost XFF validation, bounded 1024-key LRU rate limiter
  with zero-lockout 1/2s throttled valid-token recovery).
- Workspace guardrails under TASK_GATEWAY_WORKSPACE_ROOT: rejects NUL bytes, trailing
  dots/spaces, NTFS ADS colons, pre-resolve symlinks/junctions, hardlinks (st_nlink > 1),
  .git internals, sensitive filenames/paths, and root governance files.
- Structured allowlisted tools with subcommand/flag hardening, OS+toolchain env allowlist,
  safe PATH-only binary resolution, split sync/async concurrency pools with process-tree
  termination, streaming body/file limits, state-tracked secret redaction, and actionable hints.
"""

from __future__ import annotations

import asyncio
import base64
import collections
from contextlib import asynccontextmanager
import csv
import errno
import fnmatch
import functools
import hmac
import inspect
import io
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import code_tools  # noqa: E402
import config as cfg  # noqa: E402
import desktop_bridge  # noqa: E402
import local_ui  # noqa: E402
import mcp_hub  # noqa: E402
import mcp_server  # noqa: E402
import runtime_extras  # noqa: E402

HOME_DIR = cfg.resolve_home()
ENV_FILE = cfg.resolve_env_file(HOME_DIR)
STATE_DIR = HOME_DIR / "state"
LOG_DIR = HOME_DIR / "logs"
BIN_DIR = HOME_DIR / "bin"
JOBS_DB = STATE_DIR / "task_jobs.db"
OAUTH_DB = STATE_DIR / "oauth.db"
AUDIT_LOG = LOG_DIR / "task_gateway_audit.jsonl"

STATE_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

BIND_HOST = "127.0.0.1"
BIND_PORT = cfg.get_bind_port(HOME_DIR)


def _get_int_setting(key: str, default: int, lo: int, hi: int) -> int:
    try:
        val = int(cfg.get_setting(key, str(default), home=HOME_DIR))
        return max(lo, min(hi, val))
    except ValueError:
        return default


def _get_bool_setting(key: str, default: bool = False) -> bool:
    raw = cfg.get_setting(key, "1" if default else "", home=HOME_DIR).strip().lower()
    return raw in ("1", "true", "yes", "on")


MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB streaming cap
MAX_READ_LINES = 800
MAX_READ_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB pre-check cap
MAX_IMAGE_READ_BYTES = 4 * 1024 * 1024  # 4 MiB image vision cap
MAX_FILE_WRITE_BYTES = _get_int_setting("TASK_GATEWAY_MAX_WRITE_BYTES", 2 * 1024 * 1024, 1024, 4 * 1024 * 1024)
MAX_FILE_PATCH_BYTES = 4 * 1024 * 1024  # 4 MiB surgical patch cap
MAX_SESSION_FILE_BYTES = 32 * 1024  # 32 KiB cap for session_sync --file
MAX_SHELL_COMMAND_CHARS = 8192
MAX_OUTPUT_CHARS = 32000
MAX_SYNC_TIMEOUT = 30
MAX_JOB_TIMEOUT = 600
MAX_CONCURRENT_JOBS = 3
MAX_CONCURRENT_SYNC = 6
MAX_QUEUED_JOBS = 20
JOB_RETENTION_DAYS = 7
JOB_MAX_FINISHED_ROWS = 500

TRUSTED_PROXY_HOPS = _get_int_setting("TASK_GATEWAY_TRUSTED_PROXY_HOPS", 1, 0, 10)
PROTECT_SUBDIR_GOVERNANCE = _get_bool_setting("TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE", False)
ALLOW_SETUP_UI = _get_bool_setting("TASK_GATEWAY_ALLOW_SETUP_UI", False)

MAX_BATCH_READ_ITEMS = 10
MAX_BATCH_READ_TOTAL_LINES = 2000
MAX_OUTLINE_FILE_BYTES = 2 * 1024 * 1024
MAX_GLOB_RESULTS = 500
MAX_LOCAL_HTTP_BODY_BYTES = 32 * 1024
MAX_LIVE_JOB_BUF_BYTES = 128 * 1024
MAX_SYNC_PROC_BUF_BYTES = 256 * 1024
MAX_MULTI_PATCH_FILES = 20
MAX_RECURSIVE_DELETE_ENTRIES = 5000


class RuntimeConfig:
    """Thread-safe live gateway configuration mutated via loopback /ui hot-reload."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        extra_mounts: list[dict[str, Any]],
        security_profile: str,
        allow_shell: bool,
        read_only: bool,
        allow_broad_roots: bool = False,
        allow_desktop_handoff: bool = False,
        allow_clipboard_read: bool = False,
        public_url: str,
        setup_required: bool,
        api_token: str,
    ) -> None:
        self._lock = threading.RLock()
        self._workspace_root = workspace_root
        self._extra_mounts = [dict(m) for m in extra_mounts]
        self._extra_roots: dict[str, Path] = {m["alias"]: m["path"] for m in self._extra_mounts}
        self._mount_modes: dict[str, str] = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
        self._security_profile = security_profile
        self._allow_shell = allow_shell
        self._read_only = read_only
        self._allow_broad_roots = bool(allow_broad_roots)
        self._allow_desktop_handoff = bool(allow_desktop_handoff)
        self._allow_clipboard_read = bool(allow_clipboard_read)
        self._public_url = public_url
        self._setup_required = setup_required
        self._api_token = api_token

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "workspace_root": self._workspace_root,
                "extra_mounts": [dict(m) for m in self._extra_mounts],
                "extra_roots": dict(self._extra_roots),
                "mount_modes": dict(self._mount_modes),
                "security_profile": self._security_profile,
                "allow_shell": self._allow_shell,
                "read_only": self._read_only,
                "allow_broad_roots": self._allow_broad_roots,
                "allow_desktop_handoff": self._allow_desktop_handoff,
                "allow_clipboard_read": self._allow_clipboard_read,
                "public_url": self._public_url,
                "setup_required": self._setup_required,
                "api_token": self._api_token,
            }

    def get_workspace_root(self) -> Path:
        with self._lock:
            return self._workspace_root

    def get_extra_mounts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(m) for m in self._extra_mounts]

    def get_extra_roots(self) -> dict[str, Path]:
        with self._lock:
            return dict(self._extra_roots)

    def get_mount_modes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._mount_modes)

    def get_security_profile(self) -> str:
        with self._lock:
            return self._security_profile

    def is_allow_shell(self) -> bool:
        with self._lock:
            return self._allow_shell

    def is_read_only(self) -> bool:
        with self._lock:
            return self._read_only

    def get_public_url(self) -> str:
        with self._lock:
            return self._public_url

    def is_setup_required(self) -> bool:
        with self._lock:
            return self._setup_required

    def get_api_token(self) -> str:
        with self._lock:
            return self._api_token

    def is_allow_broad_roots(self) -> bool:
        with self._lock:
            return self._allow_broad_roots

    def is_allow_desktop_handoff(self) -> bool:
        with self._lock:
            return self._allow_desktop_handoff

    def is_allow_clipboard_read(self) -> bool:
        with self._lock:
            return self._allow_clipboard_read

    def apply_update(
        self,
        *,
        workspace_root: Path | None = None,
        extra_mounts: list[dict[str, Any]] | None = None,
        security_profile: str | None = None,
        allow_broad_roots: bool | None = None,
        allow_desktop_handoff: bool | None = None,
        allow_clipboard_read: bool | None = None,
        public_url: str | None = None,
        setup_required: bool | None = None,
        api_token: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically update live runtime config. Returns `(new_snapshot, profile_or_setup_changed)`."""
        with self._lock:
            prev_profile = self._security_profile
            prev_setup = self._setup_required
            prev_desktop = self._allow_desktop_handoff
            if workspace_root is not None:
                self._workspace_root = workspace_root
            if extra_mounts is not None:
                self._extra_mounts = [dict(m) for m in extra_mounts]
                self._extra_roots = {m["alias"]: m["path"] for m in self._extra_mounts}
                self._mount_modes = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
            if security_profile is not None:
                prof = security_profile.strip().lower()
                if prof in ("read_only", "read-only"):
                    prof = "readonly"
                if prof not in ("power", "standard", "readonly"):
                    raise ValueError(f"Invalid security_profile: {security_profile!r}")
                self._security_profile = prof
                self._read_only = prof == "readonly"
                self._allow_shell = prof == "power"
            if allow_broad_roots is not None:
                self._allow_broad_roots = bool(allow_broad_roots)
            if allow_desktop_handoff is not None:
                self._allow_desktop_handoff = bool(allow_desktop_handoff)
            if allow_clipboard_read is not None:
                self._allow_clipboard_read = bool(allow_clipboard_read)
            if public_url is not None:
                self._public_url = public_url.strip()
            if api_token is not None:
                self._api_token = api_token
            if setup_required is not None:
                self._setup_required = bool(setup_required)
            changed_tools = (
                (self._security_profile != prev_profile)
                or (self._setup_required != prev_setup)
                or (self._allow_desktop_handoff != prev_desktop)
            )
            snap = self.snapshot()
        _sync_legacy_globals(snap)
        return snap, changed_tools


def _load_initial_token_and_setup() -> tuple[str, bool]:
    tok = cfg.get_setting("TASK_GATEWAY_TOKEN", "", home=HOME_DIR)
    ok, reason = cfg.validate_gateway_token(tok)
    if ok:
        setup_forced = ALLOW_SETUP_UI and _get_bool_setting("TASK_GATEWAY_SETUP_REQUIRED", False)
        return tok, setup_forced
    if ALLOW_SETUP_UI and not tok.strip():
        return "", True
    raise RuntimeError(f"{reason} (checked {ENV_FILE})")


_INIT_TOKEN, _INIT_SETUP_REQUIRED = _load_initial_token_and_setup()
_INIT_PROFILE, _INIT_ALLOW_SHELL, _INIT_READ_ONLY = cfg.get_security_profile(HOME_DIR)
_INIT_ALLOW_BROAD_ROOTS = cfg.get_allow_broad_roots(HOME_DIR)
_INIT_ALLOW_DESKTOP_HANDOFF = cfg.get_allow_desktop_handoff(home=HOME_DIR)
_INIT_ALLOW_CLIPBOARD_READ = cfg.get_allow_clipboard_read(home=HOME_DIR)
_INIT_WORKSPACE = cfg.get_workspace_root(HOME_DIR)
_INIT_EXTRA_MOUNTS = cfg.get_extra_mounts(HOME_DIR, forbidden_dirs=(HOME_DIR,), allow_broad_roots=_INIT_ALLOW_BROAD_ROOTS)
_INIT_PUBLIC_URL = cfg.get_setting("TASK_GATEWAY_PUBLIC_URL", "", home=HOME_DIR).strip()

WORKSPACE_ROOT: Path = _INIT_WORKSPACE
EXTRA_ROOTS: dict[str, Path] = {m["alias"]: m["path"] for m in _INIT_EXTRA_MOUNTS}
PUBLIC_URL_CONFIGURED: str = _INIT_PUBLIC_URL
READ_ONLY: bool = _INIT_READ_ONLY
ALLOW_SHELL: bool = _INIT_ALLOW_SHELL
API_TOKEN: str = _INIT_TOKEN


def _sync_legacy_globals(snap: dict[str, Any]) -> None:
    global WORKSPACE_ROOT, EXTRA_ROOTS, PUBLIC_URL_CONFIGURED, READ_ONLY, ALLOW_SHELL, API_TOKEN
    WORKSPACE_ROOT = snap["workspace_root"]
    EXTRA_ROOTS = dict(snap["extra_roots"])
    PUBLIC_URL_CONFIGURED = snap["public_url"]
    READ_ONLY = bool(snap["read_only"])
    ALLOW_SHELL = bool(snap["allow_shell"])
    API_TOKEN = snap["api_token"]


RUNTIME = RuntimeConfig(
    workspace_root=_INIT_WORKSPACE,
    extra_mounts=_INIT_EXTRA_MOUNTS,
    security_profile=_INIT_PROFILE,
    allow_shell=_INIT_ALLOW_SHELL,
    read_only=_INIT_READ_ONLY,
    allow_broad_roots=_INIT_ALLOW_BROAD_ROOTS,
    allow_desktop_handoff=_INIT_ALLOW_DESKTOP_HANDOFF,
    allow_clipboard_read=_INIT_ALLOW_CLIPBOARD_READ,
    public_url=_INIT_PUBLIC_URL,
    setup_required=_INIT_SETUP_REQUIRED,
    api_token=_INIT_TOKEN,
)


def get_workspace_root() -> Path:
    return RUNTIME.get_workspace_root()


def _setup_required_response() -> JSONResponse:
    return _error_json(
        503,
        "Gateway setup required before API/MCP requests can be served",
        hint=f"Open http://127.0.0.1:{BIND_PORT}/ui to choose your workspace folder and finish first-run setup.",
    )


class _SetupGateMiddleware:
    """Pure-ASGI middleware returning 503 for /mcp, /oauth/authorize, /v1/*, /jobs* while setup_required is active."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and RUNTIME.is_setup_required():
            path = str(scope.get("path") or "")
            if (
                path == "/mcp"
                or path == "/oauth/authorize"
                or path.startswith("/v1/")
                or path == "/jobs"
                or path.startswith("/jobs/")
            ):
                resp = _setup_required_response()
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


_WRITE_STATE_LOCK = threading.Lock()
_WRITES_PAUSED = False


def _is_writes_paused() -> bool:
    with _WRITE_STATE_LOCK:
        return _WRITES_PAUSED


def _set_writes_paused(paused: bool) -> bool:
    global _WRITES_PAUSED
    with _WRITE_STATE_LOCK:
        _WRITES_PAUSED = bool(paused)
        return _WRITES_PAUSED


def _check_write_allowed(ip: str, method: str, endpoint: str) -> JSONResponse | None:
    if RUNTIME.is_read_only():
        audit_event(ip, method, endpoint, 403, {"reason": "read_only_mode"})
        return _error_json(
            403,
            "Gateway is in read-only mode (security_profile=readonly)",
            hint="Switch to Standard or Power mode in /ui (or set TASK_GATEWAY_READ_ONLY=0 in gateway.env) to allow writes.",
        )
    if _is_writes_paused():
        audit_event(ip, method, endpoint, 423, {"reason": "writes_paused_ui"})
        return _error_json(
            423,
            "Writes are currently paused from the local console (/ui)",
            hint=f"Open http://127.0.0.1:{BIND_PORT}/ui and resume writes to re-enable mutations.",
        )
    return None


def _is_tool_call_readonly(tool: str, args: list[str]) -> bool:
    if tool == "rg":
        return True
    if tool == "session_sync":
        return bool(args) and args[0] in ("list", "resume")
    if tool == "wt":
        return bool(args) and args[0] in ("list", "diff")
    if tool == "git":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            tok = args[idx]
            if tok == "--no-pager":
                idx += 1
            elif tok == "-C":
                idx += 2
            elif tok.startswith("-C") and len(tok) > 2:
                idx += 1
            else:
                return False
        if idx >= len(args):
            return False
        sub = args[idx]
        if sub not in ("status", "diff", "log", "show", "rev-parse", "ls-files", "branch", "blame", "grep", "reflog"):
            return False
        if sub == "branch":
            mutating_branch_flags = {"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "--set-upstream-to", "--unset-upstream"}
            for tok in args[idx + 1 :]:
                low = tok.lower()
                if tok in mutating_branch_flags or any(low.startswith(f + "=") for f in mutating_branch_flags):
                    return False
                if not tok.startswith("-"):
                    return False
        return True
    return False
SEARCH_ENGINE_PREF = cfg.get_setting("TASK_GATEWAY_SEARCH_ENGINE", "auto", home=HOME_DIR).strip().lower()
if SEARCH_ENGINE_PREF not in ("auto", "rg", "python"):
    SEARCH_ENGINE_PREF = "auto"

MAX_PY_SEARCH_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per-file scan cap for Python fallback
MAX_PY_SEARCH_FILES = 10000
MAX_PY_SEARCH_TIMEOUT_S = 15.0
MAX_PY_SEARCH_LINE_CHARS = 4096
MAX_PY_SEARCH_PREVIEW_CHARS = 2048
PY_SEARCH_SKIP_DIRS = frozenset(
    {
        ".git",
        ".worktrees",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".tox",
    }
)

AUTH_WINDOW_S = 300.0
AUTH_MAX_FAILS = 10
AUTH_MAX_TRACKED_IPS = 1024
AUTH_RECOVERY_COOLDOWN_S = 2.0
AUTH_GLOBAL_RECOVERY_MAX_PER_SEC = 5

_AUTH_FAILS: collections.OrderedDict[str, collections.deque[float]] = collections.OrderedDict()
_AUTH_RECOVERY_LAST: collections.OrderedDict[str, float] = collections.OrderedDict()
_GLOBAL_RECOVERY_CHECKS: collections.deque[float] = collections.deque()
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


class GatewayPermissionError(PermissionError):
    """PermissionError carrying an actionable 1-line recovery hint."""

    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.hint = hint


class BodyTooLargeError(Exception):
    """Raised when an HTTP request body exceeds MAX_REQUEST_BODY_BYTES."""


OAUTH_STORE = mcp_server.OAuthStore(OAUTH_DB, RUNTIME.get_api_token())

DENIED_DIR_NAMES = {
    ".git",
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
    ".git",
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    "*.pem",
    "*.key",
    "*.ppk",
    "*.p12",
    "*.pfx",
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
SECRET_CONFIG_EXTS = frozenset(
    {
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".properties",
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".ppk",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cred",
        ".secret",
        ".secrets",
    }
)
SAFE_SOURCE_CODE_EXTS = frozenset(
    {
        ".py",
        ".pyi",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".m",
        ".mm",
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".adoc",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".less",
        ".vue",
        ".svelte",
        ".sql",
        ".graphql",
        ".proto",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
    }
)
SECRET_CONFIG_GLOBS = tuple(
    f"*{kw}*{ext}"
    for kw in ("secret", "credential")
    for ext in (".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml")
) + ("secrets", "credentials", ".secrets", ".credentials")
ALWAYS_WRITE_PROTECTED_ROOT_FILES = {"active_sessions.md"}
STANDARD_WRITE_PROTECTED_ROOT_FILES = {"agents.md", "claude.md"}
WRITE_PROTECTED_ROOT_FILES = ALWAYS_WRITE_PROTECTED_ROOT_FILES | STANDARD_WRITE_PROTECTED_ROOT_FILES
SUBDIR_GOVERNANCE_NAMES = {"agents.md", "claude.md", ".cursorrules", "copilot-instructions.md"}
SUBDIR_GOVERNANCE_SUBPATHS = (".vscode/tasks.json", ".claude/settings.json")

_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C


def _error_json(status: int, error: str, hint: str = "", headers: dict[str, str] | None = None) -> JSONResponse:
    payload: dict[str, Any] = {"ok": False, "error": redact(error)}
    if hint:
        payload["hint"] = hint
    return JSONResponse(payload, status_code=status, headers=headers)


def redact(text: str) -> str:
    cur_tok = RUNTIME.get_api_token()
    return cfg.redact_secrets(text, (cur_tok,) if cur_tok else ())


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _redact_obj(v) for k, v in obj.items()}
    return obj


def _sanitize_args_for_audit(args: list[str]) -> list[str]:
    out: list[str] = []
    for a in args[:10]:
        s = redact(str(a))
        out.append(s[:120] + ("..." if len(s) > 120 else ""))
    if len(args) > 10:
        out.append(f"...(+{len(args) - 10} more)")
    return out


def audit_event(client_ip: str, method: str, path: str, status: int, detail: dict[str, Any] | None = None) -> None:
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ip": str(client_ip)[:64],
        "method": method,
        "path": path,
        "status": status,
        "detail": _redact_obj(detail or {}),
    }
    _audit_logger.info(json.dumps(rec, ensure_ascii=False))


def _normalize_ip(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or len(s) > 45:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _client_ip(request: Request) -> str:
    peer_raw = request.client.host if request.client else "unknown"
    peer = _normalize_ip(peer_raw) or peer_raw[:45]
    if TRUSTED_PROXY_HOPS > 0 and peer in ("127.0.0.1", "::1"):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if len(parts) >= TRUSTED_PROXY_HOPS:
                cand = _normalize_ip(parts[-TRUSTED_PROXY_HOPS])
                if cand:
                    return cand
    return peer


def _prune_auth_locked(now: float, ip: str) -> collections.deque[float] | None:
    dq = _AUTH_FAILS.get(ip)
    if dq is not None:
        while dq and now - dq[0] > AUTH_WINDOW_S:
            dq.popleft()
        if not dq:
            _AUTH_FAILS.pop(ip, None)
            _AUTH_RECOVERY_LAST.pop(ip, None)
            dq = None
        else:
            _AUTH_FAILS.move_to_end(ip)

    while _GLOBAL_RECOVERY_CHECKS and now - _GLOBAL_RECOVERY_CHECKS[0] > 1.0:
        _GLOBAL_RECOVERY_CHECKS.popleft()

    while len(_AUTH_FAILS) > AUTH_MAX_TRACKED_IPS:
        old_ip, _ = _AUTH_FAILS.popitem(last=False)
        _AUTH_RECOVERY_LAST.pop(old_ip, None)
    while len(_AUTH_RECOVERY_LAST) > AUTH_MAX_TRACKED_IPS:
        _AUTH_RECOVERY_LAST.popitem(last=False)
    return dq


def _is_valid_bearer(tok: str) -> bool:
    if not tok:
        return False
    cur_tok = RUNTIME.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return True
    return OAUTH_STORE.verify_access_token(tok)


async def _is_valid_bearer_async(tok: str) -> bool:
    if not tok:
        return False
    cur_tok = RUNTIME.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return True
    return await asyncio.to_thread(OAUTH_STORE.verify_access_token, tok)


async def _check_auth_async(request: Request) -> tuple[bool, JSONResponse | None]:
    if RUNTIME.is_setup_required():
        return False, _setup_required_response()
    ip = _client_ip(request)
    now = time.monotonic()
    bearer_tok = _extract_bearer_token(request.headers.get("authorization", ""))
    has_bearer = bool(bearer_tok)

    with _AUTH_LOCK:
        dq = _prune_auth_locked(now, ip)
        is_limited = dq is not None and len(dq) >= AUTH_MAX_FAILS
        can_recover = False
        if is_limited and has_bearer:
            last_rec = _AUTH_RECOVERY_LAST.get(ip, 0.0)
            if (now - last_rec) >= AUTH_RECOVERY_COOLDOWN_S and len(_GLOBAL_RECOVERY_CHECKS) < AUTH_GLOBAL_RECOVERY_MAX_PER_SEC:
                _AUTH_RECOVERY_LAST[ip] = now
                _AUTH_RECOVERY_LAST.move_to_end(ip)
                _GLOBAL_RECOVERY_CHECKS.append(now)
                can_recover = True

    if is_limited:
        if can_recover and await _is_valid_bearer_async(bearer_tok):
            with _AUTH_LOCK:
                _AUTH_FAILS.pop(ip, None)
                _AUTH_RECOVERY_LAST.pop(ip, None)
            return True, None
        audit_event(ip, request.method, request.url.path, 429, {"reason": "auth_rate_limited"})
        return False, _error_json(
            429,
            "Too many failed auth attempts",
            hint="Wait 2s and retry with a valid Authorization: Bearer <token> header.",
            headers={"Retry-After": "2"},
        )

    if has_bearer and await _is_valid_bearer_async(bearer_tok):
        return True, None

    _record_auth_failure(ip)
    audit_event(ip, request.method, request.url.path, 401, {"reason": "unauthorized"})
    return False, _error_json(
        401,
        "Unauthorized",
        hint="Pass a valid Authorization: Bearer <TASK_GATEWAY_TOKEN> header.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _record_auth_failure(ip: str) -> None:
    now = time.monotonic()
    with _AUTH_LOCK:
        dq = _AUTH_FAILS.get(ip)
        if dq is None:
            dq = collections.deque()
            _AUTH_FAILS[ip] = dq
        dq.append(now)
        _AUTH_FAILS.move_to_end(ip)
        _prune_auth_locked(now, ip)


def _is_ip_rate_limited(ip: str) -> bool:
    now = time.monotonic()
    with _AUTH_LOCK:
        dq = _prune_auth_locked(now, ip)
        return dq is not None and len(dq) >= AUTH_MAX_FAILS


def _extract_bearer_token(auth_header: str) -> str:
    s = (auth_header or "").strip()
    if len(s) >= 7 and s[:6].lower() == "bearer" and s[6].isspace():
        return s[7:].strip()
    return ""


def _check_auth(request: Request) -> tuple[bool, JSONResponse | None]:
    if RUNTIME.is_setup_required():
        return False, _setup_required_response()
    ip = _client_ip(request)
    now = time.monotonic()
    bearer_tok = _extract_bearer_token(request.headers.get("authorization", ""))
    has_bearer = bool(bearer_tok)

    with _AUTH_LOCK:
        dq = _prune_auth_locked(now, ip)
        is_limited = dq is not None and len(dq) >= AUTH_MAX_FAILS
        can_recover = False
        if is_limited and has_bearer:
            last_rec = _AUTH_RECOVERY_LAST.get(ip, 0.0)
            if (now - last_rec) >= AUTH_RECOVERY_COOLDOWN_S and len(_GLOBAL_RECOVERY_CHECKS) < AUTH_GLOBAL_RECOVERY_MAX_PER_SEC:
                _AUTH_RECOVERY_LAST[ip] = now
                _AUTH_RECOVERY_LAST.move_to_end(ip)
                _GLOBAL_RECOVERY_CHECKS.append(now)
                can_recover = True

    if is_limited:
        if can_recover and _is_valid_bearer(bearer_tok):
            with _AUTH_LOCK:
                _AUTH_FAILS.pop(ip, None)
                _AUTH_RECOVERY_LAST.pop(ip, None)
            return True, None
        audit_event(ip, request.method, request.url.path, 429, {"reason": "auth_rate_limited"})
        return False, _error_json(
            429,
            "Too many failed auth attempts",
            hint="Wait 2s and retry with a valid Authorization: Bearer <token> header.",
            headers={"Retry-After": "2"},
        )

    if has_bearer and _is_valid_bearer(bearer_tok):
        return True, None

    _record_auth_failure(ip)
    audit_event(ip, request.method, request.url.path, 401, {"reason": "unauthorized"})
    return False, _error_json(
        401,
        "Unauthorized",
        hint="Pass a valid Authorization: Bearer <TASK_GATEWAY_TOKEN> header.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _read_json_body(request: Request, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> dict[str, Any]:
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            if int(cl_raw) > max_bytes:
                raise BodyTooLargeError(f"Request body exceeds {max_bytes} bytes")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise BodyTooLargeError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw.strip():
        return {}
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    return data


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            st = os.lstat(path)
            tag = getattr(st, "st_reparse_tag", 0)
            if tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT):
                return True
        except OSError:
            pass
    return False


def _validate_raw_path_hygiene(raw_path: str) -> str:
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    if "\x00" in raw_path:
        raise ValueError("path must not contain NUL bytes")
    cleaned = raw_path.strip()
    if cleaned in ("", "."):
        return cleaned

    segs = cleaned.replace("\\", "/").split("/")
    for idx, seg in enumerate(segs):
        if not seg or seg in (".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" "):
            raise GatewayPermissionError(
                f"Path segment has forbidden trailing dot or space: {raw_path}",
                hint="Remove trailing dots or spaces from every path segment.",
            )
        if ":" in seg:
            is_win_drive = idx == 0 and len(seg) == 2 and seg[0].isalpha() and seg[1] == ":"
            if not is_win_drive:
                raise GatewayPermissionError(
                    f"Forbidden colon/ADS in path: {raw_path}",
                    hint="Colons and NTFS Alternate Data Streams are not allowed in workspace paths.",
                )
    return cleaned


def _check_pre_resolve_links(
    cleaned: str,
    cand: Path,
    *,
    reject_links: bool,
    base_root: Path | None = None,
) -> None:
    if not reject_links:
        return
    eff_root = base_root if base_root is not None else get_workspace_root()
    if _is_link_or_junction(cand):
        raise GatewayPermissionError(
            f"Refusing symlink/junction path: {cleaned}",
            hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
        )
    if not Path(cleaned).is_absolute():
        cur = eff_root
        for seg in cleaned.replace("\\", "/").split("/"):
            if not seg or seg == ".":
                continue
            cur = cur / seg
            if seg != ".." and _is_link_or_junction(cur):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction ancestor: {cleaned}",
                    hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                )
    else:
        try:
            norm_ws = os.path.normcase(str(eff_root))
            norm_ws_prefix = norm_ws if norm_ws.endswith(os.sep) else (norm_ws + os.sep)
            norm_cand = os.path.normcase(os.path.normpath(str(cand)))
            if norm_cand.startswith(norm_ws_prefix):
                rel_tail = os.path.normpath(str(cand))[len(str(eff_root)) :].lstrip("\\/")
                cur = eff_root
                for seg in rel_tail.replace("\\", "/").split("/"):
                    if not seg or seg == ".":
                        continue
                    cur = cur / seg
                    if _is_link_or_junction(cur):
                        raise GatewayPermissionError(
                            f"Refusing symlink/junction ancestor: {cleaned}",
                            hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                        )
        except OSError:
            pass


_OS_TOP_SYSTEM_DIRS_WIN = cfg._OS_TOP_SYSTEM_DIRS_WIN
_OS_TOP_SYSTEM_DIRS_POSIX = cfg._OS_TOP_SYSTEM_DIRS_POSIX


def _is_os_protected_system_path(resolved: Path) -> bool:
    return cfg.is_os_protected_system_path(resolved)


def _is_sensitive_path(resolved: Path, rel_posix: str, *, base_root: Path | None = None) -> bool:
    # Steel-wall control-plane isolation even when broad drive/home roots are enabled
    if cfg._paths_same_or_inside(resolved, HOME_DIR):
        return True
    if _is_os_protected_system_path(resolved):
        return True
    eff_root = base_root if base_root is not None else get_workspace_root()
    low_rel = rel_posix.lower().strip("/")
    try:
        rel_parts = [p.lower() for p in resolved.relative_to(eff_root).parts]
    except ValueError:
        rel_parts = [p.lower() for p in resolved.parts]
    if any(d in rel_parts for d in DENIED_DIR_NAMES):
        return True
    if any(low_rel == sub or low_rel.endswith("/" + sub) for sub in DENIED_REL_SUBPATHS):
        return True
    name_low = resolved.name.lower()
    if name_low == ".git":
        return True
    if any(fnmatch.fnmatch(name_low, pat) for pat in DENIED_NAME_GLOBS):
        return True
    if "secret" in name_low or "credential" in name_low:
        suffix = resolved.suffix.lower()
        if suffix in SECRET_CONFIG_EXTS or not suffix:
            return True
        if suffix not in SAFE_SOURCE_CODE_EXTS:
            return True
    return False


def _format_display_rel(resolved: Path) -> str:
    ws = get_workspace_root()
    try:
        rel = resolved.relative_to(ws)
        return rel.as_posix() if str(rel) != "." else "."
    except ValueError:
        pass
    for alias, eroot in RUNTIME.get_extra_roots().items():
        try:
            rel = resolved.relative_to(eroot)
            rel_p = rel.as_posix()
            return f"@{alias}" if rel_p in ("", ".") else f"@{alias}/{rel_p}"
        except ValueError:
            continue
    return "."


def _split_mount_prefix(raw_path: str) -> tuple[Path, str, str]:
    s = (raw_path or "").strip()
    if s.startswith("@"):
        norm = s.replace("\\", "/")
        parts = norm.split("/", 1)
        alias = parts[0][1:].strip().lower()
        sub = parts[1] if len(parts) > 1 else "."
        extra_roots = RUNTIME.get_extra_roots()
        if not alias or alias not in extra_roots:
            avail = ", ".join(f"@{k}" for k in sorted(extra_roots)) or "(none configured)"
            raise GatewayPermissionError(
                f"Unknown extra workspace mount: {parts[0]}",
                hint=f"Available extra mounts: {avail}. Configure TASK_GATEWAY_EXTRA_ROOTS='alias=/path' in gateway.env or /ui.",
            )
        return extra_roots[alias], f"@{alias}", (sub or ".")
    return get_workspace_root(), "", s


def _get_mount_mode(root_prefix: str) -> str:
    if not root_prefix or not root_prefix.startswith("@"):
        return "rw"
    alias = root_prefix[1:].strip().lower()
    return RUNTIME.get_mount_modes().get(alias, "rw")


def _active_write_protected_root_files() -> set[str]:
    if RUNTIME.get_security_profile() == "power":
        return set(ALWAYS_WRITE_PROTECTED_ROOT_FILES)
    return set(WRITE_PROTECTED_ROOT_FILES)


def resolve_workspace_path_with_root(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str, Path, str]:
    ws_root = get_workspace_root()
    extra_roots = RUNTIME.get_extra_roots()
    base_root, root_prefix, inner_raw = _split_mount_prefix(raw_path)
    cleaned = _validate_raw_path_hygiene(inner_raw)
    if root_prefix and Path(cleaned).is_absolute():
        raise GatewayPermissionError(
            f"Absolute path not allowed after mount prefix {root_prefix}: {raw_path}",
            hint=f"Use a relative path under {root_prefix}, e.g. '{root_prefix}/README.md'.",
        )

    if not root_prefix and cleaned not in ("", ".") and Path(cleaned).is_absolute():
        cand = Path(cleaned)
        resolved_probe = cand.resolve(strict=False)
        matched_root: Path | None = None
        matched_prefix = ""
        try:
            resolved_probe.relative_to(ws_root)
            matched_root = ws_root
        except ValueError:
            for alias, eroot in extra_roots.items():
                try:
                    resolved_probe.relative_to(eroot)
                    matched_root = eroot
                    matched_prefix = f"@{alias}"
                    break
                except ValueError:
                    continue
        if matched_root is not None:
            base_root = matched_root
            root_prefix = matched_prefix
    else:
        cand = base_root if cleaned in ("", ".") else (base_root / cleaned)

    _check_pre_resolve_links(cleaned, cand, reject_links=for_write or reject_links, base_root=base_root)

    resolved = cand.resolve(strict=False)
    try:
        rel = resolved.relative_to(base_root)
    except ValueError as exc:
        raise GatewayPermissionError(
            f"Path escapes workspace root: {raw_path}",
            hint="Use a relative path inside WORKSPACE_ROOT (or an allowed @mount) without escaping '..' segments or external symlinks.",
        ) from exc

    rel_posix = rel.as_posix() if str(rel) != "." else ""
    if _is_sensitive_path(resolved, rel_posix, base_root=base_root):
        raise GatewayPermissionError(
            f"Access denied for sensitive path: {raw_path}",
            hint="Secret files, credential stores, and .git internals are blocked from direct file access.",
        )

    if for_write:
        if root_prefix and _get_mount_mode(root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro): {raw_path}",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace or TASK_GATEWAY_EXTRA_ROOTS to modify files under it.",
            )
        low_rel = rel_posix.lower()
        if rel_posix == "":
            raise GatewayPermissionError(
                f"Write protected root directory: {raw_path}",
                hint="Workspace and mount root directories cannot be overwritten or deleted directly.",
            )
        if not root_prefix and low_rel in ALWAYS_WRITE_PROTECTED_ROOT_FILES:
            raise GatewayPermissionError(
                f"Write protected path: {raw_path}",
                hint="ACTIVE_SESSIONS.md is always read-only; use tool='session_sync' to update it.",
            )
        if not root_prefix and low_rel in STANDARD_WRITE_PROTECTED_ROOT_FILES and RUNTIME.get_security_profile() != "power":
            raise GatewayPermissionError(
                f"Write protected governance file: {raw_path}",
                hint="Root AGENTS.md and CLAUDE.md are write-protected in Standard/Read-Only mode; switch to Power mode in /ui to edit them.",
            )
        if PROTECT_SUBDIR_GOVERNANCE:
            if resolved.name.lower() in SUBDIR_GOVERNANCE_NAMES or any(
                low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
            ):
                raise GatewayPermissionError(
                    f"Write protected governance file: {raw_path}",
                    hint="TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE=1 blocks modifying subdirectory governance/IDE task files.",
                )

    if resolved.exists() and resolved.is_file() and os.stat(resolved).st_nlink > 1:
        raise GatewayPermissionError(
            f"Refusing hardlinked file: {raw_path}",
            hint="Hardlinked files (st_nlink > 1) are blocked to prevent aliasing outside the workspace.",
        )

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path not found: {raw_path}")

    if root_prefix:
        display_rel = f"{root_prefix}/{rel_posix}" if rel_posix else root_prefix
    else:
        display_rel = rel_posix or "."
    return resolved, display_rel, base_root, root_prefix


def resolve_workspace_path(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str]:
    resolved, display_rel, _, _ = resolve_workspace_path_with_root(
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )
    return resolved, display_rel


ALLOWED_ENV_KEYS = frozenset(
    {
        # OS core
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "SYSTEMDRIVE",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PROGRAMDATA",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "USERNAME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        # Toolchains & runtime hygiene
        "GOPATH",
        "GOROOT",
        "GOMODCACHE",
        "GOCACHE",
        "GOPROXY",
        "GOSUMDB",
        "CGO_ENABLED",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUST_BACKTRACE",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYENV_ROOT",
        "NVM_DIR",
        "VOLTA_HOME",
        "BUN_INSTALL",
        "FNM_DIR",
        "NODE_PATH",
        "NO_COLOR",
        "FORCE_COLOR",
        "CI",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NO_PROXY",
    }
)
PROXY_ENV_KEYS = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
SECRET_ENV_SUBSTRINGS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH_SOCK")
NEVER_PASSTHROUGH_PREFIXES = ("TASK_GATEWAY_TOKEN", "LOCAL_SHELL_MCP_", "LAGK_ENV_FILE")


def _parse_env_passthrough() -> set[str]:
    raw = cfg.get_setting("TASK_GATEWAY_ENV_PASSTHROUGH", "", home=HOME_DIR)
    if not raw:
        return set()
    keys: set[str] = set()
    for item in re.split(r"[;,\s]+", raw):
        k = item.strip().upper()
        if not k or any(k.startswith(p) for p in NEVER_PASSTHROUGH_PREFIXES):
            continue
        keys.add(k)
    return keys


ENV_PASSTHROUGH_KEYS = _parse_env_passthrough()


def _find_safe_exec(names: tuple[str, ...], tool_label: str) -> str:
    ws = get_workspace_root()
    found = cfg.find_executable_safe(names, exclude_dirs=(ws,))
    if found:
        return found
    raise RuntimeError(f"Executable for '{tool_label}' ({', '.join(names)}) not found on safe PATH")


def _safe_subprocess_env(*, for_internal_tool: bool = False, base_root: Path | None = None) -> dict[str, str]:
    ws = get_workspace_root()
    eff_root = base_root if base_root is not None else ws
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku.startswith(p) for p in NEVER_PASSTHROUGH_PREFIXES):
            continue
        if ku in PROXY_ENV_KEYS:
            if "@" in v:
                continue
            env[k] = v
            continue
        if ku in ENV_PASSTHROUGH_KEYS:
            env[k] = v
            continue
        if ku in ALLOWED_ENV_KEYS:
            if any(sub in ku for sub in SECRET_ENV_SUBSTRINGS):
                continue
            env[k] = v

    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws)
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    if os.name == "nt":
        env["POWERSHELL_UPDATECHECK"] = "Off"
        env["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
    if eff_root.parent != eff_root:
        env["GIT_CEILING_DIRECTORIES"] = str(eff_root.parent.resolve())

    if for_internal_tool:
        env["LAGK_HOME"] = str(HOME_DIR)
        env["LAGK_GATEWAY_MODE"] = "1"
        git_bin = cfg.find_executable_safe(("git.exe", "git") if os.name == "nt" else ("git",), exclude_dirs=(ws,))
        if git_bin:
            env["LAGK_GIT_BIN"] = git_bin
            env["LAGK_GIT_EXE"] = git_bin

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
    "blame", "grep", "reflog",
    "add", "commit", "checkout", "switch", "restore", "stash", "merge", "worktree",
    "fetch", "pull", "mv", "rm", "cherry-pick", "tag",
}
GIT_PROTECTED_PUSH_BRANCHES = frozenset({"main", "master"})
GIT_FORBIDDEN_LONG_FLAGS = (
    "--force",
    "--exec-path",
    "--exec",
    "--git-dir",
    "--work-tree",
    "--config-env",
    "--upload-pack",
    "--receive-pack",
    "--output",
    "--no-index",
    "--ext-diff",
    "--textconv",
    "--global",
    "--system",
    "--file",
    "--template",
    "--separate-git-dir",
)
GIT_VALUE_SKIP_BY_SUBCMD: dict[str, set[str]] = {
    "commit": {"-m", "--message"},
    "merge": {"-m", "--message"},
    "stash": {"-m", "--message"},
    "tag": {"-m", "--message"},
    "grep": {"-e"},
    "log": {"--grep", "-S", "-G"},
    "show": {"--grep", "-S", "-G"},
    "diff": {"--grep", "-S", "-G"},
}
GIT_SENSITIVE_ADD_EXCLUDES = (
    ":(exclude).env",
    ":(exclude).env.*",
    ":(exclude)*.env",
    ":(exclude).envrc",
    ":(exclude)*.pem",
    ":(exclude)*.key",
    ":(exclude)*.ppk",
    ":(exclude)*.p12",
    ":(exclude)*.pfx",
    *(f":(exclude){pat}" for pat in SECRET_CONFIG_GLOBS),
    ":(exclude)id_rsa*",
    ":(exclude)id_ed25519*",
    ":(exclude)id_ecdsa*",
    ":(exclude).npmrc",
    ":(exclude).pypirc",
    ":(exclude).netrc",
    ":(exclude)_netrc",
    ":(exclude)mcp_config.json",
)
NPM_BUN_ALLOWED_SCRIPTS = {"test", "build", "typecheck", "lint", "check", "verify", "verify:js", "verify:all"}
_SAFE_PKG_SCRIPT_RE = re.compile(r"^[A-Za-z0-9:._-]{1,64}$")


def _build_rg_deny_iglobs() -> list[str]:
    flags: list[str] = []
    for d in sorted(DENIED_DIR_NAMES | {"node_modules"}):
        flags.extend(["--iglob", f"!**/{d}/**", "--iglob", f"!{d}/**", "--iglob", f"!**/{d}"])
    for pat in (*DENIED_NAME_GLOBS, *SECRET_CONFIG_GLOBS, "mcp_config.json", ".git-credentials"):
        if pat == ".git":
            continue
        flags.extend(["--iglob", f"!{pat}"])
    return flags


_RG_DENY_IGLOBS = _build_rg_deny_iglobs()

_RG_BOOL_SHORT = frozenset("incvlsSwFoHIuUPaq0xbN")
_RG_VAL_SHORT = frozenset("CABgtTemM")
_RG_BOOL_LONG = frozenset(
    {
        "--ignore-case",
        "--smart-case",
        "--case-sensitive",
        "--line-number",
        "--no-line-number",
        "--count",
        "--count-matches",
        "--files",
        "--files-with-matches",
        "--files-without-match",
        "--fixed-strings",
        "--word-regexp",
        "--line-regexp",
        "--invert-match",
        "--only-matching",
        "--hidden",
        "--no-ignore",
        "--no-ignore-vcs",
        "--unrestricted",
        "--multiline",
        "--multiline-dotall",
        "--pcre2",
        "--json",
        "--vimgrep",
        "--stats",
        "--quiet",
        "--with-filename",
        "--no-filename",
        "--no-heading",
        "--heading",
        "--text",
        "--trim",
        "--passthru",
        "--sort-files",
        "--no-messages",
    }
)
_RG_VAL_LONG = frozenset(
    {
        "--glob",
        "--iglob",
        "--glob-not",
        "--type",
        "--type-not",
        "--regexp",
        "--context",
        "--after-context",
        "--before-context",
        "--max-count",
        "--max-depth",
        "--max-columns",
        "--max-filesize",
        "--sort",
        "--sortr",
        "--encoding",
        "--color",
        "--context-separator",
    }
)


def _find_rg_exec() -> str | None:
    shim = BIN_DIR / ("rg.exe" if os.name == "nt" else "rg")
    if shim.is_file():
        return str(shim)
    return cfg.find_real_rg(BIN_DIR)


def _resolve_rg_exec() -> str:
    found = _find_rg_exec()
    if found:
        return found
    raise RuntimeError(
        "ripgrep (rg) not found on PATH; use POST /v1/files/search which includes a built-in Python fallback."
    )


def _resolve_relative_to_cwd_with_root(
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str, Path, str]:
    _validate_raw_path_hygiene(raw_arg)
    s = raw_arg.strip()
    if s.startswith("@") or s.startswith(("/", "\\")) or Path(s).is_absolute():
        return resolve_workspace_path_with_root(s, for_write=for_write, must_exist=must_exist, reject_links=reject_links)
    return resolve_workspace_path_with_root(str(cwd_resolved / s), for_write=for_write, must_exist=must_exist, reject_links=reject_links)


def _resolve_relative_to_cwd(
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str]:
    resolved, rel, _, _ = _resolve_relative_to_cwd_with_root(
        raw_arg,
        cwd_resolved,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )
    return resolved, rel


def _is_inside_workspace_git_repo(start_dir: Path, *, base_root: Path | None = None) -> bool:
    cur = start_dir.resolve()
    ws = (base_root if base_root is not None else get_workspace_root()).resolve()
    while True:
        if (cur / ".git").exists():
            return True
        if cur == ws or cur.parent == cur:
            return False
        cur = cur.parent


def _validate_git_path_arg(
    arg: str,
    effective_cwd: Path,
    *,
    for_write: bool = False,
    allow_rev_colon: bool = True,
    base_root: Path | None = None,
) -> None:
    s = arg.strip()
    if not s:
        return
    if s.lower() in ("nul", "/dev/null"):
        raise GatewayPermissionError(
            f"git external null-device argument blocked: {arg}",
            hint="External paths and NUL//dev/null are blocked in git diff to prevent implicit --no-index reads.",
        )
    if s.startswith(("/", "\\")):
        raise GatewayPermissionError(
            f"git absolute path not allowed: {arg}",
            hint="Use relative paths inside WORKSPACE_ROOT.",
        )
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        raise GatewayPermissionError(
            f"git drive-qualified path not allowed: {arg}",
            hint="Use relative paths inside WORKSPACE_ROOT.",
        )
    if ".." in s.replace("\\", "/").split("/"):
        raise GatewayPermissionError(
            f"git path traversal not allowed: {arg}",
            hint="Keep git path arguments within WORKSPACE_ROOT without '..' traversal.",
        )
    if allow_rev_colon and ":" in s:
        if s.startswith(":("):
            inner = s.split(")", 1)[1] if ")" in s else ""
            if inner:
                _validate_git_path_arg(inner, effective_cwd, for_write=for_write, allow_rev_colon=False, base_root=base_root)
            return
        _, path_part = s.split(":", 1)
        if path_part:
            if path_part.startswith(("/", "\\")) or ".." in path_part.replace("\\", "/").split("/"):
                raise GatewayPermissionError(
                    f"git revision pathspec not allowed: {arg}",
                    hint="Keep git revision pathspecs relative and inside WORKSPACE_ROOT.",
                )
            _resolve_relative_to_cwd(path_part, effective_cwd, for_write=for_write, must_exist=False)
        return
    if allow_rev_colon and "/" not in s and "\\" not in s and ":" not in s and (s.endswith("...") or s.endswith("..")):
        ref_base = s.rstrip(".")
        if ref_base and not _is_sensitive_path(effective_cwd / ref_base, ref_base, base_root=base_root):
            return
    _resolve_relative_to_cwd(s, effective_cwd, for_write=for_write, must_exist=False)


def _active_git_allowed_subcommands() -> set[str]:
    allowed = set(GIT_ALLOWED_SUBCOMMANDS)
    if RUNTIME.get_security_profile() == "power":
        allowed.add("push")
    return allowed


def _is_git_ref_protected_branch(ref: str) -> bool:
    s = ref.strip().lstrip("+")
    if ":" in s:
        _, s = s.rsplit(":", 1)
    if s.startswith("refs/heads/"):
        s = s[len("refs/heads/") :]
    return s.lower() in GIT_PROTECTED_PUSH_BRANCHES


def _build_git_argv(
    args: list[str],
    cwd_resolved: Path,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
) -> tuple[list[str], Path, Path]:
    effective_cwd = cwd_resolved
    active_root = base_root if base_root is not None else get_workspace_root()
    active_prefix = root_prefix
    idx = 0
    c_count = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok == "--no-pager":
            idx += 1
            continue
        if tok == "-C" or (tok.startswith("-C") and len(tok) > 2):
            c_count += 1
            if c_count > 2:
                raise GatewayPermissionError(
                    "Too many leading git -C flags (max 2)",
                    hint="Pass cwd in the JSON payload or use at most 2 leading -C <subdir> flags inside WORKSPACE_ROOT.",
                )
            if tok == "-C":
                if idx + 1 >= len(args):
                    raise ValueError("git -C requires a directory argument")
                target_dir = args[idx + 1]
                idx += 2
            else:
                target_dir = tok[2:]
                idx += 1
            dir_res, _, dir_root, dir_prefix = _resolve_relative_to_cwd_with_root(
                target_dir, effective_cwd, for_write=False, must_exist=True, reject_links=True
            )
            if not dir_res.is_dir():
                raise ValueError(f"git -C target is not a directory: {target_dir}")
            effective_cwd = dir_res
            active_root = dir_root
            active_prefix = dir_prefix
            continue
        raise GatewayPermissionError(
            f"git leading option not allowed: {tok}",
            hint="Only leading -C <in-workspace-dir> and --no-pager are allowed before the git subcommand.",
        )

    rest = args[idx:]
    allowed_subs = _active_git_allowed_subcommands()
    if not rest or rest[0] not in allowed_subs:
        raise GatewayPermissionError(
            f"git subcommand not allowed: {rest[0] if rest else '(missing)'}",
            hint=f"Allowed git subcommands: {', '.join(sorted(allowed_subs))}.",
        )

    subcmd = rest[0]
    sub_args = rest[1:]

    # Enforce :ro mount on mutating git subcommands (including after -C navigation)
    if active_prefix and _get_mount_mode(active_prefix) == "ro" and not _is_tool_call_readonly("git", rest):
        raise GatewayPermissionError(
            f"Mount {active_prefix} is read-only (:ro); mutating git '{subcmd}' is blocked",
            hint=f"Switch {active_prefix} to Read-Write (:rw) in /ui -> Workspace to run mutating git commands there.",
        )

    if subcmd == "worktree":
        if not sub_args or sub_args[0] != "list":
            raise GatewayPermissionError(
                f"git worktree action not allowed: {' '.join(sub_args[:2]) or '(missing)'}",
                hint="Only 'git worktree list' is allowed via tool='git'; use tool='wt' for create/diff/merge/clean.",
            )
        for a in sub_args[1:]:
            if a not in ("--porcelain", "-v", "--verbose", "-z"):
                raise GatewayPermissionError(
                    f"git worktree list flag not allowed: {a}",
                    hint="Use tool='wt' with args ['list', '<repo>'] for full worktree details.",
                )
        git_bin = _find_safe_exec(("git.exe", "git") if os.name == "nt" else ("git",), "git")
        return [
            git_bin,
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.pager=cat",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "diff.external=",
            *rest,
        ], effective_cwd, active_root

    value_skip_flags = GIT_VALUE_SKIP_BY_SUBCMD.get(subcmd, set())
    after_dashdash = False
    skip_next = False
    non_flag_args: list[str] = []
    post_dashdash_args: list[str] = []
    has_broad_add = False
    push_has_force_with_lease = False
    push_has_delete = False

    for a in sub_args:
        if skip_next:
            skip_next = False
            continue
        if after_dashdash:
            post_dashdash_args.append(a)
            continue
        if a == "--":
            after_dashdash = True
            continue
        if a.startswith("-"):
            low = a.lower()
            if subcmd == "push" and low == "--mirror":
                raise GatewayPermissionError(
                    "git push --mirror is blocked",
                    hint="Push explicit branch refspecs instead of --mirror (which can delete or overwrite protected branches).",
                )
            if subcmd == "push" and (low == "--delete" or low == "-d"):
                push_has_delete = True
                continue
            if subcmd == "push" and (low == "--force-with-lease" or low.startswith("--force-with-lease=")):
                push_has_force_with_lease = True
                continue
            if any(
                (low.startswith("--force") if f == "--force" else (low == f or low.startswith(f + "=")))
                for f in GIT_FORBIDDEN_LONG_FLAGS
            ):
                raise GatewayPermissionError(
                    f"git flag not allowed: {a}",
                    hint="Dangerous git flags (--force, --output, --no-index, --ext-diff, --git-dir, --file, etc.) are blocked.",
                )
            if low == "-c" and subcmd not in ("switch", "branch", "commit", "diff", "show"):
                raise GatewayPermissionError(
                    f"git flag not allowed: {a}",
                    hint="Config injection (-c) is blocked.",
                )
            if not a.startswith("--"):
                if a == "-C" or a.startswith("-C"):
                    raise GatewayPermissionError(
                        f"git -C must precede the subcommand: {a}",
                        hint="Put -C <dir> before the git subcommand or use the 'cwd' field.",
                    )
                if subcmd in ("commit", "merge", "stash", "tag") and a.startswith("-m") and len(a) > 2:
                    continue
                if subcmd in ("log", "show", "diff") and a.startswith(("-S", "-G")) and len(a) > 2:
                    continue
                if subcmd == "grep" and a.startswith("-e") and len(a) > 2:
                    continue
                short_chars = a[1:]
                if any(ch in short_chars for ch in ("f", "F", "D", "B")):
                    raise GatewayPermissionError(
                        f"git flag not allowed: {a}",
                        hint="Destructive/force/file short flags (-f/-F/-D/-B) are blocked; use -d for safe branch deletion.",
                    )
                if subcmd == "push" and "d" in short_chars:
                    push_has_delete = True
                if subcmd == "add" and any(ch in short_chars for ch in ("A", "u")):
                    has_broad_add = True
                if value_skip_flags and (a in value_skip_flags or (subcmd in ("commit", "merge", "stash", "tag") and short_chars.endswith("m"))):
                    skip_next = True
            else:
                if subcmd == "add" and low in ("--all", "--update"):
                    has_broad_add = True
                if a in value_skip_flags:
                    skip_next = True
        else:
            non_flag_args.append(a)

    if subcmd == "push":
        # Block forced refspec '+' on main/master, --force-with-lease on main/master,
        # refspec deletion ':main', and -d/--delete targeting protected branches.
        refspecs = non_flag_args[1:] if len(non_flag_args) >= 2 else []
        for ref in refspecs:
            if ref.startswith(":") and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Deleting protected remote branch via refspec is blocked: {ref}",
                    hint="Deleting main/master on a remote is not allowed.",
                )
            if push_has_delete and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Deleting protected remote branch is blocked: {ref}",
                    hint="Use git push -d/--delete only on feature branches, never main/master.",
                )
            if ref.startswith("+") and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Force-pushing protected branch is blocked: {ref}",
                    hint="Force-pushing main/master is not allowed.",
                )
            if push_has_force_with_lease and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Force-pushing protected branch is blocked: {ref}",
                    hint="Use --force-with-lease only on feature branches, never main/master.",
                )
        if push_has_force_with_lease and not refspecs:
            raise GatewayPermissionError(
                "git push --force-with-lease requires an explicit non-main/master branch refspec",
                hint="Specify remote and feature branch explicitly, e.g. ['push', '--force-with-lease', 'origin', 'feat/branch'].",
            )
        if push_has_delete and not refspecs:
            raise GatewayPermissionError(
                "git push --delete requires an explicit non-main/master branch name",
                hint="Specify remote and feature branch explicitly, e.g. ['push', '--delete', 'origin', 'feat/branch'].",
            )

    if subcmd == "diff":
        if not _is_inside_workspace_git_repo(effective_cwd, base_root=active_root):
            raise GatewayPermissionError(
                "git diff requires cwd inside a git repository under WORKSPACE_ROOT",
                hint="Pass a repository subdirectory in 'cwd' or leading '-C <repo>'; non-repo diffs are blocked.",
            )
        for p_arg in (*non_flag_args, *post_dashdash_args):
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=True, base_root=active_root)

    elif subcmd in ("show", "log"):
        for p_arg in post_dashdash_args:
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        for p_arg in non_flag_args:
            if ":" in p_arg or p_arg.startswith(("/", "\\")) or ".." in p_arg.replace("\\", "/").split("/"):
                _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=True, base_root=active_root)

    elif subcmd in ("blame", "grep"):
        for p_arg in post_dashdash_args:
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        if subcmd == "blame":
            for p_arg in non_flag_args:
                if (
                    "/" in p_arg
                    or "\\" in p_arg
                    or ".." in p_arg.replace("\\", "/").split("/")
                    or (effective_cwd / p_arg).exists()
                ):
                    _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)

    elif subcmd in ("mv", "rm"):
        for p_arg in (*non_flag_args, *post_dashdash_args):
            _validate_git_path_arg(p_arg, effective_cwd, for_write=True, allow_rev_colon=False, base_root=active_root)

    elif subcmd in ("checkout", "restore"):
        protected_names = _active_write_protected_root_files()
        root_protected_present = (
            not active_prefix
            and effective_cwd == active_root
            and any((active_root / nm).exists() for nm in ("AGENTS.md", "ACTIVE_SESSIONS.md", "CLAUDE.md") if nm.lower() in protected_names)
        )
        for p_arg in post_dashdash_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            _validate_git_path_arg(p_arg, effective_cwd, for_write=True, allow_rev_colon=False, base_root=active_root)
        for p_arg in non_flag_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            if (
                p_arg.lower() in protected_names
                or p_arg.startswith(("/", "\\"))
                or ".." in p_arg.replace("\\", "/").split("/")
                or (effective_cwd / p_arg).exists()
            ):
                _validate_git_path_arg(p_arg, effective_cwd, for_write=True, allow_rev_colon=False, base_root=active_root)

    elif subcmd == "add":
        for p_arg in (*non_flag_args, *post_dashdash_args):
            if p_arg in (".", "./"):
                has_broad_add = True
                continue
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        if has_broad_add:
            has_pos = bool(non_flag_args or post_dashdash_args)
            if not has_pos:
                rest = [*rest, "--", ".", *GIT_SENSITIVE_ADD_EXCLUDES]
            else:
                rest = [*rest, *GIT_SENSITIVE_ADD_EXCLUDES]

    git_bin = _find_safe_exec(("git.exe", "git") if os.name == "nt" else ("git",), "git")
    return [
        git_bin,
        "--no-pager",
        "-c",
        "core.quotepath=false",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "diff.external=",
        *rest,
    ], effective_cwd, active_root


def _build_rg_argv(args: list[str], cwd_resolved: Path) -> list[str]:
    validated_flags: list[str] = []
    positionals: list[str] = []
    has_explicit_pattern = False
    files_mode = False
    idx = 0
    after_dashdash = False

    while idx < len(args):
        a = args[idx]
        if after_dashdash:
            positionals.append(a)
            idx += 1
            continue
        if a == "--":
            after_dashdash = True
            idx += 1
            continue
        if a.startswith("--"):
            if "=" in a:
                flag_name, flag_val = a.split("=", 1)
                if flag_name not in _RG_VAL_LONG:
                    raise GatewayPermissionError(
                        f"rg flag not allowed: {a}",
                        hint="Flags like --pre, --file, --ignore-file, --follow, and --search-zip are blocked for safety.",
                    )
                if flag_name == "--regexp":
                    has_explicit_pattern = True
                validated_flags.append(a)
                idx += 1
            elif a in _RG_BOOL_LONG:
                if a == "--files":
                    files_mode = True
                validated_flags.append(a)
                idx += 1
            elif a in _RG_VAL_LONG:
                if idx + 1 >= len(args):
                    raise ValueError(f"rg flag {a} requires a value")
                if a == "--regexp":
                    has_explicit_pattern = True
                validated_flags.extend([a, args[idx + 1]])
                idx += 2
            else:
                raise GatewayPermissionError(
                    f"rg flag not allowed: {a}",
                    hint="Use standard search flags (--ignore-case, --glob, --type, --hidden, --no-ignore, -n, -C, -e).",
                )
        elif a.startswith("-") and len(a) > 1:
            chars = a[1:]
            consumed_next = False
            for ci, ch in enumerate(chars):
                if ch in _RG_VAL_SHORT:
                    if ch == "e":
                        has_explicit_pattern = True
                    if ci == len(chars) - 1:
                        if idx + 1 >= len(args):
                            raise ValueError(f"rg flag -{ch} requires a value")
                        validated_flags.extend([a, args[idx + 1]])
                        consumed_next = True
                    else:
                        validated_flags.append(a)
                    break
                if ch in _RG_BOOL_SHORT:
                    continue
                raise GatewayPermissionError(
                    f"rg short flag not allowed: {a} (disallowed option '-{ch}')",
                    hint="Disallowed options include -f (--file), -L (--follow), and -z (--search-zip).",
                )
            else:
                validated_flags.append(a)
            idx += 2 if consumed_next else 1
        else:
            positionals.append(a)
            idx += 1

    pattern_arg: str | None = None
    path_args: list[str]
    if not has_explicit_pattern and not files_mode:
        if not positionals:
            raise ValueError("rg requires a search pattern (or --files / -e)")
        pattern_arg = positionals[0]
        path_args = positionals[1:]
    else:
        path_args = positionals

    validated_paths: list[str] = []
    for p in path_args:
        resolved_p, _ = _resolve_relative_to_cwd(p, cwd_resolved, for_write=False, must_exist=True)
        validated_paths.append(str(resolved_p))

    cmd = [
        _resolve_rg_exec(),
        "--no-heading",
        "--line-number",
        "--max-columns=2048",
        "--max-columns-preview",
        *validated_flags,
        *_RG_DENY_IGLOBS,
        "--",
    ]
    if pattern_arg is not None:
        cmd.append(pattern_arg)
    cmd.extend(validated_paths)
    return cmd


def _build_pytest_argv(args: list[str], cwd_resolved: Path, py_exe: str) -> list[str]:
    forbidden_long = (
        "--override-ini",
        "--basetemp",
        "--log-file",
        "--result-log",
        "--resultlog",
        "--confcutdir",
        "--cov-config",
        "--html",
        "--self-contained-html",
    )
    jailed_read_flags = ("-c", "--config-file", "--rootdir")
    jailed_write_flags = ("--junitxml", "--junit-xml")
    value_skip = {
        "-k",
        "-m",
        "--maxfail",
        "--tb",
        "--capture",
        "--show-capture",
        "--durations",
        "--durations-min",
        "-n",
        "--dist",
        "--cov",
        "--cov-report",
        "--timeout",
        "--color",
        "--verbosity",
    }

    idx = 0
    while idx < len(args):
        a = args[idx]
        low = a.lower()
        if low == "-o" or (low.startswith("-o") and not low.startswith("--")) or any(
            low == fl or low.startswith(fl + "=") for fl in forbidden_long
        ):
            raise GatewayPermissionError(
                f"pytest flag not allowed: {a}",
                hint="Config/plugin/output-path override flags (-o/--override-ini/--basetemp/--log-file/--html) are blocked.",
            )
        if low == "-p" or (low.startswith("-p") and not low.startswith("--")) or low == "--plugins" or low.startswith("--plugins="):
            if low in ("-p", "--plugins"):
                if idx + 1 >= len(args):
                    raise ValueError(f"pytest flag {a} requires a value")
                val = args[idx + 1]
                if not val.startswith("no:"):
                    raise GatewayPermissionError(
                        f"pytest plugin loading not allowed: {a} {val}",
                        hint="Only disabling plugins via '-p no:<plugin>' is permitted.",
                    )
                idx += 2
                continue
            val = a[2:] if low.startswith("-p") and not low.startswith("--") else a.split("=", 1)[1]
            if not val.startswith("no:"):
                raise GatewayPermissionError(
                    f"pytest plugin loading not allowed: {a}",
                    hint="Only disabling plugins via '-p no:<plugin>' is permitted.",
                )
            idx += 1
            continue

        matched_jailed = False
        for fl in (*jailed_read_flags, *jailed_write_flags):
            for_w = fl in jailed_write_flags
            if low == fl:
                if idx + 1 >= len(args):
                    raise ValueError(f"pytest flag {a} requires a path")
                _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                idx += 2
                matched_jailed = True
                break
            if low.startswith(fl + "="):
                _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                idx += 1
                matched_jailed = True
                break
            if fl == "-c" and a.startswith("-c") and not a.startswith("--") and len(a) > 2:
                _resolve_relative_to_cwd(a[2:], cwd_resolved, for_write=False, must_exist=True)
                idx += 1
                matched_jailed = True
                break
        if matched_jailed:
            continue

        if a in value_skip:
            idx += 2
            continue
        if a.startswith("-"):
            idx += 1
            continue

        file_part = a.split("::", 1)[0]
        if file_part:
            _resolve_relative_to_cwd(file_part, cwd_resolved, for_write=False, must_exist=False)
        idx += 1

    return [py_exe, "-m", "pytest", *args]


def _build_python_check_argv(args: list[str], cwd_resolved: Path, py_exe: str) -> list[str]:
    if not args or args[0] not in ("py_compile", "unittest", "ruff", "mypy"):
        raise GatewayPermissionError(
            "python_check requires args[0] in {'py_compile', 'unittest', 'ruff', 'mypy'}",
            hint="Use args: ['py_compile', '<file.py>'], ['unittest', 'discover', '-s', 'tests'], ['ruff', 'check', '.'], or ['mypy', '.'].",
        )
    sub = args[0]
    ws = get_workspace_root()
    if sub == "py_compile":
        if len(args) < 2:
            raise ValueError("py_compile requires at least one file path")
        for a in args[1:]:
            if a in ("-q", "--quiet"):
                continue
            if a == "-" or a.startswith("-"):
                raise GatewayPermissionError(
                    f"py_compile flag not allowed: {a}",
                    hint="Only -q/--quiet and workspace file paths are allowed for py_compile.",
                )
            _resolve_relative_to_cwd(a, cwd_resolved, for_write=False, must_exist=True)
        return [py_exe, "-I", "-m", "py_compile", *args[1:]]

    if sub == "ruff":
        jailed_read = ("--config",)
        jailed_write = ("--output-file", "-o", "--cache-dir")
        val_skip = {"--select", "--ignore", "--extend-select", "--target-version", "--line-length", "--output-format", "--exclude", "--stdin-filename"}
        idx = 1
        while idx < len(args):
            a = args[idx]
            low = a.lower()
            matched_j = False
            for fl in (*jailed_read, *jailed_write):
                for_w = fl in jailed_write
                if low == fl:
                    if idx + 1 >= len(args):
                        raise ValueError(f"ruff flag {a} requires a path")
                    _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                    idx += 2
                    matched_j = True
                    break
                if low.startswith(fl + "="):
                    _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                    idx += 1
                    matched_j = True
                    break
            if matched_j:
                continue
            if low in val_skip:
                idx += 2
                continue
            if a.startswith("-"):
                idx += 1
                continue
            if idx == 1 and a in ("check", "format", "rule", "linter", "version"):
                idx += 1
                continue
            _resolve_relative_to_cwd(a, cwd_resolved, for_write=False, must_exist=False)
            idx += 1
        ruff_bin = cfg.find_executable_safe(("ruff.exe", "ruff") if os.name == "nt" else ("ruff",), exclude_dirs=(ws,))
        return [ruff_bin, *args[1:]] if ruff_bin else [py_exe, "-m", "ruff", *args[1:]]

    if sub == "mypy":
        jailed_read = ("--config-file",)
        jailed_write = ("--cache-dir", "--html-report", "--xml-report", "--junit-xml", "--txt-report", "--cobertura-xml-report", "--linecount-report")
        val_skip = {"--python-version", "--platform", "--exclude", "--package", "-p", "--module", "-m", "--follow-imports", "--custom-typeshed-dir"}
        idx = 1
        while idx < len(args):
            a = args[idx]
            low = a.lower()
            if low in ("--python-executable", "--shadow-file") or low.startswith(("--python-executable=", "--shadow-file=")):
                raise GatewayPermissionError(
                    f"mypy flag not allowed: {a}",
                    hint="Flags --python-executable and --shadow-file are blocked.",
                )
            matched_j = False
            for fl in (*jailed_read, *jailed_write):
                for_w = fl in jailed_write
                if low == fl:
                    if idx + 1 >= len(args):
                        raise ValueError(f"mypy flag {a} requires a path")
                    _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                    idx += 2
                    matched_j = True
                    break
                if low.startswith(fl + "="):
                    _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=for_w, must_exist=not for_w)
                    idx += 1
                    matched_j = True
                    break
            if matched_j:
                continue
            if low in val_skip:
                idx += 2
                continue
            if a.startswith("-"):
                idx += 1
                continue
            _resolve_relative_to_cwd(a, cwd_resolved, for_write=False, must_exist=False)
            idx += 1
        mypy_bin = cfg.find_executable_safe(("mypy.exe", "mypy") if os.name == "nt" else ("mypy",), exclude_dirs=(ws,))
        return [mypy_bin, *args[1:]] if mypy_bin else [py_exe, "-m", "mypy", *args[1:]]

    # unittest: keep project sys.path while jailing -s/--start-directory and -t/--top-level-directory
    dir_flags = ("-s", "--start-directory", "-t", "--top-level-directory")
    val_flags = ("-p", "--pattern", "-k", "--durations")
    idx = 1
    while idx < len(args):
        a = args[idx]
        matched_dir = False
        for fl in dir_flags:
            if a == fl:
                if idx + 1 >= len(args):
                    raise ValueError(f"unittest flag {a} requires a directory")
                _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=False, must_exist=True)
                idx += 2
                matched_dir = True
                break
            if a.startswith(fl + "="):
                _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=False, must_exist=True)
                idx += 1
                matched_dir = True
                break
            if len(fl) == 2 and a.startswith(fl) and not a.startswith("--") and len(a) > 2:
                _resolve_relative_to_cwd(a[2:], cwd_resolved, for_write=False, must_exist=True)
                idx += 1
                matched_dir = True
                break
        if matched_dir:
            continue
        if a in val_flags:
            idx += 2
            continue
        if a.startswith("-"):
            idx += 1
            continue
        if a != "discover" and (
            "/" in a or "\\" in a or ".." in a.replace("\\", "/").split("/") or ":" in a or a.endswith(".py")
        ):
            _resolve_relative_to_cwd(a, cwd_resolved, for_write=False, must_exist=False)
        idx += 1
    return [py_exe, "-m", *args]


def _read_package_json_scripts(cwd_resolved: Path) -> set[str]:
    pkg_path = cwd_resolved / "package.json"
    if not pkg_path.is_file() or _is_link_or_junction(pkg_path):
        return set()
    try:
        if pkg_path.stat().st_size > 512 * 1024:
            return set()
        data = json.loads(pkg_path.read_text(encoding="utf-8-sig", errors="replace"))
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return set()
        return {str(k).strip() for k in scripts.keys() if isinstance(k, str) and _SAFE_PKG_SCRIPT_RE.fullmatch(k.strip())}
    except Exception:
        return set()


def _build_npm_bun_argv(tool: str, args: list[str], cwd_resolved: Path) -> list[str]:
    ws = get_workspace_root()
    script = args[0] if args else "test"
    extra = args[1:] if args else []
    pkg_scripts = _read_package_json_scripts(cwd_resolved)
    allowed_scripts = NPM_BUN_ALLOWED_SCRIPTS | pkg_scripts
    if not _SAFE_PKG_SCRIPT_RE.fullmatch(script) or script not in allowed_scripts:
        raise GatewayPermissionError(
            f"script not allowed: {script}",
            hint=f"Allowed scripts in this folder: {', '.join(sorted(allowed_scripts))}.",
        )

    if tool == "npm_test":
        safe_pre_flags = {"--silent", "-s", "--if-present", "--no-color"}
        after_dd = False
        for a in extra:
            if after_dd:
                continue
            if a == "--":
                after_dd = True
                continue
            if a not in safe_pre_flags:
                raise GatewayPermissionError(
                    f"npm flag not allowed before '--': {a}",
                    hint="Pass script-specific arguments after '--' (e.g. ['test', '--', '--watch=false']); npm config flags like --prefix/--script-shell/--userconfig are blocked.",
                )

        npm_bin = _find_safe_exec(("npm.exe", "npm.cmd", "npm") if os.name == "nt" else ("npm",), "npm")
        sub_argv = ["run", script, *extra] if script != "test" else ["test", *extra]

        if os.name == "nt" and npm_bin.lower().endswith((".cmd", ".bat")):
            npm_dir = Path(npm_bin).resolve().parent
            npm_cli_js = npm_dir / "node_modules" / "npm" / "bin" / "npm-cli.js"
            node_sib = npm_dir / "node.exe"
            node_exe = str(node_sib) if node_sib.is_file() else cfg.find_executable_safe(("node.exe", "node"), exclude_dirs=(ws,))
            if npm_cli_js.is_file() and node_exe:
                return [node_exe, str(npm_cli_js), *sub_argv]
            bad_cmd_chars = set('&|<>^%!"\'\r\n')
            for a in sub_argv:
                if any(ch in bad_cmd_chars for ch in a):
                    raise GatewayPermissionError(
                        f"Unsafe batch metacharacter in npm.cmd argument: {a}",
                        hint="Install Node alongside npm-cli.js or remove shell metacharacters (&|<>^%!\"') from arguments.",
                    )
        return [npm_bin, *sub_argv]

    # bun_test
    bun_forbidden = (
        "--cwd",
        "--preload",
        "-r",
        "--config",
        "-c",
        "--env-file",
        "--inspect",
        "--inspect-brk",
        "--inspect-wait",
        "--watch",
        "--hot",
        "-e",
        "--eval",
        "--print",
    )
    bun_jailed_write = ("--junit-outfile", "--coverage-dir")
    bun_val_skip = {"-t", "--test-name-pattern", "--timeout", "--rerun-each", "--concurrency", "--bail", "--reporter"}

    idx = 0
    after_dd = False
    while idx < len(extra):
        a = extra[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        low = a.lower()
        for fl in bun_forbidden:
            if low == fl or low.startswith(fl + "=") or (len(fl) == 2 and low.startswith(fl) and not low.startswith("--")):
                raise GatewayPermissionError(
                    f"bun flag not allowed: {a}",
                    hint="Flags like --cwd, --preload, --config, --env-file, --inspect, --watch, and --hot are blocked.",
                )
        matched_w = False
        for fl in bun_jailed_write:
            if low == fl:
                if idx + 1 >= len(extra):
                    raise ValueError(f"bun flag {a} requires a path")
                _resolve_relative_to_cwd(extra[idx + 1], cwd_resolved, for_write=True, must_exist=False)
                idx += 2
                matched_w = True
                break
            if low.startswith(fl + "="):
                _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=True, must_exist=False)
                idx += 1
                matched_w = True
                break
        if matched_w:
            continue
        if a in bun_val_skip:
            idx += 2
            continue
        if not a.startswith("-") and (
            "/" in a or "\\" in a or ".." in a.replace("\\", "/").split("/") or ":" in a or a.startswith(("/", "\\"))
        ):
            _resolve_relative_to_cwd(a, cwd_resolved, for_write=False, must_exist=False)
        idx += 1

    bun_bin = cfg.find_executable_safe(("bun.exe", "bun") if os.name == "nt" else ("bun",), exclude_dirs=(ws,))
    if not bun_bin:
        fallback_bun = Path.home() / ".bun" / "bin" / ("bun.exe" if os.name == "nt" else "bun")
        if fallback_bun.is_file():
            bun_bin = str(fallback_bun.resolve())
        else:
            raise RuntimeError("Executable for 'bun' not found on safe PATH")
    return [bun_bin, "run", script, *extra] if script != "test" else [bun_bin, "test", *extra]


def _build_go_argv(args: list[str], cwd_resolved: Path) -> list[str]:
    if not args or args[0] not in ("test", "vet", "build"):
        raise GatewayPermissionError(
            "go_test requires args[0] in {'test', 'vet', 'build'}",
            hint="Use args[0] in {'test', 'vet', 'build'} (e.g. ['test', './...']).",
        )
    forbidden = {
        "-exec",
        "-toolexec",
        "-vettool",
        "-ldflags",
        "-gccgoflags",
        "-compiler",
        "-C",
        "-modfile",
        "-overlay",
        "-pkgdir",
        "-outputdir",
        "-cpuprofile",
        "-memprofile",
        "-blockprofile",
        "-mutexprofile",
        "-trace",
    }
    jailed_write = {"-o", "-coverprofile"}
    val_skip = {
        "-run",
        "-skip",
        "-bench",
        "-benchtime",
        "-count",
        "-timeout",
        "-parallel",
        "-p",
        "-tags",
        "-covermode",
        "-coverpkg",
        "-fuzz",
        "-fuzztime",
        "-mod",
        "-vet",
        "-shuffle",
        "-list",
    }

    idx = 1
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        if a.startswith("-"):
            norm = "-" + a.lstrip("-")
            name = norm.split("=", 1)[0]
            has_eq = "=" in norm
            if name in forbidden or (name.endswith("profile") and name != "-coverprofile"):
                raise GatewayPermissionError(
                    f"go flag not allowed: {a}",
                    hint="Toolchain/exec/escape flags (-exec, -toolexec, -vettool, -ldflags, -C, -modfile, -overlay) are blocked.",
                )
            if name in jailed_write:
                if has_eq:
                    _resolve_relative_to_cwd(norm.split("=", 1)[1], cwd_resolved, for_write=True, must_exist=False)
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"go flag {a} requires a path")
                    _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=True, must_exist=False)
                    idx += 2
                continue
            if name in val_skip and not has_eq:
                idx += 2
                continue
            idx += 1
            continue

        pkg = a
        if pkg in (".", "./...", ".\\..."):
            idx += 1
            continue
        base_pkg = pkg[:-4] if pkg.endswith(("/...", "\\...")) else pkg
        if (
            base_pkg.startswith((".", "/", "\\"))
            or ".." in base_pkg.replace("\\", "/").split("/")
            or ":" in base_pkg
            or (cwd_resolved / base_pkg).exists()
        ):
            _resolve_relative_to_cwd(base_pkg or ".", cwd_resolved, for_write=False, must_exist=False)
        idx += 1

    go_bin = _find_safe_exec(("go.exe", "go") if os.name == "nt" else ("go",), "go")
    return [go_bin, *args]


def _build_cargo_argv(args: list[str], cwd_resolved: Path) -> list[str]:
    if not args or args[0] not in ("check", "test", "clippy", "build"):
        raise GatewayPermissionError(
            "cargo_check requires args[0] in {'check', 'test', 'clippy', 'build'}",
            hint="Use args[0] in {'check', 'test', 'clippy', 'build'}.",
        )
    forbidden = ("--config", "-Z", "--artifact-dir", "--out-dir")
    jailed = ("--manifest-path", "--target-dir")
    idx = 1
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        for fl in forbidden:
            if a == fl or a.startswith(fl + "=") or (fl == "-Z" and a.startswith("-Z")):
                raise GatewayPermissionError(
                    f"cargo flag not allowed: {a}",
                    hint="Flags --config, -Z, --artifact-dir, and --out-dir are blocked.",
                )
        matched_j = False
        for fl in jailed:
            must_ex = fl == "--manifest-path"
            if a == fl:
                if idx + 1 >= len(args):
                    raise ValueError(f"cargo flag {a} requires a path")
                _resolve_relative_to_cwd(args[idx + 1], cwd_resolved, for_write=False, must_exist=must_ex)
                idx += 2
                matched_j = True
                break
            if a.startswith(fl + "="):
                _resolve_relative_to_cwd(a.split("=", 1)[1], cwd_resolved, for_write=False, must_exist=must_ex)
                idx += 1
                matched_j = True
                break
        if matched_j:
            continue
        idx += 1

    cargo_bin = _find_safe_exec(("cargo.exe", "cargo") if os.name == "nt" else ("cargo",), "cargo")
    return [cargo_bin, *args]


def _build_session_sync_argv(args: list[str], cwd_resolved: Path, py_exe: str) -> list[str]:
    if not args or args[0] not in ("list", "resume", "report", "start", "finish", "render"):
        raise GatewayPermissionError(
            "session_sync subcommand not allowed",
            hint="Allowed session_sync subcommands: list, resume, report, start, finish, render.",
        )
    idx = 1
    while idx < len(args):
        a = args[idx]
        for fl in ("--file", "--project", "--worktree"):
            val: str | None = None
            step = 1
            if a == fl:
                if idx + 1 >= len(args):
                    raise ValueError(f"session_sync flag {fl} requires a value")
                val = args[idx + 1]
                step = 2
            elif a.startswith(fl + "="):
                val = a.split("=", 1)[1]
                step = 1
            if val is not None:
                if fl == "--file":
                    p_res, _ = _resolve_relative_to_cwd(val, cwd_resolved, for_write=False, must_exist=True)
                    if not p_res.is_file():
                        raise ValueError(f"session_sync --file is not a regular file: {val}")
                    if p_res.stat().st_size > MAX_SESSION_FILE_BYTES:
                        raise GatewayPermissionError(
                            f"session_sync --file exceeds 32 KiB limit: {val}",
                            hint="Pass summaries directly in args (up to 8192 chars) or use a file <= 32 KiB inside WORKSPACE_ROOT.",
                        )
                elif val.strip():
                    _resolve_relative_to_cwd(val, cwd_resolved, for_write=False, must_exist=False)
                idx += step
                break
        else:
            idx += 1
    return [py_exe, str(SCRIPT_DIR / "session_sync.py"), *args]


def _build_wt_argv(args: list[str], cwd_resolved: Path, py_exe: str) -> list[str]:
    if not args or args[0] not in ("list", "create", "diff", "merge", "clean"):
        raise GatewayPermissionError(
            "wt subcommand not allowed",
            hint="Allowed wt subcommands: list, create, diff, merge, clean.",
        )
    sub = args[0]
    pos: list[str] = []
    i = 1
    after_dd = False
    while i < len(args):
        tok = args[i]
        if after_dd:
            pos.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--session":
            if i + 1 >= len(args):
                raise ValueError("wt --session requires a session_id")
            i += 2
            continue
        if tok.startswith("--session="):
            i += 1
            continue
        if tok in ("--abort-on-conflict", "--force"):
            i += 1
            continue
        if tok.startswith("-"):
            raise GatewayPermissionError(
                f"wt flag not allowed: {tok}",
                hint="Allowed wt flags: --session, --abort-on-conflict (merge), --force (clean).",
            )
        pos.append(tok)
        i += 1

    if not pos:
        raise ValueError("wt requires a repository path inside WORKSPACE_ROOT")
    repo_res, _ = _resolve_relative_to_cwd(pos[0], cwd_resolved, for_write=False, must_exist=True, reject_links=True)
    if not repo_res.is_dir():
        raise ValueError(f"wt repo path is not a directory: {pos[0]}")
    if sub == "create" and len(pos) >= 3 and pos[2].startswith("-"):
        raise GatewayPermissionError(
            f"wt create base branch cannot start with '-': {pos[2]}",
            hint="Pass a valid branch or commit ref without a leading '-'.",
        )
    return [py_exe, str(SCRIPT_DIR / "wt.py"), *args]


def _build_shell_argv(command: str, *, interactive_stdin: bool = False) -> list[str]:
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if "\x00" in command or len(command) > MAX_SHELL_COMMAND_CHARS:
        raise ValueError(f"invalid shell command (max {MAX_SHELL_COMMAND_CHARS} chars, no NUL bytes)")
    if os.name == "nt":
        ws = get_workspace_root()
        ps_bin = (
            cfg.find_executable_safe(("pwsh.exe",), exclude_dirs=(ws,))
            or _find_safe_exec(("pwsh.exe", "powershell.exe"), "powershell")
        )
        in_enc = (
            "try { [Console]::InputEncoding = $OutputEncoding } catch { $Error.Clear() }; "
            if interactive_stdin
            else ""
        )
        script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
            f"{in_enc}"
            "try { [Console]::OutputEncoding = $OutputEncoding } catch { $Error.Clear() }\n"
            + command
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        if interactive_stdin:
            return [
                ps_bin,
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ]
        return [
            ps_bin,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ]
    sh_bin = _find_safe_exec(("bash", "sh"), "shell")
    return [sh_bin, "-c", command]


def _build_allowlisted_argv(
    tool: str,
    args: list[str],
    cwd_resolved: Path,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
) -> tuple[list[str], Path, Path]:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")
    if len(args) > 40:
        raise ValueError("too many arguments (max 40)")
    max_arg_len = MAX_SHELL_COMMAND_CHARS if tool in ("session_sync", "shell") else 1000
    for a in args:
        if "\x00" in a or len(a) > max_arg_len:
            raise ValueError(f"invalid argument content or length (max {max_arg_len} chars for {tool})")

    eff_root = base_root if base_root is not None else get_workspace_root()
    py_exe = sys.executable

    if tool == "shell":
        if not RUNTIME.is_allow_shell() or RUNTIME.is_read_only():
            raise GatewayPermissionError(
                "Shell execution is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        if root_prefix and _get_mount_mode(root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); shell execution is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
            )
        if len(args) != 1 or not args[0].strip():
            raise ValueError("tool='shell' requires args=['<command>'] (a single non-empty command string)")
        return _build_shell_argv(args[0]), cwd_resolved, eff_root
    if tool == "git":
        return _build_git_argv(args, cwd_resolved, base_root=eff_root, root_prefix=root_prefix)
    if tool == "rg":
        return _build_rg_argv(args, cwd_resolved), cwd_resolved, eff_root
    if tool == "pytest":
        return _build_pytest_argv(args, cwd_resolved, py_exe), cwd_resolved, eff_root
    if tool == "python_check":
        return _build_python_check_argv(args, cwd_resolved, py_exe), cwd_resolved, eff_root
    if tool in ("npm_test", "bun_test"):
        return _build_npm_bun_argv(tool, args, cwd_resolved), cwd_resolved, eff_root
    if tool == "go_test":
        return _build_go_argv(args, cwd_resolved), cwd_resolved, eff_root
    if tool == "cargo_check":
        return _build_cargo_argv(args, cwd_resolved), cwd_resolved, eff_root
    if tool == "session_sync":
        return _build_session_sync_argv(args, cwd_resolved, py_exe), cwd_resolved, eff_root
    if tool == "wt":
        return _build_wt_argv(args, cwd_resolved, py_exe), cwd_resolved, eff_root

    allowed_list = "git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt"
    if RUNTIME.is_allow_shell() and not RUNTIME.is_read_only():
        allowed_list += ", shell"
    raise GatewayPermissionError(
        f"Unsupported tool '{tool}'. Allowed: {allowed_list}",
        hint="Check GET /v1/spec for the list of allowlisted tools and parameters.",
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


def _append_bounded_bytes(buf: bytearray, chunk: bytes, max_bytes: int) -> bool:
    buf.extend(chunk)
    if len(buf) > max_bytes:
        keep_head = max_bytes // 3
        keep_tail = max_bytes - keep_head
        trimmed = bytes(buf[:keep_head]) + b"\n... [output buffer truncated] ...\n" + bytes(buf[-keep_tail:])
        buf[:] = trimmed
        return True
    return False


def _run_sync_proc(argv: list[str], cwd_resolved: Path, env: dict[str, str], timeout_sec: int) -> tuple[int, bytes, bytes]:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd_resolved),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "bufsize": 0,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    buf_lock = threading.Lock()
    out_buf = bytearray()
    err_buf = bytearray()

    def _drain(stream: Any, target: bytearray) -> None:
        if stream is None:
            return
        read_fn = getattr(stream, "read1", None) or stream.read
        try:
            while True:
                chunk = read_fn(4096)
                if not chunk:
                    break
                with buf_lock:
                    _append_bounded_bytes(target, chunk, MAX_SYNC_PROC_BUF_BYTES)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
    t_out.start()
    t_err.start()

    try:
        proc.wait(timeout=timeout_sec)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        with buf_lock:
            return int(proc.returncode or 0), bytes(out_buf), bytes(err_buf)
    except subprocess.TimeoutExpired:
        _kill_proc_tree(proc.pid)
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        t_out.join(timeout=1.5)
        t_err.join(timeout=1.5)
        with buf_lock:
            partial_out = bytes(out_buf)
            partial_err = bytes(err_buf)
        raise subprocess.TimeoutExpired(argv, timeout_sec, output=partial_out, stderr=partial_err)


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


def _format_proc_output(raw_bytes: bytes, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    cleaned = code_tools.clean_terminal_output(_decode_bytes(raw_bytes))
    return _truncate(redact(cleaned), limit=limit)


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
_JOB_EVENTS: dict[str, threading.Event] = {}
_JOBS_LOCK = threading.Lock()
_JOB_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_JOBS)
_SYNC_SEMAPHORE: asyncio.Semaphore | None = None


def _get_or_create_job_event(job_id: str) -> threading.Event:
    with _JOBS_LOCK:
        ev = _JOB_EVENTS.get(job_id)
        if ev is None:
            ev = threading.Event()
            _JOB_EVENTS[job_id] = ev
        if len(_JOB_EVENTS) > 256:
            # Prune completed events that are no longer running
            stale = [jid for jid, e in _JOB_EVENTS.items() if e.is_set() and jid not in _RUNNING_PROCS and jid != job_id]
            for jid in stale[:128]:
                _JOB_EVENTS.pop(jid, None)
        return ev


def _signal_job_event(job_id: str) -> None:
    with _JOBS_LOCK:
        ev = _JOB_EVENTS.get(job_id)
    if ev is not None:
        ev.set()


async def _wait_for_job_done(job_id: str, wait_sec: float, disc_req: Request) -> None:
    """Wait event-driven on a job's completion threading.Event (wakes <1ms on finish/cancel)."""
    if wait_sec <= 0.0:
        return
    deadline = time.monotonic() + wait_sec
    ev = _get_or_create_job_event(job_id)
    while not SHUTDOWN_EVENT.is_set():
        if ev.is_set():
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return
        try:
            if await disc_req.is_disconnected():
                return
        except Exception:
            pass
        signaled = await asyncio.to_thread(ev.wait, min(0.5, remaining))
        if signaled:
            return


def _get_sync_semaphore() -> asyncio.Semaphore:
    global _SYNC_SEMAPHORE
    if _SYNC_SEMAPHORE is None:
        _SYNC_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_SYNC)
    return _SYNC_SEMAPHORE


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


def _prune_old_jobs() -> None:
    cutoff = time.time() - JOB_RETENTION_DAYS * 86400
    conn = sqlite3.connect(str(JOBS_DB), timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute(
            "DELETE FROM jobs WHERE status NOT IN ('queued','running') AND finished_at IS NOT NULL AND finished_at < ?",
            (cutoff,),
        )
        conn.execute(
            """
            DELETE FROM jobs
            WHERE status NOT IN ('queued','running')
              AND job_id NOT IN (
                  SELECT job_id FROM jobs
                  WHERE status NOT IN ('queued','running')
                  ORDER BY COALESCE(finished_at, created_at) DESC
                  LIMIT ?
              )
            """,
            (JOB_MAX_FINISHED_ROWS,),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _run_job_worker(
    job_id: str,
    tool: str,
    argv: list[str],
    cwd_resolved: Path,
    timeout_sec: int,
    base_root: Path | None = None,
) -> None:
    if not _JOB_SEMAPHORE.acquire(timeout=30.0):
        _db_exec("UPDATE jobs SET status='failed', error='concurrency queue timeout', finished_at=? WHERE job_id=?", (time.time(), job_id))
        _signal_job_event(job_id)
        return
    try:
        row = _db_exec("SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row or row["status"] == "cancelled":
            return
        kwargs: dict[str, Any] = {
            "cwd": str(cwd_resolved),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "env": _safe_subprocess_env(for_internal_tool=tool in ("session_sync", "wt"), base_root=base_root),
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **kwargs)
        with _JOBS_LOCK:
            _RUNNING_PROCS[job_id] = proc
        started_at = time.time()
        _db_exec("UPDATE jobs SET status='running', pid=?, started_at=? WHERE job_id=?", (proc.pid, started_at, job_id))

        buf_lock = threading.Lock()
        out_buf = bytearray()
        err_buf = bytearray()
        buf_state = {"dirty": False, "overflow": False}

        def _append_bounded(buf: bytearray, chunk: bytes) -> None:
            buf.extend(chunk)
            if len(buf) > MAX_LIVE_JOB_BUF_BYTES:
                buf_state["overflow"] = True
                keep_head = MAX_LIVE_JOB_BUF_BYTES // 3
                keep_tail = MAX_LIVE_JOB_BUF_BYTES - keep_head
                trimmed = bytes(buf[:keep_head]) + b"\n... [live buffer truncated] ...\n" + bytes(buf[-keep_tail:])
                buf[:] = trimmed

        def _drain_stream(stream: Any, target_buf: bytearray) -> None:
            if stream is None:
                return
            read_fn = getattr(stream, "read1", stream.read)
            try:
                while True:
                    chunk = read_fn(4096)
                    if not chunk:
                        break
                    with buf_lock:
                        _append_bounded(target_buf, chunk)
                        buf_state["dirty"] = True
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_buf), daemon=True)
        t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_buf), daemon=True)
        t_out.start()
        t_err.start()

        timed_out = False
        deadline = time.monotonic() + timeout_sec
        last_flush = 0.0

        while proc.poll() is None:
            now_m = time.monotonic()
            if now_m >= deadline:
                timed_out = True
                _kill_proc_tree(proc.pid)
                break
            if now_m - last_flush >= 0.5:
                with buf_lock:
                    dirty = buf_state["dirty"]
                    if dirty:
                        snap_out = bytes(out_buf)
                        snap_err = bytes(err_buf)
                        overflow = buf_state["overflow"]
                        buf_state["dirty"] = False
                if dirty:
                    s_out, t1 = _format_proc_output(snap_out)
                    s_err, t2 = _format_proc_output(snap_err)
                    _db_exec(
                        "UPDATE jobs SET stdout=?, stderr=?, truncated=? WHERE job_id=? AND status='running'",
                        (s_out, s_err, int(t1 or t2 or overflow), job_id),
                    )
                    last_flush = now_m
            time.sleep(0.15)

        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            _kill_proc_tree(proc.pid)
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        with buf_lock:
            final_out_b = bytes(out_buf)
            final_err_b = bytes(err_buf)
            overflow_any = buf_state["overflow"]

        out_s, tr1 = _format_proc_output(final_out_b)
        err_s, tr2 = _format_proc_output(final_err_b)
        trunc_flag = int(tr1 or tr2 or overflow_any)
        row_after = _db_exec("SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if row_after and row_after["status"] == "cancelled":
            _db_exec(
                "UPDATE jobs SET stdout=?, stderr=?, truncated=?, exit_code=?, finished_at=? WHERE job_id=?",
                (out_s, err_s, trunc_flag, proc.returncode, time.time(), job_id),
            )
            return

        final_status = "timed_out" if timed_out else ("succeeded" if proc.returncode == 0 else "failed")
        err_msg = f"Timed out after {timeout_sec}s" if timed_out else ""
        _db_exec(
            "UPDATE jobs SET status=?, exit_code=?, stdout=?, stderr=?, truncated=?, error=?, finished_at=? WHERE job_id=?",
            (final_status, proc.returncode, out_s, err_s, trunc_flag, redact(err_msg), time.time(), job_id),
        )
    except Exception as exc:
        log.exception("Job %s error", job_id)
        _db_exec("UPDATE jobs SET status='failed', error=?, finished_at=? WHERE job_id=?", (redact(str(exc)), time.time(), job_id))
    finally:
        with _JOBS_LOCK:
            _RUNNING_PROCS.pop(job_id, None)
        _signal_job_event(job_id)
        _JOB_SEMAPHORE.release()


def _extract_rg_match_path(line: str) -> str | None:
    """Extract matched file path prefix from `rg --no-heading --with-filename --line-number` output."""
    m = re.match(r"^([A-Za-z]:[^:\r\n]+|[^:\r\n]+):\d+:", line)
    if m:
        return m.group(1)
    return None


def _is_rg_line_allowed(line: str, base_dir: Path, *, base_root: Path | None = None) -> bool:
    eff_root = base_root if base_root is not None else get_workspace_root()
    raw_p = _extract_rg_match_path(line)
    if not raw_p:
        return True
    try:
        p = Path(raw_p)
        if not p.is_absolute():
            p = base_dir / p
        res = p.resolve(strict=False)
        rel = res.relative_to(eff_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        return not _is_sensitive_path(res, rel_posix, base_root=eff_root)
    except (ValueError, OSError):
        return False


def _resolve_and_format_rg_path(raw_p: str, base_root: Path, root_prefix: str) -> str | None:
    """Validate an rg-emitted path against base_root + sensitive rules and format with @mount prefix."""
    try:
        p = Path(raw_p)
        if not p.is_absolute():
            p = base_root / p
        res = p.resolve(strict=False)
        rel = res.relative_to(base_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix or _is_sensitive_path(res, rel_posix, base_root=base_root):
            return None
        return f"{root_prefix}/{rel_posix}" if root_prefix else rel_posix
    except (ValueError, OSError):
        return None


def _normalize_rg_output_line(
    line: str,
    base_root: Path,
    root_prefix: str,
    *,
    output_mode: str = "content",
    context_lines: int = 0,
) -> str | None:
    """Validate and normalize one rg output line consistently with Python fallback (@mount/rel:...)."""
    if output_mode == "files_with_matches":
        disp = _resolve_and_format_rg_path(line.strip(), base_root, root_prefix)
        return redact(disp) if disp else None

    if output_mode == "count":
        m = re.match(r"^(.+):(\d+)$", line)
        if not m:
            return None
        disp = _resolve_and_format_rg_path(m.group(1), base_root, root_prefix)
        return f"{redact(disp)}:{m.group(2)}" if disp else None

    if line == "--":
        return "--"

    m = re.match(r"^([A-Za-z]:[^:\r\n]+|[^:\r\n]+):(\d+):(.*)$", line)
    if m:
        disp = _resolve_and_format_rg_path(m.group(1), base_root, root_prefix)
        if not disp:
            return None
        return f"{disp}:{m.group(2)}:{redact(m.group(3))}"

    if context_lines > 0:
        # Context lines use `<path>-<lineno>-<text>`. Scan candidates to support hyphens in filenames/dirs.
        for cm in re.finditer(r"-(\d+)-", line):
            cand_p = line[: cm.start()]
            if not cand_p:
                continue
            disp = _resolve_and_format_rg_path(cand_p, base_root, root_prefix)
            if disp:
                cand_full = Path(cand_p) if Path(cand_p).is_absolute() else (base_root / cand_p)
                if cand_full.is_file():
                    return f"{disp}-{cm.group(1)}-{redact(line[cm.end():])}"
        # Fallback if file vanished mid-scan
        cm_first = re.match(r"^(.+?)-(\d+)-(.*)$", line)
        if cm_first:
            disp = _resolve_and_format_rg_path(cm_first.group(1), base_root, root_prefix)
            if disp:
                return f"{disp}-{cm_first.group(2)}-{redact(cm_first.group(3))}"
    return None


def _expand_simple_braces(glob_pat: str) -> list[str]:
    """Expand a single non-nested `{a,b}` brace group (max 16 branches) for Python fallback globs."""
    m = re.search(r"\{([^{}]+)\}", glob_pat)
    if not m:
        return [glob_pat]
    alts = [a.strip() for a in m.group(1).split(",") if a.strip()][:16]
    if not alts:
        return [glob_pat]
    prefix = glob_pat[: m.start()]
    suffix = glob_pat[m.end() :]
    return [f"{prefix}{alt}{suffix}" for alt in alts]


def _matches_search_glob(name: str, rel_from_target: str, rel_posix: str, glob_pat: str) -> bool:
    if not glob_pat:
        return True
    raw = glob_pat.replace("\\", "/").strip()
    if raw.startswith("./"):
        raw = raw[2:]
    if not raw:
        return True
    negate = False
    if raw.startswith("!"):
        negate = True
        raw = raw[1:]
        if not raw:
            return True

    patterns: list[str] = []
    for expanded in _expand_simple_braces(raw):
        patterns.append(expanded)
        if "/**/" in expanded:
            patterns.append(expanded.replace("/**/", "/"))
        if expanded.startswith("**/"):
            patterns.append(expanded[3:])

    has_slash = "/" in raw
    candidates = (rel_from_target, rel_posix) if has_slash else (name, rel_from_target)
    matched = any(fnmatch.fnmatch(cand, pat) for pat in patterns for cand in candidates)
    return (not matched) if negate else matched


def _python_search_files(
    resolved: Path,
    pattern: str,
    glob_pat: str,
    max_results: int,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
    output_mode: str = "content",
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> tuple[list[str], bool]:
    """Built-in pure-Python fallback for POST /v1/files/search when ripgrep (rg) is unavailable."""
    eff_root = base_root if base_root is not None else get_workspace_root()
    base_root = eff_root
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        regex = re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid search regex pattern: {exc}") from exc

    ctx_n = max(0, min(3, int(context_lines))) if output_mode == "content" else 0
    deadline = time.monotonic() + MAX_PY_SEARCH_TIMEOUT_S
    matches: list[str] = []
    scanned_files = 0
    truncated = False

    def _fmt_rel(rel_posix: str) -> str:
        return f"{root_prefix}/{rel_posix}" if root_prefix else rel_posix

    def _fmt_snippet(ln: str) -> str:
        safe_ln = redact(ln)
        return (
            safe_ln[:MAX_PY_SEARCH_PREVIEW_CHARS] + "..."
            if len(safe_ln) > MAX_PY_SEARCH_PREVIEW_CHARS
            else safe_ln
        )

    def _scan_one_file(file_path: Path, rel_from_target: str, rel_posix: str) -> None:
        nonlocal scanned_files, truncated
        if len(matches) >= max_results or time.monotonic() >= deadline:
            truncated = True
            return
        if _is_link_or_junction(file_path):
            return
        try:
            st = os.stat(file_path)
        except OSError:
            return
        if st.st_nlink > 1 or st.st_size > MAX_PY_SEARCH_FILE_BYTES:
            return
        if glob_pat and not _matches_search_glob(file_path.name, rel_from_target, rel_posix, glob_pat):
            return

        scanned_files += 1
        file_hits = 0
        in_pem = False
        disp_rel = _fmt_rel(rel_posix)
        try:
            with open(file_path, "rb") as fh:
                head = fh.read(4096)
                if b"\x00" in head:
                    return
                fh.seek(0)
                if ctx_n > 0:
                    all_lines: list[tuple[int, str, bool]] = []
                    hit_indices: list[int] = []
                    for lineno, raw_ln in enumerate(fh, 1):
                        if (lineno & 255) == 0 and time.monotonic() >= deadline:
                            truncated = True
                            return
                        ln = _decode_bytes(raw_ln).rstrip("\r\n")
                        has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
                        has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
                        if has_begin:
                            in_pem = True
                        is_pem = in_pem or has_begin or has_end
                        all_lines.append((lineno, ln, is_pem))
                        if is_pem:
                            if has_end:
                                in_pem = False
                            continue
                        if regex.search(ln[:MAX_PY_SEARCH_LINE_CHARS]):
                            hit_indices.append(len(all_lines) - 1)
                            file_hits += 1
                            if file_hits >= 20:
                                break
                    if not hit_indices:
                        return
                    emitted: set[int] = set()
                    hit_set = set(hit_indices)
                    for hi in hit_indices:
                        lo_i = max(0, hi - ctx_n)
                        hi_i = min(len(all_lines) - 1, hi + ctx_n)
                        for idx_i in range(lo_i, hi_i + 1):
                            if idx_i in emitted:
                                continue
                            emitted.add(idx_i)
                            lno, ltxt, lpem = all_lines[idx_i]
                            if lpem:
                                continue
                            sep = ":" if idx_i in hit_set else "-"
                            matches.append(f"{disp_rel}{sep}{lno}{sep}{_fmt_snippet(ltxt)}")
                            if len(matches) >= max_results:
                                truncated = True
                                return
                    return

                for lineno, raw_ln in enumerate(fh, 1):
                    if (lineno & 255) == 0 and time.monotonic() >= deadline:
                        truncated = True
                        return
                    ln = _decode_bytes(raw_ln).rstrip("\r\n")
                    has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
                    has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
                    if has_begin:
                        in_pem = True
                    if in_pem or has_begin or has_end:
                        if has_end:
                            in_pem = False
                        continue
                    if regex.search(ln[:MAX_PY_SEARCH_LINE_CHARS]):
                        file_hits += 1
                        if output_mode == "files_with_matches":
                            matches.append(disp_rel)
                            if len(matches) >= max_results:
                                truncated = True
                            return
                        if output_mode == "content":
                            matches.append(f"{disp_rel}:{lineno}:{_fmt_snippet(ln)}")
                            if file_hits >= 20 or len(matches) >= max_results:
                                if len(matches) >= max_results:
                                    truncated = True
                                return
                if output_mode == "count" and file_hits > 0:
                    matches.append(f"{disp_rel}:{file_hits}")
                    if len(matches) >= max_results:
                        truncated = True
        except OSError:
            return

    if resolved.is_file():
        rel_posix = resolved.relative_to(base_root).as_posix()
        if not _is_sensitive_path(resolved, rel_posix, base_root=base_root):
            _scan_one_file(resolved, resolved.name, rel_posix)
        return matches, truncated

    stack: list[Path] = [resolved]
    while stack:
        if len(matches) >= max_results or scanned_files >= MAX_PY_SEARCH_FILES or time.monotonic() >= deadline:
            truncated = True
            break
        cur = stack.pop()
        try:
            children = sorted(cur.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except OSError:
            continue
        subdirs: list[Path] = []
        for child in children:
            if len(matches) >= max_results or scanned_files >= MAX_PY_SEARCH_FILES or time.monotonic() >= deadline:
                truncated = True
                break
            if _is_link_or_junction(child):
                continue
            c_res = child.resolve(strict=False)
            try:
                c_rel = c_res.relative_to(base_root).as_posix()
            except ValueError:
                continue
            if _is_sensitive_path(c_res, c_rel, base_root=base_root):
                continue
            if child.is_dir():
                if child.name.lower() in PY_SEARCH_SKIP_DIRS:
                    continue
                subdirs.append(child)
            elif child.is_file():
                try:
                    rel_from_target = c_res.relative_to(resolved).as_posix()
                except ValueError:
                    rel_from_target = c_rel
                _scan_one_file(child, rel_from_target, c_rel)
        for sd in reversed(subdirs):
            stack.append(sd)

    return matches, truncated


def _stream_read_file_slice(resolved: Path, start_line: int, end_line: int) -> tuple[bool, int, list[str]]:
    """Binary-sniff and stream lines with PEM BEGIN..END state tracking from line 1."""
    selected: list[str] = []
    total = 0
    in_pem = False
    with open(resolved, "rb") as fh:
        head = fh.read(4096)
        if b"\x00" in head:
            return False, 0, []
        fh.seek(0)
        for raw_ln in fh:
            total += 1
            ln = _decode_bytes(raw_ln).rstrip("\r\n")
            has_begin = bool(cfg.PEM_BEGIN_RE.search(ln))
            has_end = bool(cfg.PEM_END_RE.search(ln))
            if has_begin:
                in_pem = True
            if start_line <= total <= end_line:
                if in_pem or has_begin or has_end:
                    selected.append("[REDACTED_SECRET]")
                else:
                    selected.append(ln)
            if has_end:
                in_pem = False
    return True, total, selected


def _atomic_write_bytes(resolved: Path, out_bytes: bytes) -> None:
    resolved.parent.mkdir(parents=True, exist_ok=True)
    orig_mode: int | None = None
    if os.name != "nt":
        try:
            if resolved.exists() and not resolved.is_symlink():
                orig_mode = stat.S_IMODE(resolved.stat().st_mode)
        except OSError:
            orig_mode = None
    tmp = resolved.with_name(f".{resolved.name}.tmp.{secrets.token_hex(6)}")
    try:
        with tmp.open("wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        if orig_mode is not None:
            try:
                os.chmod(tmp, orig_mode)
            except OSError:
                pass
        os.replace(tmp, resolved)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _checkpoint_sensitive_filter(target: Path) -> bool:
    """Return True if target is sensitive, protected, or outside active workspace/mounts."""
    try:
        if _is_link_or_junction(target):
            return True
        resolved = target.resolve(strict=False)
        ws = get_workspace_root()
        matched_root: Path | None = None
        try:
            resolved.relative_to(ws)
            matched_root = ws
        except ValueError:
            for m in RUNTIME.get_extra_mounts():
                eroot = m["path"]
                try:
                    resolved.relative_to(eroot)
                    matched_root = eroot
                    break
                except ValueError:
                    continue
        if matched_root is None:
            return True
        rel = resolved.relative_to(matched_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix:
            return True
        return _is_sensitive_path(resolved, rel_posix, base_root=matched_root)
    except Exception:
        return True


def _checkpoint_path_validator(target: Path) -> bool:
    """Validate that a checkpoint target stays inside live workspace or a writable (:rw) mount with safe ancestors."""
    try:
        if runtime_extras._has_link_or_junction_ancestor(target):
            return False
        resolved = target.resolve(strict=False)
        ws = get_workspace_root()
        matched_root: Path | None = None
        matched_prefix = ""
        try:
            resolved.relative_to(ws)
            matched_root = ws
        except ValueError:
            for m in RUNTIME.get_extra_mounts():
                if str(m.get("mode", "rw")) == "ro":
                    continue
                eroot = m["path"]
                try:
                    resolved.relative_to(eroot)
                    matched_root = eroot
                    matched_prefix = f"@{m['alias']}"
                    break
                except ValueError:
                    continue
        if matched_root is None:
            return False
        rel = resolved.relative_to(matched_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix:
            return False
        if _is_sensitive_path(resolved, rel_posix, base_root=matched_root):
            return False
        low_rel = rel_posix.lower()
        if not matched_prefix and low_rel in _active_write_protected_root_files():
            return False
        if PROTECT_SUBDIR_GOVERNANCE:
            if resolved.name.lower() in SUBDIR_GOVERNANCE_NAMES or any(
                low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
            ):
                return False
        return True
    except Exception:
        return False


SHUTDOWN_EVENT = asyncio.Event()
NOTIFY_HUB = mcp_server.MCPNotificationHub()
CHECKPOINTS = runtime_extras.CheckpointStore(
    STATE_DIR,
    redact_fn=redact,
    path_validator=_checkpoint_path_validator,
    sensitive_filter=_checkpoint_sensitive_filter,
)
PROCS = runtime_extras.PersistentProcessManager(
    max_procs=5,
    kill_tree_fn=_kill_proc_tree,
    env_fn=lambda base_root=None: _safe_subprocess_env(for_internal_tool=False, base_root=base_root),
    redact_fn=redact,
    clean_fn=code_tools.clean_terminal_output,
)
MCP_HUB = mcp_hub.McpHub(
    HOME_DIR,
    workspace_root=get_workspace_root,
    safe_env_fn=lambda: _safe_subprocess_env(for_internal_tool=False),
    redact_fn=redact,
    kill_tree_fn=_kill_proc_tree,
    on_tools_changed=NOTIFY_HUB.notify_tools_changed,
)


def _decode_file_preserving_meta(raw: bytes) -> tuple[str, str, str, bool]:
    """Decode text file bytes returning `(lf_text, native_eol, encoding, has_utf8_bom)`."""
    if b"\x00" in raw[:4096]:
        raise ValueError("Binary file cannot be patched")
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    if has_bom:
        decoded = raw[3:].decode("utf-8")
        encoding = "utf-8"
    else:
        try:
            decoded = raw.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            decoded = raw.decode("gb18030", errors="replace")
            encoding = "gb18030"
    crlf_cnt = decoded.count("\r\n")
    lf_only_cnt = decoded.count("\n") - crlf_cnt
    native_eol = "\r\n" if (crlf_cnt > 0 and crlf_cnt >= lf_only_cnt) else "\n"
    lf_text = decoded.replace("\r\n", "\n")
    return lf_text, native_eol, encoding, has_bom


def _encode_file_preserving_meta(lf_text: str, native_eol: str, encoding: str, has_bom: bool) -> bytes:
    out_text = lf_text.replace("\n", "\r\n") if native_eol == "\r\n" else lf_text
    try:
        encoded = out_text.encode(encoding)
    except UnicodeEncodeError:
        encoded = out_text.encode("utf-8")
    return (b"\xef\xbb\xbf" + encoded) if has_bom else encoded


class _PatchPlanError(Exception):
    def __init__(self, status: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.hint = hint


def _plan_single_file_patch(raw_path: str, edits: Any) -> dict[str, Any]:
    if not isinstance(edits, list) or not edits:
        raise _PatchPlanError(400, f"edits must be a non-empty list ({raw_path})")
    resolved, rel = resolve_workspace_path(raw_path, for_write=True, must_exist=True)
    if not resolved.is_file():
        raise _PatchPlanError(400, f"Target path is not a regular file: {rel}")
    st_size = resolved.stat().st_size
    if st_size > MAX_FILE_PATCH_BYTES:
        raise _PatchPlanError(
            413,
            f"File exceeds {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB patch limit ({st_size} bytes): {rel}",
            hint=f"Patch files <= {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB, or split large generated assets before editing.",
        )
    raw = resolved.read_bytes()
    text, native_eol, encoding, has_bom = _decode_file_preserving_meta(raw)
    for idx, ed in enumerate(edits):
        if not isinstance(ed, dict):
            raise _PatchPlanError(400, f"invalid edit at index {idx} in {rel}: must be an object")
        target, replacement = ed.get("target"), ed.get("replacement")
        if not isinstance(target, str) or not isinstance(replacement, str) or not target:
            raise _PatchPlanError(400, f"invalid edit at index {idx} in {rel}")
        norm_target = target.replace("\r\n", "\n")
        norm_repl = replacement.replace("\r\n", "\n")
        cnt = text.count(norm_target)
        if cnt == 0:
            fuzzy_hint = redact(code_tools.find_closest_patch_hint(text, norm_target))
            raise _PatchPlanError(409, f"target not found at index {idx} in {rel}", hint=fuzzy_hint)
        if cnt > 1 and not ed.get("replace_all", False):
            raise _PatchPlanError(
                409,
                f"target matched {cnt} times at index {idx} in {rel}",
                hint="Add surrounding context or pass replace_all: true.",
            )
        text = text.replace(norm_target, norm_repl) if ed.get("replace_all", False) else text.replace(norm_target, norm_repl, 1)
        out_probe = _encode_file_preserving_meta(text, native_eol, encoding, has_bom)
        if len(out_probe) > MAX_FILE_PATCH_BYTES:
            raise _PatchPlanError(
                413,
                f"Resulting file exceeds {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB limit at edit index {idx} in {rel}",
                hint=f"Keep patched file size <= {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB.",
            )
    out_bytes = _encode_file_preserving_meta(text, native_eol, encoding, has_bom)
    return {
        "resolved": resolved,
        "rel": rel,
        "orig_bytes": raw,
        "out_bytes": out_bytes,
        "edits_applied": len(edits),
        "eol": "crlf" if native_eol == "\r\n" else "lf",
        "encoding": encoding,
        "bom": has_bom,
    }


def _safe_create_checkpoint(action: str, targets: list[tuple[Path, str]]) -> str | None:
    try:
        cp = CHECKPOINTS.create_checkpoint(action, targets, sensitive_filter=_checkpoint_sensitive_filter)
        return str(cp["id"]) if cp else None
    except Exception as exc:
        log.warning("Checkpoint creation failed for %s: %s", action, exc)
        return None


@functools.lru_cache(maxsize=4)
def _detect_shell_dialect_for_bin(bin_path: str) -> str:
    if os.name == "nt":
        name = Path(bin_path).name.lower() if bin_path else ""
        if name in ("pwsh.exe", "pwsh"):
            ver = ""
            try:
                cp = subprocess.run(
                    [bin_path, "--version"],
                    capture_output=True,
                    timeout=1.5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if cp.returncode == 0:
                    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", _decode_bytes(cp.stdout).strip())
                    if m:
                        ver = m.group(1)
            except Exception:
                pass
            ver_tag = f" {ver}" if ver else " 7+"
            return f"PowerShell{ver_tag} (pwsh; supports '&&' and ';' with UTF-8)"
        return "Windows PowerShell 5.1 (use ';' not '&&'; avoid bash-only syntax)"
    base_name = Path(bin_path).name.lower() if bin_path else "sh"
    if sys.platform == "darwin":
        return f"macOS POSIX {base_name}"
    return f"Linux POSIX {base_name}"


def _get_shell_dialect() -> str:
    ws = get_workspace_root()
    if os.name == "nt":
        ps_bin = (
            cfg.find_executable_safe(("pwsh.exe",), exclude_dirs=(ws,))
            or cfg.find_executable_safe(("powershell.exe",), exclude_dirs=(ws,))
            or ""
        )
        return _detect_shell_dialect_for_bin(ps_bin)
    sh_bin = cfg.find_executable_safe(("bash", "sh"), exclude_dirs=(ws,)) or "sh"
    return _detect_shell_dialect_for_bin(sh_bin)


_KNOWN_DEV_PORTS: dict[int, str] = {
    3000: "dev-http",
    3001: "dev-http",
    4173: "vite-preview",
    4200: "angular",
    4321: "astro",
    5000: "flask-dev",
    5173: "vite",
    5174: "vite",
    5432: "postgres",
    6006: "storybook",
    6379: "redis",
    8000: "web-server",
    8080: "web-server",
    8081: "metro-dev",
    8888: "jupyter",
    9000: "dev-server",
    9222: "chrome-cdp",
    9229: "node-inspect",
    11434: "ollama",
}

_FALLBACK_PROBE_PORTS: tuple[int, ...] = (
    3000, 3001, 4173, 5000, 5173, 5174, 5432, 6379, 8000, 8080, 8888, 9222, 11434
)


def _spec_collect_tree(ws: Path, max_entries: int = 60, timeout_sec: float = 1.5) -> dict[str, Any]:
    """Fast breadth-first workspace tree snapshot with internal wall-clock deadline and broad-root shallow cap."""
    cap = max(10, min(120, int(max_entries)))
    broad_root = cfg.is_broad_root_dir(ws)
    max_depth = 1 if broad_root else 2
    deadline = time.monotonic() + max(0.2, min(5.0, float(timeout_sec)))
    skip_dirs_low = {
        ".git", ".worktrees", "node_modules", "__pycache__", ".venv", "venv",
        "dist", "build", "target", "$recycle.bin", "system volume information",
        "recovery", "msocache", "windows", "program files", "program files (x86)",
        "programdata", ".idea", ".vscode", ".claude", ".cache",
    }
    entries: list[dict[str, str]] = []
    seen_entries: set[str] = set()
    truncated = False
    timed_out = False
    q: collections.deque[tuple[Path, int]] = collections.deque([(ws, 1)])

    while q and len(entries) < cap:
        if time.monotonic() >= deadline:
            timed_out = True
            truncated = True
            break
        cur, depth = q.popleft()
        raw_items: list[tuple[bool, str, Path]] = []
        raw_scanned = 0
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    raw_scanned += 1
                    if raw_scanned > 500:
                        truncated = True
                        break
                    if (raw_scanned & 31) == 0 and time.monotonic() >= deadline:
                        timed_out = True
                        truncated = True
                        break
                    name = ent.name
                    low = name.lower()
                    if broad_root and (name.startswith(".") or name.startswith("$") or low in skip_dirs_low):
                        continue
                    try:
                        if ent.is_symlink():
                            continue
                        is_dir = ent.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    child_p = Path(ent.path)
                    if _is_link_or_junction(child_p):
                        continue
                    raw_items.append((is_dir, name, child_p))
        except OSError:
            continue

        raw_items.sort(key=lambda item: (not item[0], item[1].lower()))
        for is_dir, name, child in raw_items:
            if len(entries) >= cap:
                truncated = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                truncated = True
                break
            try:
                c_rel = child.relative_to(ws).as_posix()
            except ValueError:
                continue
            key = os.path.normcase(c_rel)
            if key in seen_entries:
                continue
            if _is_sensitive_path(child, c_rel, base_root=ws):
                continue
            seen_entries.add(key)
            entries.append({"path": c_rel, "type": "dir" if is_dir else "file"})
            if is_dir and depth < max_depth and name.lower() not in skip_dirs_low and not name.startswith("."):
                q.append((child, depth + 1))

    return {
        "count": len(entries),
        "max_depth": max_depth,
        "broad_root": broad_root,
        "truncated": truncated or len(entries) >= cap,
        "timed_out": timed_out,
        "entries": entries,
    }


def _spec_collect_git(ws: Path, timeout_sec: float = 1.5) -> dict[str, Any]:
    if not _is_inside_workspace_git_repo(ws, base_root=ws):
        return {"is_repo": False}
    deadline = time.monotonic() + max(0.5, min(5.0, float(timeout_sec)))
    git_bin = _find_safe_exec(("git.exe", "git") if os.name == "nt" else ("git",), "git")
    env = _safe_subprocess_env(for_internal_tool=False, base_root=ws)
    base_cmd = [git_bin, "--no-pager", "-c", "core.quotepath=false", "-c", "core.pager=cat"]
    timed_out = False

    def _run_g(extra: list[str]) -> tuple[int, str]:
        nonlocal timed_out
        rem = deadline - time.monotonic()
        if rem <= 0.15:
            timed_out = True
            return -1, ""
        try:
            rc, out_b, _ = _run_sync_proc(base_cmd + extra, ws, env, max(1, int(rem + 0.5)))
            return rc, redact(_decode_bytes(out_b).strip())
        except subprocess.TimeoutExpired:
            timed_out = True
            return -1, ""

    rc_st, status_raw = _run_g(["status", "--porcelain=v1", "-b"])
    rc_log, log_out = _run_g(["log", "--oneline", "-n", "5"])

    branch = ""
    status_lines: list[str] = []
    for idx, ln in enumerate(status_raw.splitlines()):
        if idx == 0 and ln.startswith("## "):
            hdr = ln[3:].strip()
            if hdr.startswith("No commits yet on "):
                branch = hdr[len("No commits yet on "):].split("...", 1)[0].strip()
            elif hdr.startswith("HEAD ("):
                branch = "HEAD"
            else:
                branch = hdr.split("...", 1)[0].split(" ", 1)[0].strip()
            continue
        if ln.strip():
            status_lines.append(ln)

    recent_commits = [ln for ln in log_out.splitlines() if ln.strip()][:5]
    head_sha = recent_commits[0].split(" ", 1)[0].strip() if recent_commits else ""
    return {
        "is_repo": rc_st == 0 or rc_log == 0 or bool(head_sha) or bool(branch),
        "branch": branch,
        "head": head_sha,
        "dirty_count": len(status_lines),
        "modified": status_lines[:25],
        "recent_commits": recent_commits,
        "timed_out": timed_out,
    }


def _spec_collect_runtime(eff_shell: bool) -> dict[str, Any]:
    procs_summary: list[dict[str, Any]] = []
    if eff_shell:
        for p in PROCS.list_procs()[:10]:
            procs_summary.append(
                {
                    "proc_id": p.get("proc_id"),
                    "label": p.get("label"),
                    "cwd": p.get("cwd"),
                    "status": p.get("status"),
                    "exit_code": p.get("exit_code"),
                }
            )
    jobs_rows = (
        _db_exec(
            "SELECT job_id, tool, cwd, status, exit_code, created_at, finished_at FROM jobs ORDER BY created_at DESC LIMIT 5",
            (),
            fetchall=True,
        )
        or []
    )
    desktop_clis = [cli for cli in ("agent-desktop",) if shutil.which(cli)] if eff_shell else []
    return {"procs": procs_summary, "recent_jobs": jobs_rows, "desktop_clis": desktop_clis}


_KNOWN_PROCESS_SERVICES: dict[str, str] = {
    "chrome": "chrome",
    "msedge": "edge",
    "firefox": "firefox",
    "node": "node-dev",
    "bun": "bun-dev",
    "deno": "deno-dev",
    "python": "python-dev",
    "pythonw": "python-dev",
    "uvicorn": "uvicorn",
    "ollama": "ollama",
    "postgres": "postgres",
    "redis-server": "redis",
    "mysqld": "mysql",
    "mongod": "mongodb",
    "nginx": "nginx",
    "caddy": "caddy",
    "mihomo": "proxy",
    "clash": "proxy",
    "clash-verge": "proxy",
    "cloudflared": "cloudflared",
    "tailscaled": "tailscale",
    "dockerd": "docker",
    "com.docker.backend": "docker",
    "lm studio": "lm-studio",
    "lmstudio": "lm-studio",
    "code": "vscode",
    "antigravity": "antigravity",
    "magpie-app": "magpie",
    "java": "jvm",
    "javaw": "jvm",
    "go": "go-dev",
}

_WIN_NOISY_EPHEMERAL_PROCS = frozenset(
    {"svchost.exe", "services.exe", "lsass.exe", "wininit.exe", "system", "system idle process"}
)


def _infer_service_from_process(proc_name: str) -> str:
    if not proc_name:
        return ""
    low = proc_name.strip().lower()
    stem = low[:-4] if low.endswith(".exe") else low
    if stem in _KNOWN_PROCESS_SERVICES:
        return _KNOWN_PROCESS_SERVICES[stem]
    for key, label in _KNOWN_PROCESS_SERVICES.items():
        if key in stem:
            return label
    return stem[:32]


def _win_pid_to_image_map() -> dict[int, str]:
    """Fast (~15ms) zero-subprocess Win32 Toolhelp32 PID -> executable basename lookup."""
    if os.name != "nt":
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return {}
        out: dict[int, str] = {}
        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    img = Path(str(pe.szExeFile)).name
                    if img:
                        out[int(pe.th32ProcessID)] = img[:64]
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:
        return {}


def _spec_collect_ports(eff_shell: bool) -> dict[str, Any]:
    """Return safe loopback listening TCP ports (>=1024, strictly excluding BIND_PORT, max 20, zero remote IPs/secrets)."""
    found_ports: set[int] = set()
    port_pids: dict[int, int] = {}
    port_procs: dict[int, str] = {}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    _ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "0.0.0.0", "[::1]", "::1", "[::]", "::", "*", "localhost"})

    def _try_add_host_port(addr: str, *, pid: int | None = None, proc_name: str = "") -> None:
        s = addr.strip()
        if not s or ":" not in s:
            return
        host, port_s = s.rsplit(":", 1)
        host_low = host.strip().lower()
        if host_low not in _ALLOWED_LOOPBACK_HOSTS:
            return
        if not port_s.isdigit():
            return
        p = int(port_s)
        if 1024 <= p <= 65535 and p != BIND_PORT:
            found_ports.add(p)
            if pid and pid > 0 and p not in port_pids:
                port_pids[p] = pid
            if proc_name and p not in port_procs:
                port_procs[p] = proc_name[:64]

    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True,
                timeout=1.5,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                for line in _decode_bytes(proc.stdout).splitlines():
                    parts = line.split()
                    if len(parts) < 4 or parts[0].upper() != "TCP":
                        continue
                    if parts[2].endswith(":0") or (len(parts) >= 4 and parts[3].upper() == "LISTENING"):
                        pid_val = int(parts[4]) if (len(parts) >= 5 and parts[4].isdigit()) else None
                        _try_add_host_port(parts[1], pid=pid_val)
            if port_pids:
                pid_to_img = _win_pid_to_image_map()
                if not pid_to_img:
                    try:
                        tl = subprocess.run(
                            ["tasklist", "/FO", "CSV", "/NH"],
                            capture_output=True,
                            timeout=2.0,
                            creationflags=creationflags,
                        )
                        if tl.returncode == 0:
                            for row in csv.reader(io.StringIO(_decode_bytes(tl.stdout))):
                                if len(row) >= 2 and row[1].strip().isdigit():
                                    img = Path(row[0].strip()).name
                                    if img:
                                        pid_to_img[int(row[1].strip())] = img[:64]
                    except Exception:
                        pass
                for p, pid_v in port_pids.items():
                    img = pid_to_img.get(pid_v, "")
                    if img:
                        port_procs[p] = img
        elif sys.platform == "darwin":
            lsof = shutil.which("lsof")
            if lsof:
                proc = subprocess.run([lsof, "-nP", "-iTCP", "-sTCP:LISTEN"], capture_output=True, timeout=1.5)
                if proc.returncode == 0:
                    for line in _decode_bytes(proc.stdout).splitlines():
                        parts = line.split()
                        pname = parts[0] if parts and parts[0] != "COMMAND" else ""
                        m = re.search(r"TCP\s+(\S+):(\d+)\s+\(LISTEN\)", line)
                        if m:
                            _try_add_host_port(f"{m.group(1)}:{m.group(2)}", proc_name=pname)
        else:
            ss_bin = shutil.which("ss")
            if ss_bin:
                proc = subprocess.run([ss_bin, "-ltnpH"], capture_output=True, timeout=1.5)
                if proc.returncode != 0:
                    proc = subprocess.run([ss_bin, "-ltnH"], capture_output=True, timeout=1.5)
                if proc.returncode == 0:
                    for line in _decode_bytes(proc.stdout).splitlines():
                        parts = line.split()
                        if len(parts) >= 4:
                            pm = re.search(r'users:\(\("([^"]+)"', line)
                            pname = pm.group(1) if pm else ""
                            _try_add_host_port(parts[3], proc_name=pname)
    except Exception:
        pass

    if not found_ports:
        for p in _FALLBACK_PROBE_PORTS:
            if p == BIND_PORT:
                continue
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.06):
                    found_ports.add(p)
            except OSError:
                continue

    running_procs = PROCS.list_procs() if eff_shell else []
    candidates: list[tuple[tuple[int, int], dict[str, Any]]] = []
    for p in sorted(found_ports):
        proc_name = port_procs.get(p, "")
        if os.name == "nt" and p >= 49152 and proc_name.lower() in _WIN_NOISY_EPHEMERAL_PROCS:
            continue
        matched_proc_id: str | None = None
        matched_label: str = ""
        p_token = str(p)
        for pr in running_procs:
            if pr.get("status") == "running" and p_token in str(pr.get("command", "")):
                matched_proc_id = str(pr.get("proc_id") or "")
                matched_label = str(pr.get("label") or "")
                break
        svc = _KNOWN_DEV_PORTS.get(p, "") or _infer_service_from_process(proc_name)
        item: dict[str, Any] = {"port": p, "service": svc}
        if proc_name:
            item["process"] = proc_name
        if matched_proc_id:
            item["proc_id"] = matched_proc_id
        if matched_label:
            item["proc_label"] = matched_label
        prio = 0 if (matched_proc_id or p in _KNOWN_DEV_PORTS) else (1 if p < 49152 else 2)
        candidates.append(((prio, p), item))

    candidates.sort(key=lambda pair: pair[0])
    port_list = [item for _, item in candidates[:20]]
    return {"count": len(port_list), "truncated": len(candidates) > 20, "listening": port_list}


def _spec_collect_hub() -> dict[str, Any]:
    raw = MCP_HUB.get_ui_summary()
    servers: list[dict[str, Any]] = []
    for srv in raw.get("servers", []):
        if not srv.get("enabled"):
            continue
        servers.append(
            {
                "name": srv.get("name"),
                "mode": srv.get("mode"),
                "tool_count": int(srv.get("tool_count") or len(srv.get("tools") or [])),
                "running": bool(srv.get("running", False)),
                "read_only": bool(srv.get("read_only", False)),
            }
        )
    return {"enabled_count": len(servers), "servers": servers}


async def handle_health(request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "").strip()
    setup_req = RUNTIME.is_setup_required()
    if not auth:
        payload: dict[str, Any] = {"ok": True, "service": "task-gateway", "authenticated": False}
        if setup_req:
            payload["setup_required"] = True
        return JSONResponse(payload)
    if setup_req:
        return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": False, "setup_required": True})
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": True})


async def handle_spec(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    snap = RUNTIME.snapshot()
    eff_ro = bool(snap["read_only"])
    eff_shell = bool(snap["allow_shell"]) and not eff_ro
    eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    active_search_engine = "python" if (SEARCH_ENGINE_PREF == "python" or not _find_rg_exec()) else "rg"
    endpoints: dict[str, str] = {
        "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
        "GET /v1/spec": "Authenticated API specification & limits (optional ?include=tree,git,runtime,ports,hub)",
        "GET /v1/files/list": "Query params: path (default '.' or '@mount/...'), depth (1..4)",
        "POST /v1/files/glob": "JSON: {pattern, path='.', max_results=200} -> fast recursive filename/path glob",
        "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50, output_mode='content', context_lines=0, case_sensitive=true}",
        "POST /v1/files/search_batch": "JSON: {queries:[{type:'search'|'glob'|'outline', ...}], max_total_chars=60000} -> 1..8 concurrent queries in 1 roundtrip",
        "POST /v1/files/outline": "JSON: {path, max_symbols=200} -> zero-dep AST/regex code symbol & heading outline",
        "POST /v1/files/read": "JSON: {path, start_line=1, end_line=200, line_numbers=false} -> returns has_more & next_start_line (up to 800 lines)",
        "POST /v1/files/read_batch": "JSON: {items:[{path, start_line=1, end_line=120, line_numbers?}], line_numbers=false} -> read up to 10 slices / 2000 total lines",
        "POST /v1/files/read_image": "JSON: {path} -> read PNG/JPEG/WebP/GIF inside workspace (<=4 MiB, magic-byte verified)",
        "POST /v1/net/local_http": "JSON: {port, path='/', method='GET', headers={}, body=null, timeout_sec=5} -> loopback-only local dev server probe (SSRF-proof)",
        "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
        "GET /jobs": "List recent jobs (?limit=20)",
        "GET /jobs/{job_id}": "Poll live streaming async job status & redacted output (?wait_sec=0..25&stdout_offset=N&stderr_offset=N&tail_chars=N)",
        "GET /v1/checkpoints": "List recent pre-mutation rollback snapshots (?limit=30)",
        "GET /v1/checkpoints/{cp_id}/diff": "Unified redacted diff for a snapshot vs current disk state",
    }
    if not eff_ro:
        endpoints.update(
            {
                "POST /v1/files/patch": "JSON: {path, edits:[...]} or {files:[{path, edits:[...]}]} (up to 4 MiB; preserves CRLF/BOM/encoding; auto-checkpoint)",
                "POST /v1/files/patch_multi": "JSON: {files:[{path, edits:[...]}]} -> atomic multi-file patch with rollback (validates all before writing any; auto-checkpoint)",
                "POST /v1/files/write": "JSON: {path, content, overwrite=false} (up to 2 MiB default; auto-checkpoint)",
                "POST /v1/files/move": "JSON: {src, dst, overwrite=false} -> rename/move inside workspace (auto-checkpoint)",
                "POST /v1/files/delete": "JSON: {path, allow_empty_dir=false, recursive=false} -> delete file, empty dir, or safe subtree (auto-checkpoint)",
                "POST /v1/checkpoints/{cp_id}/restore": "Atomically roll back files captured in a checkpoint",
                "POST /jobs": "Async allowlisted job (<=600s, wait_sec 0..25 event-driven): {tool, args:[], cwd='.', timeout_sec=300, wait_sec=0}",
                "POST /jobs/{job_id}/cancel": "Terminate running async job",
            }
        )
    allowed_tools = (
        ["git", "rg", "session_sync", "wt"]
        if eff_ro
        else [
            "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
            "go_test", "cargo_check", "session_sync", "wt",
        ]
    )
    try:
        mcp_tool_names = mcp_server.list_effective_tool_names(
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
        )
    except TypeError:
        mcp_tool_names = mcp_server.list_effective_tool_names(allow_shell=eff_shell, read_only=eff_ro)
    bridged_names = [t["name"] for t in MCP_HUB.list_exposed_tools(read_only=eff_ro)]
    if eff_shell:
        endpoints["POST /v1/shell"] = "Sync workspace-jailed shell command (<=30s; pure sleep rejected): {command, cwd='.', timeout_sec=20}"
        endpoints["POST /v1/procs/start"] = "Start persistent dev server / interactive process: {command, cwd='.', label='', ready_pattern='', wait_port=0, wait_timeout_sec=0}"
        endpoints["POST /v1/procs/read"] = "Read incremental output by monotonic cursor: {proc_id, cursor=0, max_chars=16000, wait_sec=0..25, wait_pattern=''}"
        endpoints["POST /v1/procs/write"] = "Write stdin or send Ctrl+C to a persistent process: {proc_id, input='', send_ctrl_c=false, wait_sec=0..15, wait_pattern=''}"
        endpoints["GET /v1/procs/list"] = "List running and recent persistent processes"
        endpoints["POST /v1/procs/stop"] = "Stop a persistent process tree: {proc_id}"
        allowed_tools.append("shell")
    if eff_desktop:
        endpoints["POST /v1/desktop/handoff"] = "Opt-in local desktop handoff: {action:'open_url'|'open_file'|'notify'|'clipboard_write'|'clipboard_read', ...}"

    spec_payload: dict[str, Any] = {
        "ok": True,
        "version": mcp_server.MCP_SERVER_VERSION,
        "os": sys.platform,
        "shell_dialect": _get_shell_dialect(),
        "security_profile": snap["security_profile"],
        "workspace_root": str(snap["workspace_root"]),
        "extra_roots": {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]},
        "extra_mounts": [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]],
        "search_engine": active_search_engine,
        "read_only": eff_ro,
        "writes_paused": _is_writes_paused(),
        "allow_shell": eff_shell,
        "allow_desktop_handoff": eff_desktop,
        "desktop_handoff_enabled": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "mcp_endpoint": "/mcp",
        "oauth_metadata": "/.well-known/oauth-protected-resource",
        "mcp_tools": mcp_tool_names + bridged_names,
        "endpoints": endpoints,
        "allowed_tools": allowed_tools,
        "git_allowed_subcommands": sorted(_active_git_allowed_subcommands()),
        "npm_bun_allowed_scripts": sorted(NPM_BUN_ALLOWED_SCRIPTS),
        "limits": {
            "max_request_body_bytes": MAX_REQUEST_BODY_BYTES,
            "max_read_lines": MAX_READ_LINES,
            "max_batch_read_items": MAX_BATCH_READ_ITEMS,
            "max_batch_read_total_lines": MAX_BATCH_READ_TOTAL_LINES,
            "max_read_file_bytes": MAX_READ_FILE_BYTES,
            "max_image_read_bytes": MAX_IMAGE_READ_BYTES,
            "max_file_write_bytes": MAX_FILE_WRITE_BYTES,
            "max_file_patch_bytes": MAX_FILE_PATCH_BYTES,
            "max_multi_patch_files": MAX_MULTI_PATCH_FILES,
            "max_output_chars": MAX_OUTPUT_CHARS,
            "max_sync_timeout": MAX_SYNC_TIMEOUT,
            "max_job_timeout": MAX_JOB_TIMEOUT,
            "max_wait_sec": 25,
            "max_concurrent_sync": MAX_CONCURRENT_SYNC,
            "max_concurrent_jobs": MAX_CONCURRENT_JOBS,
            "max_queued_jobs": MAX_QUEUED_JOBS,
        },
    }

    include_raw = (request.query_params.get("include") or "").strip()
    if include_raw:
        requested = [s.strip().lower() for s in include_raw.split(",") if s.strip()]
        valid_sections = ("tree", "git", "runtime", "ports", "hub")
        wanted = [s for s in dict.fromkeys(requested) if s in valid_sections]
        ws = snap["workspace_root"]
        try:
            tree_max = max(10, min(120, int(request.query_params.get("tree_max_entries", "60"))))
        except ValueError:
            tree_max = 60

        async def _run_section(sec_name: str) -> tuple[str, dict[str, Any]]:
            try:
                if sec_name == "tree":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_tree, ws, tree_max, 1.5), timeout=2.5)
                elif sec_name == "git":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_git, ws, 1.5), timeout=2.5)
                elif sec_name == "runtime":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_runtime, eff_shell), timeout=2.5)
                elif sec_name == "ports":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_ports, eff_shell), timeout=2.5)
                elif sec_name == "hub":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_hub), timeout=2.5)
                else:
                    return sec_name, {"ok": False, "error": f"Unknown section: {sec_name}"}
                return sec_name, data
            except asyncio.TimeoutError:
                return sec_name, {"ok": False, "timed_out": True, "error": f"Section '{sec_name}' timed out (>2.5s)"}
            except Exception as exc:
                return sec_name, {"ok": False, "error": redact(str(exc))}

        if wanted:
            task_map = {s: asyncio.create_task(_run_section(s)) for s in wanted}
            done_tasks, pending_tasks = await asyncio.wait(task_map.values(), timeout=3.0)
            for t in pending_tasks:
                t.cancel()
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)
            for sec_name, task in task_map.items():
                if task in done_tasks and not task.cancelled():
                    try:
                        _, sec_data = task.result()
                        spec_payload[sec_name] = sec_data
                    except Exception as exc:
                        spec_payload[sec_name] = {"ok": False, "error": redact(str(exc))}
                else:
                    spec_payload[sec_name] = {
                        "ok": False,
                        "timed_out": True,
                        "error": f"Section '{sec_name}' timed out (>3.0s budget)",
                    }

    return JSONResponse(spec_payload)


async def handle_files_list(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
            request.query_params.get("path", "."), must_exist=True
        )
        if not resolved.is_dir():
            return _error_json(400, "Target path is not a directory")
        entries: list[dict[str, str]] = []
        seen_entries: set[str] = set()
        skip_dirs = {".git", ".worktrees", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target"}
        timed_out_flag = [False]
        truncated_flag = [False]

        def _walk_bfs(start_dir: Path) -> None:
            deadline = time.monotonic() + 3.0
            q: collections.deque[tuple[Path, int]] = collections.deque([(start_dir, 1)])
            while q and len(entries) < 300:
                if time.monotonic() >= deadline:
                    timed_out_flag[0] = True
                    truncated_flag[0] = True
                    break
                cur, d = q.popleft()
                raw_items: list[tuple[bool, str, Path]] = []
                scanned = 0
                try:
                    with os.scandir(cur) as it:
                        for ent in it:
                            scanned += 1
                            if scanned > 1000:
                                truncated_flag[0] = True
                                break
                            if (scanned & 63) == 0 and time.monotonic() >= deadline:
                                timed_out_flag[0] = True
                                truncated_flag[0] = True
                                break
                            try:
                                if ent.is_symlink():
                                    continue
                                is_dir = ent.is_dir(follow_symlinks=False)
                            except OSError:
                                continue
                            child_p = Path(ent.path)
                            if _is_link_or_junction(child_p):
                                continue
                            raw_items.append((is_dir, ent.name, child_p))
                except OSError:
                    continue
                raw_items.sort(key=lambda item: (not item[0], item[1].lower()))
                for is_dir, name, child in raw_items:
                    if len(entries) >= 300:
                        truncated_flag[0] = True
                        break
                    if time.monotonic() >= deadline:
                        timed_out_flag[0] = True
                        truncated_flag[0] = True
                        break
                    try:
                        c_rel = child.relative_to(base_root).as_posix()
                    except ValueError:
                        continue
                    if _is_sensitive_path(child, c_rel, base_root=base_root):
                        continue
                    disp = f"{root_prefix}/{c_rel}" if root_prefix else c_rel
                    key = os.path.normcase(disp)
                    if key in seen_entries:
                        continue
                    seen_entries.add(key)
                    entries.append({"path": disp, "type": "dir" if is_dir else "file"})
                    if is_dir and d < depth and name not in skip_dirs:
                        q.append((child, d + 1))

        await asyncio.to_thread(_walk_bfs, resolved)
        audit_event(ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
        resp_body: dict[str, Any] = {
            "ok": True,
            "path": rel,
            "count": len(entries),
            "truncated": truncated_flag[0] or len(entries) >= 300,
            "entries": entries,
        }
        if timed_out_flag[0]:
            resp_body["timed_out"] = True
        return JSONResponse(resp_body)
    except PermissionError as e:
        audit_event(ip, "GET", "/v1/files/list", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(400, str(e))


_VALID_SEARCH_OUTPUT_MODES = frozenset({"content", "files_with_matches", "count"})


async def _execute_single_search(
    *,
    pattern: str,
    path_raw: str = ".",
    glob_pat: str = "",
    max_results: int = 50,
    output_mode: str = "content",
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> dict[str, Any]:
    if not pattern:
        raise ValueError("pattern is required")
    if glob_pat and (glob_pat.startswith("-") or "\x00" in glob_pat):
        raise ValueError("Invalid glob pattern (must not start with '-' or contain NUL bytes)")
    mode = (output_mode or "content").strip().lower()
    if mode not in _VALID_SEARCH_OUTPUT_MODES:
        raise ValueError(f"Invalid output_mode {output_mode!r}; expected one of: content, files_with_matches, count")
    ctx_n = max(0, min(3, int(context_lines or 0))) if mode == "content" else 0
    cap = max(1, min(200, int(max_results or 50)))
    resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(path_raw or ".", must_exist=True)

    rg_bin = None if SEARCH_ENGINE_PREF == "python" else _find_rg_exec()
    if SEARCH_ENGINE_PREF == "rg" and not rg_bin:
        raise RuntimeError("ripgrep (rg) not found on PATH while TASK_GATEWAY_SEARCH_ENGINE=rg")

    engine = "python"
    filtered: list[str] = []
    truncated = False
    if rg_bin:
        cmd: list[str] = [rg_bin]
        if mode == "files_with_matches":
            cmd.append("--files-with-matches")
        elif mode == "count":
            cmd.extend(["--count", "--with-filename"])
        else:
            cmd.extend(
                [
                    "--no-heading",
                    "--with-filename",
                    "--line-number",
                    "--max-columns=2048",
                    "--max-columns-preview",
                    "--max-count",
                    "20",
                ]
            )
            if ctx_n > 0:
                cmd.extend(["-C", str(ctx_n)])
        if not case_sensitive:
            cmd.append("-i")
        if glob_pat:
            cmd.extend(["--glob", glob_pat])
        cmd.extend(_RG_DENY_IGLOBS)
        try:
            rel_target = "." if resolved == base_root else resolved.relative_to(base_root).as_posix()
        except ValueError:
            rel_target = str(resolved)
        cmd.extend(["--", pattern, rel_target])

        try:
            async with _get_sync_semaphore():
                _, out_b, _ = await asyncio.to_thread(
                    _run_sync_proc,
                    cmd,
                    base_root,
                    _safe_subprocess_env(),
                    20,
                )
            raw_lines = [ln for ln in _decode_bytes(out_b).splitlines() if ln.strip()]
            allowed_lines: list[str] = []
            for ln in raw_lines:
                norm = _normalize_rg_output_line(
                    ln,
                    base_root,
                    root_prefix,
                    output_mode=mode,
                    context_lines=ctx_n,
                )
                if norm is not None:
                    allowed_lines.append(norm)
            truncated = len(allowed_lines) > cap
            filtered = allowed_lines[:cap]
            engine = "rg"
        except FileNotFoundError:
            if SEARCH_ENGINE_PREF == "rg":
                raise
            rg_bin = None

    if not rg_bin:
        async with _get_sync_semaphore():
            filtered, truncated = await asyncio.to_thread(
                _python_search_files,
                resolved,
                pattern,
                glob_pat,
                cap,
                base_root=base_root,
                root_prefix=root_prefix,
                output_mode=mode,
                context_lines=ctx_n,
                case_sensitive=case_sensitive,
            )
        engine = "python"

    return {
        "ok": True,
        "path": rel,
        "engine": engine,
        "output_mode": mode,
        "context_lines": ctx_n,
        "count": len(filtered),
        "truncated": truncated,
        "matches": filtered,
    }


async def handle_files_search(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        pattern = str(body.get("pattern", "")).strip()
        if not pattern:
            return _error_json(400, "pattern is required")
        glob_pat = str(body.get("glob", "")).strip()
        if glob_pat and (glob_pat.startswith("-") or "\x00" in glob_pat):
            return _error_json(
                400,
                "Invalid glob pattern",
                hint="Pass a plain glob like '*.py' or 'src/**/*.ts' without leading '-' or NUL bytes.",
            )
        max_results = max(1, min(200, int(body.get("max_results", 50))))
        output_mode = str(body.get("output_mode", "content") or "content").strip().lower()
        context_lines = int(body.get("context_lines", 0) or 0)
        case_sensitive = bool(body.get("case_sensitive", True))
        path_raw = str(body.get("path", ".") or ".")

        res = await _execute_single_search(
            pattern=pattern,
            path_raw=path_raw,
            glob_pat=glob_pat,
            max_results=max_results,
            output_mode=output_mode,
            context_lines=context_lines,
            case_sensitive=case_sensitive,
        )
        audit_event(
            ip,
            "POST",
            "/v1/files/search",
            200,
            {
                "path": res["path"],
                "pattern": redact(pattern)[:120],
                "engine": res["engine"],
                "output_mode": res["output_mode"],
                "matches": res["count"],
            },
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/search", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT and is not sensitive."))
    except RuntimeError as e:
        return _error_json(
            400,
            str(e),
            hint="Install ripgrep (rg) or leave TASK_GATEWAY_SEARCH_ENGINE=auto to use the built-in Python fallback.",
        )
    except ValueError as e:
        return _error_json(400, str(e), hint="Check that pattern is a valid regex and parameters are well-formed.")
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_search_batch(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        queries = body.get("queries")
        if not isinstance(queries, list) or not queries:
            return _error_json(400, "'queries' must be a non-empty list of 1..8 search/glob/outline query objects")
        if len(queries) > 8:
            return _error_json(400, "Too many batch search queries (max 8)")
        max_total_chars = max(2000, min(120000, int(body.get("max_total_chars", 60000) or 60000)))

        async def _run_one(idx: int, q: Any) -> dict[str, Any]:
            if not isinstance(q, dict):
                return {"ok": False, "index": idx, "error": "query item must be an object"}
            qtype = str(q.get("type", "search") or "search").strip().lower()
            try:
                if qtype == "search":
                    pat = str(q.get("pattern", "")).strip()
                    res = await _execute_single_search(
                        pattern=pat,
                        path_raw=str(q.get("path", ".") or "."),
                        glob_pat=str(q.get("glob", "") or "").strip(),
                        max_results=max(1, min(100, int(q.get("max_results", 30) or 30))),
                        output_mode=str(q.get("output_mode", "content") or "content"),
                        context_lines=int(q.get("context_lines", 0) or 0),
                        case_sensitive=bool(q.get("case_sensitive", True)),
                    )
                    return {"index": idx, "type": "search", "pattern": redact(pat)[:120], **res}
                if qtype == "glob":
                    pat = str(q.get("pattern", "")).strip()
                    if not pat or "\x00" in pat:
                        return {"ok": False, "index": idx, "type": "glob", "error": "pattern is required"}
                    cap = max(1, min(min(MAX_GLOB_RESULTS, 200), int(q.get("max_results", 30) or 30)))
                    resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                        str(q.get("path", ".") or "."), must_exist=True
                    )
                    if not resolved.is_dir():
                        return {"ok": False, "index": idx, "type": "glob", "error": "Target path is not a directory"}
                    async with _get_sync_semaphore():
                        matches, truncated = await asyncio.to_thread(
                            code_tools.glob_workspace_files,
                            base_root,
                            resolved,
                            pat,
                            max_results=cap,
                            is_sensitive_fn=lambda p, rp: _is_sensitive_path(p, rp, base_root=base_root),
                            is_link_fn=_is_link_or_junction,
                            skip_dirs=PY_SEARCH_SKIP_DIRS,
                            rel_prefix=root_prefix,
                        )
                    return {
                        "ok": True,
                        "index": idx,
                        "type": "glob",
                        "path": rel,
                        "pattern": pat,
                        "count": len(matches),
                        "truncated": truncated,
                        "matches": matches,
                    }
                if qtype == "outline":
                    raw_p = str(q.get("path", "") or "").strip()
                    if not raw_p:
                        return {"ok": False, "index": idx, "type": "outline", "error": "path is required"}
                    max_syms = max(1, min(500, int(q.get("max_symbols", 150) or 150)))
                    resolved, rel = resolve_workspace_path(raw_p, must_exist=True, reject_links=True)
                    if not resolved.is_file():
                        return {"ok": False, "index": idx, "type": "outline", "error": "Target path is not a regular file"}
                    st_size = resolved.stat().st_size
                    if st_size > MAX_OUTLINE_FILE_BYTES:
                        return {
                            "ok": False,
                            "index": idx,
                            "type": "outline",
                            "path": rel,
                            "error": f"File exceeds {MAX_OUTLINE_FILE_BYTES // (1024 * 1024)} MiB outline limit",
                        }

                    def _do_out() -> dict[str, Any] | None:
                        raw = resolved.read_bytes()
                        if b"\x00" in raw[:4096]:
                            return None
                        out = code_tools.extract_code_outline(resolved, _decode_bytes(raw), max_symbols=max_syms)
                        for sym in out["symbols"]:
                            sym["signature"] = redact(str(sym.get("signature", "")))
                        return out

                    async with _get_sync_semaphore():
                        outline = await asyncio.to_thread(_do_out)
                    if outline is None:
                        return {"ok": False, "index": idx, "type": "outline", "path": rel, "error": "Binary file refused"}
                    return {"ok": True, "index": idx, "type": "outline", "path": rel, **outline}
                return {
                    "ok": False,
                    "index": idx,
                    "type": qtype,
                    "error": f"Unsupported query type {qtype!r}; expected 'search', 'glob', or 'outline'",
                }
            except Exception as exc:
                return {"ok": False, "index": idx, "type": qtype, "error": redact(str(exc))}

        raw_results = list(await asyncio.gather(*(_run_one(i, q) for i, q in enumerate(queries))))
        budget_used = 0
        budget_truncated = False
        final_results: list[dict[str, Any]] = []
        for item in raw_results:
            if budget_used >= max_total_chars:
                budget_truncated = True
                final_results.append(
                    {
                        "ok": False,
                        "index": item.get("index"),
                        "type": item.get("type"),
                        "truncated": True,
                        "error": f"max_total_chars budget ({max_total_chars}) exhausted",
                    }
                )
                continue
            rem = max_total_chars - budget_used
            ser = json.dumps(item, ensure_ascii=False)
            if len(ser) > rem:
                budget_truncated = True
                trimmed = dict(item)
                trimmed["truncated"] = True
                if isinstance(trimmed.get("matches"), list):
                    kept: list[str] = []
                    used_m = 256
                    for m_ln in trimmed["matches"]:
                        if used_m + len(str(m_ln)) + 4 > rem:
                            break
                        kept.append(m_ln)
                        used_m += len(str(m_ln)) + 4
                    trimmed["matches"] = kept
                    trimmed["count"] = len(kept)
                elif isinstance(trimmed.get("symbols"), list):
                    kept_s: list[Any] = []
                    used_s = 256
                    for sym in trimmed["symbols"]:
                        s_len = len(json.dumps(sym, ensure_ascii=False)) + 2
                        if used_s + s_len > rem:
                            break
                        kept_s.append(sym)
                        used_s += s_len
                    trimmed["symbols"] = kept_s
                    trimmed["count"] = len(kept_s)
                ser = json.dumps(trimmed, ensure_ascii=False)
                budget_used += len(ser)
                final_results.append(trimmed)
            else:
                budget_used += len(ser)
                final_results.append(item)

        ok_cnt = sum(1 for r in final_results if r.get("ok"))
        audit_event(
            ip,
            "POST",
            "/v1/files/search_batch",
            200,
            {"count": len(queries), "requested": len(queries), "succeeded": ok_cnt, "budget_truncated": budget_truncated},
        )
        return JSONResponse(
            {
                "ok": True,
                "count": len(final_results),
                "succeeded": ok_cnt,
                "budget_truncated": budget_truncated,
                "results": final_results,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_glob(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        pattern = str(body.get("pattern", "")).strip()
        if not pattern or "\x00" in pattern:
            return _error_json(400, "pattern is required (e.g. '**/*.py' or 'src/**/*.{ts,tsx}')")
        max_results = max(1, min(MAX_GLOB_RESULTS, int(body.get("max_results", 200))))
        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(str(body.get("path", ".")), must_exist=True)
        if not resolved.is_dir():
            return _error_json(400, "Target path is not a directory")
        matches, truncated = await asyncio.to_thread(
            code_tools.glob_workspace_files,
            base_root,
            resolved,
            pattern,
            max_results=max_results,
            is_sensitive_fn=lambda p, rp: _is_sensitive_path(p, rp, base_root=base_root),
            is_link_fn=_is_link_or_junction,
            skip_dirs=PY_SEARCH_SKIP_DIRS,
            rel_prefix=root_prefix,
        )
        audit_event(ip, "POST", "/v1/files/glob", 200, {"path": rel, "pattern": pattern[:80], "count": len(matches)})
        return JSONResponse({"ok": True, "path": rel, "pattern": pattern, "count": len(matches), "truncated": truncated, "matches": matches})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/glob", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_outline(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        max_symbols = max(1, min(500, int(body.get("max_symbols", 200))))
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), must_exist=True, reject_links=True)
        if not resolved.is_file():
            return _error_json(400, "Target path is not a regular file")
        st_size = resolved.stat().st_size
        if st_size > MAX_OUTLINE_FILE_BYTES:
            return _error_json(413, f"File exceeds {MAX_OUTLINE_FILE_BYTES // (1024 * 1024)} MiB outline limit ({st_size} bytes)")

        def _do_outline() -> dict[str, Any] | None:
            raw = resolved.read_bytes()
            if b"\x00" in raw[:4096]:
                return None
            text = _decode_bytes(raw)
            out = code_tools.extract_code_outline(resolved, text, max_symbols=max_symbols)
            for sym in out["symbols"]:
                sym["signature"] = redact(str(sym.get("signature", "")))
            return out

        outline = await asyncio.to_thread(_do_outline)
        if outline is None:
            return _error_json(400, "Binary file refused")
        audit_event(ip, "POST", "/v1/files/outline", 200, {"path": rel, "count": outline["count"], "parser": outline["parser"]})
        return JSONResponse({"ok": True, "path": rel, **outline})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/outline", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_read_batch(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        items = body.get("items")
        if not isinstance(items, list) or not items:
            return _error_json(400, "'items' must be a non-empty list of {path, start_line?, end_line?}")
        if len(items) > MAX_BATCH_READ_ITEMS:
            return _error_json(400, f"Too many batch items (max {MAX_BATCH_READ_ITEMS})")
        default_line_numbers = bool(body.get("line_numbers", False))

        def _process_batch() -> list[dict[str, Any]]:
            results: list[dict[str, Any]] = []
            remaining_lines = MAX_BATCH_READ_TOTAL_LINES
            for idx, it in enumerate(items):
                if not isinstance(it, dict):
                    results.append({"ok": False, "index": idx, "error": "item must be an object"})
                    continue
                raw_p = str(it.get("path", "")).strip()
                if not raw_p:
                    results.append({"ok": False, "index": idx, "error": "path is required"})
                    continue
                if remaining_lines <= 0:
                    results.append({"ok": False, "path": raw_p, "error": f"batch line budget ({MAX_BATCH_READ_TOTAL_LINES}) exhausted"})
                    continue
                try:
                    start_line = max(1, int(it.get("start_line", 1)))
                    req_end = int(it.get("end_line", start_line + 119))
                    item_line_numbers = bool(it.get("line_numbers", default_line_numbers))
                    cap_span = min(MAX_READ_LINES, remaining_lines)
                    end_line = max(start_line, min(start_line + cap_span - 1, req_end))
                    resolved, rel = resolve_workspace_path(raw_p, must_exist=True)
                    if not resolved.is_file():
                        results.append({"ok": False, "path": rel, "error": "Not a file"})
                        continue
                    st_size = resolved.stat().st_size
                    if st_size > MAX_READ_FILE_BYTES:
                        results.append({"ok": False, "path": rel, "error": f"File exceeds {MAX_READ_FILE_BYTES // (1024 * 1024)} MiB limit"})
                        continue
                    is_text, total, selected = _stream_read_file_slice(resolved, start_line, end_line)
                    if not is_text:
                        results.append({"ok": False, "path": rel, "error": "Binary file refused"})
                        continue
                    actual_end = min(end_line, total)
                    has_more = total > actual_end
                    remaining_lines -= len(selected)
                    formatted_lines = (
                        [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
                        if item_line_numbers
                        else selected
                    )
                    results.append(
                        {
                            "ok": True,
                            "path": rel,
                            "total_lines": total,
                            "start_line": start_line,
                            "end_line": actual_end,
                            "has_more": has_more,
                            "next_start_line": (actual_end + 1) if has_more else None,
                            "content": redact("\n".join(formatted_lines)),
                        }
                    )
                except PermissionError as exc:
                    results.append({"ok": False, "path": raw_p, "error": redact(str(exc))})
                except FileNotFoundError as exc:
                    results.append({"ok": False, "path": raw_p, "error": redact(str(exc))})
                except Exception as exc:
                    results.append({"ok": False, "path": raw_p, "error": redact(str(exc))})
            return results

        results = await asyncio.to_thread(_process_batch)
        ok_cnt = sum(1 for r in results if r.get("ok"))
        audit_event(ip, "POST", "/v1/files/read_batch", 200, {"count": len(items), "requested": len(items), "succeeded": ok_cnt})
        return JSONResponse({"ok": True, "count": len(results), "succeeded": ok_cnt, "results": results})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except Exception as e:
        return _error_json(400, str(e))


class _NoRedirectLocal(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


async def handle_local_http(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        raw_port = body.get("port")
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            return _error_json(400, "'port' must be an integer between 1024 and 65535")
        if not (1024 <= raw_port <= 65535):
            return _error_json(403, f"Port {raw_port} outside allowed loopback range (1024..65535)")
        if raw_port == BIND_PORT:
            audit_event(ip, "POST", "/v1/net/local_http", 403, {"port": raw_port, "reason": "self_port_blocked"})
            return _error_json(
                403,
                f"Refusing to probe the gateway's own control port ({BIND_PORT})",
                hint="local_http_check is strictly for probing your local dev servers (e.g. 3000, 5173, 8000).",
            )
        method = str(body.get("method", "GET")).strip().upper()
        allowed_methods = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
        if method not in allowed_methods:
            return _error_json(400, f"Unsupported method '{method}' (allowed: {', '.join(allowed_methods)})")
        if method not in ("GET", "HEAD"):
            w_err = _check_write_allowed(ip, "POST", "/v1/net/local_http")
            if w_err is not None:
                return w_err

        raw_path = str(body.get("path", "/")).strip() or "/"
        if not raw_path.startswith("/") or any(c in raw_path for c in ("\r", "\n", "\x00", " ", "\t")) or "://" in raw_path or raw_path.startswith("//"):
            return _error_json(400, "Invalid path (must start with single '/' and contain no whitespace or scheme)")

        timeout_sec = max(1, min(15, int(body.get("timeout_sec", 5))))
        req_headers: dict[str, str] = {}
        raw_hdrs = body.get("headers")
        if isinstance(raw_hdrs, dict):
            for k, v in list(raw_hdrs.items())[:16]:
                ks = str(k).strip()
                vs = str(v).strip()
                if not ks or ks.lower() in ("host", "proxy-authorization", "x-forwarded-for", "x-forwarded-host", "x-gembridge-ui-csrf"):
                    continue
                if any(c in ks or c in vs for c in ("\r", "\n", "\x00")):
                    continue
                req_headers[ks] = vs[:512]

        payload_bytes: bytes | None = None
        if method in ("POST", "PUT", "PATCH", "DELETE") and body.get("body") is not None:
            raw_b = body.get("body")
            if isinstance(raw_b, (dict, list)):
                payload_bytes = json.dumps(raw_b, ensure_ascii=False).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            else:
                payload_bytes = str(raw_b).encode("utf-8")
            if len(payload_bytes) > 64 * 1024:
                return _error_json(413, "Probe request body exceeds 64 KiB limit")

        target_url = f"http://127.0.0.1:{raw_port}{raw_path}"

        def _probe() -> dict[str, Any]:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectLocal())
            req = urllib.request.Request(target_url, data=payload_bytes, headers=req_headers, method=method)
            t0 = time.monotonic()
            try:
                with opener.open(req, timeout=timeout_sec) as resp:
                    raw = resp.read(MAX_LOCAL_HTTP_BODY_BYTES + 1)
                    st = resp.status
                    hdrs = {k.lower(): redact(v) for k, v in list(resp.headers.items())[:24]}
            except urllib.error.HTTPError as exc:
                raw = exc.read(MAX_LOCAL_HTTP_BODY_BYTES + 1)
                st = exc.code
                hdrs = {k.lower(): redact(v) for k, v in list(exc.headers.items())[:24]}
            elapsed = round(time.monotonic() - t0, 3)
            trunc = len(raw) > MAX_LOCAL_HTTP_BODY_BYTES
            text_body = redact(_decode_bytes(raw[:MAX_LOCAL_HTTP_BODY_BYTES]))
            return {
                "ok": True,
                "url": target_url,
                "method": method,
                "status_code": st,
                "elapsed_sec": elapsed,
                "truncated": trunc,
                "headers": hdrs,
                "body": text_body,
            }

        res = await asyncio.to_thread(_probe)
        audit_event(ip, "POST", "/v1/net/local_http", 200, {"port": raw_port, "method": method, "path": raw_path[:80], "status": res["status_code"]})
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except urllib.error.URLError as e:
        return _error_json(502, f"Local loopback probe failed: {e.reason}", hint="Check that your local dev server is listening on 127.0.0.1:<port>.")
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_read(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        start_line = max(1, int(body.get("start_line", 1)))
        end_line = max(start_line, min(start_line + MAX_READ_LINES - 1, int(body.get("end_line", start_line + 199))))
        line_numbers = bool(body.get("line_numbers", False))
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), must_exist=True)
        if not resolved.is_file():
            return _error_json(400, "Not a file")
        st_size = resolved.stat().st_size
        if st_size > MAX_READ_FILE_BYTES:
            return _error_json(
                413,
                f"File exceeds {MAX_READ_FILE_BYTES // (1024 * 1024)} MiB read limit ({st_size} bytes)",
                hint="Use POST /v1/files/search or tool='rg' to inspect targeted lines in large files.",
            )
        is_text, total, selected = await asyncio.to_thread(_stream_read_file_slice, resolved, start_line, end_line)
        if not is_text:
            return _error_json(400, "Binary file refused")
        actual_end = min(end_line, total)
        has_more = total > actual_end
        next_start = (actual_end + 1) if has_more else None
        formatted_lines = (
            [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
            if line_numbers
            else selected
        )
        content = redact("\n".join(formatted_lines))
        audit_event(ip, "POST", "/v1/files/read", 200, {"path": rel, "lines": f"{start_line}-{actual_end}"})
        return JSONResponse(
            {
                "ok": True,
                "path": rel,
                "total_lines": total,
                "start_line": start_line,
                "end_line": actual_end,
                "has_more": has_more,
                "next_start_line": next_start,
                "content": content,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/read", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def _execute_multi_file_patch(ip: str, endpoint: str, files_spec: Any) -> JSONResponse:
    if not isinstance(files_spec, list) or not files_spec:
        return _error_json(400, "'files' must be a non-empty list of {path, edits}")
    if len(files_spec) > MAX_MULTI_PATCH_FILES:
        return _error_json(400, f"Too many files in multi-file patch (max {MAX_MULTI_PATCH_FILES})")

    def _plan_all() -> list[dict[str, Any]]:
        plans: list[dict[str, Any]] = []
        seen_resolved: set[str] = set()
        total_out = 0
        for f_idx, item in enumerate(files_spec):
            if not isinstance(item, dict):
                raise _PatchPlanError(400, f"files[{f_idx}] must be an object with 'path' and 'edits'")
            raw_p = str(item.get("path", "")).strip()
            if not raw_p:
                raise _PatchPlanError(400, f"files[{f_idx}].path is required")
            plan = _plan_single_file_patch(raw_p, item.get("edits"))
            norm_k = os.path.normcase(str(plan["resolved"]))
            if norm_k in seen_resolved:
                raise _PatchPlanError(
                    400,
                    f"Duplicate target file in multi-file patch: {plan['rel']}",
                    hint="Combine multiple edits for the same file into a single 'edits' list.",
                )
            seen_resolved.add(norm_k)
            total_out += len(plan["out_bytes"])
            if total_out > MAX_FILE_PATCH_BYTES * 4:
                raise _PatchPlanError(413, "Combined multi-file patch output exceeds limit")
            plans.append(plan)
        return plans

    plans = await asyncio.to_thread(_plan_all)
    cp_id = await asyncio.to_thread(
        _safe_create_checkpoint,
        "files_patch_multi",
        [(p["resolved"], p["rel"]) for p in plans],
    )

    def _commit_all() -> dict[str, Any] | None:
        committed: list[dict[str, Any]] = []
        for p in plans:
            try:
                _atomic_write_bytes(p["resolved"], p["out_bytes"])
                committed.append(p)
            except Exception as commit_exc:
                rolled_back: list[str] = []
                rollback_errors: list[str] = []
                for prev in reversed(committed):
                    try:
                        _atomic_write_bytes(prev["resolved"], prev["orig_bytes"])
                        rolled_back.append(str(prev["rel"]))
                    except Exception as rb_exc:
                        rollback_errors.append(f"{prev['rel']}: {rb_exc}")
                return {
                    "error": f"Multi-file patch failed while writing {p['rel']}: {commit_exc}",
                    "failed_path": str(p["rel"]),
                    "rolled_back": rolled_back,
                    "rollback_errors": rollback_errors,
                }
        return None

    commit_err = await asyncio.to_thread(_commit_all)
    if commit_err is not None:
        audit_event(
            ip,
            "POST",
            endpoint,
            500,
            {
                "files": [p["rel"] for p in plans[:10]],
                "count": len(plans),
                "failed_path": commit_err["failed_path"],
                "rolled_back": commit_err["rolled_back"],
            },
        )
        return JSONResponse(
            {
                "ok": False,
                "error": redact(commit_err["error"]),
                "failed_path": commit_err["failed_path"],
                "rolled_back": commit_err["rolled_back"],
                "rollback_errors": [redact(e) for e in commit_err["rollback_errors"]],
                "checkpoint_id": cp_id,
            },
            status_code=500,
        )
    total_edits = sum(int(p["edits_applied"]) for p in plans)
    audit_event(
        ip,
        "POST",
        endpoint,
        200,
        {
            "files": [p["rel"] for p in plans[:10]],
            "count": len(plans),
            "total_files": len(plans),
            "total_edits": total_edits,
        },
    )
    return JSONResponse(
        {
            "ok": True,
            "total_files": len(plans),
            "total_edits": total_edits,
            "checkpoint_id": cp_id,
            "files": [
                {
                    "path": p["rel"],
                    "edits_applied": p["edits_applied"],
                    "bytes": len(p["out_bytes"]),
                    "eol": p["eol"],
                    "encoding": p["encoding"],
                }
                for p in plans
            ],
        }
    )


async def handle_files_patch_multi(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/files/patch_multi")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        return await _execute_multi_file_patch(ip, "/v1/files/patch_multi", body.get("files"))
    except _PatchPlanError as e:
        return _error_json(e.status, str(e), hint=e.hint)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/patch_multi", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check all target paths are writable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_patch(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/files/patch")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        if "files" in body and body.get("files") is not None:
            return await _execute_multi_file_patch(ip, "/v1/files/patch", body.get("files"))
        plan = await asyncio.to_thread(_plan_single_file_patch, str(body.get("path", "")), body.get("edits"))
        cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_patch", [(plan["resolved"], plan["rel"])])
        await asyncio.to_thread(_atomic_write_bytes, plan["resolved"], plan["out_bytes"])
        audit_event(ip, "POST", "/v1/files/patch", 200, {"path": plan["rel"], "edits": plan["edits_applied"]})
        return JSONResponse(
            {
                "ok": True,
                "path": plan["rel"],
                "edits_applied": plan["edits_applied"],
                "bytes": len(plan["out_bytes"]),
                "eol": plan["eol"],
                "encoding": plan["encoding"],
                "checkpoint_id": cp_id,
            }
        )
    except _PatchPlanError as e:
        return _error_json(e.status, str(e), hint=e.hint)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/patch", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_write(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/files/write")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        content = body.get("content")
        if not isinstance(content, str):
            return _error_json(400, "content must be a string")
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), for_write=True)
        if resolved.exists() and resolved.is_dir():
            return _error_json(400, "Cannot overwrite a directory")
        if resolved.exists() and not bool(body.get("overwrite", False)):
            return _error_json(409, "File already exists (pass overwrite:true)")
        out_bytes = content.encode("utf-8")
        if len(out_bytes) > MAX_FILE_WRITE_BYTES:
            return _error_json(
                413,
                f"Content exceeds {MAX_FILE_WRITE_BYTES // 1024} KiB write limit",
                hint=f"For edits to existing files up to {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB, use POST /v1/files/patch instead of full-file overwrite.",
            )
        cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_write", [(resolved, rel)])
        await asyncio.to_thread(_atomic_write_bytes, resolved, out_bytes)
        audit_event(ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
        return JSONResponse({"ok": True, "path": rel, "bytes": len(out_bytes), "checkpoint_id": cp_id})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/write", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(400, str(e))


def _detect_image_mime(path: Path, raw: bytes) -> str | None:
    ext = path.suffix.lower()
    if ext == ".png" and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if ext in (".jpg", ".jpeg") and raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if ext == ".gif" and raw.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if ext == ".webp" and len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def _read_bounded_image(path: Path) -> bytes:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_IMAGE_READ_BYTES + 1)
    if len(raw) > MAX_IMAGE_READ_BYTES:
        raise BodyTooLargeError(f"Image exceeds {MAX_IMAGE_READ_BYTES // (1024 * 1024)} MiB read limit")
    return raw


async def handle_files_read_image(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), must_exist=True, reject_links=True)
        if _is_link_or_junction(resolved) or not resolved.is_file():
            return _error_json(400, "Target path is not a regular file")
        st_size = resolved.stat().st_size
        if st_size <= 0:
            return _error_json(400, "Image file is empty")
        if st_size > MAX_IMAGE_READ_BYTES:
            return _error_json(
                413,
                f"Image exceeds {MAX_IMAGE_READ_BYTES // (1024 * 1024)} MiB limit ({st_size} bytes)",
                hint="Resize or compress the image under 4 MiB before reading via files_read_image.",
            )
        raw = await asyncio.to_thread(_read_bounded_image, resolved)
        mime = _detect_image_mime(resolved, raw)
        if not mime:
            return _error_json(
                400,
                "Unsupported or invalid image file (expected PNG, JPEG, WebP, or GIF matching file signature)",
                hint="Use files_read for text/SVG files, or pass a valid .png/.jpg/.jpeg/.webp/.gif image.",
            )
        b64 = base64.b64encode(raw).decode("ascii")
        audit_event(ip, "POST", "/v1/files/read_image", 200, {"path": rel, "mime_type": mime, "bytes": len(raw)})
        return JSONResponse(
            {
                "ok": True,
                "path": rel,
                "mime_type": mime,
                "bytes": len(raw),
                "data_base64": b64,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep image files under {MAX_IMAGE_READ_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/read_image", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Target a non-sensitive image inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_move(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/files/move")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        src_raw = str(body.get("src", "")).strip()
        dst_raw = str(body.get("dst", "")).strip()
        if not src_raw or not dst_raw:
            return _error_json(400, "Both 'src' and 'dst' paths are required")
        overwrite = bool(body.get("overwrite", False))
        src_res, src_rel, src_base_root, _ = resolve_workspace_path_with_root(
            src_raw, for_write=True, must_exist=True, reject_links=True
        )
        dst_res, dst_rel, _, _ = resolve_workspace_path_with_root(
            dst_raw, for_write=True, must_exist=False, reject_links=True
        )
        if _is_link_or_junction(src_res):
            return _error_json(403, "Refusing to move symlink or junction")
        if src_rel == dst_rel:
            return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel, "note": "source and destination are identical"})
        if src_res.is_dir():
            try:
                dst_res.relative_to(src_res)
                return _error_json(400, "Cannot move a directory inside itself")
            except ValueError:
                pass
            if (
                src_res == src_res.parent
                or src_res == Path.home().resolve()
                or _is_os_protected_system_path(src_res)
                or (len(src_res.parts) == 2 and src_res.parts[1].lower() in ("users", "home"))
            ):
                return _error_json(403, f"Refusing to move protected system or home directory: {src_rel}")
            await asyncio.to_thread(_validate_recursive_delete_subtree, src_res, src_base_root)
        if dst_res.exists():
            if dst_res.is_dir():
                return _error_json(409, "Cannot overwrite an existing directory")
            if src_res.is_dir():
                return _error_json(409, "Cannot overwrite an existing file with a directory")
            if not overwrite:
                return _error_json(409, "Destination already exists (pass overwrite:true)")

        cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_move", [(src_res, src_rel), (dst_res, dst_rel)])

        def _do_move() -> None:
            dst_res.parent.mkdir(parents=True, exist_ok=True)
            if src_res.is_file() and dst_res.exists() and overwrite:
                try:
                    os.replace(src_res, dst_res)
                except OSError as exc:
                    if exc.errno != errno.EXDEV:
                        raise
                    tmp_dst = dst_res.with_name(f".{dst_res.name}.mv.{secrets.token_hex(6)}.tmp")
                    try:
                        shutil.copy2(str(src_res), str(tmp_dst))
                        os.replace(tmp_dst, dst_res)
                        src_res.unlink()
                    except Exception:
                        try:
                            tmp_dst.unlink(missing_ok=True)
                        except OSError:
                            pass
                        raise
            else:
                shutil.move(str(src_res), str(dst_res))

        await asyncio.to_thread(_do_move)
        audit_event(ip, "POST", "/v1/files/move", 200, {"src": src_rel, "dst": dst_rel, "overwrite": overwrite})
        return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel, "checkpoint_id": cp_id})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/move", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Both src and dst must be writable paths inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


def _validate_recursive_delete_subtree(target_dir: Path, base_root: Path) -> None:
    """Pre-scan subtree without following links; block symlinks, junctions, sensitive files, hardlinks."""
    seen = 0
    for root_s, dirnames, filenames in os.walk(target_dir, followlinks=False):
        root_p = Path(root_s)
        for name in (*dirnames, *filenames):
            seen += 1
            if seen > MAX_RECURSIVE_DELETE_ENTRIES:
                raise GatewayPermissionError(
                    f"Recursive delete exceeds maximum entry cap ({MAX_RECURSIVE_DELETE_ENTRIES})",
                    hint="Delete large build/cache trees via shell or smaller subdirectories.",
                )
            p = root_p / name
            if _is_link_or_junction(p):
                raise GatewayPermissionError(
                    f"Refusing recursive delete containing symlink/junction: {p.name}",
                    hint="Remove symlinks/junctions before deleting the parent directory.",
                )
            p_res = p.resolve(strict=False)
            try:
                p_rel = p_res.relative_to(base_root).as_posix()
            except ValueError as exc:
                raise GatewayPermissionError(
                    f"Refusing recursive delete escaping root: {p.name}",
                    hint="Target directory contains an entry outside the allowed root.",
                ) from exc
            if _is_sensitive_path(p_res, p_rel, base_root=base_root):
                raise GatewayPermissionError(
                    f"Refusing recursive delete containing sensitive path: {p_rel}",
                    hint="Directories containing .git, .env, keys, or secret configs cannot be deleted recursively.",
                )
            if PROTECT_SUBDIR_GOVERNANCE:
                low_rel = p_rel.lower()
                if p_res.name.lower() in SUBDIR_GOVERNANCE_NAMES or any(
                    low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
                ):
                    raise GatewayPermissionError(
                        f"Refusing recursive delete containing protected governance file: {p_rel}",
                        hint="TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE=1 blocks deleting governance files.",
                    )
            if p.is_file():
                try:
                    if os.stat(p).st_nlink > 1:
                        raise GatewayPermissionError(
                            f"Refusing recursive delete containing hardlinked file: {p_rel}",
                            hint="Hardlinked files are blocked from recursive deletion.",
                        )
                except OSError:
                    pass


async def handle_files_delete(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/files/delete")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        raw_path = str(body.get("path", "")).strip()
        if not raw_path:
            return _error_json(400, "'path' is required")
        allow_empty_dir = bool(body.get("allow_empty_dir", False))
        recursive = bool(body.get("recursive", False))
        resolved, rel, base_root, _ = resolve_workspace_path_with_root(
            raw_path, for_write=True, must_exist=True, reject_links=True
        )
        if _is_link_or_junction(resolved):
            return _error_json(403, "Refusing to delete symlink or junction")
        if resolved.is_dir():
            if recursive:
                if (
                    resolved == resolved.parent
                    or resolved == Path.home().resolve()
                    or _is_os_protected_system_path(resolved)
                    or (len(resolved.parts) == 2 and resolved.parts[1].lower() in ("users", "home"))
                ):
                    return _error_json(403, f"Refusing recursive delete of protected system or home directory: {rel}")
                await asyncio.to_thread(_validate_recursive_delete_subtree, resolved, base_root)
                cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_delete", [(resolved, rel)])
                await asyncio.to_thread(shutil.rmtree, resolved)
                audit_event(ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "dir_recursive"})
                return JSONResponse({"ok": True, "path": rel, "deleted_type": "dir_recursive", "checkpoint_id": cp_id})
            if not allow_empty_dir:
                return _error_json(
                    400,
                    "Path is a directory; pass allow_empty_dir:true for empty directories or recursive:true to delete recursively",
                    hint="Specify allow_empty_dir:true for empty directories or recursive:true for non-empty directories.",
                )
            has_children = await asyncio.to_thread(lambda: any(resolved.iterdir()))
            if has_children:
                return _error_json(
                    400,
                    "Directory is not empty; pass recursive:true to delete a non-empty directory",
                    hint="Pass recursive:true (blocks sensitive subtrees/symlinks) or remove child files explicitly first.",
                )
            cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_delete", [(resolved, rel)])
            await asyncio.to_thread(resolved.rmdir)
            audit_event(ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "dir"})
            return JSONResponse({"ok": True, "path": rel, "deleted_type": "dir", "checkpoint_id": cp_id})
        if not resolved.is_file():
            return _error_json(400, "Target path is not a regular file")
        cp_id = await asyncio.to_thread(_safe_create_checkpoint, "files_delete", [(resolved, rel)])
        await asyncio.to_thread(resolved.unlink)
        audit_event(ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "file"})
        return JSONResponse({"ok": True, "path": rel, "deleted_type": "file", "checkpoint_id": cp_id})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/delete", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check target path is deletable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


def _timeout_partial_json(message: str, hint: str, exc: subprocess.TimeoutExpired) -> JSONResponse:
    p_out = exc.output if isinstance(exc.output, bytes) else b""
    p_err = exc.stderr if isinstance(exc.stderr, bytes) else b""
    out_tail = redact(code_tools.clean_terminal_output(_decode_bytes(p_out)))[-4000:] if p_out else ""
    err_tail = redact(code_tools.clean_terminal_output(_decode_bytes(p_err)))[-4000:] if p_err else ""
    return JSONResponse(
        {
            "ok": False,
            "error": redact(message),
            "hint": hint,
            "timed_out": True,
            "stdout": out_tail,
            "stderr": err_tail,
        },
        status_code=504,
    )


_PURE_SLEEP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:start-sleep|sleep)\s+(?:-(?:seconds|s|milliseconds|m)\s+)?\d+(?:\.\d+)?(?:\s*[smhd])?\s*$", re.IGNORECASE),
    re.compile(r"^timeout(?:\.exe)?\s+(?:/t\s+\d+|\d+)(?:\s+/nobreak)?(?:\s*(?:>\s*(?:nul|/dev/null)|2>&1))*\s*$", re.IGNORECASE),
    re.compile(
        r"^ping(?:\.exe)?\s+(?:(?:-n|-c)\s+\d+\s+(?:127\.0\.0\.1|localhost|::1)|(?:127\.0\.0\.1|localhost|::1)\s+(?:-n|-c)\s+\d+)\s*(?:>\s*(?:nul|/dev/null)(?:\s*2>&1)?|2>&1\s*>\s*(?:nul|/dev/null))\s*$",
        re.IGNORECASE,
    ),
)
_PURE_PY_SLEEP_RE = re.compile(
    r"^(?:&\s*)?[\"']?(?:python|python3|py)(?:\.exe)?[\"']?\s+-c\s+[\"']\s*import\s+time\s*;\s*time\.sleep\(\s*\d+(?:\.\d+)?\s*\)\s*[\"']\s*$",
    re.IGNORECASE,
)


def _is_pure_sleep_command(command: str) -> bool:
    """Return True ONLY for pure no-op sleep commands (compound commands with chained work stay allowed)."""
    s = (command or "").strip()
    if not s:
        return False
    if "\n" in s or "\r" in s or "|" in s or "&&" in s or "`" in s or "$(" in s:
        return False
    if _PURE_PY_SLEEP_RE.fullmatch(s):
        return True
    if ";" in s:
        return False
    return any(pat.fullmatch(s) for pat in _PURE_SLEEP_PATTERNS)


def _get_active_wait_targets() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    active_jobs = (
        _db_exec(
            "SELECT job_id, tool, cwd, status FROM jobs WHERE status IN ('queued','running') ORDER BY created_at DESC LIMIT 10",
            (),
            fetchall=True,
        )
        or []
    )
    active_procs = [
        {"proc_id": p.get("proc_id"), "label": p.get("label"), "cwd": p.get("cwd"), "status": p.get("status")}
        for p in PROCS.list_procs()
        if p.get("status") == "running"
    ]
    return active_jobs, active_procs


async def handle_shell(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/shell")
    if w_err is not None:
        return w_err
    if not RUNTIME.is_allow_shell():
        audit_event(ip, "POST", "/v1/shell", 403, {"reason": "shell_disabled"})
        return _error_json(
            403,
            "Shell execution is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
            hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
        )
    try:
        body = await _read_json_body(request)
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error_json(400, "'command' must be a non-empty string")
        if _is_pure_sleep_command(command):
            active_jobs, active_procs = await asyncio.to_thread(_get_active_wait_targets)
            audit_event(
                ip,
                "POST",
                "/v1/shell",
                400,
                {"reason": "sleep_rejected", "cmd": _sanitize_args_for_audit([command]), "command": _sanitize_args_for_audit([command])[0]},
            )
            return JSONResponse(
                {
                    "ok": False,
                    "code": "sleep_rejected",
                    "error": "Pure sleep commands in shell_exec are rejected to avoid wasting roundtrips.",
                    "active_jobs": active_jobs,
                    "active_procs": active_procs,
                    "hint": "Use job_status(job_id=..., wait_sec=25), job_submit(..., wait_sec=25), or proc_manage(action='read', proc_id=..., wait_sec=25, wait_pattern='...') instead of sleeping.",
                },
                status_code=400,
            )
        timeout_sec = max(1, min(MAX_SYNC_TIMEOUT, int(body.get("timeout_sec", 20))))
        cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
            str(body.get("cwd", ".")), must_exist=True, reject_links=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        if root_prefix and _get_mount_mode(root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); shell execution is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
            )
        argv = _build_shell_argv(command)

        t0 = time.monotonic()
        async with _get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                _run_sync_proc,
                argv,
                cwd_resolved,
                _safe_subprocess_env(for_internal_tool=False, base_root=base_root),
                timeout_sec,
            )
        elapsed = round(time.monotonic() - t0, 2)
        out_s, tr1 = _format_proc_output(out_b)
        err_s, tr2 = _format_proc_output(err_b)
        sanitized_cmd = _sanitize_args_for_audit([command])
        audit_event(
            ip,
            "POST",
            "/v1/shell",
            200,
            {
                "cwd": rel_cwd,
                "cmd": sanitized_cmd,
                "command": sanitized_cmd[0] if sanitized_cmd else "",
                "rc": rc,
                "elapsed_s": elapsed,
            },
        )
        return JSONResponse(
            {
                "ok": rc == 0,
                "cwd": rel_cwd,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except subprocess.TimeoutExpired as exc:
        return _timeout_partial_json(
            "Sync shell command timed out; use POST /jobs with tool='shell' for long tasks",
            "Submit long-running shell commands (<=600s) to POST /jobs with tool='shell' and args=['<command>'], or use proc_manage for persistent processes.",
            exc,
        )
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/shell", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check cwd stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(400, str(e))


def _desktop_open_file_validator(raw_path: str) -> Path:
    resolved, _, _, _ = resolve_workspace_path_with_root(raw_path, for_write=False, must_exist=True, reject_links=True)
    return resolved


async def handle_desktop_handoff(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", "/v1/desktop/handoff")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request)
        action = str(body.get("action", "") or "").strip().lower()
        payload = body.get("payload") if isinstance(body.get("payload"), dict) else body
        res = await asyncio.to_thread(
            desktop_bridge.execute_desktop_handoff,
            action,
            payload,
            allow_desktop_handoff=RUNTIME.is_allow_desktop_handoff(),
            allow_clipboard_read=RUNTIME.is_allow_clipboard_read(),
            path_validator=_desktop_open_file_validator,
            redact_fn=redact,
        )
        audit_detail: dict[str, Any] = {"action": action}
        if action == "open_url":
            audit_detail["url"] = redact(str(res.get("url", "")))[:160]
        elif action == "open_file":
            audit_detail["path"] = str(res.get("path", ""))[:160]
        elif action == "clipboard_write":
            audit_detail["bytes"] = int(res.get("bytes", 0))
        elif action == "clipboard_read":
            audit_detail["chars"] = int(res.get("chars", 0))
        audit_event(ip, "POST", "/v1/desktop/handoff", 200, audit_detail)
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except desktop_bridge.DesktopRateLimitError as e:
        audit_event(ip, "POST", "/v1/desktop/handoff", 429, {"error": str(e)})
        return _error_json(429, str(e), headers={"Retry-After": "12"})
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/desktop/handoff", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Enable Desktop Handoff in /ui or TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except ValueError as e:
        return _error_json(400, str(e))
    except RuntimeError as e:
        return _error_json(503, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_exec(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return _error_json(400, "args must be a list of strings")
        is_ro_call = _is_tool_call_readonly(tool, args)
        if not is_ro_call:
            w_err = _check_write_allowed(ip, "POST", "/v1/exec")
            if w_err is not None:
                return w_err
        timeout_sec = max(1, min(MAX_SYNC_TIMEOUT, int(body.get("timeout_sec", 20))))
        cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
            str(body.get("cwd", ".")), must_exist=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        if not is_ro_call and root_prefix and _get_mount_mode(root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); mutating tool '{tool}' is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
            )
        argv, effective_cwd, effective_root = _build_allowlisted_argv(
            tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
        )
        rel_eff = _format_display_rel(effective_cwd)

        t0 = time.monotonic()
        async with _get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                _run_sync_proc,
                argv,
                effective_cwd,
                _safe_subprocess_env(for_internal_tool=tool in ("session_sync", "wt"), base_root=effective_root),
                timeout_sec,
            )
        elapsed = round(time.monotonic() - t0, 2)
        out_s, tr1 = _format_proc_output(out_b)
        err_s, tr2 = _format_proc_output(err_b)
        audit_event(
            ip,
            "POST",
            "/v1/exec",
            200,
            {"tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(args), "rc": rc, "elapsed_s": elapsed},
        )
        return JSONResponse(
            {
                "ok": rc == 0,
                "tool": tool,
                "cwd": rel_eff,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except subprocess.TimeoutExpired as exc:
        return _timeout_partial_json(
            "Sync command timed out; use POST /jobs for long tasks",
            "Submit long-running tests/builds to POST /jobs and poll GET /jobs/{job_id}.",
            exc,
        )
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/exec", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_jobs_create(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return _error_json(400, "args must be a list of strings")
        is_ro_call = _is_tool_call_readonly(tool, args)
        if not is_ro_call:
            w_err = _check_write_allowed(ip, "POST", "/jobs")
            if w_err is not None:
                return w_err
        timeout_sec = max(5, min(MAX_JOB_TIMEOUT, int(body.get("timeout_sec", 300))))
        raw_wait = body.get("wait_sec", 0)
        try:
            wait_sec = float(raw_wait) if raw_wait is not None else 0.0
        except (TypeError, ValueError):
            return _error_json(400, "Invalid 'wait_sec' (must be a number 0..25)")
        if wait_sec != wait_sec or wait_sec < 0.0:
            return _error_json(400, "Invalid 'wait_sec' (must be a number 0..25)")
        wait_sec = min(25.0, wait_sec)
        cwd_resolved, _, base_root, root_prefix = resolve_workspace_path_with_root(
            str(body.get("cwd", ".")), must_exist=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        if not is_ro_call and root_prefix and _get_mount_mode(root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); mutating job '{tool}' is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
            )
        argv, effective_cwd, effective_root = _build_allowlisted_argv(
            tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
        )
        rel_eff = _format_display_rel(effective_cwd)

        q_row = await asyncio.to_thread(
            _db_exec,
            "SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'queued'",
            (),
            fetchone=True,
        )
        if q_row and int(q_row["cnt"]) >= MAX_QUEUED_JOBS:
            return _error_json(
                429,
                f"Too many queued jobs (max {MAX_QUEUED_JOBS})",
                hint="Wait for running jobs to finish or cancel unneeded jobs via POST /jobs/{job_id}/cancel.",
                headers={"Retry-After": "5"},
            )

        job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
        redacted_args = [redact(a) for a in args]
        await asyncio.to_thread(
            _db_exec,
            "INSERT INTO jobs (job_id, tool, args_json, cwd, status, created_at, timeout_sec) VALUES (?,?,?,?,?,?,?)",
            (job_id, tool, json.dumps(redacted_args, ensure_ascii=False), rel_eff, "queued", time.time(), timeout_sec),
        )
        _get_or_create_job_event(job_id)
        await asyncio.to_thread(_prune_old_jobs)
        threading.Thread(
            target=_run_job_worker,
            args=(job_id, tool, argv, effective_cwd, timeout_sec, effective_root),
            daemon=True,
        ).start()
        audit_event(
            ip,
            "POST",
            "/jobs",
            202,
            {"job_id": job_id, "tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(args)},
        )
        next_hint = f"Use job_status(job_id='{job_id}', wait_sec=25) to wait for completion (returns early when done); do not sleep in shell_exec."
        if wait_sec > 0.0:
            disc_req = request.scope.get("_orig_request") or request
            await _wait_for_job_done(job_id, wait_sec, disc_req)
            row = await asyncio.to_thread(_db_exec, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
            if row:
                raw_jargs = json.loads(row.pop("args_json", "[]"))
                row["args"] = [redact(str(a)) for a in raw_jargs] if isinstance(raw_jargs, list) else []
                if row.get("error"):
                    row["error"] = redact(str(row["error"]))
                row["truncated"] = bool(row["truncated"])
                row["running_live"] = row["status"] == "running"
                out_s_val = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
                err_s_val = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
                row["stdout_total_len"] = len(out_s_val)
                row["stderr_total_len"] = len(err_s_val)
                row["stdout_next_offset"] = len(out_s_val)
                row["stderr_next_offset"] = len(err_s_val)
                if row.get("started_at"):
                    row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
                done = row["status"] not in ("queued", "running")
                resp_payload: dict[str, Any] = {
                    "ok": True,
                    "job_id": job_id,
                    "status": row["status"],
                    "poll_url": f"/jobs/{job_id}",
                    "job": row,
                }
                if not done:
                    resp_payload["hint"] = next_hint
                return JSONResponse(resp_payload, status_code=200 if done else 202)
        return JSONResponse(
            {"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}", "hint": next_hint},
            status_code=202,
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint=f"Keep request JSON body under {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/jobs", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_jobs_list(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    try:
        limit = max(1, min(100, int(request.query_params.get("limit", "20"))))
    except ValueError:
        return _error_json(400, "Invalid 'limit' query parameter (must be an integer 1..100)")
    rows = await asyncio.to_thread(
        _db_exec,
        "SELECT job_id, tool, cwd, status, exit_code, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
        (limit,),
        fetchall=True,
    )
    for r in rows:
        if r.get("error"):
            r["error"] = redact(str(r["error"]))
    return JSONResponse({"ok": True, "count": len(rows), "jobs": rows})


async def handle_jobs_get(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    job_id = request.path_params["job_id"]
    wait_raw = request.query_params.get("wait_sec", "").strip()
    wait_sec = 0.0
    if wait_raw:
        try:
            wait_sec = float(wait_raw)
        except ValueError:
            return _error_json(400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
        if wait_sec != wait_sec or wait_sec < 0.0:
            return _error_json(400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
        wait_sec = min(25.0, wait_sec)

    stdout_offset: int | None = None
    stderr_offset: int | None = None
    out_off_raw = request.query_params.get("stdout_offset", "").strip()
    if out_off_raw:
        try:
            stdout_offset = int(out_off_raw)
            if stdout_offset < 0:
                raise ValueError()
        except ValueError:
            return _error_json(400, "Invalid 'stdout_offset' query parameter (must be a non-negative integer)")
    err_off_raw = request.query_params.get("stderr_offset", "").strip()
    if err_off_raw:
        try:
            stderr_offset = int(err_off_raw)
            if stderr_offset < 0:
                raise ValueError()
        except ValueError:
            return _error_json(400, "Invalid 'stderr_offset' query parameter (must be a non-negative integer)")

    row = await asyncio.to_thread(_db_exec, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return _error_json(404, f"Unknown job_id: {job_id}")
    if wait_sec > 0.0 and row["status"] in ("queued", "running"):
        disc_req = request.scope.get("_orig_request") or request
        await _wait_for_job_done(job_id, wait_sec, disc_req)
        row = await asyncio.to_thread(_db_exec, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row:
            return _error_json(404, f"Unknown job_id: {job_id}")
    raw_args = json.loads(row.pop("args_json", "[]"))
    row["args"] = [redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
    if row.get("error"):
        row["error"] = redact(str(row["error"]))
    row["truncated"] = bool(row["truncated"])
    row["running_live"] = row["status"] == "running"

    full_stdout = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
    full_stderr = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
    out_total = len(full_stdout)
    err_total = len(full_stderr)
    if stdout_offset is not None:
        row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
    if stderr_offset is not None:
        row["stderr"] = full_stderr[min(stderr_offset, err_total) :]

    tail_raw = request.query_params.get("tail_chars", "").strip()
    if tail_raw:
        try:
            tail_n = max(100, min(MAX_OUTPUT_CHARS, int(tail_raw)))
            if isinstance(row.get("stdout"), str) and len(row["stdout"]) > tail_n:
                row["stdout"] = row["stdout"][-tail_n:]
                row["truncated"] = True
            if isinstance(row.get("stderr"), str) and len(row["stderr"]) > tail_n:
                row["stderr"] = row["stderr"][-tail_n:]
                row["truncated"] = True
        except ValueError:
            pass
    row["stdout_total_len"] = out_total
    row["stderr_total_len"] = err_total
    row["stdout_next_offset"] = out_total
    row["stderr_next_offset"] = err_total
    if row["started_at"]:
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    return JSONResponse({"ok": True, "job": row})


async def _ui_get_job_output(job_id: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_db_exec, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return {"ok": False, "error": f"Unknown job_id: {job_id}"}
    raw_args = json.loads(row.pop("args_json", "[]"))
    row["args"] = [redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
    if row.get("stdout"):
        row["stdout"] = redact(str(row["stdout"]))[-16000:]
    if row.get("stderr"):
        row["stderr"] = redact(str(row["stderr"]))[-8000:]
    if row.get("error"):
        row["error"] = redact(str(row["error"]))
    row["truncated"] = bool(row.get("truncated"))
    row["running_live"] = row["status"] in ("queued", "running")
    if row.get("started_at"):
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    return {"ok": True, "job": row}


async def _cancel_job_by_id(job_id: str, ip: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_db_exec, "SELECT status, pid FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return {"ok": False, "error": f"Unknown job_id: {job_id}"}
    if row["status"] not in ("queued", "running"):
        return {"ok": True, "job_id": job_id, "status": row["status"], "note": "already finished"}
    await asyncio.to_thread(
        _db_exec,
        "UPDATE jobs SET status='cancelled', error='cancelled by client', finished_at=? WHERE job_id=?",
        (time.time(), job_id),
    )
    with _JOBS_LOCK:
        proc = _RUNNING_PROCS.get(job_id)
    if proc and proc.poll() is None:
        await asyncio.to_thread(_kill_proc_tree, proc.pid)
    _signal_job_event(job_id)
    audit_event(ip, "POST", f"/jobs/{job_id}/cancel", 200, {})
    return {"ok": True, "job_id": job_id, "status": "cancelled"}


async def handle_jobs_cancel(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    w_err = _check_write_allowed(ip, "POST", f"/jobs/{request.path_params['job_id']}/cancel")
    if w_err is not None:
        return w_err
    res = await _cancel_job_by_id(request.path_params["job_id"], ip)
    if not res.get("ok"):
        return _error_json(404, str(res.get("error", "Unknown job_id")))
    return JSONResponse(res)


async def _check_proc_power_gate(ip: str, method: str, endpoint: str, *, mutating: bool) -> JSONResponse | None:
    if mutating:
        w_err = _check_write_allowed(ip, method, endpoint)
        if w_err is not None:
            return w_err
    if RUNTIME.is_read_only() or not RUNTIME.is_allow_shell():
        audit_event(ip, method, endpoint, 403, {"reason": "procs_disabled"})
        return _error_json(
            403,
            "Persistent process management is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
            hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
        )
    return None


async def _do_procs_start(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
    if gate is not None:
        return gate
    command = body.get("command")
    if not isinstance(command, str) or not command.strip():
        return _error_json(400, "'command' must be a non-empty string")
    cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
        str(body.get("cwd", ".")), must_exist=True, reject_links=True
    )
    if not cwd_resolved.is_dir():
        return _error_json(400, "cwd is not a directory")
    if root_prefix and _get_mount_mode(root_prefix) == "ro":
        raise GatewayPermissionError(
            f"Mount {root_prefix} is read-only (:ro); starting persistent processes is blocked there",
            hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run processes inside it.",
        )
    wait_port = int(body.get("wait_port", 0) or 0)
    if wait_port == BIND_PORT:
        return _error_json(403, f"Refusing wait_port on gateway control port ({BIND_PORT})")
    argv = _build_shell_argv(command, interactive_stdin=True)
    res = await asyncio.to_thread(
        PROCS.start,
        argv,
        cwd_resolved,
        rel_cwd,
        label=str(body.get("label", "") or ""),
        ready_pattern=str(body.get("ready_pattern", "") or ""),
        wait_port=wait_port,
        wait_timeout_sec=float(body.get("wait_timeout_sec", 0.0) or 0.0),
        base_root=base_root,
    )
    audit_event(
        ip,
        "POST",
        endpoint,
        200,
        {"proc_id": res.get("proc_id"), "cwd": rel_cwd, "cmd": _sanitize_args_for_audit([command])},
    )
    return JSONResponse(res)


async def _do_procs_read(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=False)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(400, "'proc_id' is required")
    cursor = max(0, int(body.get("cursor", 0) or 0))
    max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
    wait_sec = max(0.0, min(25.0, float(body.get("wait_sec", 0.0) or 0.0)))
    wait_pattern = str(body.get("wait_pattern", "") or "")
    res = await asyncio.to_thread(
        PROCS.read,
        proc_id,
        cursor=cursor,
        max_chars=max_chars,
        wait_sec=wait_sec,
        wait_pattern=wait_pattern,
    )
    return JSONResponse(res)


async def _do_procs_write(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(400, "'proc_id' is required")
    text = str(body.get("input") if "input" in body else body.get("data", ""))
    send_ctrl_c = bool(body.get("send_ctrl_c", False))
    wait_sec = max(0.0, min(15.0, float(body.get("wait_sec", 0.0) or 0.0)))
    wait_pattern = str(body.get("wait_pattern", "") or "")
    max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
    res = await asyncio.to_thread(
        PROCS.write,
        proc_id,
        text,
        send_ctrl_c=send_ctrl_c,
        wait_sec=wait_sec,
        wait_pattern=wait_pattern,
        max_chars=max_chars,
    )
    audit_event(ip, "POST", endpoint, 200, {"proc_id": proc_id, "ctrl_c": send_ctrl_c, "bytes": res.get("bytes_written", 0)})
    return JSONResponse(res)


async def _do_procs_list(ip: str, endpoint: str) -> JSONResponse:
    gate = await _check_proc_power_gate(ip, "GET", endpoint, mutating=False)
    if gate is not None:
        return gate
    items = await asyncio.to_thread(PROCS.list_procs)
    return JSONResponse({"ok": True, "count": len(items), "procs": items})


async def _do_procs_stop(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(400, "'proc_id' is required")
    res = await asyncio.to_thread(PROCS.stop, proc_id)
    audit_event(ip, "POST", endpoint, 200, {"proc_id": proc_id})
    return JSONResponse(res)


async def handle_procs_start(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        return await _do_procs_start(ip, "/v1/procs/start", body)
    except BodyTooLargeError as e:
        return _error_json(413, str(e))
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/procs/start", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", ""))
    except RuntimeError as e:
        return _error_json(429 if "maximum" in str(e).lower() else 400, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_procs_read(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        pp_id = (request.path_params.get("proc_id") or "").strip()
        if pp_id and not str(body.get("proc_id", "")).strip():
            body = {**body, "proc_id": pp_id}
        return await _do_procs_read(ip, "/v1/procs/read", body)
    except KeyError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_procs_write(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        pp_id = (request.path_params.get("proc_id") or "").strip()
        if pp_id and not str(body.get("proc_id", "")).strip():
            body = {**body, "proc_id": pp_id}
        return await _do_procs_write(ip, "/v1/procs/write", body)
    except KeyError as e:
        return _error_json(404, str(e))
    except RuntimeError as e:
        return _error_json(409, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_procs_list(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    return await _do_procs_list(_client_ip(request), "/v1/procs/list")


async def handle_procs_stop(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        return await _do_procs_stop(ip, "/v1/procs/stop", body)
    except KeyError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_procs_manage(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        action = str(body.get("action", "")).strip().lower()
        if action == "start":
            return await _do_procs_start(ip, "/v1/procs/start", body)
        if action == "read":
            return await _do_procs_read(ip, "/v1/procs/read", body)
        if action == "write":
            return await _do_procs_write(ip, "/v1/procs/write", body)
        if action == "list":
            return await _do_procs_list(ip, "/v1/procs/list")
        if action == "stop":
            return await _do_procs_stop(ip, "/v1/procs/stop", body)
        return _error_json(400, f"Invalid proc_manage action: {action!r} (expected start, read, write, list, or stop)")
    except KeyError as e:
        return _error_json(404, str(e))
    except PermissionError as e:
        return _error_json(403, str(e), hint=getattr(e, "hint", ""))
    except RuntimeError as e:
        msg = str(e)
        return _error_json(429 if "maximum" in msg.lower() else 409, msg)
    except Exception as e:
        return _error_json(400, str(e))


async def handle_checkpoints_list(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    try:
        limit = max(1, min(200, int(request.query_params.get("limit", "30"))))
    except ValueError:
        return _error_json(400, "Invalid 'limit' query parameter")
    cps = await asyncio.to_thread(CHECKPOINTS.list_checkpoints, limit)
    return JSONResponse({"ok": True, "count": len(cps), "checkpoints": cps})


async def handle_checkpoints_diff(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    cp_id = (request.path_params.get("cp_id") or "").strip()
    try:
        res = await asyncio.to_thread(CHECKPOINTS.diff_checkpoint, cp_id)
        return JSONResponse(res)
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except PermissionError as e:
        return _error_json(403, str(e))
    except ValueError as e:
        return _error_json(400, str(e))


async def handle_checkpoints_restore(request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    cp_id = (request.path_params.get("cp_id") or "").strip()
    w_err = _check_write_allowed(ip, "POST", f"/v1/checkpoints/{cp_id}/restore")
    if w_err is not None:
        return w_err
    try:
        res = await asyncio.to_thread(CHECKPOINTS.restore_checkpoint, cp_id)
        audit_event(ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 200, {"cp_id": cp_id})
        return JSONResponse(res)
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except PermissionError as e:
        audit_event(ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 403, {"cp_id": cp_id, "error": str(e)})
        return _error_json(403, str(e))
    except ValueError as e:
        return _error_json(400, str(e))


def _read_recent_audit_events(limit: int = 40) -> list[dict[str, Any]]:
    if not AUDIT_LOG.is_file():
        return []
    try:
        lines = AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for ln in reversed(lines):
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return out


def _validate_candidate_root_dir(raw_dir: str, label: str, *, allow_broad_roots: bool = False) -> Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise ValueError(f"{label} must be a non-empty directory path")
    if any(ch in raw_dir for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{label} must not contain control characters")
    cleaned = raw_dir.strip()
    if os.name == "nt" and len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        cleaned += "\\"
    cand = Path(cleaned).expanduser()
    if cand != cand.parent and cfg.is_link_or_junction(cand):
        raise ValueError(f"Refusing symlink or junction for {label}: {raw_dir}")
    try:
        resolved = cand.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"{label} does not exist: {raw_dir}") from exc
    if not resolved.is_dir():
        raise ValueError(f"{label} is not a directory: {raw_dir}")
    if _is_os_protected_system_path(resolved):
        raise ValueError(f"Refusing protected OS system directory for {label}: {resolved}")
    if not allow_broad_roots:
        if resolved == resolved.parent or resolved == Path.home().resolve():
            raise ValueError(
                f"Refusing filesystem root or user home directory for {label}: {resolved} "
                "(enable 'Allow Drive / Full-PC Roots' in /ui first)"
            )
        if cfg._paths_same_or_inside(resolved, HOME_DIR) or cfg._paths_same_or_inside(HOME_DIR, resolved):
            raise ValueError(f"Refusing control-plane overlap for {label}: {resolved}")
    else:
        if cfg._paths_same_or_inside(resolved, HOME_DIR):
            raise ValueError(f"Refusing gateway control directory for {label}: {resolved}")
    return resolved


_UI_CONFIG_LOCK = threading.Lock()


def _is_broad_or_disallowed_mount_path(path: Path) -> bool:
    return (
        cfg.is_broad_root_dir(path)
        or _is_os_protected_system_path(path)
        or cfg._paths_same_or_inside(path, HOME_DIR)
        or cfg._paths_same_or_inside(HOME_DIR, path)
    )


def _ui_update_config(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Config payload must be an object")

    with _UI_CONFIG_LOCK:
        snap = RUNTIME.snapshot()
        env_updates: dict[str, str | None] = {}
        new_ws: Path | None = None
        new_mounts: list[dict[str, Any]] | None = None
        new_profile: str | None = None
        new_broad: bool | None = None
        new_desktop_handoff: bool | None = None
        new_clipboard_read: bool | None = None
        new_public_url: str | None = None
        new_token: str | None = None
        new_setup_req: bool | None = None

        if "allow_broad_roots" in payload and payload["allow_broad_roots"] is not None:
            new_broad = bool(payload["allow_broad_roots"])
            env_updates["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1" if new_broad else "0"

        if "allow_desktop_handoff" in payload and payload["allow_desktop_handoff"] is not None:
            new_desktop_handoff = bool(payload["allow_desktop_handoff"])
            env_updates["TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF"] = "1" if new_desktop_handoff else "0"

        if "allow_clipboard_read" in payload and payload["allow_clipboard_read"] is not None:
            new_clipboard_read = bool(payload["allow_clipboard_read"])
            env_updates["TASK_GATEWAY_ALLOW_CLIPBOARD_READ"] = "1" if new_clipboard_read else "0"

        eff_broad = bool(snap.get("allow_broad_roots", False)) if new_broad is None else new_broad

        if "workspace_root" in payload and payload["workspace_root"] is not None:
            new_ws = _validate_candidate_root_dir(
                str(payload["workspace_root"]), "workspace_root", allow_broad_roots=eff_broad
            )
            env_updates["TASK_GATEWAY_WORKSPACE_ROOT"] = str(new_ws)

        if bool(payload.get("mount_all_drives", False)):
            if not eff_broad:
                raise ValueError("Enable 'Allow Drive / Full-PC Roots' before mounting all system drives")
            cur_ws = new_ws or snap["workspace_root"]
            merged: list[dict[str, Any]] = list(snap["extra_mounts"])
            existing_paths = {os.path.normcase(str(m["path"])) for m in merged}
            existing_paths.add(os.path.normcase(str(cur_ws)))
            existing_aliases = {str(m["alias"]).lower() for m in merged}
            for dm in cfg.list_system_drive_mounts():
                p_norm = os.path.normcase(str(dm["path"]))
                if p_norm in existing_paths:
                    continue
                al = str(dm["alias"]).lower()
                if al in existing_aliases:
                    continue
                merged.append(dm)
                existing_paths.add(p_norm)
                existing_aliases.add(al)
            new_mounts = merged[:32]
            env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(new_mounts)

        if "extra_mounts" in payload and payload["extra_mounts"] is not None:
            raw_mounts = payload["extra_mounts"]
            if not isinstance(raw_mounts, list):
                raise ValueError("'extra_mounts' must be a list")
            if len(raw_mounts) > 32:
                raise ValueError("Too many extra mounts (max 32)")
            parsed_mounts: list[dict[str, Any]] = []
            seen_aliases: set[str] = set()
            for idx, item in enumerate(raw_mounts):
                if not isinstance(item, dict):
                    raise ValueError(f"extra_mounts[{idx}] must be an object")
                alias = str(item.get("alias") or "").strip().lower()
                if not alias or not cfg._EXTRA_ROOT_ALIAS_RE.fullmatch(alias):
                    raise ValueError(f"Invalid mount alias: {alias!r}")
                if alias in seen_aliases:
                    raise ValueError(f"Duplicate mount alias: {alias!r}")
                seen_aliases.add(alias)
                mode = str(item.get("mode") or "rw").strip().lower()
                if mode not in ("rw", "ro"):
                    raise ValueError(f"Invalid mount mode for @{alias}: {mode!r} (expected 'rw' or 'ro')")
                m_path = _validate_candidate_root_dir(
                    str(item.get("path") or ""), f"mount @{alias}", allow_broad_roots=eff_broad
                )
                parsed_mounts.append({"alias": alias, "path": m_path, "mode": mode})
            new_mounts = parsed_mounts
            env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(parsed_mounts)

        # When allow_broad_roots is disabled, reject broad workspace_root and prune any broad extra_mounts.
        if new_broad is False:
            cur_ws = new_ws or snap["workspace_root"]
            if _is_broad_or_disallowed_mount_path(cur_ws):
                raise ValueError(
                    f"Cannot disable allow_broad_roots while workspace_root ({cur_ws}) is a filesystem root, "
                    "user home, or control-plane ancestor; switch workspace_root to a project folder first."
                )
            cur_mounts = new_mounts if new_mounts is not None else list(snap["extra_mounts"])
            kept_mounts = [m for m in cur_mounts if not _is_broad_or_disallowed_mount_path(m["path"])]
            if len(kept_mounts) != len(cur_mounts):
                new_mounts = kept_mounts
                env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(kept_mounts)

        if "security_profile" in payload and payload["security_profile"] is not None:
            prof = str(payload["security_profile"]).strip().lower()
            if prof in ("read_only", "read-only"):
                prof = "readonly"
            if prof not in ("power", "standard", "readonly"):
                raise ValueError(f"Invalid security_profile: {prof!r} (expected 'power', 'standard', or 'readonly')")
            new_profile = prof
            env_updates["TASK_GATEWAY_SECURITY_PROFILE"] = prof
            env_updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if prof == "power" else "0"
            env_updates["TASK_GATEWAY_READ_ONLY"] = "1" if prof == "readonly" else "0"

        if "public_url" in payload and payload["public_url"] is not None:
            pub = str(payload["public_url"]).strip().rstrip("/")
            if any(ch in pub for ch in ("\x00", "\r", "\n")):
                raise ValueError("public_url must not contain control characters")
            if pub and not pub.startswith(("https://", "http://")):
                raise ValueError("public_url must start with https:// or http://")
            new_public_url = pub
            env_updates["TASK_GATEWAY_PUBLIC_URL"] = pub

        complete_setup = bool(payload.get("complete_setup", False))
        if snap["setup_required"] and (complete_setup or new_ws is not None):
            if new_ws is None:
                _validate_candidate_root_dir(
                    str(snap["workspace_root"]), "workspace_root", allow_broad_roots=eff_broad
                )
                env_updates.setdefault("TASK_GATEWAY_WORKSPACE_ROOT", str(snap["workspace_root"]))
            if not snap["api_token"]:
                new_token = secrets.token_hex(32)
                env_updates["TASK_GATEWAY_TOKEN"] = new_token
            if new_profile is None:
                env_updates.setdefault("TASK_GATEWAY_SECURITY_PROFILE", snap["security_profile"])
                env_updates.setdefault("TASK_GATEWAY_ALLOW_SHELL", "1" if snap["allow_shell"] else "0")
                env_updates.setdefault("TASK_GATEWAY_READ_ONLY", "1" if snap["read_only"] else "0")
            new_setup_req = False

        if env_updates:
            HOME_DIR.mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(HOME_DIR, is_dir=True)
            cfg.upsert_env_values(ENV_FILE, env_updates)

        if new_token is not None:
            OAUTH_STORE.set_api_token(new_token)

        updated_snap, changed_tools = RUNTIME.apply_update(
            workspace_root=new_ws,
            extra_mounts=new_mounts,
            security_profile=new_profile,
            allow_broad_roots=new_broad,
            allow_desktop_handoff=new_desktop_handoff,
            allow_clipboard_read=new_clipboard_read,
            public_url=new_public_url,
            setup_required=new_setup_req,
            api_token=new_token,
        )
        if changed_tools:
            NOTIFY_HUB.notify_tools_changed()

        return {
            "ok": True,
            "setup_required": updated_snap["setup_required"],
            "security_profile": updated_snap["security_profile"],
            "allow_shell": updated_snap["allow_shell"],
            "read_only": updated_snap["read_only"],
            "allow_broad_roots": updated_snap["allow_broad_roots"],
            "allow_desktop_handoff": updated_snap["allow_desktop_handoff"],
            "allow_clipboard_read": updated_snap["allow_clipboard_read"],
            "workspace_root": str(updated_snap["workspace_root"]),
            "extra_mounts": [
                {"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]}
                for m in updated_snap["extra_mounts"]
            ],
        }


def _ui_browse_fs(raw_path: str) -> dict[str, Any]:
    try:
        return cfg.browse_local_directories(
            raw_path,
            forbidden_dirs=(HOME_DIR,),
            denied_names=DENIED_DIR_NAMES,
        )
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}


def _ui_write_proc(proc_id: str, text: str, send_ctrl_c: bool) -> dict[str, Any]:
    try:
        return PROCS.write(proc_id, text, send_ctrl_c=send_ctrl_c)
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc), "status_code": 409}


def _ui_stop_proc(proc_id: str) -> dict[str, Any]:
    try:
        return PROCS.stop(proc_id)
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


def _ui_diff_checkpoint(cp_id: str) -> dict[str, Any]:
    try:
        return CHECKPOINTS.diff_checkpoint(cp_id)
    except FileNotFoundError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "status_code": 400}


def _ui_restore_checkpoint(cp_id: str) -> dict[str, Any]:
    try:
        return CHECKPOINTS.restore_checkpoint(cp_id)
    except FileNotFoundError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "status_code": 400}


def _ui_hub_discover() -> list[dict[str, Any]]:
    return MCP_HUB.discover_local_configs()


async def _ui_hub_import(payload: dict[str, Any]) -> dict[str, Any]:
    source_path = str(payload.get("source_path") or "").strip()
    if not source_path:
        raise ValueError("'source_path' is required")
    names_raw = payload.get("names")
    names = [str(n) for n in names_raw] if isinstance(names_raw, list) else None
    mode = str(payload.get("mode") or "auto").strip().lower()
    read_only = bool(payload.get("read_only", False))
    keep_alive = bool(payload.get("keep_alive", False))
    import_async = getattr(MCP_HUB, "import_from_source_async", None)
    if callable(import_async):
        res = await import_async(
            source_path,
            names,
            default_mode=mode,
            default_read_only=read_only,
            keep_alive=keep_alive,
        )
    else:
        res = MCP_HUB.import_from_source(
            source_path,
            names,
            default_mode=mode,
            default_read_only=read_only,
            keep_alive=keep_alive,
        )
    imported_names = res.get("imported_names") or []
    if imported_names:
        asyncio.create_task(
            MCP_HUB.probe_servers(
                imported_names,
                concurrency=4,
                auto_catalog=(mode == "auto"),
            )
        )
    return res


async def _ui_hub_batch(payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action") or "optimize_smart").strip().lower()
    threshold = int(payload.get("threshold", 10))
    if action == "optimize_smart":
        return MCP_HUB.optimize_modes(strategy="smart", threshold=threshold)
    if action == "all_catalog":
        return MCP_HUB.optimize_modes(strategy="all_catalog", threshold=threshold)
    if action == "all_direct":
        return MCP_HUB.optimize_modes(strategy="all_direct", threshold=threshold)
    if action == "refresh_all":
        auto_cat = bool(payload.get("auto_catalog", False))
        return await MCP_HUB.probe_servers(concurrency=4, auto_catalog=auto_cat, auto_catalog_threshold=threshold)
    raise ValueError(f"Unsupported hub batch action: {action}")


async def _ui_hub_upsert(payload: dict[str, Any]) -> dict[str, Any]:
    upsert_async = getattr(MCP_HUB, "upsert_from_json_async", None)
    if callable(upsert_async):
        return await upsert_async(payload)
    return MCP_HUB.upsert_from_json(payload)


async def _ui_hub_toggle(name: str, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        toggle_async = getattr(MCP_HUB, "toggle_server_async", None)
        if callable(toggle_async):
            return await toggle_async(
                name,
                enabled=payload["enabled"] if "enabled" in payload else None,
                mode=payload["mode"] if "mode" in payload else None,
                read_only=payload["read_only"] if "read_only" in payload else None,
                keep_alive=payload["keep_alive"] if "keep_alive" in payload else None,
            )
        return MCP_HUB.toggle_server(
            name,
            enabled=payload["enabled"] if "enabled" in payload else None,
            mode=payload["mode"] if "mode" in payload else None,
            read_only=payload["read_only"] if "read_only" in payload else None,
            keep_alive=payload["keep_alive"] if "keep_alive" in payload else None,
        )
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


async def _ui_hub_refresh(name: str) -> dict[str, Any]:
    res = await MCP_HUB.probe_server(name)
    if not res.get("ok"):
        out = dict(res)
        err_l = str(out.get("error", "")).lower()
        out["status_code"] = 404 if "unknown mcp server" in err_l else 502
        return out
    return res


async def _ui_hub_delete(name: str) -> dict[str, Any]:
    try:
        return await MCP_HUB.delete_server(name)
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


def _build_local_ui_overview() -> dict[str, Any]:
    snap = RUNTIME.snapshot()
    eff_ro = bool(snap["read_only"])
    eff_shell = bool(snap["allow_shell"]) and not eff_ro
    active_search_engine = "python" if (SEARCH_ENGINE_PREF == "python" or not _find_rg_exec()) else "rg"
    jobs = _db_exec(
        "SELECT job_id, tool, cwd, status, exit_code, stdout, stderr, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT 15",
        (),
        fetchall=True,
    ) or []
    for j in jobs:
        if j.get("stdout"):
            j["stdout"] = redact(str(j["stdout"]))[-1200:]
        if j.get("stderr"):
            j["stderr"] = redact(str(j["stderr"]))[-800:]
        if j.get("error"):
            j["error"] = redact(str(j["error"]))
    pub = str(snap["public_url"]).rstrip("/")
    mcp_url = f"{pub}/mcp" if pub.startswith(("https://", "http://")) and "YOUR-HOST" not in pub else f"http://127.0.0.1:{BIND_PORT}/mcp"

    hub_raw = MCP_HUB.get_ui_summary()
    hub_servers: list[dict[str, Any]] = []
    for srv in hub_raw.get("servers", []):
        s_copy = dict(srv)
        s_copy.setdefault("cached_tools", s_copy.get("tools", []))
        hub_servers.append(s_copy)
    hub_ui = {**hub_raw, "servers": hub_servers}

    cps_ui: list[dict[str, Any]] = []
    for cp in CHECKPOINTS.list_checkpoints(limit=30):
        c_copy = dict(cp)
        c_copy["restored"] = bool(c_copy.get("restored_at"))
        cps_ui.append(c_copy)

    eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    try:
        native_cnt = len(
            mcp_server.list_effective_tool_names(
                allow_shell=eff_shell,
                read_only=eff_ro,
                allow_desktop_handoff=eff_desktop,
            )
        )
    except TypeError:
        native_cnt = len(mcp_server.list_effective_tool_names(allow_shell=eff_shell, read_only=eff_ro))
    bridged_cnt = len(MCP_HUB.list_exposed_tools(read_only=eff_ro))

    return {
        "ok": True,
        "version": mcp_server.MCP_SERVER_VERSION,
        "port": BIND_PORT,
        "mcp_url": mcp_url,
        "setup_required": bool(snap["setup_required"]),
        "security_profile": snap["security_profile"],
        "workspace_root": str(snap["workspace_root"]),
        "extra_roots": {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]},
        "extra_mounts": [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]],
        "search_engine": active_search_engine,
        "read_only": eff_ro,
        "writes_paused": _is_writes_paused(),
        "allow_shell": eff_shell,
        "allow_broad_roots": bool(snap.get("allow_broad_roots", False)),
        "allow_desktop_handoff": bool(snap.get("allow_desktop_handoff", False)),
        "allow_clipboard_read": bool(snap.get("allow_clipboard_read", False)),
        "desktop_handoff_enabled": eff_desktop,
        "clipboard_read_enabled": eff_clip_read,
        "mcp_tools_count": native_cnt + bridged_cnt,
        "mcp_hub": hub_ui,
        "procs": PROCS.list_procs(),
        "checkpoints": cps_ui,
        "oauth": OAUTH_STORE.list_clients_summary(),
        "jobs": jobs,
        "audit": _read_recent_audit_events(40),
    }


def _get_mcp_runtime_state() -> dict[str, Any]:
    snap = RUNTIME.snapshot()
    eff_ro = bool(snap["read_only"])
    eff_shell = bool(snap["allow_shell"]) and not eff_ro
    eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    allowed = (
        ["git", "rg", "session_sync", "wt"]
        if eff_ro
        else [
            "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
            "go_test", "cargo_check", "session_sync", "wt",
        ] + (["shell"] if eff_shell else [])
    )
    mount_aliases = [{"alias": m["alias"], "mode": m["mode"]} for m in snap["extra_mounts"]]
    hub_summary = _spec_collect_hub()
    desktop_clis = [cli for cli in ("agent-desktop",) if shutil.which(cli)] if eff_shell else []
    return {
        "workspace_root": snap["workspace_root"],
        "public_url": snap["public_url"],
        "allow_shell": eff_shell,
        "read_only": eff_ro,
        "writes_paused": _is_writes_paused(),
        "allow_desktop_handoff": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "desktop_clis": desktop_clis,
        "is_broad_workspace": cfg.is_broad_root_dir(snap["workspace_root"]),
        "mount_aliases": mount_aliases,
        "hub_summary": hub_summary,
        "shell_dialect": _get_shell_dialect(),
        "os": sys.platform,
        "allowed_tools": allowed,
        "setup_required": bool(snap["setup_required"]),
    }


_LOCAL_NO_STORE = {"Cache-Control": "no-store"}
_LOCAL_UI_CSRF = ""


def _compute_live_mcp_url() -> str:
    pub = str(RUNTIME.get_public_url() or "").strip().rstrip("/")
    if pub.startswith(("https://", "http://")) and "YOUR-HOST" not in pub:
        return f"{pub}/mcp"
    return f"http://127.0.0.1:{BIND_PORT}/mcp"


def _guard_local_control(
    request: Request,
    *,
    allow_bearer: bool = True,
    allow_csrf: bool = True,
) -> Response | None:
    if not local_ui.is_strict_local_request(request, BIND_PORT):
        return Response(status_code=404)
    if allow_bearer:
        tok = _extract_bearer_token(request.headers.get("authorization", ""))
        cur_tok = RUNTIME.get_api_token()
        if tok and cur_tok and hmac.compare_digest(tok, cur_tok):
            return None
    if allow_csrf and _LOCAL_UI_CSRF:
        if local_ui._is_valid_local_origin(request, BIND_PORT):
            got = (
                request.headers.get("x-gembridge-ui-csrf")
                or request.headers.get("x-gembridge-csrf")
                or ""
            ).strip()
            if got and hmac.compare_digest(got, _LOCAL_UI_CSRF):
                return None
    return JSONResponse(
        {"ok": False, "error": "Unauthorized local control request (requires valid UI CSRF or Bearer token)"},
        status_code=403,
        headers=_LOCAL_NO_STORE,
    )


async def handle_local_runtime_url(request: Request) -> Response:
    blocked = _guard_local_control(request, allow_bearer=True, allow_csrf=True)
    if blocked is not None:
        return blocked
    try:
        body = await _read_json_body(request, max_bytes=16 * 1024)
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
    if "public_url" not in body or body["public_url"] is None:
        return JSONResponse({"ok": False, "error": "'public_url' is required"}, status_code=400, headers=_LOCAL_NO_STORE)
    pub = str(body.get("public_url", "")).strip().rstrip("/")
    if any(ch in pub for ch in ("\x00", "\r", "\n")):
        return JSONResponse({"ok": False, "error": "public_url must not contain control characters"}, status_code=400, headers=_LOCAL_NO_STORE)
    if pub and not pub.startswith(("https://", "http://")):
        return JSONResponse({"ok": False, "error": "public_url must start with https:// or http://"}, status_code=400, headers=_LOCAL_NO_STORE)
    persist = bool(body.get("persist", False))

    def _apply() -> None:
        with _UI_CONFIG_LOCK:
            if persist:
                HOME_DIR.mkdir(parents=True, exist_ok=True)
                cfg.tighten_file_acl(HOME_DIR, is_dir=True)
                cfg.upsert_env_values(ENV_FILE, {"TASK_GATEWAY_PUBLIC_URL": pub})
            RUNTIME.apply_update(public_url=pub)

    try:
        await asyncio.to_thread(_apply)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    mcp_url = _compute_live_mcp_url()
    audit_event("127.0.0.1", "POST", "/_local/api/runtime-url", 200, {"persist": persist, "has_url": bool(pub)})
    return JSONResponse(
        {"ok": True, "public_url": pub, "mcp_url": mcp_url, "persisted": persist},
        status_code=200,
        headers=_LOCAL_NO_STORE,
    )


async def handle_local_pairing_code(request: Request) -> Response:
    blocked = _guard_local_control(request, allow_bearer=True, allow_csrf=True)
    if blocked is not None:
        return blocked
    ttl_sec = 120
    raw_body = await request.body()
    if raw_body and raw_body.strip():
        try:
            body = json.loads(raw_body.decode("utf-8"))
            if isinstance(body, dict) and "ttl_sec" in body and body["ttl_sec"] is not None:
                ttl_sec = max(30, min(300, int(body["ttl_sec"])))
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
    try:
        res = await asyncio.to_thread(OAUTH_STORE.create_pairing_code, ttl_sec=ttl_sec)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
    mcp_url = _compute_live_mcp_url()
    audit_event("127.0.0.1", "POST", "/_local/api/oauth/pairing-code", 200, {"ttl_sec": int(res.get("ttl_sec", ttl_sec))})
    return JSONResponse(
        {
            "ok": True,
            "code": res["code"],
            "expires_at": res["expires_at"],
            "ttl_sec": res["ttl_sec"],
            "mcp_url": mcp_url,
        },
        status_code=200,
        headers=_LOCAL_NO_STORE,
    )


async def handle_local_hub_presets(request: Request) -> Response:
    if not local_ui.is_strict_local_request(request, BIND_PORT):
        return Response(status_code=404)
    try:
        presets = await asyncio.to_thread(MCP_HUB.list_presets)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
    return JSONResponse({"ok": True, "presets": presets}, status_code=200, headers=_LOCAL_NO_STORE)


async def handle_local_hub_preset(request: Request) -> Response:
    blocked = _guard_local_control(request, allow_bearer=True, allow_csrf=True)
    if blocked is not None:
        return blocked
    try:
        body = await _read_json_body(request, max_bytes=64 * 1024)
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
    preset_id = str(body.get("preset_id") or body.get("id") or "").strip()
    if not preset_id:
        return JSONResponse({"ok": False, "error": "'preset_id' is required"}, status_code=400, headers=_LOCAL_NO_STORE)
    overrides = body.get("overrides")
    if overrides is not None and not isinstance(overrides, dict):
        return JSONResponse({"ok": False, "error": "'overrides' must be an object"}, status_code=400, headers=_LOCAL_NO_STORE)
    try:
        cfg_obj = await asyncio.to_thread(MCP_HUB.build_preset_config, preset_id, overrides=overrides)
        res = await _ui_hub_upsert(cfg_obj)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
    if bool(body.get("probe", False)):
        srv_name = str((res.get("server") or {}).get("name") or cfg_obj.get("name") or "").strip()
        if srv_name:
            asyncio.create_task(MCP_HUB.probe_server(srv_name))
    audit_event("127.0.0.1", "POST", "/_local/api/hub/preset", 200, {"preset_id": preset_id[:64]})
    return JSONResponse({"ok": True, "preset_id": preset_id, **res}, status_code=200, headers=_LOCAL_NO_STORE)


@asynccontextmanager
async def _lifespan(_app: Starlette):
    SHUTDOWN_EVENT.clear()
    bind_loop = getattr(MCP_HUB, "bind_loop", None)
    if callable(bind_loop):
        bind_loop(asyncio.get_running_loop())
    try:
        yield
    finally:
        SHUTDOWN_EVENT.set()
        NOTIFY_HUB.close_all()
        await asyncio.to_thread(PROCS.close_all)
        await MCP_HUB.close_all()
        with _JOBS_LOCK:
            running_jobs = list(_RUNNING_PROCS.values())
            _RUNNING_PROCS.clear()
        for p in running_jobs:
            if p.poll() is None:
                await asyncio.to_thread(_kill_proc_tree, p.pid)


routes = [
    Route("/health", handle_health, methods=["GET"]),
    Route("/v1/spec", handle_spec, methods=["GET"]),
    Route("/v1/files/list", handle_files_list, methods=["GET"]),
    Route("/v1/files/glob", handle_files_glob, methods=["POST"]),
    Route("/v1/files/search", handle_files_search, methods=["POST"]),
    Route("/v1/files/search_batch", handle_files_search_batch, methods=["POST"]),
    Route("/v1/files/outline", handle_files_outline, methods=["POST"]),
    Route("/v1/files/read", handle_files_read, methods=["POST"]),
    Route("/v1/files/read_batch", handle_files_read_batch, methods=["POST"]),
    Route("/v1/files/read_image", handle_files_read_image, methods=["POST"]),
    Route("/v1/files/patch", handle_files_patch, methods=["POST"]),
    Route("/v1/files/patch_multi", handle_files_patch_multi, methods=["POST"]),
    Route("/v1/files/write", handle_files_write, methods=["POST"]),
    Route("/v1/files/move", handle_files_move, methods=["POST"]),
    Route("/v1/files/delete", handle_files_delete, methods=["POST"]),
    Route("/v1/net/local_http", handle_local_http, methods=["POST"]),
    Route("/v1/desktop/handoff", handle_desktop_handoff, methods=["POST"]),
    Route("/v1/shell", handle_shell, methods=["POST"]),
    Route("/v1/exec", handle_exec, methods=["POST"]),
    Route("/v1/procs/start", handle_procs_start, methods=["POST"]),
    Route("/v1/procs/read", handle_procs_read, methods=["POST"]),
    Route("/v1/procs/{proc_id}/read", handle_procs_read, methods=["POST"]),
    Route("/v1/procs/write", handle_procs_write, methods=["POST"]),
    Route("/v1/procs/{proc_id}/write", handle_procs_write, methods=["POST"]),
    Route("/v1/procs/list", handle_procs_list, methods=["GET"]),
    Route("/v1/procs/stop", handle_procs_stop, methods=["POST"]),
    Route("/v1/checkpoints", handle_checkpoints_list, methods=["GET"]),
    Route("/v1/checkpoints/{cp_id}/diff", handle_checkpoints_diff, methods=["GET", "POST"]),
    Route("/v1/checkpoints/{cp_id}/restore", handle_checkpoints_restore, methods=["POST"]),
    Route("/jobs", handle_jobs_create, methods=["POST"]),
    Route("/jobs", handle_jobs_list, methods=["GET"]),
    Route("/jobs/{job_id}", handle_jobs_get, methods=["GET"]),
    Route("/jobs/{job_id}/cancel", handle_jobs_cancel, methods=["POST"]),
    Route("/_local/api/runtime-url", handle_local_runtime_url, methods=["POST"]),
    Route("/_local/api/oauth/pairing-code", handle_local_pairing_code, methods=["POST"]),
    Route("/_local/api/hub/presets", handle_local_hub_presets, methods=["GET"]),
    Route("/_local/api/hub/preset", handle_local_hub_preset, methods=["POST"]),
]

routes.extend(
    mcp_server.build_mcp_and_oauth_routes(
        oauth_store=OAUTH_STORE,
        workspace_root=RUNTIME.get_workspace_root(),
        public_url_configured=RUNTIME.get_public_url(),
        bind_port=BIND_PORT,
        trusted_proxy_hops=TRUSTED_PROXY_HOPS,
        api_token=RUNTIME.get_api_token,
        check_auth=_check_auth,
        record_auth_failure=_record_auth_failure,
        is_ip_rate_limited=_is_ip_rate_limited,
        client_ip=_client_ip,
        audit_event=audit_event,
        max_body_bytes=MAX_REQUEST_BODY_BYTES,
        allow_shell=RUNTIME.is_allow_shell(),
        read_only=RUNTIME.is_read_only(),
        get_runtime_state=_get_mcp_runtime_state,
        mcp_hub=MCP_HUB,
        shutdown_event=SHUTDOWN_EVENT,
        notification_hub=NOTIFY_HUB,
        handlers={
            "spec": handle_spec,
            "files_list": handle_files_list,
            "files_glob": handle_files_glob,
            "files_search": handle_files_search,
            "files_search_batch": handle_files_search_batch,
            "files_outline": handle_files_outline,
            "files_read": handle_files_read,
            "files_read_batch": handle_files_read_batch,
            "files_read_image": handle_files_read_image,
            "files_patch": handle_files_patch,
            "files_patch_multi": handle_files_patch_multi,
            "files_write": handle_files_write,
            "files_move": handle_files_move,
            "files_delete": handle_files_delete,
            "local_http": handle_local_http,
            "desktop_handoff": handle_desktop_handoff,
            "shell": handle_shell,
            "exec": handle_exec,
            "procs_manage": handle_procs_manage,
            "procs_start": handle_procs_start,
            "procs_read": handle_procs_read,
            "procs_write": handle_procs_write,
            "procs_list": handle_procs_list,
            "procs_stop": handle_procs_stop,
            "checkpoints_list": handle_checkpoints_list,
            "checkpoints_diff": handle_checkpoints_diff,
            "checkpoints_restore": handle_checkpoints_restore,
            "jobs_create": handle_jobs_create,
            "jobs_list": handle_jobs_list,
            "jobs_get": handle_jobs_get,
            "jobs_cancel": handle_jobs_cancel,
        },
    )
)

_LOCAL_UI_ROUTES = local_ui.build_local_ui_routes(
    bind_port=BIND_PORT,
    api_token=RUNTIME.get_api_token,
    get_overview=_build_local_ui_overview,
    set_writes_paused=_set_writes_paused,
    cancel_job=lambda jid: _cancel_job_by_id(jid, "127.0.0.1"),
    get_job_output=_ui_get_job_output,
    revoke_all_oauth=OAUTH_STORE.revoke_all_tokens,
    audit_event=audit_event,
    update_config=_ui_update_config,
    browse_fs=_ui_browse_fs,
    write_proc=_ui_write_proc,
    stop_proc=_ui_stop_proc,
    diff_checkpoint=_ui_diff_checkpoint,
    restore_checkpoint=_ui_restore_checkpoint,
    hub_discover=_ui_hub_discover,
    hub_upsert=_ui_hub_upsert,
    hub_import=_ui_hub_import,
    hub_toggle=_ui_hub_toggle,
    hub_refresh=_ui_hub_refresh,
    hub_delete=_ui_hub_delete,
    hub_batch=_ui_hub_batch,
)
routes.extend(_LOCAL_UI_ROUTES)


def _extract_local_ui_csrf(ui_routes: list[Route]) -> str:
    getter = getattr(local_ui, "get_active_ui_csrf", None) or getattr(local_ui, "get_last_ui_csrf", None)
    if callable(getter):
        tok = str(getter() or "").strip()
        if tok:
            return tok
    for r in ui_routes:
        ep = getattr(r, "endpoint", None)
        if ep is None:
            continue
        try:
            cv = inspect.getclosurevars(ep).nonlocals
            if isinstance(cv.get("ui_csrf"), str) and cv["ui_csrf"]:
                return cv["ui_csrf"]
            guard = cv.get("_guard_local")
            if callable(guard):
                gcv = inspect.getclosurevars(guard).nonlocals
                if isinstance(gcv.get("ui_csrf"), str) and gcv["ui_csrf"]:
                    return gcv["ui_csrf"]
        except Exception:
            continue
    return ""


_LOCAL_UI_CSRF = _extract_local_ui_csrf(_LOCAL_UI_ROUTES)

app = Starlette(
    debug=False,
    routes=routes,
    lifespan=_lifespan,
    middleware=[Middleware(_SetupGateMiddleware)],
)


def main() -> None:
    import uvicorn

    log.info(
        "Starting Task Gateway on http://%s:%d (workspace=%s, profile=%s, setup_required=%s)",
        BIND_HOST,
        BIND_PORT,
        RUNTIME.get_workspace_root(),
        RUNTIME.get_security_profile(),
        RUNTIME.is_setup_required(),
    )
    uvicorn.run(
        app,
        host=BIND_HOST,
        port=BIND_PORT,
        log_level="warning",
        access_log=False,
        limit_concurrency=64,
        timeout_keep_alive=120,
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
