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
import fnmatch
import hmac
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
import mcp_server  # noqa: E402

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
WORKSPACE_ROOT = cfg.get_workspace_root(HOME_DIR)
PUBLIC_URL_CONFIGURED = cfg.get_setting("TASK_GATEWAY_PUBLIC_URL", "", home=HOME_DIR).strip()


def _get_int_setting(key: str, default: int, lo: int, hi: int) -> int:
    try:
        val = int(cfg.get_setting(key, str(default), home=HOME_DIR))
        return max(lo, min(hi, val))
    except ValueError:
        return default


def _get_bool_setting(key: str, default: bool = False) -> bool:
    raw = cfg.get_setting(key, "1" if default else "", home=HOME_DIR).strip().lower()
    return raw in ("1", "true", "yes", "on")


MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MiB streaming cap
MAX_READ_LINES = 400
MAX_READ_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB pre-check cap
MAX_IMAGE_READ_BYTES = 4 * 1024 * 1024  # 4 MiB image vision cap
MAX_FILE_WRITE_BYTES = _get_int_setting("TASK_GATEWAY_MAX_WRITE_BYTES", 512 * 1024, 1024, 2 * 1024 * 1024)
MAX_FILE_PATCH_BYTES = 2 * 1024 * 1024  # 2 MiB surgical patch cap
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
ALLOW_SHELL = _get_bool_setting("TASK_GATEWAY_ALLOW_SHELL", False)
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


def _load_token() -> str:
    tok = cfg.get_setting("TASK_GATEWAY_TOKEN", "", home=HOME_DIR)
    ok, reason = cfg.validate_gateway_token(tok)
    if not ok:
        raise RuntimeError(f"{reason} (checked {ENV_FILE})")
    return tok


API_TOKEN = _load_token()
OAUTH_STORE = mcp_server.OAuthStore(OAUTH_DB, API_TOKEN)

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
WRITE_PROTECTED_ROOT_FILES = {"agents.md", "active_sessions.md", "claude.md"}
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
    return cfg.redact_secrets(text, (API_TOKEN,))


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
    if hmac.compare_digest(tok, API_TOKEN):
        return True
    return OAUTH_STORE.verify_access_token(tok)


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


def _check_auth(request: Request) -> tuple[bool, JSONResponse | None]:
    ip = _client_ip(request)
    now = time.monotonic()
    auth = request.headers.get("authorization", "")
    bearer_tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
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


def _check_pre_resolve_links(cleaned: str, cand: Path, *, reject_links: bool) -> None:
    if not reject_links:
        return
    if _is_link_or_junction(cand):
        raise GatewayPermissionError(
            f"Refusing symlink/junction path: {cleaned}",
            hint="Target the canonical path inside WORKSPACE_ROOT without symlinks or junctions.",
        )
    if not Path(cleaned).is_absolute():
        cur = WORKSPACE_ROOT
        for seg in cleaned.replace("\\", "/").split("/"):
            if not seg or seg == ".":
                continue
            cur = cur / seg
            if seg != ".." and _is_link_or_junction(cur):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction ancestor: {cleaned}",
                    hint="Target the canonical path inside WORKSPACE_ROOT without traversing symlinks or junctions.",
                )
    else:
        try:
            norm_ws = os.path.normcase(str(WORKSPACE_ROOT))
            norm_cand = os.path.normcase(os.path.normpath(str(cand)))
            if norm_cand.startswith(norm_ws + os.sep):
                rel_tail = os.path.normpath(str(cand))[len(str(WORKSPACE_ROOT)) :].lstrip("\\/")
                cur = WORKSPACE_ROOT
                for seg in rel_tail.replace("\\", "/").split("/"):
                    if not seg or seg == ".":
                        continue
                    cur = cur / seg
                    if _is_link_or_junction(cur):
                        raise GatewayPermissionError(
                            f"Refusing symlink/junction ancestor: {cleaned}",
                            hint="Target the canonical path inside WORKSPACE_ROOT without traversing symlinks or junctions.",
                        )
        except OSError:
            pass


def _is_sensitive_path(resolved: Path, rel_posix: str) -> bool:
    low_rel = rel_posix.lower().strip("/")
    try:
        rel_parts = [p.lower() for p in resolved.relative_to(WORKSPACE_ROOT).parts]
    except ValueError:
        rel_parts = [p.lower() for p in resolved.parts]
    if any(d in rel_parts for d in DENIED_DIR_NAMES):
        return True
    if any(low_rel == sub or low_rel.endswith("/" + sub) for sub in DENIED_REL_SUBPATHS):
        return True
    name_low = resolved.name.lower()
    if name_low == ".git":
        return True
    return any(fnmatch.fnmatch(name_low, pat) for pat in DENIED_NAME_GLOBS)


def resolve_workspace_path(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str]:
    cleaned = _validate_raw_path_hygiene(raw_path)
    cand = WORKSPACE_ROOT if cleaned in ("", ".") else (Path(cleaned) if Path(cleaned).is_absolute() else WORKSPACE_ROOT / cleaned)
    _check_pre_resolve_links(cleaned, cand, reject_links=for_write or reject_links)

    resolved = cand.resolve(strict=False)
    try:
        rel = resolved.relative_to(WORKSPACE_ROOT)
    except ValueError as exc:
        raise GatewayPermissionError(
            f"Path escapes workspace root: {raw_path}",
            hint="Use a relative path inside WORKSPACE_ROOT without escaping '..' segments or external symlinks.",
        ) from exc

    rel_posix = rel.as_posix() if str(rel) != "." else ""
    if _is_sensitive_path(resolved, rel_posix):
        raise GatewayPermissionError(
            f"Access denied for sensitive path: {raw_path}",
            hint="Secret files, credential stores, and .git internals are blocked from direct file access.",
        )

    if for_write:
        low_rel = rel_posix.lower()
        if rel_posix == "" or low_rel in WRITE_PROTECTED_ROOT_FILES:
            raise GatewayPermissionError(
                f"Write protected path: {raw_path}",
                hint="Root governance files (AGENTS.md, ACTIVE_SESSIONS.md, CLAUDE.md) cannot be modified via /v1/files/*; use session_sync for ACTIVE_SESSIONS.md.",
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
    return resolved, (rel_posix or ".")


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
    found = cfg.find_executable_safe(names, exclude_dirs=(WORKSPACE_ROOT,))
    if found:
        return found
    raise RuntimeError(f"Executable for '{tool_label}' ({', '.join(names)}) not found on safe PATH")


def _safe_subprocess_env(*, for_internal_tool: bool = False) -> dict[str, str]:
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
    env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(WORKSPACE_ROOT)
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    if os.name == "nt":
        env["POWERSHELL_UPDATECHECK"] = "Off"
        env["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
    if WORKSPACE_ROOT.parent != WORKSPACE_ROOT:
        env["GIT_CEILING_DIRECTORIES"] = str(WORKSPACE_ROOT.parent.resolve())

    if for_internal_tool:
        env["LAGK_HOME"] = str(HOME_DIR)
        env["LAGK_GATEWAY_MODE"] = "1"
        git_bin = cfg.find_executable_safe(("git.exe", "git") if os.name == "nt" else ("git",), exclude_dirs=(WORKSPACE_ROOT,))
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
    "add", "commit", "checkout", "switch", "restore", "stash", "merge", "worktree",
}
GIT_FORBIDDEN_LONG_FLAGS = (
    "--force",
    "--exec-path",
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
    ":(exclude)*secret*",
    ":(exclude)*credential*",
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


def _build_rg_deny_iglobs() -> list[str]:
    flags: list[str] = []
    for d in sorted(DENIED_DIR_NAMES | {"node_modules"}):
        flags.extend(["--iglob", f"!**/{d}/**", "--iglob", f"!{d}/**", "--iglob", f"!**/{d}"])
    for pat in (*DENIED_NAME_GLOBS, "mcp_config.json", ".git-credentials"):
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


def _resolve_relative_to_cwd(
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
) -> tuple[Path, str]:
    _validate_raw_path_hygiene(raw_arg)
    s = raw_arg.strip()
    if s.startswith(("/", "\\")) or Path(s).is_absolute():
        return resolve_workspace_path(s, for_write=for_write, must_exist=must_exist, reject_links=reject_links)
    return resolve_workspace_path(str(cwd_resolved / s), for_write=for_write, must_exist=must_exist, reject_links=reject_links)


def _is_inside_workspace_git_repo(start_dir: Path) -> bool:
    cur = start_dir.resolve()
    ws = WORKSPACE_ROOT.resolve()
    while True:
        if (cur / ".git").exists():
            return True
        if cur == ws or cur.parent == cur:
            return False
        cur = cur.parent


def _validate_git_path_arg(arg: str, effective_cwd: Path, *, for_write: bool = False, allow_rev_colon: bool = True) -> None:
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
                _validate_git_path_arg(inner, effective_cwd, for_write=for_write, allow_rev_colon=False)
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
        if ref_base and not _is_sensitive_path(effective_cwd / ref_base, ref_base):
            return
    _resolve_relative_to_cwd(s, effective_cwd, for_write=for_write, must_exist=False)


def _build_git_argv(args: list[str], cwd_resolved: Path) -> tuple[list[str], Path]:
    effective_cwd = cwd_resolved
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
            dir_res, _ = _resolve_relative_to_cwd(target_dir, effective_cwd, for_write=False, must_exist=True, reject_links=True)
            if not dir_res.is_dir():
                raise ValueError(f"git -C target is not a directory: {target_dir}")
            effective_cwd = dir_res
            continue
        raise GatewayPermissionError(
            f"git leading option not allowed: {tok}",
            hint="Only leading -C <in-workspace-dir> and --no-pager are allowed before the git subcommand.",
        )

    rest = args[idx:]
    if not rest or rest[0] not in GIT_ALLOWED_SUBCOMMANDS:
        raise GatewayPermissionError(
            f"git subcommand not allowed: {rest[0] if rest else '(missing)'}",
            hint=f"Allowed git subcommands: {', '.join(sorted(GIT_ALLOWED_SUBCOMMANDS))}.",
        )

    subcmd = rest[0]
    sub_args = rest[1:]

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
        ], effective_cwd

    value_skip_flags = GIT_VALUE_SKIP_BY_SUBCMD.get(subcmd, set())
    after_dashdash = False
    skip_next = False
    non_flag_args: list[str] = []
    post_dashdash_args: list[str] = []
    has_broad_add = False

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
            if any(
                (low.startswith("--force") if f == "--force" else (low == f or low.startswith(f + "=")))
                for f in GIT_FORBIDDEN_LONG_FLAGS
            ):
                raise GatewayPermissionError(
                    f"git flag not allowed: {a}",
                    hint="Dangerous git flags (--force, --output, --no-index, --ext-diff, --git-dir, --file, etc.) are blocked.",
                )
            if low in ("-c", "-f", "-d") and low == "-c" and subcmd not in ("switch", "branch", "commit", "diff", "show"):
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
                if subcmd in ("commit", "merge", "stash") and a.startswith("-m") and len(a) > 2:
                    continue
                if subcmd in ("log", "show", "diff") and a.startswith(("-S", "-G")) and len(a) > 2:
                    continue
                short_chars = a[1:]
                if any(ch in short_chars for ch in ("f", "F", "D", "B")):
                    raise GatewayPermissionError(
                        f"git flag not allowed: {a}",
                        hint="Destructive/force/file short flags (-f/-F/-D/-B) are blocked; use -d for safe branch deletion.",
                    )
                if subcmd == "add" and any(ch in short_chars for ch in ("A", "u")):
                    has_broad_add = True
                if value_skip_flags and (a in value_skip_flags or (subcmd in ("commit", "merge", "stash") and short_chars.endswith("m"))):
                    skip_next = True
            else:
                if subcmd == "add" and low in ("--all", "--update"):
                    has_broad_add = True
                if a in value_skip_flags:
                    skip_next = True
        else:
            non_flag_args.append(a)

    if subcmd == "diff":
        if not _is_inside_workspace_git_repo(effective_cwd):
            raise GatewayPermissionError(
                "git diff requires cwd inside a git repository under WORKSPACE_ROOT",
                hint="Pass a repository subdirectory in 'cwd' or leading '-C <repo>'; non-repo diffs are blocked.",
            )
        for p_arg in (*non_flag_args, *post_dashdash_args):
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=True)

    elif subcmd in ("show", "log"):
        for p_arg in post_dashdash_args:
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False)
        for p_arg in non_flag_args:
            if ":" in p_arg or p_arg.startswith(("/", "\\")) or ".." in p_arg.replace("\\", "/").split("/"):
                _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=True)

    elif subcmd in ("checkout", "restore"):
        root_protected_present = effective_cwd == WORKSPACE_ROOT and any(
            (WORKSPACE_ROOT / nm).exists() for nm in ("AGENTS.md", "ACTIVE_SESSIONS.md", "CLAUDE.md")
        )
        for p_arg in post_dashdash_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            _validate_git_path_arg(p_arg, effective_cwd, for_write=True, allow_rev_colon=False)
        for p_arg in non_flag_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            if (
                p_arg.lower() in WRITE_PROTECTED_ROOT_FILES
                or p_arg.startswith(("/", "\\"))
                or ".." in p_arg.replace("\\", "/").split("/")
                or (effective_cwd / p_arg).exists()
            ):
                _validate_git_path_arg(p_arg, effective_cwd, for_write=True, allow_rev_colon=False)

    elif subcmd == "add":
        for p_arg in (*non_flag_args, *post_dashdash_args):
            if p_arg in (".", "./"):
                has_broad_add = True
                continue
            _validate_git_path_arg(p_arg, effective_cwd, for_write=False, allow_rev_colon=False)
        if has_broad_add:
            has_pos = bool(non_flag_args or post_dashdash_args)
            if not has_pos:
                rest = [*rest, "--", ".", *GIT_SENSITIVE_ADD_EXCLUDES]
            elif after_dashdash:
                rest = [*rest, *GIT_SENSITIVE_ADD_EXCLUDES]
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
    ], effective_cwd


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
    if not args or args[0] not in ("py_compile", "unittest"):
        raise GatewayPermissionError(
            "python_check requires args[0] in {'py_compile', 'unittest'}",
            hint="Use args: ['py_compile', '<file.py>'] or ['unittest', 'discover', '-s', 'tests'].",
        )
    sub = args[0]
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


def _build_npm_bun_argv(tool: str, args: list[str], cwd_resolved: Path) -> list[str]:
    script = args[0] if args else "test"
    extra = args[1:] if args else []
    if script not in NPM_BUN_ALLOWED_SCRIPTS:
        raise GatewayPermissionError(
            f"script not allowed: {script}",
            hint=f"Allowed scripts: {', '.join(sorted(NPM_BUN_ALLOWED_SCRIPTS))}.",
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
            node_exe = str(node_sib) if node_sib.is_file() else cfg.find_executable_safe(("node.exe", "node"), exclude_dirs=(WORKSPACE_ROOT,))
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

    bun_bin = cfg.find_executable_safe(("bun.exe", "bun") if os.name == "nt" else ("bun",), exclude_dirs=(WORKSPACE_ROOT,))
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
    if not args or args[0] not in ("check", "test", "clippy"):
        raise GatewayPermissionError(
            "cargo_check requires args[0] in {'check', 'test', 'clippy'}",
            hint="Use args[0] in {'check', 'test', 'clippy'}.",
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


def _build_shell_argv(command: str) -> list[str]:
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if "\x00" in command or len(command) > MAX_SHELL_COMMAND_CHARS:
        raise ValueError(f"invalid shell command (max {MAX_SHELL_COMMAND_CHARS} chars, no NUL bytes)")
    if os.name == "nt":
        ps_bin = (
            cfg.find_executable_safe(("powershell.exe",), exclude_dirs=(WORKSPACE_ROOT,))
            or _find_safe_exec(("pwsh.exe", "powershell.exe"), "powershell")
        )
        script = (
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
            "try { [Console]::OutputEncoding = $OutputEncoding } catch { $Error.Clear() }\n"
            + command
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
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


def _build_allowlisted_argv(tool: str, args: list[str], cwd_resolved: Path) -> tuple[list[str], Path]:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")
    if len(args) > 40:
        raise ValueError("too many arguments (max 40)")
    max_arg_len = MAX_SHELL_COMMAND_CHARS if tool in ("session_sync", "shell") else 1000
    for a in args:
        if "\x00" in a or len(a) > max_arg_len:
            raise ValueError(f"invalid argument content or length (max {max_arg_len} chars for {tool})")

    py_exe = sys.executable

    if tool == "shell":
        if not ALLOW_SHELL:
            raise GatewayPermissionError(
                "Shell execution is disabled (TASK_GATEWAY_ALLOW_SHELL=0)",
                hint="Arbitrary shell execution is OFF by default. Set TASK_GATEWAY_ALLOW_SHELL=1 in gateway.env and restart the gateway ONLY on a trusted personal machine.",
            )
        if len(args) != 1 or not args[0].strip():
            raise ValueError("tool='shell' requires args=['<command>'] (a single non-empty command string)")
        return _build_shell_argv(args[0]), cwd_resolved
    if tool == "git":
        return _build_git_argv(args, cwd_resolved)
    if tool == "rg":
        return _build_rg_argv(args, cwd_resolved), cwd_resolved
    if tool == "pytest":
        return _build_pytest_argv(args, cwd_resolved, py_exe), cwd_resolved
    if tool == "python_check":
        return _build_python_check_argv(args, cwd_resolved, py_exe), cwd_resolved
    if tool in ("npm_test", "bun_test"):
        return _build_npm_bun_argv(tool, args, cwd_resolved), cwd_resolved
    if tool == "go_test":
        return _build_go_argv(args, cwd_resolved), cwd_resolved
    if tool == "cargo_check":
        return _build_cargo_argv(args, cwd_resolved), cwd_resolved
    if tool == "session_sync":
        return _build_session_sync_argv(args, cwd_resolved, py_exe), cwd_resolved
    if tool == "wt":
        return _build_wt_argv(args, cwd_resolved, py_exe), cwd_resolved

    allowed_list = "git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt"
    if ALLOW_SHELL:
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


def _run_sync_proc(argv: list[str], cwd_resolved: Path, env: dict[str, str], timeout_sec: int) -> tuple[int, bytes, bytes]:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd_resolved),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    try:
        out_b, err_b = proc.communicate(timeout=timeout_sec)
        return proc.returncode, (out_b or b""), (err_b or b"")
    except subprocess.TimeoutExpired:
        _kill_proc_tree(proc.pid)
        try:
            proc.communicate(timeout=3)
        except Exception:
            pass
        raise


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
_SYNC_SEMAPHORE: asyncio.Semaphore | None = None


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


def _run_job_worker(job_id: str, tool: str, argv: list[str], cwd_resolved: Path, timeout_sec: int) -> None:
    if not _JOB_SEMAPHORE.acquire(timeout=30.0):
        _db_exec("UPDATE jobs SET status='failed', error='concurrency queue timeout', finished_at=? WHERE job_id=?", (time.time(), job_id))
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
            "env": _safe_subprocess_env(for_internal_tool=tool in ("session_sync", "wt")),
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
            (final_status, proc.returncode, out_s, err_s, int(tr1 or tr2), redact(err_msg), time.time(), job_id),
        )
    except Exception as exc:
        log.exception("Job %s error", job_id)
        _db_exec("UPDATE jobs SET status='failed', error=?, finished_at=? WHERE job_id=?", (redact(str(exc)), time.time(), job_id))
    finally:
        with _JOBS_LOCK:
            _RUNNING_PROCS.pop(job_id, None)
        _JOB_SEMAPHORE.release()


def _extract_rg_match_path(line: str) -> str | None:
    """Extract matched file path prefix from `rg --no-heading --line-number` output."""
    m = re.match(r"^([A-Za-z]:[^:\r\n]+|[^:\r\n]+):\d+:", line)
    if not m:
        return None
    return m.group(1)


def _is_rg_line_allowed(line: str, base_dir: Path) -> bool:
    raw_p = _extract_rg_match_path(line)
    if not raw_p:
        return True
    try:
        p = Path(raw_p)
        if not p.is_absolute():
            p = base_dir / p
        res = p.resolve(strict=False)
        rel = res.relative_to(WORKSPACE_ROOT)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        return not _is_sensitive_path(res, rel_posix)
    except (ValueError, OSError):
        return False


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
) -> tuple[list[str], bool]:
    """Built-in pure-Python fallback for POST /v1/files/search when ripgrep (rg) is unavailable."""
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid search regex pattern: {exc}") from exc

    deadline = time.monotonic() + MAX_PY_SEARCH_TIMEOUT_S
    matches: list[str] = []
    scanned_files = 0
    truncated = False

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
        try:
            with open(file_path, "rb") as fh:
                head = fh.read(4096)
                if b"\x00" in head:
                    return
                fh.seek(0)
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
                        safe_ln = redact(ln)
                        snippet = (
                            safe_ln[:MAX_PY_SEARCH_PREVIEW_CHARS] + "..."
                            if len(safe_ln) > MAX_PY_SEARCH_PREVIEW_CHARS
                            else safe_ln
                        )
                        matches.append(f"{rel_posix}:{lineno}:{snippet}")
                        file_hits += 1
                        if file_hits >= 20 or len(matches) >= max_results:
                            if len(matches) >= max_results:
                                truncated = True
                            return
        except OSError:
            return

    if resolved.is_file():
        rel_posix = resolved.relative_to(WORKSPACE_ROOT).as_posix()
        if not _is_sensitive_path(resolved, rel_posix):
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
                c_rel = c_res.relative_to(WORKSPACE_ROOT).as_posix()
            except ValueError:
                continue
            if _is_sensitive_path(c_res, c_rel):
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
    tmp = resolved.with_name(f".{resolved.name}.tmp.{secrets.token_hex(6)}")
    try:
        tmp.write_bytes(out_bytes)
        os.replace(tmp, resolved)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


async def handle_health(request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "").strip()
    if not auth:
        return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": False})
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": True})


async def handle_spec(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    active_search_engine = "python" if (SEARCH_ENGINE_PREF == "python" or not _find_rg_exec()) else "rg"
    endpoints: dict[str, str] = {
        "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
        "GET /v1/spec": "Authenticated API specification & limits",
        "GET /v1/files/list": "Query params: path (default '.'), depth (1..4)",
        "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50} (uses rg when installed; built-in Python fallback otherwise)",
        "POST /v1/files/read": "JSON: {path, start_line=1, end_line=200} -> returns has_more & next_start_line",
        "POST /v1/files/read_image": "JSON: {path} -> read PNG/JPEG/WebP/GIF inside workspace (<=4 MiB, magic-byte verified)",
        "POST /v1/files/patch": "JSON: {path, edits:[{target, replacement, replace_all=false}]} (up to 2 MiB file)",
        "POST /v1/files/write": "JSON: {path, content, overwrite=false} (up to 512 KiB default)",
        "POST /v1/files/move": "JSON: {src, dst, overwrite=false} -> rename/move inside workspace",
        "POST /v1/files/delete": "JSON: {path, allow_empty_dir=false} -> delete regular file or empty dir inside workspace",
        "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
        "POST /jobs": "Async allowlisted job (<=600s): {tool, args:[], cwd='.', timeout_sec=300}",
        "GET /jobs": "List recent jobs (?limit=20)",
        "GET /jobs/{job_id}": "Poll async job status & redacted output (fields nested under 'job')",
        "POST /jobs/{job_id}/cancel": "Terminate running async job",
    }
    allowed_tools = [
        "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
        "go_test", "cargo_check", "session_sync", "wt",
    ]
    mcp_tool_names = [t["name"] for t in mcp_server.MCP_TOOL_DEFINITIONS]
    if ALLOW_SHELL:
        endpoints["POST /v1/shell"] = "Opt-in sync workspace-jailed shell command (<=30s): {command, cwd='.', timeout_sec=20}"
        allowed_tools.append("shell")
        mcp_tool_names.append(mcp_server.MCP_SHELL_TOOL_DEFINITION["name"])
    return JSONResponse(
        {
            "ok": True,
            "workspace_root": str(WORKSPACE_ROOT),
            "search_engine": active_search_engine,
            "allow_shell": ALLOW_SHELL,
            "mcp_endpoint": "/mcp",
            "oauth_metadata": "/.well-known/oauth-protected-resource",
            "mcp_tools": mcp_tool_names,
            "endpoints": endpoints,
            "allowed_tools": allowed_tools,
            "git_allowed_subcommands": sorted(GIT_ALLOWED_SUBCOMMANDS),
            "npm_bun_allowed_scripts": sorted(NPM_BUN_ALLOWED_SCRIPTS),
            "limits": {
                "max_request_body_bytes": MAX_REQUEST_BODY_BYTES,
                "max_read_lines": MAX_READ_LINES,
                "max_read_file_bytes": MAX_READ_FILE_BYTES,
                "max_image_read_bytes": MAX_IMAGE_READ_BYTES,
                "max_file_write_bytes": MAX_FILE_WRITE_BYTES,
                "max_file_patch_bytes": MAX_FILE_PATCH_BYTES,
                "max_output_chars": MAX_OUTPUT_CHARS,
                "max_sync_timeout": MAX_SYNC_TIMEOUT,
                "max_job_timeout": MAX_JOB_TIMEOUT,
                "max_concurrent_sync": MAX_CONCURRENT_SYNC,
                "max_concurrent_jobs": MAX_CONCURRENT_JOBS,
                "max_queued_jobs": MAX_QUEUED_JOBS,
            },
        }
    )


async def handle_files_list(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
        resolved, rel = resolve_workspace_path(request.query_params.get("path", "."), must_exist=True)
        if not resolved.is_dir():
            return _error_json(400, "Target path is not a directory")
        entries: list[dict[str, str]] = []
        skip_dirs = {".git", ".worktrees", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target"}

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
                is_dir = child.is_dir() and not _is_link_or_junction(child)
                entries.append({"path": c_rel, "type": "dir" if is_dir else "file"})
                if is_dir and d < depth and child.name not in skip_dirs:
                    _walk(child, d + 1)

        await asyncio.to_thread(_walk, resolved, 1)
        audit_event(ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
        return JSONResponse({"ok": True, "path": rel, "count": len(entries), "truncated": len(entries) >= 300, "entries": entries})
    except PermissionError as e:
        audit_event(ip, "GET", "/v1/files/list", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_search(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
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
        resolved, rel = resolve_workspace_path(str(body.get("path", ".")), must_exist=True)

        rg_bin = None if SEARCH_ENGINE_PREF == "python" else _find_rg_exec()
        if SEARCH_ENGINE_PREF == "rg" and not rg_bin:
            return _error_json(
                400,
                "ripgrep (rg) not found on PATH while TASK_GATEWAY_SEARCH_ENGINE=rg",
                hint="Install ripgrep (rg) or leave TASK_GATEWAY_SEARCH_ENGINE=auto to use the built-in Python fallback.",
            )

        engine = "python"
        filtered: list[str]
        truncated = False
        if rg_bin:
            cmd = [
                rg_bin,
                "--no-heading", "--line-number", "--max-columns=2048", "--max-columns-preview",
                "--max-count", "20",
            ]
            if glob_pat:
                cmd.extend(["--glob", glob_pat])
            cmd.extend(_RG_DENY_IGLOBS)
            cmd.extend(["--", pattern, str(resolved)])

            try:
                async with _get_sync_semaphore():
                    _, out_b, _ = await asyncio.to_thread(
                        _run_sync_proc,
                        cmd,
                        WORKSPACE_ROOT,
                        _safe_subprocess_env(),
                        20,
                    )
                raw_lines = [ln for ln in _decode_bytes(out_b).splitlines() if ln.strip()]
                allowed_lines = [redact(ln) for ln in raw_lines if _is_rg_line_allowed(ln, WORKSPACE_ROOT)]
                truncated = len(allowed_lines) > max_results
                filtered = allowed_lines[:max_results]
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
                    max_results,
                )
            engine = "python"

        audit_event(ip, "POST", "/v1/files/search", 200, {"path": rel, "engine": engine, "matches": len(filtered)})
        return JSONResponse(
            {
                "ok": True,
                "path": rel,
                "engine": engine,
                "count": len(filtered),
                "truncated": truncated,
                "matches": filtered,
            }
        )
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/search", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT and is not sensitive."))
    except ValueError as e:
        return _error_json(400, str(e), hint="Check that pattern is a valid regex and parameters are well-formed.")
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_read(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        start_line = max(1, int(body.get("start_line", 1)))
        end_line = max(start_line, min(start_line + MAX_READ_LINES - 1, int(body.get("end_line", start_line + 199))))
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
        content = redact("\n".join(selected))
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
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/read", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_patch(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        edits = body.get("edits")
        if not isinstance(edits, list) or not edits:
            return _error_json(400, "edits must be a non-empty list")
        resolved, rel = resolve_workspace_path(str(body.get("path", "")), for_write=True, must_exist=True)
        if not resolved.is_file():
            return _error_json(400, "Target path is not a regular file")
        st_size = resolved.stat().st_size
        if st_size > MAX_FILE_PATCH_BYTES:
            return _error_json(
                413,
                f"File exceeds {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB patch limit ({st_size} bytes)",
                hint="Patch files <= 2 MiB, or split large generated assets before editing.",
            )
        text = _decode_bytes(await asyncio.to_thread(resolved.read_bytes))
        for idx, ed in enumerate(edits):
            if not isinstance(ed, dict):
                return _error_json(400, f"invalid edit at index {idx}: must be an object")
            target, replacement = ed.get("target"), ed.get("replacement")
            if not isinstance(target, str) or not isinstance(replacement, str) or not target:
                return _error_json(400, f"invalid edit at index {idx}")
            cnt = text.count(target)
            if cnt == 0:
                return _error_json(409, f"target not found at index {idx}")
            if cnt > 1 and not ed.get("replace_all", False):
                return _error_json(409, f"target matched {cnt} times at index {idx}", hint="Add surrounding context or pass replace_all: true.")
            text = text.replace(target, replacement) if ed.get("replace_all", False) else text.replace(target, replacement, 1)
            if len(text.encode("utf-8")) > MAX_FILE_PATCH_BYTES:
                return _error_json(
                    413,
                    f"Resulting file exceeds {MAX_FILE_PATCH_BYTES // (1024 * 1024)} MiB limit at edit index {idx}",
                    hint="Keep patched file size <= 2 MiB.",
                )
        out_bytes = text.encode("utf-8")
        await asyncio.to_thread(_atomic_write_bytes, resolved, out_bytes)
        audit_event(ip, "POST", "/v1/files/patch", 200, {"path": rel, "edits": len(edits)})
        return JSONResponse({"ok": True, "path": rel, "edits_applied": len(edits), "bytes": len(out_bytes)})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/patch", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_write(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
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
                hint="For edits to existing files up to 2 MiB, use POST /v1/files/patch instead of full-file overwrite.",
            )
        await asyncio.to_thread(_atomic_write_bytes, resolved, out_bytes)
        audit_event(ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
        return JSONResponse({"ok": True, "path": rel, "bytes": len(out_bytes)})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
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
    ok, err = _check_auth(request)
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
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        src_raw = str(body.get("src", "")).strip()
        dst_raw = str(body.get("dst", "")).strip()
        if not src_raw or not dst_raw:
            return _error_json(400, "Both 'src' and 'dst' paths are required")
        overwrite = bool(body.get("overwrite", False))
        src_res, src_rel = resolve_workspace_path(src_raw, for_write=True, must_exist=True, reject_links=True)
        dst_res, dst_rel = resolve_workspace_path(dst_raw, for_write=True, must_exist=False, reject_links=True)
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
        if dst_res.exists():
            if dst_res.is_dir():
                return _error_json(409, "Cannot overwrite an existing directory")
            if src_res.is_dir():
                return _error_json(409, "Cannot overwrite an existing file with a directory")
            if not overwrite:
                return _error_json(409, "Destination already exists (pass overwrite:true)")

        def _do_move() -> None:
            dst_res.parent.mkdir(parents=True, exist_ok=True)
            if src_res.is_file() and dst_res.exists() and overwrite:
                os.replace(src_res, dst_res)
            else:
                shutil.move(str(src_res), str(dst_res))

        await asyncio.to_thread(_do_move)
        audit_event(ip, "POST", "/v1/files/move", 200, {"src": src_rel, "dst": dst_rel, "overwrite": overwrite})
        return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/move", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Both src and dst must be writable paths inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_files_delete(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        raw_path = str(body.get("path", "")).strip()
        if not raw_path:
            return _error_json(400, "'path' is required")
        allow_empty_dir = bool(body.get("allow_empty_dir", False))
        resolved, rel = resolve_workspace_path(raw_path, for_write=True, must_exist=True, reject_links=True)
        if _is_link_or_junction(resolved):
            return _error_json(403, "Refusing to delete symlink or junction")
        if resolved.is_dir():
            if not allow_empty_dir:
                return _error_json(
                    400,
                    "Path is a directory; pass allow_empty_dir:true to remove an empty directory",
                    hint="Recursive directory deletion is disabled for safety. Delete files explicitly or enable allow_empty_dir for empty directories.",
                )
            has_children = await asyncio.to_thread(lambda: any(resolved.iterdir()))
            if has_children:
                return _error_json(
                    400,
                    "Directory is not empty; recursive delete is disabled",
                    hint="Remove files inside the directory first before deleting the empty directory.",
                )
            await asyncio.to_thread(resolved.rmdir)
            audit_event(ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "dir"})
            return JSONResponse({"ok": True, "path": rel, "deleted_type": "dir"})
        if not resolved.is_file():
            return _error_json(400, "Target path is not a regular file")
        await asyncio.to_thread(resolved.unlink)
        audit_event(ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "file"})
        return JSONResponse({"ok": True, "path": rel, "deleted_type": "file"})
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/files/delete", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check target path is deletable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(404, str(e))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_shell(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    if not ALLOW_SHELL:
        audit_event(ip, "POST", "/v1/shell", 403, {"reason": "shell_disabled"})
        return _error_json(
            403,
            "Shell execution is disabled (TASK_GATEWAY_ALLOW_SHELL=0)",
            hint="Arbitrary shell execution is OFF by default. Set TASK_GATEWAY_ALLOW_SHELL=1 in gateway.env and restart the gateway ONLY on a trusted personal machine.",
        )
    try:
        body = await _read_json_body(request)
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error_json(400, "'command' must be a non-empty string")
        timeout_sec = max(1, min(MAX_SYNC_TIMEOUT, int(body.get("timeout_sec", 20))))
        cwd_resolved, rel_cwd = resolve_workspace_path(str(body.get("cwd", ".")), must_exist=True, reject_links=True)
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        argv = _build_shell_argv(command)

        t0 = time.monotonic()
        async with _get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                _run_sync_proc,
                argv,
                cwd_resolved,
                _safe_subprocess_env(for_internal_tool=False),
                timeout_sec,
            )
        elapsed = round(time.monotonic() - t0, 2)
        out_s, tr1 = _truncate(redact(_decode_bytes(out_b)))
        err_s, tr2 = _truncate(redact(_decode_bytes(err_b)))
        audit_event(
            ip,
            "POST",
            "/v1/shell",
            200,
            {"cwd": rel_cwd, "cmd": _sanitize_args_for_audit([command]), "rc": rc, "elapsed_s": elapsed},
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
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except subprocess.TimeoutExpired:
        return _error_json(
            504,
            "Sync shell command timed out; use POST /jobs with tool='shell' for long tasks",
            hint="Submit long-running shell commands (<=600s) to POST /jobs with tool='shell' and args=['<command>'].",
        )
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/shell", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check cwd stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_exec(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        timeout_sec = max(1, min(MAX_SYNC_TIMEOUT, int(body.get("timeout_sec", 20))))
        cwd_resolved, rel_cwd = resolve_workspace_path(str(body.get("cwd", ".")), must_exist=True)
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        argv, effective_cwd = _build_allowlisted_argv(tool, args, cwd_resolved)
        rel_eff = effective_cwd.relative_to(WORKSPACE_ROOT).as_posix() if effective_cwd != WORKSPACE_ROOT else "."

        t0 = time.monotonic()
        async with _get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                _run_sync_proc,
                argv,
                effective_cwd,
                _safe_subprocess_env(for_internal_tool=tool in ("session_sync", "wt")),
                timeout_sec,
            )
        elapsed = round(time.monotonic() - t0, 2)
        out_s, tr1 = _truncate(redact(_decode_bytes(out_b)))
        err_s, tr2 = _truncate(redact(_decode_bytes(err_b)))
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
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except subprocess.TimeoutExpired:
        return _error_json(504, "Sync command timed out; use POST /jobs for long tasks", hint="Submit long-running tests/builds to POST /jobs and poll GET /jobs/{job_id}.")
    except PermissionError as e:
        audit_event(ip, "POST", "/v1/exec", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_jobs_create(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    try:
        body = await _read_json_body(request)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        timeout_sec = max(5, min(MAX_JOB_TIMEOUT, int(body.get("timeout_sec", 300))))
        cwd_resolved, _ = resolve_workspace_path(str(body.get("cwd", ".")), must_exist=True)
        if not cwd_resolved.is_dir():
            return _error_json(400, "cwd is not a directory")
        argv, effective_cwd = _build_allowlisted_argv(tool, args, cwd_resolved)
        rel_eff = effective_cwd.relative_to(WORKSPACE_ROOT).as_posix() if effective_cwd != WORKSPACE_ROOT else "."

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
        await asyncio.to_thread(_prune_old_jobs)
        threading.Thread(target=_run_job_worker, args=(job_id, tool, argv, effective_cwd, timeout_sec), daemon=True).start()
        audit_event(
            ip,
            "POST",
            "/jobs",
            202,
            {"job_id": job_id, "tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(args)},
        )
        return JSONResponse({"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}"}, status_code=202)
    except BodyTooLargeError as e:
        return _error_json(413, str(e), hint="Keep request JSON body under 1 MiB.")
    except PermissionError as e:
        audit_event(ip, "POST", "/jobs", 403, {"error": str(e)})
        return _error_json(403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except Exception as e:
        return _error_json(400, str(e))


async def handle_jobs_list(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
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
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    job_id = request.path_params["job_id"]
    row = await asyncio.to_thread(_db_exec, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return _error_json(404, f"Unknown job_id: {job_id}")
    raw_args = json.loads(row.pop("args_json", "[]"))
    row["args"] = [redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
    if row.get("error"):
        row["error"] = redact(str(row["error"]))
    row["truncated"] = bool(row["truncated"])
    if row["started_at"]:
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    return JSONResponse({"ok": True, "job": row})


async def handle_jobs_cancel(request: Request) -> JSONResponse:
    ok, err = _check_auth(request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(request)
    job_id = request.path_params["job_id"]
    row = await asyncio.to_thread(_db_exec, "SELECT status, pid FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return _error_json(404, f"Unknown job_id: {job_id}")
    if row["status"] not in ("queued", "running"):
        return JSONResponse({"ok": True, "job_id": job_id, "status": row["status"], "note": "already finished"})
    await asyncio.to_thread(
        _db_exec,
        "UPDATE jobs SET status='cancelled', error='cancelled by client', finished_at=? WHERE job_id=?",
        (time.time(), job_id),
    )
    with _JOBS_LOCK:
        proc = _RUNNING_PROCS.get(job_id)
    if proc and proc.poll() is None:
        await asyncio.to_thread(_kill_proc_tree, proc.pid)
    audit_event(ip, "POST", f"/jobs/{job_id}/cancel", 200, {})
    return JSONResponse({"ok": True, "job_id": job_id, "status": "cancelled"})


routes = [
    Route("/health", handle_health, methods=["GET"]),
    Route("/v1/spec", handle_spec, methods=["GET"]),
    Route("/v1/files/list", handle_files_list, methods=["GET"]),
    Route("/v1/files/search", handle_files_search, methods=["POST"]),
    Route("/v1/files/read", handle_files_read, methods=["POST"]),
    Route("/v1/files/read_image", handle_files_read_image, methods=["POST"]),
    Route("/v1/files/patch", handle_files_patch, methods=["POST"]),
    Route("/v1/files/write", handle_files_write, methods=["POST"]),
    Route("/v1/files/move", handle_files_move, methods=["POST"]),
    Route("/v1/files/delete", handle_files_delete, methods=["POST"]),
    Route("/v1/shell", handle_shell, methods=["POST"]),
    Route("/v1/exec", handle_exec, methods=["POST"]),
    Route("/jobs", handle_jobs_create, methods=["POST"]),
    Route("/jobs", handle_jobs_list, methods=["GET"]),
    Route("/jobs/{job_id}", handle_jobs_get, methods=["GET"]),
    Route("/jobs/{job_id}/cancel", handle_jobs_cancel, methods=["POST"]),
]

routes.extend(
    mcp_server.build_mcp_and_oauth_routes(
        oauth_store=OAUTH_STORE,
        workspace_root=WORKSPACE_ROOT,
        public_url_configured=PUBLIC_URL_CONFIGURED,
        bind_port=BIND_PORT,
        trusted_proxy_hops=TRUSTED_PROXY_HOPS,
        api_token=API_TOKEN,
        check_auth=_check_auth,
        record_auth_failure=_record_auth_failure,
        is_ip_rate_limited=_is_ip_rate_limited,
        client_ip=_client_ip,
        audit_event=audit_event,
        max_body_bytes=MAX_REQUEST_BODY_BYTES,
        allow_shell=ALLOW_SHELL,
        handlers={
            "spec": handle_spec,
            "files_list": handle_files_list,
            "files_search": handle_files_search,
            "files_read": handle_files_read,
            "files_read_image": handle_files_read_image,
            "files_patch": handle_files_patch,
            "files_write": handle_files_write,
            "files_move": handle_files_move,
            "files_delete": handle_files_delete,
            "shell": handle_shell,
            "exec": handle_exec,
            "jobs_create": handle_jobs_create,
            "jobs_list": handle_jobs_list,
            "jobs_get": handle_jobs_get,
            "jobs_cancel": handle_jobs_cancel,
        },
    )
)

app = Starlette(debug=False, routes=routes)


def main() -> None:
    import uvicorn

    log.info("Starting Task Gateway on http://%s:%d (workspace=%s)", BIND_HOST, BIND_PORT, WORKSPACE_ROOT)
    uvicorn.run(
        app,
        host=BIND_HOST,
        port=BIND_PORT,
        log_level="warning",
        access_log=False,
        limit_concurrency=64,
        timeout_keep_alive=15,
    )


if __name__ == "__main__":
    main()
