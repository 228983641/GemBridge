#!/usr/bin/env python3
"""
Local Stdio MCP Aggregator Hub (`gateway/mcp_hub.py`) for GemBridge.

Zero third-party dependencies (Python 3.11+ stdlib only).

Capabilities:
- Owner-only atomic config store (`<HOME_DIR>/mcp_hub.json`, POSIX 0o600 / Windows icacls).
- Multi-client stdio MCP auto-discovery (Claude Desktop, Claude Code, Cursor, Antigravity,
  Gemini CLI, VS Code, Windsurf, Codex CLI) returning metadata ONLY (never raw env values) +
  server-side importer, plus opt-in 1-click desktop/browser presets.
- Safe Windows `.cmd`/`.bat` shim resolution bypassing `cmd.exe` (CVE-2024-24576 / BatBadBut
  mitigation) by resolving Node.js `.js` or native `.exe` targets directly, with strict
  metacharacter rejection on any non-Node batch fallback.
- Hybrid lazy stdio MCP lifecycle: on-demand spawn, JSON-RPC 2.0 newline framing (ignoring
  non-JSON stdout startup banners), per-server stdin lock, pending Future map, 32 KiB
  redacted stderr ring buffer, child `notifications/tools/list_changed` debounced refresh,
  crash circuit-breaker (3 crashes / 5m), and 600s idle reaper (unless `keep_alive=True`).
- Security guardrails: hard-stripped gateway secret env prefixes, recursive output & stderr
  redaction (gateway token + server env values >= 8 chars), 48KB/64KB bridged text output
  budget, 4 MiB media payload cap, and read-only / writes-paused gating (403 / 423 semantics).
- `direct` (`<server>__<tool>`, <= 64 chars) and `catalog` (`mcp_hub_search` + `mcp_hub_call`
  injected ONLY when >= 1 enabled server uses `catalog` mode) tool exposure modes.
"""

from __future__ import annotations

import asyncio
import base64
import collections
from dataclasses import dataclass, field
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any, Callable, Iterable, Sequence

log = logging.getLogger("gembridge.mcp_hub")

# ---------------------------------------------------------------------------
# Constants & Validation Rules
# ---------------------------------------------------------------------------


def _resolve_hub_client_version() -> str:
    try:
        from . import __version__ as _pkg_version

        if isinstance(_pkg_version, str) and _pkg_version.strip():
            return _pkg_version.strip()
    except Exception:
        pass
    try:
        import gateway as _gw_pkg

        ver = getattr(_gw_pkg, "__version__", "")
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    except Exception:
        pass
    return "0.7.0"


HUB_CONFIG_FILENAME = "mcp_hub.json"
HUB_CLIENT_NAME = "gembridge-hub"
HUB_CLIENT_VERSION = _resolve_hub_client_version()
HUB_MCP_PROTOCOL_VERSION = "2025-03-26"

SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
EXPOSED_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
RESERVED_SERVER_PREFIXES = (
    "workspace",
    "files",
    "exec",
    "job",
    "shell",
    "proc",
    "local",
    "mcp_hub",
)
NEVER_PASSTHROUGH_ENV_PREFIXES = (
    "TASK_GATEWAY_TOKEN",
    "LOCAL_SHELL_MCP_",
    "LAGK_ENV_FILE",
)
VALID_MODES = ("direct", "catalog")

SUBPROCESS_STREAM_LIMIT = 16 * 1024 * 1024  # 16 MiB asyncio StreamReader line limit
MAX_MEDIA_PAYLOAD_BYTES = 4 * 1024 * 1024  # 4 MiB cap on bridged image/audio payloads
MAX_BRIDGED_TEXT_CHARS = 48_000  # 48 KB per text block budget for web AI context safety
MAX_BRIDGED_TOTAL_TEXT_CHARS = 64_000  # 64 KB total text budget across blocks
STDERR_RING_MAX_BYTES = 32 * 1024  # 32 KiB redacted stderr ring buffer
MAX_CMD_SHIM_READ_BYTES = 64 * 1024
MAX_DISCOVERY_FILE_BYTES = 2 * 1024 * 1024
MAX_CACHED_TOOLS_PER_SERVER = 500
MAX_TOOLS_LIST_PAGES = 10
MIN_SECRET_REDACT_LEN = 8

DEFAULT_CALL_TIMEOUT_SEC = 60.0
DEFAULT_PROBE_TIMEOUT_SEC = 30.0
DEFAULT_INIT_TIMEOUT_SEC = 20.0
DEFAULT_IDLE_TIMEOUT_SEC = 600.0
DEFAULT_REAP_INTERVAL_SEC = 30.0
DEFAULT_GRACE_SHUTDOWN_SEC = 1.5
TOOLS_CHANGED_DEBOUNCE_SEC = 0.25

CHROME_CDP_HOST = "127.0.0.1"
CHROME_CDP_PORT = 9222
CHROME_CDP_PROBE_TIMEOUT_SEC = 0.15

CRASH_WINDOW_SEC = 300.0  # 5 minutes
MAX_RESTARTS_PER_WINDOW = 3

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

_CMD_FORBIDDEN_CHARS_RE = re.compile(r'[&|<>^%!"\'()\r\n\x00]')
_WIN_SET_RE = re.compile(r'^\s*set\s+(?:"([^"=]+)=([^"]*)"|([A-Za-z0-9_]+)=(.*))\s*$', re.IGNORECASE)
_WIN_NODE_EXEC_RE = re.compile(
    r'(?:^|[&\s])(?:"([^"]*(?:node(?:_exe|\.exe)?|_prog)[^"]*)"|(node(?:\.exe)?))\s+(.*?)\s+%\*\s*$',
    re.IGNORECASE,
)
_WIN_DIRECT_EXE_RE = re.compile(r'(?:^|[&\s])"([^"]+\.exe)"(?:\s+(.*?))?\s+%\*\s*$', re.IGNORECASE)
_WIN_NODE_MODULES_JS_RE = re.compile(r'node_modules[\\/][^"\'\r\n]+?\.(?:mjs|cjs|js)', re.IGNORECASE)
_WIN_VAR_REF_RE = re.compile(r"%([A-Za-z0-9_]+)%")

_FALLBACK_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "USER",
        "USERNAME",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "NODE_PATH",
        "NPM_CONFIG_CACHE",
        "UV_CACHE_DIR",
        "PIP_CACHE_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
    }
)

# ---------------------------------------------------------------------------
# Helpers: Security, Validation, Permissions, Process Cleanup
# ---------------------------------------------------------------------------


def _import_config_module() -> Any | None:
    try:
        from . import config as _cfg  # type: ignore[no-redef]

        return _cfg
    except Exception:
        try:
            import config as _cfg2  # type: ignore[no-redef]

            return _cfg2
        except Exception:
            return None


def _default_redact(text: str) -> str:
    if not text:
        return ""
    cfg_mod = _import_config_module()
    if cfg_mod is not None and callable(getattr(cfg_mod, "redact_secrets", None)):
        try:
            return cfg_mod.redact_secrets(text)
        except Exception:
            return text
    return text


def _default_safe_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if is_forbidden_env_key(ku):
            continue
        if ku in _FALLBACK_SAFE_ENV_KEYS:
            if ku in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") and "@" in v:
                continue
            env[k] = v
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _default_kill_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def is_forbidden_env_key(key: str) -> bool:
    ku = (key or "").strip().upper()
    if not ku:
        return True
    return any(ku.startswith(prefix) for prefix in NEVER_PASSTHROUGH_ENV_PREFIXES)


def validate_server_name(name: str) -> str:
    """Validate an MCP Hub server identifier against regex and reserved prefixes."""
    if not isinstance(name, str):
        raise ValueError("Server name must be a string")
    cleaned = name.strip()
    if not SERVER_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid server name {name!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,31}}$"
        )
    lower = cleaned.lower()
    for prefix in RESERVED_SERVER_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "-"):
            raise ValueError(
                f"Server name {cleaned!r} uses reserved prefix {prefix!r}"
            )
    return cleaned


def sanitize_server_name(raw_name: str) -> str:
    """Derive a valid hub server name from an arbitrary external client server key."""
    s = re.sub(r"[^a-zA-Z0-9_-]+", "_", (raw_name or "").strip()).strip("_-")
    if not s or not s[0].isalnum():
        s = f"srv_{s}" if s else "srv"
    s = s[:32]
    lower = s.lower()
    for prefix in RESERVED_SERVER_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "-"):
            s = f"mcp_{s}"[:32]
            break
    if not SERVER_NAME_RE.fullmatch(s):
        digest = hashlib.sha256((raw_name or "srv").encode("utf-8")).hexdigest()[:8]
        s = f"srv_{digest}"
    return validate_server_name(s)


def make_exposed_tool_name(server_name: str, raw_tool_name: str) -> str:
    """Build a valid ^[A-Za-z0-9_-]{1,64}$ exposed MCP tool name `<server>__<tool>`."""
    sanitized = re.sub(r"[^A-Za-z0-9_-]+", "_", (raw_tool_name or "").strip())
    if not sanitized:
        sanitized = "tool"
    candidate = f"{server_name}__{sanitized}"
    if (
        sanitized == raw_tool_name
        and len(candidate) <= 64
        and EXPOSED_TOOL_NAME_RE.fullmatch(candidate)
    ):
        return candidate
    short_hash = hashlib.sha256(f"{server_name}\0{raw_tool_name}".encode("utf-8")).hexdigest()[:8]
    max_prefix = 64 - 1 - len(short_hash)
    prefix = candidate[:max_prefix].rstrip("_-")
    if not prefix:
        prefix = f"{server_name[: max_prefix - 1]}_t"
    result = f"{prefix}_{short_hash}"
    if len(result) > 64:
        result = f"{result[: 64 - 1 - len(short_hash)]}_{short_hash}"
    return result


def _tighten_file_acl(path: Path) -> None:
    """Restrict file permissions to owner-only (delegates to `config.tighten_file_acl`)."""
    cfg_mod = _import_config_module()
    if cfg_mod is not None and callable(getattr(cfg_mod, "tighten_file_acl", None)):
        try:
            ok, err = cfg_mod.tighten_file_acl(path, is_dir=False)
            if not ok and err:
                log.warning("Failed to apply owner-only ACL on %s: %s", path.name, err)
            return
        except Exception as exc:
            log.warning("Failed to apply owner-only ACL on %s: %s", path.name, exc)
            return
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            log.warning("Failed to chmod 0o600 on %s: %s", path.name, exc)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with owner-only ACL applied before os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        _tighten_file_acl(tmp_path)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _canonical_path_key(path: Path) -> str:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    return os.path.normcase(str(resolved))


def _is_symlink_or_junction(path: Path) -> bool:
    cfg_mod = _import_config_module()
    if cfg_mod is not None and callable(getattr(cfg_mod, "is_link_or_junction", None)):
        try:
            return bool(cfg_mod.is_link_or_junction(path))
        except Exception:
            pass
    try:
        if path.is_symlink():
            return True
        if os.name == "nt":
            is_junc = getattr(path, "is_junction", None)
            if callable(is_junc) and is_junc():
                return True
            st = os.lstat(path)
            tag = getattr(st, "st_reparse_tag", 0)
            if tag in (0xA0000003, 0xA000000C):
                return True
    except OSError:
        return False
    return False


def _strip_jsonc(raw: str) -> str:
    """Strip // comments, /* */ comments, and trailing commas while preserving strings."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\r", "\n"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1

    # String-aware trailing-comma stripping (never mutates ",}" or ",]" inside JSON strings)
    no_comments = "".join(out)
    cleaned: list[str] = []
    i = 0
    m = len(no_comments)
    in_str = False
    esc = False
    while i < m:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and no_comments[j] in ("}", "]"):
                i += 1
                continue
        cleaned.append(ch)
        i += 1
    return "".join(cleaned)


def _load_json_lenient(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
        if st.st_size > MAX_DISCOVERY_FILE_BYTES:
            return None
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        try:
            obj = json.loads(_strip_jsonc(raw))
        except json.JSONDecodeError:
            return None
    return obj if isinstance(obj, dict) else None


def _load_toml_safe(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
        if st.st_size > MAX_DISCOVERY_FILE_BYTES:
            return None
        raw_bytes = path.read_bytes()
    except OSError:
        return None
    try:
        text = raw_bytes.decode("utf-8-sig", errors="strict")
        obj = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _load_discovery_doc(path: Path) -> dict[str, Any] | None:
    if path.suffix.lower() == ".toml":
        return _load_toml_safe(path)
    return _load_json_lenient(path)


def _truncate_bridged_text(text: str, max_chars: int) -> str:
    """Truncate bridged text output to `max_chars` with a clear GemBridge Hub suffix."""
    if not text:
        return ""
    if max_chars <= 0:
        return f"[truncated {len(text)} chars by GemBridge Hub]"
    if len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    if len(suffix) >= max_chars:
        return f"[truncated {len(text)} chars by GemBridge Hub]"
    keep = max_chars - len(suffix)
    omitted = len(text) - keep
    suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    while keep > 0 and keep + len(suffix) > max_chars:
        keep -= 1
        omitted = len(text) - keep
        suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    return text[:keep] + suffix


# ---------------------------------------------------------------------------
# Safe Windows .cmd/.bat Shim Launcher (BatBadBut CVE-2024-24576 Mitigation)
# ---------------------------------------------------------------------------


def _expand_batch_vars(text: str, dp0: Path, vars_map: dict[str, str]) -> str:
    dp0_str = str(dp0)
    dp0_sep = dp0_str if dp0_str.endswith(("\\", "/")) else (dp0_str + os.sep)
    out = re.sub(r"%~dp0[\\/]+", lambda _: dp0_sep, text, flags=re.IGNORECASE)
    out = re.sub(r"%~dp0", lambda _: dp0_sep, out, flags=re.IGNORECASE)
    out = re.sub(r"%dp0%[\\/]+", lambda _: dp0_sep, out, flags=re.IGNORECASE)
    out = re.sub(r"%dp0%", lambda _: dp0_sep, out, flags=re.IGNORECASE)

    for _ in range(4):
        changed = False

        def _repl(match: re.Match[str]) -> str:
            nonlocal changed
            key = match.group(1).upper()
            if key in vars_map:
                changed = True
                return vars_map[key]
            return match.group(0)

        out = _WIN_VAR_REF_RE.sub(_repl, out)
        if not changed:
            break
    if os.name != "nt" and "\\" in out:
        out = out.replace("\\", "/")
    return out


def _split_batch_tokens(segment: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(segment)
    while i < n:
        while i < n and segment[i].isspace():
            i += 1
        if i >= n:
            break
        if segment[i] == '"':
            i += 1
            start = i
            while i < n and segment[i] != '"':
                i += 1
            tokens.append(segment[start:i])
            if i < n and segment[i] == '"':
                i += 1
        else:
            start = i
            while i < n and not segment[i].isspace():
                i += 1
            tokens.append(segment[start:i])
    return tokens


def _locate_node_exe(dp0: Path, search_path: str) -> str | None:
    local_node = dp0 / "node.exe"
    if local_node.is_file():
        return str(local_node.resolve())
    found = shutil.which("node.exe", path=search_path) or shutil.which("node", path=search_path)
    return str(Path(found).resolve()) if found else None


def _resolve_windows_cmd_shim(
    shim_path: Path,
    args: Sequence[str],
    *,
    search_path: str,
) -> list[str]:
    """
    Resolve a Windows .cmd/.bat shim safely without invoking cmd.exe when possible.

    1. Parses Node.js npm/npx/pnpm shims to extract the real `.js` entrypoint (preserving
       hardcoded trailing arguments before `%*`) and returns
       `[node_exe, *node_flags, js_path, *script_args, *args]`.
    2. Parses native `.exe` shims (e.g., `"%~dp0node_modules\\...\\bin.exe" --stdio %*`) and
       returns `[exe_path, *exe_args, *args]`.
    3. For genuine non-Node `.cmd`/`.bat` scripts, rejects any argument or script path
       containing cmd.exe metacharacters (`&|<>^%!"'()\\r\\n\\x00`) before falling back to
       `[COMSPEC, "/d", "/s", "/c", "call", resolved, *args]`.
    """
    dp0 = shim_path.parent.resolve()
    try:
        raw_bytes = shim_path.read_bytes()[:MAX_CMD_SHIM_READ_BYTES]
        content = raw_bytes.decode("utf-8", errors="replace")
    except OSError:
        content = ""

    lines = content.splitlines()
    vars_map: dict[str, str] = {}
    for line in lines:
        m = _WIN_SET_RE.match(line)
        if not m:
            continue
        var_name = (m.group(1) or m.group(3) or "").strip().upper()
        raw_val = (m.group(2) if m.group(1) is not None else m.group(4)) or ""
        raw_val = raw_val.strip()
        if not var_name:
            continue
        expanded = _expand_batch_vars(raw_val, dp0, vars_map)
        # Keep static valid definitions; do not clobber them with dynamic FOR/%%F overrides.
        if var_name not in vars_map:
            if "%%" not in expanded:
                vars_map[var_name] = expanded
        else:
            if "%" not in expanded and Path(expanded).is_file():
                vars_map[var_name] = expanded

    # Pass 1: inspect execution lines (bottom-up) invoking `%*`.
    for line in reversed(lines):
        if "%*" not in line:
            continue
        m_node = _WIN_NODE_EXEC_RE.search(line)
        if m_node:
            middle = m_node.group(3) or ""
            tokens = _split_batch_tokens(middle)
            node_flags: list[str] = []
            target_file: Path | None = None
            script_args: list[str] = []
            for tok in tokens:
                expanded_tok = _expand_batch_vars(tok, dp0, vars_map)
                if target_file is not None:
                    script_args.append(expanded_tok)
                    continue
                if expanded_tok.startswith("-"):
                    node_flags.append(expanded_tok)
                    continue
                if "%" not in expanded_tok:
                    cand = Path(expanded_tok)
                    if not cand.is_absolute():
                        cand = dp0 / cand
                    try:
                        if cand.is_file():
                            target_file = cand.resolve()
                            continue
                    except OSError:
                        pass
            if target_file is not None:
                node_exe = _locate_node_exe(dp0, search_path)
                if node_exe:
                    return [node_exe, *node_flags, str(target_file), *script_args, *args]

        if not m_node:
            m_exe = _WIN_DIRECT_EXE_RE.search(line)
            if m_exe:
                expanded_exe = _expand_batch_vars(m_exe.group(1), dp0, vars_map)
                if "%" not in expanded_exe:
                    cand_exe = Path(expanded_exe)
                    if not cand_exe.is_absolute():
                        cand_exe = dp0 / cand_exe
                    try:
                        if cand_exe.is_file():
                            trailing = m_exe.group(2) or ""
                            exe_args = [
                                _expand_batch_vars(t, dp0, vars_map)
                                for t in _split_batch_tokens(trailing)
                            ]
                            return [str(cand_exe.resolve()), *exe_args, *args]
                    except OSError:
                        pass

    # Pass 2: fallback scan for node_modules/.../*.js inside the .cmd script.
    js_matches = _WIN_NODE_MODULES_JS_RE.findall(content)
    if js_matches:
        node_exe = _locate_node_exe(dp0, search_path)
        if node_exe:
            preferred = [m for m in js_matches if "npm-prefix.js" not in m.lower()] or js_matches
            for rel_js in reversed(preferred):
                cand = (dp0 / rel_js)
                try:
                    if cand.is_file():
                        return [node_exe, str(cand.resolve()), *args]
                except OSError:
                    continue

    # Pass 3: non-Node .cmd/.bat fallback with strict BatBadBut metacharacter rejection.
    resolved_str = str(shim_path.resolve())
    if _CMD_FORBIDDEN_CHARS_RE.search(resolved_str):
        raise ValueError(
            f"Refused to execute Windows batch script with unsafe path characters: {shim_path.name}"
        )
    for idx, arg in enumerate(args):
        if _CMD_FORBIDDEN_CHARS_RE.search(arg):
            raise ValueError(
                f"Refused to pass argument #{idx} containing cmd.exe metacharacters "
                f"(&|<>^%!\"'()\\r\\n) to batch script {shim_path.name} (BatBadBut protection)"
            )
    comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe", path=search_path) or "cmd.exe"
    # Use `/d /s /c call <script> <args...>` so Python's `subprocess.list2cmdline` quotes
    # space-containing paths AND arguments cleanly without `cmd.exe /c` stripping outer quotes
    # or `list2cmdline` escaping embedded quotes as `\"`.
    return [comspec, "/d", "/s", "/c", "call", resolved_str, *args]


def resolve_launch_argv(
    command: str,
    args: Sequence[str] = (),
    *,
    env: dict[str, str] | None = None,
) -> list[str]:
    """
    Resolve executable via PATH (`shutil.which`) and neutralize Windows `.cmd`/`.bat`
    shims (CVE-2024-24576) before spawning via `asyncio.create_subprocess_exec`.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Server command must be a non-empty string")
    cmd = command.strip()
    if any(ch in cmd for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server command contains forbidden control characters")

    clean_args: list[str] = []
    for a in args:
        if not isinstance(a, str) or "\x00" in a:
            raise ValueError("All server args must be strings without NUL bytes")
        clean_args.append(a)

    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))

    resolved: str | None = None
    has_sep = ("/" in cmd) or ("\\" in cmd) or (os.name == "nt" and len(cmd) >= 2 and cmd[1] == ":")
    if has_sep:
        cand = Path(cmd).expanduser()
        if cand.is_file():
            resolved = str(cand.resolve())
        elif os.name == "nt" and not cand.suffix:
            for ext in (".exe", ".cmd", ".bat", ".com"):
                c_ext = cand.with_suffix(ext)
                if c_ext.is_file():
                    resolved = str(c_ext.resolve())
                    break
    else:
        resolved = shutil.which(cmd, path=search_path)
        if not resolved and cmd.lower() == "agy-node":
            resolved = shutil.which("node", path=search_path)

    if not resolved:
        raise FileNotFoundError(f"Executable not found on PATH: {cmd}")

    resolved_path = Path(resolved)
    if os.name == "nt" and resolved_path.suffix.lower() in (".cmd", ".bat"):
        return _resolve_windows_cmd_shim(resolved_path, clean_args, search_path=search_path)

    return [str(resolved_path), *clean_args]


# ---------------------------------------------------------------------------
# Multi-Client Stdio MCP Auto-Discovery
# ---------------------------------------------------------------------------


def _candidate_discovery_sources(
    *,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
    exclude_paths: Iterable[Path] = (),
) -> list[tuple[str, Path]]:
    """Return existing candidate client MCP config files across Windows/macOS/Linux."""
    home = (user_home or Path.home()).expanduser()
    candidates: list[tuple[str, Path]] = []

    # 1. Claude Desktop
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata and user_home is None:
            candidates.append(("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json"))
        candidates.append(("Claude Desktop", home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"))
    elif sys.platform == "darwin":
        candidates.append(("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"))
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base_cfg = Path(xdg) if (xdg and user_home is None) else (home / ".config")
        candidates.append(("Claude Desktop", base_cfg / "Claude" / "claude_desktop_config.json"))

    # 2. Claude Code (user + workspace)
    candidates.append(("Claude Code", home / ".claude.json"))
    if workspace_root is not None:
        candidates.append(("Claude Code (Workspace)", workspace_root / ".mcp.json"))

    # 3. Cursor
    candidates.append(("Cursor", home / ".cursor" / "mcp.json"))
    if workspace_root is not None:
        candidates.append(("Cursor (Workspace)", workspace_root / ".cursor" / "mcp.json"))

    # 4. Antigravity
    candidates.append(("Antigravity", home / ".gemini" / "config" / "mcp_config.json"))
    candidates.append(("Antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"))
    plugins_dir = home / ".gemini" / "config" / "plugins"
    try:
        if plugins_dir.is_dir() and not _is_symlink_or_junction(plugins_dir):
            for entry in sorted(plugins_dir.iterdir(), key=lambda p: p.name.lower()):
                if entry.is_dir():
                    plugin_cfg = entry / "mcp_config.json"
                    candidates.append((f"Antigravity Plugin ({entry.name})", plugin_cfg))
    except OSError:
        pass

    # 5. Gemini CLI
    candidates.append(("Gemini CLI", home / ".gemini" / "settings.json"))

    # 6. VS Code (workspace + user)
    if workspace_root is not None:
        candidates.append(("VS Code (Workspace)", workspace_root / ".vscode" / "mcp.json"))
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata and user_home is None:
            candidates.append(("VS Code", Path(appdata) / "Code" / "User" / "mcp.json"))
        candidates.append(("VS Code", home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"))
    elif sys.platform == "darwin":
        candidates.append(("VS Code", home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"))
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base_cfg = Path(xdg) if (xdg and user_home is None) else (home / ".config")
        candidates.append(("VS Code", base_cfg / "Code" / "User" / "mcp.json"))

    # 7. Windsurf
    candidates.append(("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"))

    # 8. Codex CLI (TOML primary + JSON fallback)
    candidates.append(("Codex CLI", home / ".codex" / "config.toml"))
    candidates.append(("Codex CLI", home / ".codex" / "mcp.json"))

    excluded_keys = {_canonical_path_key(p) for p in exclude_paths}
    seen_keys: set[str] = set()
    existing: list[tuple[str, Path]] = []
    for label, path in candidates:
        try:
            if not path.is_file() or _is_symlink_or_junction(path):
                continue
            resolved = path.resolve()
            if resolved.name.lower() == HUB_CONFIG_FILENAME or resolved.suffix.lower() == ".env":
                continue
            key = _canonical_path_key(resolved)
        except OSError:
            continue
        if key in excluded_keys or key in seen_keys:
            continue
        seen_keys.add(key)
        existing.append((label, resolved))
    return existing


def _expand_config_vars(
    text: str,
    *,
    source_path: Path | None = None,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
) -> str:
    if not text or "${" not in text:
        return text
    out = text
    if source_path is not None:
        plugin_dir = source_path.parent.resolve()
        plugin_root_str = str(plugin_dir)
        plugin_data_dir = plugin_dir / ".plugin_data"
        out = out.replace("${PLUGIN_ROOT}", plugin_root_str)
        out = out.replace("${CLAUDE_PLUGIN_ROOT}", plugin_root_str)
        out = out.replace("${PLUGIN_DATA}", str(plugin_data_dir))
    if workspace_root is not None:
        out = out.replace("${workspaceFolder}", str(workspace_root.resolve()))
    home_dir = (user_home or Path.home()).expanduser().resolve()
    out = out.replace("${userHome}", str(home_dir))
    return out


def _extract_stdio_servers_from_doc(
    doc: dict[str, Any],
    *,
    workspace_root: Path | None = None,
    source_path: Path | None = None,
    user_home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Extract raw stdio MCP server definitions (`mcpServers`, `servers`, or Codex `mcp_servers`), skipping remote URL entries."""
    out: dict[str, dict[str, Any]] = {}
    sections: list[dict[str, Any]] = []
    for container_key in ("mcpServers", "servers", "mcp_servers"):
        section = doc.get(container_key)
        if isinstance(section, dict):
            sections.append(section)

    # Claude Code ~/.claude.json may also store workspace-scoped servers under projects[<path>].mcpServers
    projects = doc.get("projects")
    if workspace_root is not None and isinstance(projects, dict):
        ws_key = _canonical_path_key(workspace_root)
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_path, str) or not isinstance(proj_cfg, dict):
                continue
            try:
                if _canonical_path_key(Path(proj_path)) == ws_key:
                    p_srvs = proj_cfg.get("mcpServers")
                    if isinstance(p_srvs, dict):
                        sections.append(p_srvs)
            except OSError:
                continue

    is_plugin_cfg = bool(
        source_path is not None
        and source_path.parent.parent.name.lower() == "plugins"
    )

    for section in sections:
        for raw_name, entry in section.items():
            if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(entry, dict):
                continue
            # Skip remote SSE / HTTP / Streamable-HTTP entries
            if any(
                isinstance(entry.get(k), str) and str(entry.get(k)).strip()
                for k in ("url", "httpUrl", "serverUrl", "sseUrl")
            ):
                continue
            transport_type = str(entry.get("type") or entry.get("transport") or "").strip().lower()
            if transport_type in ("http", "sse", "streamable-http", "streamablehttp", "remote"):
                continue
            cmd = entry.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            cmd_exp = _expand_config_vars(
                cmd.strip(),
                source_path=source_path,
                workspace_root=workspace_root,
                user_home=user_home,
            )
            raw_args = entry.get("args")
            args = (
                [
                    _expand_config_vars(
                        str(a),
                        source_path=source_path,
                        workspace_root=workspace_root,
                        user_home=user_home,
                    )
                    for a in raw_args
                ]
                if isinstance(raw_args, list)
                else []
            )
            raw_env = entry.get("env")
            env_clean: dict[str, str] = {}
            if isinstance(raw_env, dict):
                for ek, ev in raw_env.items():
                    if isinstance(ek, str) and ek.strip() and ev is not None:
                        env_clean[ek.strip()] = _expand_config_vars(
                            str(ev),
                            source_path=source_path,
                            workspace_root=workspace_root,
                            user_home=user_home,
                        )
            cwd_raw = _expand_config_vars(
                str(entry.get("cwd") or "").strip(),
                source_path=source_path,
                workspace_root=workspace_root,
                user_home=user_home,
            )
            if not cwd_raw and is_plugin_cfg and source_path is not None:
                cwd_raw = str(source_path.parent.resolve())
            out[raw_name.strip()] = {
                "command": cmd_exp,
                "args": args,
                "env": env_clean,
                "cwd": cwd_raw,
            }
    return out


def discover_local_configs(
    existing_names: Iterable[str] = (),
    *,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
    exclude_paths: Iterable[Path] = (),
) -> list[dict[str, Any]]:
    """
    Scan standard local MCP client configs for stdio servers.

    SECURITY: Returns metadata ONLY (`source`, `path`, `servers: [{name, command, args,
    env_keys, already_added, ...}]`). NEVER returns raw `env` values!
    """
    existing_set = {str(n).strip() for n in existing_names if str(n).strip()}
    results: list[dict[str, Any]] = []
    for source_label, cfg_path in _candidate_discovery_sources(
        workspace_root=workspace_root,
        user_home=user_home,
        exclude_paths=exclude_paths,
    ):
        doc = _load_discovery_doc(cfg_path)
        if not doc:
            continue
        raw_servers = _extract_stdio_servers_from_doc(
            doc,
            workspace_root=workspace_root,
            source_path=cfg_path,
            user_home=user_home,
        )
        if not raw_servers:
            continue
        server_items: list[dict[str, Any]] = []
        for srv_name, spec in raw_servers.items():
            try:
                suggested = validate_server_name(srv_name)
            except ValueError:
                suggested = sanitize_server_name(srv_name)
            env_keys = sorted(k for k in spec["env"].keys() if not is_forbidden_env_key(k))
            server_items.append(
                {
                    "name": srv_name,
                    "suggested_name": suggested,
                    "command": spec["command"],
                    "args": list(spec["args"]),
                    "cwd": spec["cwd"],
                    "env_keys": env_keys,
                    "already_added": (srv_name in existing_set or suggested in existing_set),
                }
            )
        results.append(
            {
                "source": source_label,
                "path": str(cfg_path),
                "servers": server_items,
            }
        )
    return results


# ---------------------------------------------------------------------------
# Curated Opt-In 1-Click Desktop & Browser MCP Presets
# ---------------------------------------------------------------------------

_PRESET_ORDER: tuple[str, ...] = (
    "chrome-devtools",
    "playwright",
    "context7",
    "memory",
    "sequential-thinking",
)


def _probe_chrome_cdp(
    host: str = CHROME_CDP_HOST,
    port: int = CHROME_CDP_PORT,
    timeout_sec: float = CHROME_CDP_PROBE_TIMEOUT_SEC,
) -> bool:
    """Fast bounded loopback TCP probe (<=150ms) for a running Chrome remote-debugging instance."""
    timeout = max(0.02, min(0.5, float(timeout_sec)))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        return sock.connect_ex((host, int(port))) == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _build_preset_entry(
    preset_id: str,
    *,
    search_path: str,
    existing_set: set[str],
    cdp_detected: bool | None = None,
) -> dict[str, Any]:
    pid = str(preset_id or "").strip().lower()
    npx_avail = bool(shutil.which("npx", path=search_path))
    cdp_url_default = f"http://{CHROME_CDP_HOST}:{CHROME_CDP_PORT}"

    if pid == "chrome-devtools":
        has_cdp = _probe_chrome_cdp() if cdp_detected is None else bool(cdp_detected)
        args = ["-y", "chrome-devtools-mcp@latest"]
        if has_cdp:
            args.append(f"--browserUrl={cdp_url_default}")
        return {
            "id": "chrome-devtools",
            "name": "chrome-devtools",
            "label": "Chrome DevTools",
            "category": "browser",
            "badge": "CDP Detected" if has_cdp else "Browser",
            "description": (
                "Inspect, debug, screenshot, and automate Chrome via DevTools Protocol "
                "(auto-attaches to http://127.0.0.1:9222 when debug Chrome is detected)."
            ),
            "command": "npx",
            "args": args,
            "env": {},
            "cwd": "",
            "mode": "catalog",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "chrome-devtools" in existing_set,
            "opt_in": True,
            "detected_cdp": has_cdp,
            "cdp_url": cdp_url_default if has_cdp else "",
        }

    if pid == "playwright":
        return {
            "id": "playwright",
            "name": "playwright",
            "label": "Playwright Browser",
            "category": "browser",
            "badge": "Browser",
            "description": (
                "Headless and headed browser automation, accessibility snapshots, "
                "and E2E web interaction via @playwright/mcp."
            ),
            "command": "npx",
            "args": ["-y", "@playwright/mcp@latest"],
            "env": {},
            "cwd": "",
            "mode": "catalog",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "playwright" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "context7":
        return {
            "id": "context7",
            "name": "context7",
            "label": "Context7 Docs",
            "category": "docs",
            "badge": "Docs",
            "description": (
                "Fetch live, up-to-date library and framework documentation and code examples "
                "via @upstash/context7-mcp."
            ),
            "command": "npx",
            "args": ["-y", "@upstash/context7-mcp@latest"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": True,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "context7" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "memory":
        return {
            "id": "memory",
            "name": "memory",
            "label": "Knowledge Memory",
            "category": "productivity",
            "badge": "Memory",
            "description": (
                "Persistent local knowledge graph memory server for storing entities, "
                "relations, and observations across sessions."
            ),
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-memory"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "memory" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "sequential-thinking":
        return {
            "id": "sequential-thinking",
            "name": "sequential-thinking",
            "label": "Sequential Thinking",
            "category": "reasoning",
            "badge": "Reasoning",
            "description": (
                "Structured multi-step reasoning and hypothesis revision tool "
                "(@modelcontextprotocol/server-sequential-thinking)."
            ),
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "sequential-thinking" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    raise ValueError(
        f"Unknown MCP Hub preset {preset_id!r}; expected one of: {', '.join(_PRESET_ORDER)}"
    )


def list_presets(
    existing_names: Iterable[str] = (),
    *,
    env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """
    Return the 5 curated opt-in MCP Hub desktop/browser presets with local runtime probes
    (zero external network calls; includes <=150ms loopback Chrome CDP probe on 127.0.0.1:9222).
    """
    existing_set = {str(n).strip() for n in existing_names if str(n).strip()}
    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))
    cdp_detected = _probe_chrome_cdp()
    return [
        _build_preset_entry(
            pid,
            search_path=search_path,
            existing_set=existing_set,
            cdp_detected=cdp_detected if pid == "chrome-devtools" else False,
        )
        for pid in _PRESET_ORDER
    ]


def build_preset_config(
    preset_id: str,
    overrides: dict[str, Any] | None = None,
    *,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    Build a validated opt-in server configuration dict for a curated preset ID.
    Suitable for passing directly to `McpHub.upsert_from_json(...)` or `upsert_server(...)`.
    """
    if overrides is not None and not isinstance(overrides, dict):
        raise ValueError("Preset 'overrides' must be a dict or None")
    ov = overrides or {}
    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))
    base = _build_preset_entry(preset_id, search_path=search_path, existing_set=set())

    name_raw = str(ov.get("name") or base["name"]).strip()
    name = validate_server_name(name_raw)

    command = str(ov.get("command") or base["command"]).strip()
    if not command:
        raise ValueError("Preset 'command' must be a non-empty string")

    if "args" in ov and ov["args"] is not None:
        if not isinstance(ov["args"], list) or not all(isinstance(a, str) for a in ov["args"]):
            raise ValueError("Preset override 'args' must be a list of strings")
        args = list(ov["args"])
    else:
        args = list(base["args"])
        if base["id"] == "chrome-devtools" and ("browser_url" in ov or "cdp_url" in ov):
            custom_url = ov.get("browser_url") if "browser_url" in ov else ov.get("cdp_url")
            args = [a for a in args if not a.startswith("--browserUrl")]
            if isinstance(custom_url, str) and custom_url.strip():
                args.append(f"--browserUrl={custom_url.strip()}")
        extra_args = ov.get("extra_args")
        if extra_args is not None:
            if not isinstance(extra_args, list) or not all(isinstance(a, str) for a in extra_args):
                raise ValueError("Preset override 'extra_args' must be a list of strings")
            args.extend(extra_args)

    raw_env = ov.get("env")
    if raw_env is None:
        cfg_env: dict[str, str] = dict(base.get("env") or {})
    elif isinstance(raw_env, dict):
        cfg_env = {str(k): ("" if v is None else str(v)) for k, v in raw_env.items()}
    else:
        raise ValueError("Preset override 'env' must be a dict of string key/values")

    cwd = str(ov.get("cwd") if "cwd" in ov and ov["cwd"] is not None else base.get("cwd", "")).strip()
    mode = str(ov.get("mode") or base["mode"]).strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")
    enabled = bool(ov.get("enabled", True))
    read_only = bool(ov.get("read_only", base["read_only"]))
    keep_alive = bool(ov.get("keep_alive", base["keep_alive"]))

    # Validate eagerly against standard hub entry rules (including forbidden env check)
    validated = _normalize_server_entry(
        {
            "command": command,
            "args": args,
            "env": cfg_env,
            "cwd": cwd,
            "enabled": enabled,
            "mode": mode,
            "read_only": read_only,
            "keep_alive": keep_alive,
        },
        reject_forbidden_env=True,
    )

    result: dict[str, Any] = {
        "preset_id": base["id"],
        "name": name,
        "command": validated["command"],
        "args": validated["args"],
        "env": validated["env"],
        "cwd": validated["cwd"],
        "enabled": validated["enabled"],
        "mode": validated["mode"],
        "read_only": validated["read_only"],
        "keep_alive": validated["keep_alive"],
        "detected_cdp": bool(base.get("detected_cdp", False)),
        "meta": {
            "preset_id": base["id"],
            "label": base["label"],
            "category": base["category"],
            "badge": base["badge"],
            "description": base["description"],
            "available": bool(base["available"]),
            "detected_cdp": bool(base.get("detected_cdp", False)),
        },
    }
    if base["id"] == "chrome-devtools":
        result["cdp_url"] = base.get("cdp_url", "")
        result["meta"]["cdp_url"] = base.get("cdp_url", "")
    return result


# ---------------------------------------------------------------------------
# Tool Normalization & Read-Only Gate Helpers
# ---------------------------------------------------------------------------


def _normalize_cached_tools(raw_tools: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_tools, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_tools[:MAX_CACHED_TOOLS_PER_SERVER]:
        if not isinstance(item, dict):
            continue
        tname = str(item.get("name") or "").strip()
        if not tname or tname in seen:
            continue
        seen.add(tname)
        desc = str(item.get("description") or "").strip()[:2000]
        schema = item.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        norm: dict[str, Any] = {
            "name": tname,
            "description": desc,
            "inputSchema": schema,
        }
        if isinstance(item.get("title"), str) and item["title"].strip():
            norm["title"] = item["title"].strip()[:200]
        if isinstance(item.get("annotations"), dict):
            norm["annotations"] = dict(item["annotations"])
        out.append(norm)
    return out


def _is_bridged_tool_readonly(server_cfg: dict[str, Any], tool_def: dict[str, Any] | None) -> bool:
    """Allow when server `read_only=True`, or tool `annotations.readOnlyHint is True and not destructiveHint`."""
    if bool(server_cfg.get("read_only", False)):
        return True
    if not isinstance(tool_def, dict):
        return False
    ann = tool_def.get("annotations")
    if not isinstance(ann, dict):
        return False
    return ann.get("readOnlyHint") is True and not bool(ann.get("destructiveHint", False))


def _config_fingerprint(entry: dict[str, Any]) -> str:
    payload = {
        "command": entry.get("command", ""),
        "args": entry.get("args", []),
        "env": entry.get("env", {}),
        "cwd": entry.get("cwd", ""),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _estimate_base64_decoded_bytes(data: str) -> int:
    if not data:
        return 0
    # Strip whitespace quickly for size estimate
    s = data.strip()
    n = len(s)
    if n > (MAX_MEDIA_PAYLOAD_BYTES * 4 // 3) + 64:
        return (n * 3) // 4
    pad = 0
    if s.endswith("=="):
        pad = 2
    elif s.endswith("="):
        pad = 1
    try:
        return len(base64.b64decode(s, validate=False))
    except Exception:
        return max(0, (n * 3) // 4 - pad)


def _normalize_server_entry(
    raw: dict[str, Any],
    *,
    reject_forbidden_env: bool = False,
) -> dict[str, Any]:
    command = str(raw.get("command") or "").strip()
    if not command or len(command) > 1024 or any(ch in command for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'command' must be a non-empty single-line string (<=1024 chars)")

    raw_args = raw.get("args", [])
    if not isinstance(raw_args, list):
        raise ValueError("Server 'args' must be a list of strings")
    if len(raw_args) > 100:
        raise ValueError("Server 'args' cannot exceed 100 items")
    args: list[str] = []
    for a in raw_args:
        if not isinstance(a, str) or "\x00" in a or len(a) > 4096:
            raise ValueError("Each item in 'args' must be a string (<=4096 chars, no NUL)")
        args.append(a)

    raw_env = raw.get("env", {})
    if raw_env is None:
        raw_env = {}
    if not isinstance(raw_env, dict):
        raise ValueError("Server 'env' must be an object mapping strings to strings")
    if len(raw_env) > 100:
        raise ValueError("Server 'env' cannot exceed 100 variables")
    env: dict[str, str] = {}
    for k, v in raw_env.items():
        if not isinstance(k, str):
            raise ValueError("Environment variable names must be strings")
        ks = k.strip()
        if not ks or any(ch in ks for ch in ("=", "\x00", "\r", "\n")) or len(ks) > 128:
            raise ValueError(f"Invalid environment variable key: {k!r}")
        if is_forbidden_env_key(ks):
            if reject_forbidden_env:
                raise ValueError(f"Forbidden environment variable key: {ks!r}")
            continue
        vs = "" if v is None else str(v)
        if "\x00" in vs or len(vs) > 8192:
            raise ValueError(f"Invalid environment variable value for key {ks!r}")
        env[ks] = vs

    cwd = str(raw.get("cwd") or "").strip()
    if len(cwd) > 1024 or any(ch in cwd for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'cwd' must be a single-line path string (<=1024 chars)")

    mode = str(raw.get("mode") or "direct").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")

    return {
        "command": command,
        "args": args,
        "env": env,
        "cwd": cwd,
        "enabled": bool(raw.get("enabled", True)),
        "mode": mode,
        "read_only": bool(raw.get("read_only", False)),
        "keep_alive": bool(raw.get("keep_alive", False)),
        "cached_tools": _normalize_cached_tools(raw.get("cached_tools", [])),
    }


# ---------------------------------------------------------------------------
# Runtime State per Stdio Server
# ---------------------------------------------------------------------------


@dataclass
class _ServerRuntime:
    name: str
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    lifecycle_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    loop: asyncio.AbstractEventLoop | None = None
    process: asyncio.subprocess.Process | None = None
    pid: int | None = None
    pending: dict[int, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    next_id: int = 1
    stdout_task: asyncio.Task[None] | None = None
    stderr_task: asyncio.Task[None] | None = None
    tools_refresh_task: asyncio.Task[None] | None = None
    tools_refresh_pending: bool = False
    active_calls: int = 0
    stderr_lines: collections.deque[str] = field(default_factory=collections.deque)
    stderr_bytes: int = 0
    stderr_lock: threading.Lock = field(default_factory=threading.Lock)
    last_used: float = 0.0
    started_at: float | None = None
    last_probe_at: float | None = None
    last_error: str = ""
    restart_timestamps: collections.deque[float] = field(default_factory=collections.deque)
    circuit_open_until: float = 0.0
    initialized: bool = False
    stopping: bool = False
    generation: int = 0
    crash_recorded_gen: int = 0
    config_fp: str = ""
    server_info: dict[str, Any] = field(default_factory=dict)
    protocol_version: str = ""

    def append_stderr(self, redacted_text: str) -> None:
        if not redacted_text:
            return
        encoded_len = len(redacted_text.encode("utf-8", errors="replace"))
        with self.stderr_lock:
            if encoded_len >= STDERR_RING_MAX_BYTES:
                # Keep tail within ring budget
                tail = redacted_text.encode("utf-8", errors="replace")[-STDERR_RING_MAX_BYTES:].decode(
                    "utf-8", errors="replace"
                )
                self.stderr_lines.clear()
                self.stderr_lines.append(tail)
                self.stderr_bytes = len(tail.encode("utf-8", errors="replace"))
                return
            self.stderr_lines.append(redacted_text)
            self.stderr_bytes += encoded_len
            while self.stderr_bytes > STDERR_RING_MAX_BYTES and self.stderr_lines:
                oldest = self.stderr_lines.popleft()
                self.stderr_bytes -= len(oldest.encode("utf-8", errors="replace"))

    def get_stderr_tail(self) -> str:
        with self.stderr_lock:
            return "".join(self.stderr_lines)

    def is_running(self) -> bool:
        return self.process is not None and self.process.returncode is None


# ---------------------------------------------------------------------------
# Main Hub Class
# ---------------------------------------------------------------------------


class McpHub:
    """
    Hybrid lazy local stdio MCP Hub with owner-only persistence, multi-client discovery,
    safe Windows `.cmd` shim resolution, secret redaction, and direct/catalog exposure.
    """

    def __init__(
        self,
        home_dir: Path | None = None,
        *,
        workspace_root: Path | Callable[[], Path] | None = None,
        user_home: Path | None = None,
        safe_env_fn: Callable[[], dict[str, str]] | None = None,
        redact_fn: Callable[[str], str] | None = None,
        kill_tree_fn: Callable[[int], None] | None = None,
        on_tools_changed: Callable[[], Any] | None = None,
        call_timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
        probe_timeout_sec: float = DEFAULT_PROBE_TIMEOUT_SEC,
        init_timeout_sec: float = DEFAULT_INIT_TIMEOUT_SEC,
        idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
        reap_interval_sec: float = DEFAULT_REAP_INTERVAL_SEC,
        grace_shutdown_sec: float = DEFAULT_GRACE_SHUTDOWN_SEC,
    ) -> None:
        if home_dir is None:
            cfg_mod = _import_config_module()
            if cfg_mod is not None and callable(getattr(cfg_mod, "resolve_home", None)):
                try:
                    home_dir = cfg_mod.resolve_home()
                except Exception:
                    home_dir = (Path.home() / ".local-agent-gateway").resolve()
            else:
                home_dir = (Path.home() / ".local-agent-gateway").resolve()

        self.home_dir = Path(home_dir).expanduser().resolve()
        self.config_path = self.home_dir / HUB_CONFIG_FILENAME
        self._workspace_root_src = workspace_root
        self._user_home = Path(user_home).expanduser().resolve() if user_home is not None else None
        self._safe_env_fn = safe_env_fn or _default_safe_env
        self._redact_fn = redact_fn or _default_redact
        self._kill_tree_fn = kill_tree_fn or _default_kill_tree
        self._on_tools_changed = on_tools_changed

        self.call_timeout_sec = max(1.0, float(call_timeout_sec))
        self.probe_timeout_sec = max(1.0, float(probe_timeout_sec))
        self.init_timeout_sec = max(1.0, float(init_timeout_sec))
        self.idle_timeout_sec = max(1.0, float(idle_timeout_sec))
        self.reap_interval_sec = max(0.05, float(reap_interval_sec))
        self.grace_shutdown_sec = max(0.1, float(grace_shutdown_sec))

        self._config_lock = threading.RLock()
        self._servers: dict[str, dict[str, Any]] = {}
        self._exposed_index: dict[str, tuple[str, str]] = {}
        self._reverse_exposed_index: dict[tuple[str, str], str] = {}
        self._runtimes: dict[str, _ServerRuntime] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self._closed = False

        self._load_config()

    # -----------------------------------------------------------------------
    # Internal Configuration & Callback Utilities
    # -----------------------------------------------------------------------

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Bind the owning asyncio event loop for safe cross-thread shutdown scheduling."""
        if loop is not None:
            self._loop = loop
            return
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

    def _capture_loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
            return loop
        except RuntimeError:
            return self._loop

    def _resolve_workspace_root(self) -> Path | None:
        src = self._workspace_root_src
        if src is None:
            return None
        try:
            val = src() if callable(src) else src
            return Path(val).expanduser().resolve()
        except Exception:
            return None

    def set_on_tools_changed(self, callback: Callable[[], Any] | None) -> None:
        """Register or clear the callback fired whenever bridged tool metadata changes."""
        self._on_tools_changed = callback

    def _emit_tools_changed(self) -> None:
        cb = self._on_tools_changed
        if cb is None:
            return
        try:
            res = cb()
            if inspect.isawaitable(res):
                try:
                    loop = asyncio.get_running_loop()
                    self._loop = loop
                    loop.create_task(res)
                except RuntimeError:
                    loop = self._loop
                    if loop is not None and not loop.is_closed() and loop.is_running():
                        try:
                            loop.call_soon_threadsafe(asyncio.ensure_future, res)
                        except RuntimeError:
                            if inspect.iscoroutine(res):
                                res.close()
                    elif inspect.iscoroutine(res):
                        res.close()
        except Exception as exc:
            log.warning("on_tools_changed callback error: %s", exc)

    def _load_config(self) -> None:
        with self._config_lock:
            self._servers = {}
            if self.config_path.is_file():
                try:
                    raw = json.loads(self.config_path.read_text(encoding="utf-8-sig", errors="replace"))
                    if isinstance(raw, dict) and isinstance(raw.get("servers"), dict):
                        for raw_name, raw_entry in raw["servers"].items():
                            if not isinstance(raw_entry, dict):
                                continue
                            try:
                                name = validate_server_name(str(raw_name))
                                entry = _normalize_server_entry(raw_entry, reject_forbidden_env=False)
                                self._servers[name] = entry
                            except ValueError as exc:
                                log.warning("Skipping invalid mcp_hub server %r: %s", raw_name, exc)
                except Exception as exc:
                    log.warning("Failed to load %s: %s", self.config_path, exc)
            self._rebuild_exposed_index_locked()

    def _save_config_locked(self) -> None:
        payload = {"servers": self._servers}
        _atomic_write_json(self.config_path, payload)
        self._rebuild_exposed_index_locked()

    def _rebuild_exposed_index_locked(self) -> None:
        index: dict[str, tuple[str, str]] = {}
        reverse: dict[tuple[str, str], str] = {}
        for name, cfg in self._servers.items():
            if not cfg.get("enabled", False) or cfg.get("mode") != "direct":
                continue
            for tool in cfg.get("cached_tools", []):
                raw_tname = str(tool.get("name") or "").strip()
                if not raw_tname:
                    continue
                exposed = make_exposed_tool_name(name, raw_tname)
                if exposed in index and index[exposed] != (name, raw_tname):
                    # Deterministic collision breaker
                    h = hashlib.sha256(f"{name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                    exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                index[exposed] = (name, raw_tname)
                reverse[(name, raw_tname)] = exposed
        self._exposed_index = index
        self._reverse_exposed_index = reverse

    def _get_runtime(self, name: str) -> _ServerRuntime:
        rt = self._runtimes.get(name)
        if rt is None:
            rt = _ServerRuntime(name=name)
            self._runtimes[name] = rt
        return rt

    def _collect_secret_values(self, target_server: str | None = None) -> tuple[str, ...]:
        secrets_set: set[str] = set()
        _secret_key_hints = (
            "SECRET", "TOKEN", "KEY", "PASS", "PWD", "AUTH",
            "CREDENTIAL", "COOKIE", "SESSION", "PRIVATE", "SIGN",
        )
        _benign_keys = {
            "LOCALAPPDATA", "APPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
            "SYSTEMROOT", "WINDIR", "JAVA_HOME", "PYTHONUTF8", "PYTHONPATH",
            "PATH", "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS", "NODE_ENV",
            "LANG", "LC_ALL", "TZ", "TEMP", "TMP", "HOME", "USERPROFILE",
        }
        with self._config_lock:
            entries = (
                [self._servers[target_server]]
                if (target_server and target_server in self._servers)
                else []
            )
            all_entries = list(self._servers.values())
        for entry in entries + all_entries:
            for k, val in entry.get("env", {}).items():
                if not isinstance(val, str) or len(val) < MIN_SECRET_REDACT_LEN:
                    continue
                ku = str(k).upper()
                is_secret_key = any(h in ku for h in _secret_key_hints)
                if not is_secret_key:
                    if ku in _benign_keys:
                        continue
                    vl = val.strip().lower()
                    if vl.startswith(("http://127.0.0.1", "https://127.0.0.1", "http://localhost", "https://localhost", "http://[::1]", "https://[::1]")):
                        continue
                    if (len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")) or val.startswith(("/usr/", "/opt/", "/bin/", "/etc/", "/var/")):
                        continue
                secrets_set.add(val)
        return tuple(sorted(secrets_set, key=len, reverse=True))

    def _redact_text(self, text: str, extra_secrets: Sequence[str] = ()) -> str:
        if not text:
            return ""
        out = self._redact_fn(text)
        for sec in extra_secrets:
            if sec and len(sec) >= MIN_SECRET_REDACT_LEN and sec in out:
                out = out.replace(sec, "[REDACTED_SECRET]")
        return out

    def _redact_value(self, obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
        if isinstance(obj, str):
            return self._redact_text(obj, extra_secrets)
        if isinstance(obj, list):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, tuple):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, dict):
            return {str(k): self._redact_value(v, extra_secrets) for k, v in obj.items()}
        return obj

    def _mask_server_entry(self, name: str, entry: dict[str, Any]) -> dict[str, Any]:
        """Return server metadata with masked env keys ONLY (never raw env values)."""
        rt = self._runtimes.get(name)
        now = time.monotonic()
        running = bool(rt and rt.is_running())
        circuit_open = bool(rt and now < rt.circuit_open_until)
        recent_restarts = 0
        if rt:
            recent_restarts = sum(1 for ts in rt.restart_timestamps if (now - ts) <= CRASH_WINDOW_SEC)

        if not entry.get("enabled", False):
            status = "disabled"
        elif running:
            status = "running"
        elif circuit_open:
            status = "circuit_open"
        elif rt and rt.last_error:
            status = "error"
        else:
            status = "stopped"

        cached_tools = entry.get("cached_tools", [])
        is_direct = entry.get("mode") == "direct"
        tools_summary = [
            {
                "name": str(t.get("name", "")),
                "exposed_name": (
                    self._reverse_exposed_index.get((name, str(t.get("name", ""))))
                    or make_exposed_tool_name(name, str(t.get("name", "")))
                )
                if is_direct
                else "",
                "description": str(t.get("description", ""))[:200],
                "read_only": _is_bridged_tool_readonly(entry, t),
            }
            for t in cached_tools
        ]
        return {
            "name": name,
            "command": entry["command"],
            "args": list(entry["args"]),
            "cwd": entry["cwd"],
            "env_keys": sorted(entry.get("env", {}).keys()),
            "enabled": bool(entry["enabled"]),
            "mode": entry["mode"],
            "read_only": bool(entry["read_only"]),
            "keep_alive": bool(entry["keep_alive"]),
            "status": status,
            "running": running,
            "pid": rt.pid if (rt and running) else None,
            "tool_count": len(cached_tools),
            "tools": tools_summary,
            "last_error": rt.last_error if rt else "",
            "stderr_tail": rt.get_stderr_tail() if rt else "",
            "last_probe_at": rt.last_probe_at if rt else None,
            "restart_count": recent_restarts,
            "circuit_open": circuit_open,
        }

    # -----------------------------------------------------------------------
    # Public Discovery & Config Management API
    # -----------------------------------------------------------------------

    def list_presets(self) -> list[dict[str, Any]]:
        """Return curated opt-in desktop/browser MCP presets annotated with local availability and already_added status."""
        with self._config_lock:
            existing_names = list(self._servers.keys())
        return list_presets(existing_names, env=self._safe_env_fn())

    def build_preset_config(
        self,
        preset_id: str,
        overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a validated opt-in server config dict for a curated preset ID (never auto-adds)."""
        return build_preset_config(preset_id, overrides=overrides, env=self._safe_env_fn())

    def discover_local_configs(
        self,
        existing_names: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Discover local stdio MCP configs (metadata only, never raw env values)."""
        if existing_names is None:
            with self._config_lock:
                existing_names = list(self._servers.keys())
        return discover_local_configs(
            existing_names,
            workspace_root=self._resolve_workspace_root(),
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )

    def _import_from_source_core(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> tuple[dict[str, Any], list[str], list[str]]:
        raw_mode = str(default_mode or "auto").strip().lower()
        auto_catalog = raw_mode == "auto"
        mode = "direct" if auto_catalog else raw_mode
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid default_mode {default_mode!r}: must be 'auto', 'direct', or 'catalog'")

        raw_path = Path(str(source_path)).expanduser()
        if _is_symlink_or_junction(raw_path) or not raw_path.is_file():
            raise ValueError("source_path does not exist or is not a regular file")

        target_key = _canonical_path_key(raw_path)
        ws_root = self._resolve_workspace_root()
        allowed_sources = _candidate_discovery_sources(
            workspace_root=ws_root,
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )
        matched_path: Path | None = None
        matched_label = ""
        for label, cand_path in allowed_sources:
            if _canonical_path_key(cand_path) == target_key:
                matched_path = cand_path
                matched_label = label
                break
        if matched_path is None:
            raise ValueError("source_path is not a validated discovered local MCP config file")

        doc = _load_discovery_doc(matched_path)
        if not doc:
            raise ValueError(f"Failed to parse config file: {matched_path.name}")
        raw_servers = _extract_stdio_servers_from_doc(
            doc,
            workspace_root=ws_root,
            source_path=matched_path,
            user_home=self._user_home,
        )
        if not raw_servers:
            return (
                {"ok": True, "source": matched_label, "imported": [], "skipped": []},
                [],
                [],
            )

        requested = list(raw_servers.keys()) if names is None else [str(n).strip() for n in names if str(n).strip()]
        imported_names: list[str] = []
        skipped: list[dict[str, str]] = []
        changed_running: list[str] = []

        with self._config_lock:
            for src_name in requested:
                spec = raw_servers.get(src_name)
                if spec is None:
                    skipped.append({"name": src_name, "reason": "not found in source config"})
                    continue
                try:
                    hub_name = validate_server_name(src_name)
                except ValueError:
                    hub_name = sanitize_server_name(src_name)
                try:
                    prev = self._servers.get(hub_name)
                    entry = _normalize_server_entry(
                        {
                            "command": spec["command"],
                            "args": spec["args"],
                            "env": spec["env"],
                            "cwd": spec["cwd"],
                            "enabled": default_enabled,
                            "mode": mode,
                            "read_only": default_read_only,
                            "keep_alive": keep_alive,
                            "cached_tools": prev.get("cached_tools", []) if prev else [],
                        },
                        reject_forbidden_env=False,
                    )
                except ValueError as exc:
                    skipped.append({"name": src_name, "reason": str(exc)})
                    continue
                if prev is not None and _config_fingerprint(prev) != _config_fingerprint(entry):
                    changed_running.append(hub_name)
                self._servers[hub_name] = entry
                rt = self._runtimes.get(hub_name)
                if rt is not None:
                    rt.restart_timestamps.clear()
                    rt.circuit_open_until = 0.0
                    rt.last_error = ""
                imported_names.append(hub_name)

            if imported_names:
                self._save_config_locked()
            masked_imported = [self._mask_server_entry(n, self._servers[n]) for n in imported_names]

        res = {
            "ok": True,
            "source": matched_label,
            "auto_catalog": auto_catalog,
            "imported_names": imported_names,
            "imported": masked_imported,
            "skipped": skipped,
        }
        return res, imported_names, changed_running

    def import_from_source(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """
        Server-side safe importer: validates `source_path` against discovered client configs,
        reads real command/args/env/cwd directly from disk, persists into `mcp_hub.json`,
        and returns masked metadata ONLY (never raw env values).
        """
        res, imported_names, changed_running = self._import_from_source_core(
            source_path,
            names,
            default_mode=default_mode,
            default_enabled=default_enabled,
            default_read_only=default_read_only,
            keep_alive=keep_alive,
        )
        for nm in changed_running:
            self._schedule_stop_runtime(nm)
        if imported_names:
            self._emit_tools_changed()
        return res

    async def import_from_source_async(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `import_from_source` awaiting clean shutdown of modified running servers."""
        self._capture_loop()
        res, imported_names, changed_running = self._import_from_source_core(
            source_path,
            names,
            default_mode=default_mode,
            default_enabled=default_enabled,
            default_read_only=default_read_only,
            keep_alive=keep_alive,
        )
        if changed_running:
            await asyncio.gather(*(self.stop_server(nm) for nm in changed_running), return_exceptions=True)
            with self._config_lock:
                res["imported"] = [
                    self._mask_server_entry(n, self._servers[n])
                    for n in imported_names
                    if n in self._servers
                ]
        if imported_names:
            self._emit_tools_changed()
        return res

    def _upsert_server_core(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> tuple[str, dict[str, Any], bool]:
        hub_name = validate_server_name(name)
        need_stop = False
        with self._config_lock:
            prev = self._servers.get(hub_name)
            if env is None:
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
            else:
                if not isinstance(env, dict):
                    raise ValueError("'env' must be a dict of string key/values")
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
                for k, v in env.items():
                    merged_env[str(k)] = "" if v is None else str(v)
            for rk in remove_env_keys:
                merged_env.pop(str(rk), None)

            entry = _normalize_server_entry(
                {
                    "command": command,
                    "args": list(args),
                    "env": merged_env,
                    "cwd": cwd,
                    "enabled": enabled,
                    "mode": mode,
                    "read_only": read_only,
                    "keep_alive": keep_alive,
                    "cached_tools": prev.get("cached_tools", []) if prev else [],
                },
                reject_forbidden_env=True,
            )
            if prev is not None and (
                _config_fingerprint(prev) != _config_fingerprint(entry) or not entry["enabled"]
            ):
                need_stop = True
            self._servers[hub_name] = entry
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0
                rt.last_error = ""
            self._save_config_locked()
            masked = self._mask_server_entry(hub_name, entry)
        return hub_name, masked, need_stop

    def upsert_server(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Create or update a configured stdio MCP server atomically. Returns masked server info."""
        hub_name, masked, need_stop = self._upsert_server_core(
            name,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
        )
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def upsert_server_async(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Async create/update awaiting clean stop when a running server's config or enabled state changes."""
        self._capture_loop()
        hub_name, masked, need_stop = self._upsert_server_core(
            name,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
        )
        if need_stop:
            await self.stop_server(hub_name)
            with self._config_lock:
                if hub_name in self._servers:
                    masked = self._mask_server_entry(hub_name, self._servers[hub_name])
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    def _parse_upsert_json_payload(
        self,
        payload: dict[str, Any] | str,
    ) -> dict[str, Any]:
        if isinstance(payload, str):
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError:
                obj = json.loads(_strip_jsonc(payload))
        else:
            obj = payload
        if not isinstance(obj, dict):
            raise ValueError("JSON payload must be an object")
        return obj

    def _expand_single_server_payload(
        self,
        obj: dict[str, Any],
    ) -> tuple[str, str, Any, Any, str]:
        ws_root = self._resolve_workspace_root()
        user_home = self._user_home
        raw_name = str(obj.get("name") or "").strip()
        if not raw_name:
            raise ValueError("Server 'name' is required")
        cmd_val = _expand_config_vars(
            str(obj.get("command") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        raw_args = obj.get("args", [])
        args_val = (
            [
                _expand_config_vars(a, workspace_root=ws_root, user_home=user_home)
                if isinstance(a, str)
                else a
                for a in raw_args
            ]
            if isinstance(raw_args, list)
            else raw_args
        )
        raw_env = obj.get("env") if "env" in obj else None
        if isinstance(raw_env, dict):
            env_val: Any = {
                k: (
                    _expand_config_vars(v, workspace_root=ws_root, user_home=user_home)
                    if isinstance(v, str)
                    else v
                )
                for k, v in raw_env.items()
            }
        else:
            env_val = raw_env
        cwd_val = _expand_config_vars(
            str(obj.get("cwd") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        return raw_name, cmd_val, args_val, env_val, cwd_val

    def upsert_from_json(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Upsert one or more servers from pasted `mcpServers`/`servers` JSON or a single server object."""
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict):
            extracted = _extract_stdio_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio MCP servers found in JSON (remote URL entries are not supported)")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = self.upsert_server(
                    hub_name,
                    command=spec["command"],
                    args=spec["args"],
                    env=spec["env"],
                    cwd=spec["cwd"],
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        # Single server object
        raw_name, cmd_val, args_val, env_val, cwd_val = self._expand_single_server_payload(obj)
        return self.upsert_server(
            raw_name,
            command=cmd_val,
            args=args_val,
            env=env_val,
            cwd=cwd_val,
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
        )

    async def upsert_from_json_async(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `upsert_from_json` awaiting clean stop of modified running servers."""
        self._capture_loop()
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict):
            extracted = _extract_stdio_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio MCP servers found in JSON (remote URL entries are not supported)")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = await self.upsert_server_async(
                    hub_name,
                    command=spec["command"],
                    args=spec["args"],
                    env=spec["env"],
                    cwd=spec["cwd"],
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        raw_name, cmd_val, args_val, env_val, cwd_val = self._expand_single_server_payload(obj)
        return await self.upsert_server_async(
            raw_name,
            command=cmd_val,
            args=args_val,
            env=env_val,
            cwd=cwd_val,
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
        )

    def _toggle_server_core(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> tuple[str, dict[str, Any], bool]:
        hub_name = validate_server_name(name)
        need_stop = False
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            if enabled is not None:
                entry["enabled"] = bool(enabled)
                if not entry["enabled"]:
                    need_stop = True
                else:
                    rt = self._runtimes.get(hub_name)
                    if rt is not None:
                        rt.restart_timestamps.clear()
                        rt.circuit_open_until = 0.0
            if mode is not None:
                m = str(mode).strip().lower()
                if m not in VALID_MODES:
                    raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")
                entry["mode"] = m
            if read_only is not None:
                entry["read_only"] = bool(read_only)
            if keep_alive is not None:
                entry["keep_alive"] = bool(keep_alive)
            self._save_config_locked()
            masked = self._mask_server_entry(hub_name, entry)
        return hub_name, masked, need_stop

    def toggle_server(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> dict[str, Any]:
        """Toggle server flags (`enabled`, `mode`, `read_only`, `keep_alive`) without touching env."""
        hub_name, masked, need_stop = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
        )
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def toggle_server_async(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> dict[str, Any]:
        """Async toggle awaiting clean stop when a running server is disabled."""
        self._capture_loop()
        hub_name, masked, need_stop = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
        )
        if need_stop:
            await self.stop_server(hub_name)
            with self._config_lock:
                if hub_name in self._servers:
                    masked = self._mask_server_entry(hub_name, self._servers[hub_name])
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def delete_server(self, name: str) -> dict[str, Any]:
        """Stop any running child process, delete server from `mcp_hub.json`, and notify listeners."""
        self._capture_loop()
        hub_name = validate_server_name(name)
        await self.stop_server(hub_name)
        with self._config_lock:
            if hub_name not in self._servers:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            del self._servers[hub_name]
            self._runtimes.pop(hub_name, None)
            self._save_config_locked()
        self._emit_tools_changed()
        return {"ok": True, "deleted": hub_name}

    def optimize_modes(
        self,
        *,
        strategy: str = "smart",
        threshold: int = 10,
        max_direct_total: int = 20,
    ) -> dict[str, Any]:
        """Batch-optimize server modes (`smart`, `all_catalog`, or `all_direct`) to prevent cloud tool bloat."""
        strat = str(strategy or "smart").strip().lower()
        if strat not in ("smart", "all_catalog", "all_direct"):
            raise ValueError(f"Invalid optimize strategy {strategy!r}")
        lim = max(1, min(100, int(threshold)))
        budget = max(lim, min(100, int(max_direct_total)))
        changed: list[dict[str, Any]] = []
        with self._config_lock:
            enabled_items = [
                (name, entry, len(entry.get("cached_tools", [])))
                for name, entry in self._servers.items()
                if entry.get("enabled", False)
            ]
            # For smart mode, keep smallest servers direct up to `budget`, spill larger ones to catalog
            direct_used = 0
            order = sorted(enabled_items, key=lambda x: (x[2] == 0, x[2], x[0])) if strat == "smart" else enabled_items
            for name, entry, t_cnt in order:
                cur_mode = entry.get("mode", "direct")
                if strat == "all_catalog":
                    nxt = "catalog"
                elif strat == "all_direct":
                    nxt = "direct"
                else:
                    if t_cnt > lim or (t_cnt > 0 and direct_used + t_cnt > budget):
                        nxt = "catalog"
                    else:
                        nxt = "direct"
                        direct_used += t_cnt
                if nxt != cur_mode:
                    entry["mode"] = nxt
                    changed.append({"name": name, "from": cur_mode, "to": nxt, "tool_count": t_cnt})
            if changed:
                self._save_config_locked()
        if changed:
            self._emit_tools_changed()
        return {
            "ok": True,
            "strategy": strat,
            "threshold": lim,
            "max_direct_total": budget,
            "changed_count": len(changed),
            "changed": changed,
            "summary": self.get_ui_summary(),
        }

    def get_ui_summary(self) -> dict[str, Any]:
        """Return UI-safe summary (`servers` with masked env_keys only, plus exposed vs total tool counts)."""
        with self._config_lock:
            servers = [self._mask_server_entry(name, entry) for name, entry in self._servers.items()]
            total_bridged = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False)
            )
            direct_tools = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "direct"
            )
            enabled_count = sum(1 for entry in self._servers.values() if entry.get("enabled", False))
            catalog_count = sum(
                1
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "catalog"
            )
            exposed_hub = direct_tools + (2 if catalog_count > 0 else 0)
        return {
            "servers": servers,
            "total_bridged_tools": total_bridged,
            "direct_tools": direct_tools,
            "exposed_hub_tools": exposed_hub,
            "enabled_servers": enabled_count,
            "catalog_servers": catalog_count,
        }

    # -----------------------------------------------------------------------
    # Tool Namespacing & Exposure (`direct` vs `catalog`)
    # -----------------------------------------------------------------------

    def _has_enabled_catalog_server(self) -> bool:
        with self._config_lock:
            return any(
                entry.get("enabled", False) and entry.get("mode") == "catalog"
                for entry in self._servers.values()
            )

    def list_exposed_tools(self, *, read_only: bool = False) -> list[dict[str, Any]]:
        """
        Build MCP `tools/list` entries for enabled bridged servers:
        - `direct` mode: `<server>__<tool>` (<=64 chars, skips mutating tools when `read_only=True`,
          preserving collision naming identical to `_exposed_index`).
        - `catalog` mode: if >=1 enabled server uses `catalog`, appends ONLY 2 meta-tools
          (`mcp_hub_search` and `mcp_hub_call`); when 0 servers use `catalog`, injects 0 meta-tools.
        """
        tools: list[dict[str, Any]] = []
        used_names: set[str] = set()
        has_catalog = False

        with self._config_lock:
            snapshot = [(n, dict(cfg)) for n, cfg in self._servers.items()]
            rev_index = dict(self._reverse_exposed_index)

        for server_name, cfg in snapshot:
            if not cfg.get("enabled", False):
                continue
            if cfg.get("mode") == "catalog":
                has_catalog = True
                continue
            if cfg.get("mode") != "direct":
                continue

            for tdef in cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                # Resolve collision name BEFORE applying read_only filter so exposed names
                # always match `_exposed_index` identically regardless of `read_only`.
                exposed = rev_index.get((server_name, raw_tname))
                if not exposed:
                    exposed = make_exposed_tool_name(server_name, raw_tname)
                    if exposed in used_names:
                        h = hashlib.sha256(f"{server_name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                        exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                used_names.add(exposed)

                is_ro = _is_bridged_tool_readonly(cfg, tdef)
                if read_only and not is_ro:
                    continue

                desc = str(tdef.get("description") or "").strip()
                tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}

                ann = dict(tdef.get("annotations")) if isinstance(tdef.get("annotations"), dict) else {}
                if cfg.get("read_only", False):
                    ann["readOnlyHint"] = True
                    ann["destructiveHint"] = False

                item: dict[str, Any] = {
                    "name": exposed,
                    "description": tagged_desc,
                    "inputSchema": schema,
                }
                if ann:
                    item["annotations"] = ann
                tools.append(item)

        if has_catalog:
            tools.append(
                {
                    "name": "mcp_hub_search",
                    "description": (
                        "Search bridged local MCP tools by keyword or server name. "
                        "Returns compact tool metadata (including required_args) by default; "
                        "pass include_schema=true to inspect full JSON inputSchema before calling mcp_hub_call."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Optional space-separated keywords to match against server, tool name, or description.",
                                "default": "",
                            },
                            "server": {
                                "type": "string",
                                "description": "Optional exact MCP server name filter.",
                                "default": "",
                            },
                            "limit": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 100,
                                "default": 25,
                            },
                            "include_schema": {
                                "type": "boolean",
                                "description": "When true, include full inputSchema for each matched tool (default false omits verbose schemas).",
                                "default": False,
                            },
                        },
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "title": "Search Bridged MCP Tools",
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
            )
            tools.append(
                {
                    "name": "mcp_hub_call",
                    "description": (
                        "Invoke a bridged local MCP tool by server name, tool name, and arguments "
                        "(call mcp_hub_search first to inspect available tools and schemas)."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server": {
                                "type": "string",
                                "description": "Configured MCP server name.",
                            },
                            "tool": {
                                "type": "string",
                                "description": "Original tool name exposed by that MCP server.",
                            },
                            "arguments": {
                                "type": "object",
                                "description": "Tool arguments object.",
                                "default": {},
                            },
                        },
                        "required": ["server", "tool"],
                        "additionalProperties": False,
                    },
                    "annotations": (
                        {
                            "title": "Call Bridged MCP Tool (Read-Only)",
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "idempotentHint": False,
                            "openWorldHint": True,
                        }
                        if read_only
                        else {
                            "title": "Call Bridged MCP Tool",
                            "readOnlyHint": False,
                            "destructiveHint": True,
                            "idempotentHint": False,
                            "openWorldHint": True,
                        }
                    ),
                }
            )

        return tools

    def search_tools(
        self,
        query: str = "",
        server: str = "",
        limit: int = 25,
        *,
        read_only: bool = False,
        include_schema: bool = False,
    ) -> dict[str, Any]:
        """
        Search enabled bridged tools across catalog and direct servers.

        When `include_schema=False` (default), omits verbose `inputSchema` and returns compact
        entries `{name, tool, server, mode, description, read_only, required_args}` (plus
        `exposed_name` for direct tools). When `include_schema=True`, includes full `inputSchema`.
        """
        q_norm = str(query or "").strip().lower()
        terms = [t for t in q_norm.split() if t]
        server_filter = str(server or "").strip()
        try:
            lim = max(1, min(100, int(limit)))
        except (TypeError, ValueError):
            lim = 25
        inc_schema = bool(include_schema)

        with self._config_lock:
            # Order catalog servers first, then direct servers
            ordered = sorted(
                self._servers.items(),
                key=lambda kv: (0 if kv[1].get("mode") == "catalog" else 1, kv[0]),
            )
            snapshot = [(n, dict(c)) for n, c in ordered]
            rev_index = dict(self._reverse_exposed_index)

        all_matches: list[dict[str, Any]] = []
        for srv_name, cfg in snapshot:
            if not cfg.get("enabled", False):
                continue
            if server_filter and srv_name != server_filter:
                continue
            for tdef in cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                is_ro = _is_bridged_tool_readonly(cfg, tdef)
                if read_only and not is_ro:
                    continue
                desc = str(tdef.get("description") or "")
                haystack = f"{srv_name} {raw_tname} {desc}".lower()
                if terms and not all(term in haystack for term in terms):
                    continue
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}
                raw_req = schema.get("required")
                required_args = (
                    [str(r) for r in raw_req if isinstance(r, str)]
                    if isinstance(raw_req, list)
                    else []
                )
                entry: dict[str, Any] = {
                    "name": raw_tname,
                    "tool": raw_tname,
                    "server": srv_name,
                    "mode": cfg.get("mode", "direct"),
                    "read_only": is_ro,
                    "description": desc,
                    "required_args": required_args,
                }
                if cfg.get("mode") == "direct":
                    entry["exposed_name"] = rev_index.get((srv_name, raw_tname)) or make_exposed_tool_name(
                        srv_name, raw_tname
                    )
                if inc_schema:
                    entry["inputSchema"] = schema
                all_matches.append(entry)

        returned = all_matches[:lim]
        return {
            "ok": True,
            "total_matches": len(all_matches),
            "returned": len(returned),
            "include_schema": inc_schema,
            "tools": returned,
        }

    def _search_catalog_tools(
        self,
        arguments: dict[str, Any],
        *,
        read_only: bool,
    ) -> dict[str, Any]:
        query = str(arguments.get("query") or "")
        server_filter = str(arguments.get("server") or "")
        try:
            limit = max(1, min(100, int(arguments.get("limit", 25))))
        except (TypeError, ValueError):
            limit = 25
        include_schema = bool(arguments.get("include_schema", False))
        data = self.search_tools(
            query,
            server=server_filter,
            limit=limit,
            read_only=read_only,
            include_schema=include_schema,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"), ensure_ascii=False)}],
            "structuredContent": data,
            "isError": False,
        }

    async def handle_meta_or_bridged_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
    ) -> tuple[bool, dict[str, Any] | None]:
        """
        Dispatch `mcp_hub_search`, `mcp_hub_call`, or a `direct`-mode `<server>__<tool>`.

        Returns `(handled: bool, result_dict: dict | None)` where `result_dict` is ready for
        MCP `tools/call` (`{"content": [...], "structuredContent"?: ..., "isError"?: bool}`).
        """
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}

        if name == "mcp_hub_search":
            if not self._has_enabled_catalog_server():
                return False, None
            return True, self._search_catalog_tools(args, read_only=read_only)

        if name == "mcp_hub_call":
            if not self._has_enabled_catalog_server():
                return False, None
            srv = str(args.get("server") or "").strip()
            tool = str(args.get("tool") or "").strip()
            targs = args.get("arguments")
            if targs is None:
                targs = {}
            if not srv or not tool or not isinstance(targs, dict):
                return True, self._make_error_result(
                    400,
                    "mcp_hub_call requires non-empty string 'server', 'tool', and object 'arguments'",
                )
            res = await self.call_tool(
                tool,
                targs,
                read_only=read_only,
                writes_paused=writes_paused,
                server_name=srv,
            )
            return True, res

        with self._config_lock:
            target = self._exposed_index.get(name)
        if target is None:
            return False, None

        srv_name, raw_tool = target
        res = await self.call_tool(
            raw_tool,
            args,
            read_only=read_only,
            writes_paused=writes_paused,
            server_name=srv_name,
        )
        return True, res

    # -----------------------------------------------------------------------
    # Subprocess Lifecycle, JSON-RPC Stdio Transport, & Guardrails
    # -----------------------------------------------------------------------

    def _build_child_env(self, server_cfg: dict[str, Any]) -> dict[str, str]:
        base = dict(self._safe_env_fn() or {})
        for k, v in server_cfg.get("env", {}).items():
            base[str(k)] = str(v)
        # HARD-STRIP forbidden gateway secret keys (case-insensitive)
        return {k: v for k, v in base.items() if not is_forbidden_env_key(k)}

    def _resolve_child_cwd(self, server_cfg: dict[str, Any]) -> str:
        raw_cwd = str(server_cfg.get("cwd") or "").strip()
        if raw_cwd:
            p = Path(raw_cwd).expanduser().resolve()
            if not p.is_dir():
                raise ValueError(f"Configured cwd does not exist or is not a directory: {raw_cwd}")
            return str(p)
        ws = self._resolve_workspace_root()
        if ws is not None and ws.is_dir():
            return str(ws)
        self.home_dir.mkdir(parents=True, exist_ok=True)
        return str(self.home_dir)

    def _ensure_reaper_running(self) -> None:
        if self._closed:
            return
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        self._reaper_task = loop.create_task(self._idle_reaper_loop(), name="mcp-hub-idle-reaper")

    async def _idle_reaper_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self.reap_interval_sec)
                now = time.monotonic()
                to_reap: list[str] = []
                with self._config_lock:
                    cfg_snapshot = {k: dict(v) for k, v in self._servers.items()}
                for name, rt in list(self._runtimes.items()):
                    if not rt.is_running():
                        continue
                    cfg = cfg_snapshot.get(name)
                    if cfg and cfg.get("keep_alive", False):
                        continue
                    if rt.pending or rt.active_calls > 0:
                        continue
                    if rt.last_used > 0 and (now - rt.last_used) >= self.idle_timeout_sec:
                        to_reap.append(name)
                for name in to_reap:
                    try:
                        await asyncio.shield(self._stop_if_idle(name))
                    except asyncio.CancelledError:
                        return
                    except Exception as exc:
                        log.debug("Idle reap failed for %s: %s", name, exc)
        except asyncio.CancelledError:
            return

    def _record_crash(self, rt: _ServerRuntime, gen: int, reason: str) -> None:
        if rt.stopping or rt.crash_recorded_gen >= gen:
            return
        rt.crash_recorded_gen = gen
        now = time.monotonic()
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_reason = self._redact_text(reason, extra_secrets)
        rt.last_error = redacted_reason
        rt.restart_timestamps.append(now)
        while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
            rt.restart_timestamps.popleft()
        if len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
            rt.circuit_open_until = now + CRASH_WINDOW_SEC
            rt.last_error = (
                f"Circuit breaker open after {len(rt.restart_timestamps)} crashes in 5m: {redacted_reason}"
            )

    async def _stop_runtime_async(self, name: str) -> bool:
        """Internal async stop target used by cross-thread scheduling."""
        return await self.stop_server(name)

    def _schedule_stop_runtime(self, name: str) -> None:
        rt = self._runtimes.get(name)
        if rt is None or not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
            return

        cur_loop: asyncio.AbstractEventLoop | None = None
        try:
            cur_loop = asyncio.get_running_loop()
            if self._loop is None or self._loop.is_closed():
                self._loop = cur_loop
        except RuntimeError:
            cur_loop = None

        target_loop = rt.loop if (rt.loop is not None and not rt.loop.is_closed()) else self._loop
        if cur_loop is not None and (target_loop is None or target_loop is cur_loop):
            cur_loop.create_task(self._stop_runtime_async(name), name=f"mcp-hub-stop-{name}")
            return

        if target_loop is not None and not target_loop.is_closed() and target_loop.is_running():
            coro = self._stop_runtime_async(name)
            try:
                target_loop.call_soon_threadsafe(asyncio.ensure_future, coro)
                return
            except RuntimeError:
                coro.close()

        # Last-resort fallback when NO owning event loop is running (e.g., loop already closed):
        # NEVER touch asyncio StreamWriter (`proc.stdin.close()`) from a worker thread and
        # NEVER leave `rt.stopping = True` stuck. Only kill the OS process tree if a PID exists.
        pid = rt.pid
        if pid:
            try:
                self._kill_tree_fn(pid)
            except Exception:
                pass

    async def _terminate_process(self, rt: _ServerRuntime) -> None:
        """Close stdin (1.5s grace), then kill_tree_fn(pid) and reap tasks cleanly."""
        proc = rt.process
        pid = rt.pid
        stdout_task = rt.stdout_task
        stderr_task = rt.stderr_task
        refresh_task = rt.tools_refresh_task

        rt.stopping = True
        rt.initialized = False
        rt.tools_refresh_pending = False
        rt.process = None
        rt.pid = None
        rt.loop = None
        rt.stdout_task = None
        rt.stderr_task = None
        rt.tools_refresh_task = None

        try:
            # Fail any in-flight RPCs
            for req_id, fut in list(rt.pending.items()):
                if not fut.done():
                    fut.set_exception(RuntimeError(f"MCP server '{rt.name}' stopped"))
                rt.pending.pop(req_id, None)

            if proc is not None:
                if proc.stdin is not None and proc.returncode is None and not proc.stdin.is_closing():
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.stdin.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=self.grace_shutdown_sec)
                    except asyncio.TimeoutError:
                        if pid:
                            try:
                                await asyncio.to_thread(self._kill_tree_fn, pid)
                            except Exception:
                                pass
                        if proc.returncode is None:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        except Exception:
                            pass

            cur_task = asyncio.current_task()
            tasks_to_await: list[asyncio.Task[Any]] = []
            for task in (stdout_task, stderr_task, refresh_task):
                if task is None or task is cur_task:
                    continue
                if not task.done():
                    task.cancel()
                tasks_to_await.append(task)
            if tasks_to_await:
                await asyncio.gather(*tasks_to_await, return_exceptions=True)
        except asyncio.CancelledError:
            # Never leave a child process orphaned if shutdown itself is cancelled
            if proc is not None and proc.returncode is None:
                if pid:
                    try:
                        self._kill_tree_fn(pid)
                    except Exception:
                        pass
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            raise
        finally:
            rt.stopping = False

    async def stop_server(self, name: str) -> bool:
        """Gracefully stop a running bridged MCP server (1.5s stdin grace, then kill_tree_fn)."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            was_running = (
                rt.is_running()
                or rt.stdout_task is not None
                or rt.stderr_task is not None
                or rt.tools_refresh_task is not None
            )
            await self._terminate_process(rt)
            return was_running

    async def _stop_if_idle(self, name: str) -> bool:
        """Stop server ONLY if still idle with no pending/active RPCs, verified inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if not rt.is_running():
                return False
            with self._config_lock:
                cfg = self._servers.get(name)
                keep_alive = bool(cfg.get("keep_alive", False)) if cfg else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            now = time.monotonic()
            if rt.last_used <= 0 or (now - rt.last_used) < self.idle_timeout_sec:
                return False
            await self._terminate_process(rt)
            return True

    async def _stop_if_unused(self, name: str, *, expected_gen: int | None = None) -> bool:
        """Stop temporary probe server ONLY if no active/pending RPCs are in-flight, inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if expected_gen is not None and rt.generation != expected_gen:
                return False
            if not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
                return False
            with self._config_lock:
                cfg = self._servers.get(name)
                keep_alive = bool(cfg.get("keep_alive", False)) if cfg else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            await self._terminate_process(rt)
            return True

    async def close_all(self) -> None:
        """Shut down idle reaper and all running bridged child processes cleanly."""
        self._capture_loop()
        self._closed = True
        reaper = self._reaper_task
        self._reaper_task = None
        if reaper is not None and not reaper.done():
            reaper.cancel()
            await asyncio.gather(reaper, return_exceptions=True)

        names = list(self._runtimes.keys())
        if names:
            await asyncio.gather(*(self.stop_server(n) for n in names), return_exceptions=True)

    async def _fetch_tools_list(
        self,
        rt: _ServerRuntime,
        *,
        timeout_sec: float,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_TOOLS_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            resp = await self._send_rpc(rt, "tools/list", params, timeout_sec=timeout_sec)
            if "error" in resp:
                err_obj = resp["error"]
                err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                raise RuntimeError(f"tools/list error: {err_msg}")
            res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
            batch = res.get("tools")
            if isinstance(batch, list):
                collected.extend(t for t in batch if isinstance(t, dict))
            next_cursor = res.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor.strip():
                cursor = next_cursor.strip()
            else:
                break
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_tools = self._redact_value(collected, extra_secrets)
        return _normalize_cached_tools(redacted_tools)

    def _schedule_tools_refresh(self, rt: _ServerRuntime, gen: int) -> None:
        if self._closed or rt.stopping or rt.generation != gen:
            return
        rt.tools_refresh_pending = True
        if rt.tools_refresh_task is not None and not rt.tools_refresh_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        rt.tools_refresh_task = loop.create_task(
            self._debounced_refresh_tools(rt, gen),
            name=f"mcp-hub-refresh-{rt.name}",
        )

    async def _debounced_refresh_tools(self, rt: _ServerRuntime, gen: int) -> None:
        try:
            while rt.tools_refresh_pending and not self._closed and not rt.stopping and rt.generation == gen:
                rt.tools_refresh_pending = False
                await asyncio.sleep(TOOLS_CHANGED_DEBOUNCE_SEC)
                if (
                    self._closed
                    or rt.stopping
                    or rt.generation != gen
                    or not rt.is_running()
                    or not rt.initialized
                ):
                    return
                normalized = await self._fetch_tools_list(rt, timeout_sec=self.probe_timeout_sec)
                if self._closed or rt.stopping or rt.generation != gen:
                    return
                updated = False
                with self._config_lock:
                    if rt.name in self._servers:
                        self._servers[rt.name]["cached_tools"] = normalized
                        self._save_config_locked()
                        rt.last_probe_at = time.time()
                        updated = True
                if updated:
                    self._emit_tools_changed()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            log.debug("Debounced tools/list refresh failed for %s: %s", rt.name, exc)
        finally:
            if rt.tools_refresh_task is asyncio.current_task():
                rt.tools_refresh_task = None

    async def _stdout_reader(self, rt: _ServerRuntime, proc: asyncio.subprocess.Process, gen: int) -> None:
        assert proc.stdout is not None
        try:
            while True:
                try:
                    raw_line = await proc.stdout.readline()
                except ValueError as exc:
                    # Single pathological line exceeding 16 MiB limit; discard remainder safely
                    log.warning("Oversized stdout line from MCP server %s: %s", rt.name, exc)
                    continue
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    # Ignore non-JSON startup banners / debug lines cleanly
                    continue
                if not isinstance(msg, dict):
                    continue

                if "id" in msg and ("result" in msg or "error" in msg):
                    req_id = msg["id"]
                    fut = rt.pending.pop(req_id, None)
                    if fut is None and isinstance(req_id, str) and req_id.isdigit():
                        fut = rt.pending.pop(int(req_id), None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                elif "method" in msg and "id" in msg and msg.get("id") is not None:
                    # Polite handling of server-to-client JSON-RPC requests (e.g. ping)
                    method = str(msg.get("method") or "")
                    req_id = msg["id"]
                    if method == "ping":
                        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "result": {}}
                    else:
                        reply = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Method not supported by hub: {method}"},
                        }
                    try:
                        await self._write_json_line(rt, proc, reply)
                    except Exception:
                        pass
                elif "method" in msg and ("id" not in msg or msg.get("id") is None):
                    # Server-to-client JSON-RPC notifications (e.g., notifications/tools/list_changed)
                    method = str(msg.get("method") or "")
                    if method == "notifications/tools/list_changed":
                        self._schedule_tools_refresh(rt, gen)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            log.debug("stdout reader error for %s: %s", rt.name, exc)
        finally:
            if rt.generation == gen and not rt.stopping:
                rc: int | None = proc.returncode
                if rc is None:
                    try:
                        rc = await asyncio.wait_for(proc.wait(), timeout=1.0)
                    except Exception:
                        rc = proc.returncode
                if not rt.stopping and proc.returncode is None:
                    # Child closed stdout without exiting: kill process tree before clearing handle
                    if proc.pid:
                        try:
                            await asyncio.to_thread(self._kill_tree_fn, proc.pid)
                        except Exception:
                            pass
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        rc = await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        rc = proc.returncode
                if rt.generation == gen and not rt.stopping:
                    stderr_hint = rt.get_stderr_tail().strip()[-300:]
                    err_msg = f"MCP server '{rt.name}' exited unexpectedly (rc={rc})"
                    if stderr_hint:
                        err_msg += f": {stderr_hint}"
                    self._record_crash(rt, gen, err_msg)
                    rt.initialized = False
                    if rt.process is proc:
                        rt.process = None
                        rt.pid = None
                        rt.loop = None
                    for req_id, fut in list(rt.pending.items()):
                        if not fut.done():
                            fut.set_exception(RuntimeError(rt.last_error or err_msg))
                        rt.pending.pop(req_id, None)

    async def _stderr_reader(self, rt: _ServerRuntime, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None
        pending_buf = ""
        try:
            while True:
                chunk = await proc.stderr.read(8192)
                if not chunk:
                    break
                text = pending_buf + chunk.decode("utf-8", errors="replace")
                if "\n" in text:
                    head, pending_buf = text.rsplit("\n", 1)
                    to_emit = head + "\n"
                elif len(text) >= 4096:
                    to_emit = text
                    pending_buf = ""
                else:
                    pending_buf = text
                    continue
                extra_secrets = self._collect_secret_values(rt.name)
                rt.append_stderr(self._redact_text(to_emit, extra_secrets))
            if pending_buf:
                extra_secrets = self._collect_secret_values(rt.name)
                rt.append_stderr(self._redact_text(pending_buf, extra_secrets))
        except asyncio.CancelledError:
            return
        except Exception:
            return

    async def _write_json_line(
        self,
        rt: _ServerRuntime,
        proc: asyncio.subprocess.Process,
        payload: dict[str, Any],
    ) -> None:
        if proc.stdin is None or proc.returncode is not None:
            raise RuntimeError(f"MCP server '{rt.name}' stdin is closed")
        line = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        async with rt.write_lock:
            if proc.stdin is None or proc.returncode is not None:
                raise RuntimeError(f"MCP server '{rt.name}' stdin is closed")
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _send_rpc(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_sec: float,
    ) -> dict[str, Any]:
        proc = rt.process
        if proc is None or proc.returncode is not None:
            raise RuntimeError(f"MCP server '{rt.name}' is not running")

        loop = asyncio.get_running_loop()
        req_id = rt.next_id
        rt.next_id += 1
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        rt.pending[req_id] = fut

        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params

        try:
            await self._write_json_line(rt, proc, msg)
            rt.last_used = time.monotonic()
            resp = await asyncio.wait_for(fut, timeout=timeout_sec)
            rt.last_used = time.monotonic()
            return resp
        except asyncio.TimeoutError:
            rt.pending.pop(req_id, None)
            # Best-effort MCP cancellation notification
            try:
                await self._write_json_line(
                    rt,
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": req_id, "reason": "Hub request timeout"},
                    },
                )
            except Exception:
                pass
            raise TimeoutError(f"MCP server '{rt.name}' method '{method}' timed out after {timeout_sec:.1f}s")
        except Exception:
            rt.pending.pop(req_id, None)
            raise

    async def _send_notification(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        proc = rt.process
        if proc is None or proc.returncode is not None:
            return
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        await self._write_json_line(rt, proc, msg)

    async def _ensure_started(
        self,
        name: str,
        *,
        allow_disabled: bool = False,
        reset_circuit: bool = False,
        init_timeout: float | None = None,
        acquire_call: bool = False,
    ) -> tuple[_ServerRuntime, dict[str, Any], bool]:
        """
        Ensure server is running & initialized.
        Returns `(runtime, server_cfg_snapshot, spawned_now)`.
        When `acquire_call=True`, increments `rt.active_calls` while holding `rt.lifecycle_lock`
        so concurrent idle reaping or probe teardown cannot stop the child before `_send_rpc`.
        """
        loop = asyncio.get_running_loop()
        self._loop = loop
        with self._config_lock:
            entry = self._servers.get(name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {name}")
            if not allow_disabled and not entry.get("enabled", False):
                raise PermissionError(f"MCP server '{name}' is disabled")
            cfg = dict(entry)
            cfg["args"] = list(entry["args"])
            cfg["env"] = dict(entry["env"])
            cfg["cached_tools"] = list(entry.get("cached_tools", []))
            fp = _config_fingerprint(cfg)

        rt = self._get_runtime(name)
        async with rt.lifecycle_lock:
            if reset_circuit:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0

            if rt.is_running() and rt.initialized and rt.config_fp == fp:
                rt.last_used = time.monotonic()
                rt.loop = loop
                if acquire_call:
                    rt.active_calls += 1
                return rt, cfg, False

            if rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None:
                await self._terminate_process(rt)

            now = time.monotonic()
            while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
                rt.restart_timestamps.popleft()
            if now < rt.circuit_open_until or len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
                if rt.circuit_open_until <= now:
                    rt.circuit_open_until = now + CRASH_WINDOW_SEC
                raise RuntimeError(
                    f"MCP server '{name}' circuit breaker is open after {MAX_RESTARTS_PER_WINDOW} crashes in 5 minutes; "
                    "refresh or update the server configuration to reset."
                )

            # Gentle backoff after previous crashes
            if rt.restart_timestamps:
                backoff = min(1.5, 0.25 * (2 ** (len(rt.restart_timestamps) - 1)))
                await asyncio.sleep(backoff)

            child_env = self._build_child_env(cfg)
            cwd = self._resolve_child_cwd(cfg)
            argv = resolve_launch_argv(cfg["command"], cfg["args"], env=child_env)

            spawn_kwargs: dict[str, Any] = {
                "stdin": asyncio.subprocess.PIPE,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.PIPE,
                "limit": SUBPROCESS_STREAM_LIMIT,
                "cwd": cwd,
                "env": child_env,
            }
            if os.name == "nt":
                spawn_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
            else:
                spawn_kwargs["start_new_session"] = True

            rt.generation += 1
            gen = rt.generation
            rt.stopping = False
            rt.initialized = False
            rt.config_fp = fp
            rt.last_error = ""

            try:
                proc = await asyncio.create_subprocess_exec(*argv, **spawn_kwargs)
            except Exception as exc:
                self._record_crash(rt, gen, f"Failed to spawn '{name}': {exc}")
                raise

            rt.process = proc
            rt.pid = proc.pid
            rt.loop = loop
            rt.started_at = time.time()
            rt.last_used = time.monotonic()

            rt.stdout_task = loop.create_task(self._stdout_reader(rt, proc, gen), name=f"mcp-hub-out-{name}")
            rt.stderr_task = loop.create_task(self._stderr_reader(rt, proc), name=f"mcp-hub-err-{name}")
            self._ensure_reaper_running()

            # MCP handshake: initialize -> notifications/initialized
            try:
                init_resp = await self._send_rpc(
                    rt,
                    "initialize",
                    {
                        "protocolVersion": HUB_MCP_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": HUB_CLIENT_NAME, "version": HUB_CLIENT_VERSION},
                    },
                    timeout_sec=init_timeout or self.init_timeout_sec,
                )
                if "error" in init_resp:
                    err_obj = init_resp["error"]
                    err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                    raise RuntimeError(f"MCP initialize error: {err_msg}")
                res = init_resp.get("result") if isinstance(init_resp.get("result"), dict) else {}
                rt.server_info = res.get("serverInfo") if isinstance(res.get("serverInfo"), dict) else {}
                rt.protocol_version = str(res.get("protocolVersion") or HUB_MCP_PROTOCOL_VERSION)
                await self._send_notification(rt, "notifications/initialized")
                rt.initialized = True
                rt.last_used = time.monotonic()
            except Exception as exc:
                self._record_crash(rt, gen, f"Handshake failed: {exc}")
                await self._terminate_process(rt)
                raise

            if acquire_call:
                rt.active_calls += 1
            return rt, cfg, True

    async def probe_server(
        self,
        name: str,
        *,
        timeout_sec: float | None = None,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = 10,
    ) -> dict[str, Any]:
        """
        Probe a configured MCP server: spawn temporarily (or reuse running), send
        `initialize` + `notifications/initialized` + `tools/list`, cache tools/annotations
        in `mcp_hub.json`, and return redacted status metadata.
        """
        self._capture_loop()
        hub_name = validate_server_name(name)
        timeout = float(timeout_sec) if timeout_sec is not None else self.probe_timeout_sec
        spawned_now = False
        keep_alive = False
        rt: _ServerRuntime | None = None
        gen: int | None = None
        auto_switched = False

        try:
            rt, cfg, spawned_now = await self._ensure_started(
                hub_name,
                allow_disabled=True,
                reset_circuit=True,
                init_timeout=timeout,
            )
            gen = rt.generation
            keep_alive = bool(cfg.get("keep_alive", False))

            normalized = await self._fetch_tools_list(rt, timeout_sec=timeout)
            extra_secrets = self._collect_secret_values(hub_name)

            with self._config_lock:
                if hub_name not in self._servers:
                    raise KeyError(f"Server '{hub_name}' was deleted during probe")
                self._servers[hub_name]["cached_tools"] = normalized
                if auto_catalog and len(normalized) > max(1, int(auto_catalog_threshold)):
                    if self._servers[hub_name].get("mode") != "catalog":
                        self._servers[hub_name]["mode"] = "catalog"
                        auto_switched = True
                self._save_config_locked()
                rt.last_probe_at = time.time()
                rt.last_error = ""
                masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            if spawned_now and not keep_alive:
                await self._stop_if_unused(hub_name, expected_gen=gen)
                with self._config_lock:
                    if hub_name in self._servers:
                        masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            self._emit_tools_changed()
            return {
                "ok": True,
                "name": hub_name,
                "tool_count": len(normalized),
                "auto_switched_catalog": auto_switched,
                "server_info": self._redact_value(rt.server_info, extra_secrets),
                "server": masked,
            }
        except Exception as exc:
            extra_secrets = self._collect_secret_values(hub_name)
            err_text = self._redact_text(str(exc), extra_secrets)
            if rt is None:
                rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = err_text
            if spawned_now and not keep_alive:
                try:
                    await self._stop_if_unused(hub_name, expected_gen=gen)
                except Exception:
                    pass
            return {
                "ok": False,
                "name": hub_name,
                "error": err_text,
                "stderr_tail": rt.get_stderr_tail() if rt else "",
            }

    async def probe_servers(
        self,
        names: Sequence[str] | None = None,
        *,
        concurrency: int = 4,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = 10,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Probe multiple configured MCP servers concurrently with bounded parallelism."""
        self._capture_loop()
        with self._config_lock:
            if names is None:
                target_names = [n for n, cfg in self._servers.items() if cfg.get("enabled", False)]
            else:
                target_names = [str(n) for n in names if str(n) in self._servers]
        sem = asyncio.Semaphore(max(1, min(8, int(concurrency))))

        async def _one(srv_name: str) -> dict[str, Any]:
            async with sem:
                return await self.probe_server(
                    srv_name,
                    timeout_sec=timeout_sec,
                    auto_catalog=auto_catalog,
                    auto_catalog_threshold=auto_catalog_threshold,
                )

        results = await asyncio.gather(*(_one(n) for n in target_names), return_exceptions=False) if target_names else []
        ok_cnt = sum(1 for r in results if r.get("ok"))
        return {
            "ok": True,
            "total": len(target_names),
            "succeeded": ok_cnt,
            "failed": len(target_names) - ok_cnt,
            "results": results,
            "summary": self.get_ui_summary(),
        }

    def _make_error_result(
        self,
        status: int,
        message: str,
        *,
        server: str = "",
        tool: str = "",
        code: int | None = None,
    ) -> dict[str, Any]:
        extra_secrets = self._collect_secret_values(server or None)
        payload: dict[str, Any] = {
            "ok": False,
            "status": status,
            "error": self._redact_text(message, extra_secrets),
        }
        if server:
            payload["server"] = server
        if tool:
            payload["tool"] = tool
        if code is not None:
            payload["code"] = code
        return {
            "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), ensure_ascii=False)}],
            "isError": True,
        }

    def _sanitize_tool_result(
        self,
        raw_result: Any,
        *,
        extra_secrets: Sequence[str],
    ) -> dict[str, Any]:
        total_text_used = 0

        def _cap_text(raw_text: str) -> str:
            nonlocal total_text_used
            remaining = MAX_BRIDGED_TOTAL_TEXT_CHARS - total_text_used
            budget = min(MAX_BRIDGED_TEXT_CHARS, max(0, remaining))
            capped = _truncate_bridged_text(raw_text, budget)
            total_text_used += len(capped)
            return capped

        if not isinstance(raw_result, dict):
            redacted = self._redact_value(raw_result, extra_secrets)
            text = (
                redacted
                if isinstance(redacted, str)
                else json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
            )
            return {"content": [{"type": "text", "text": _cap_text(text)}], "isError": False}

        is_err = bool(raw_result.get("isError", False))
        raw_content = raw_result.get("content")
        sanitized_content: list[dict[str, Any]] = []

        if isinstance(raw_content, list):
            for item in raw_content:
                if not isinstance(item, dict):
                    sanitized_content.append(
                        {"type": "text", "text": _cap_text(self._redact_text(str(item), extra_secrets))}
                    )
                    continue
                ctype = str(item.get("type") or "").strip().lower()
                if ctype in ("image", "audio"):
                    data_str = item.get("data")
                    if isinstance(data_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(data_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED {ctype} payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    # Preserve binary base64 data while redacting metadata/mimeType strings
                    clean_media: dict[str, Any] = {}
                    for k, v in item.items():
                        if k == "data" and isinstance(v, str):
                            clean_media[k] = v
                        else:
                            clean_media[k] = self._redact_value(v, extra_secrets)
                    sanitized_content.append(clean_media)
                elif ctype == "resource" and isinstance(item.get("resource"), dict):
                    res_obj = dict(item["resource"])
                    blob_str = res_obj.get("blob")
                    if isinstance(blob_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(blob_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED resource blob payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    clean_res: dict[str, Any] = {}
                    for rk, rv in res_obj.items():
                        clean_res[rk] = rv if (rk == "blob" and isinstance(rv, str)) else self._redact_value(rv, extra_secrets)
                    if isinstance(clean_res.get("text"), str):
                        clean_res["text"] = _cap_text(clean_res["text"])
                    clean_item = {
                        k: (clean_res if k == "resource" else self._redact_value(v, extra_secrets))
                        for k, v in item.items()
                    }
                    sanitized_content.append(clean_item)
                else:
                    clean_item = self._redact_value(item, extra_secrets)
                    if isinstance(clean_item, dict) and isinstance(clean_item.get("text"), str):
                        clean_item["text"] = _cap_text(clean_item["text"])
                    sanitized_content.append(clean_item)
        elif raw_content is not None:
            sanitized_content.append(
                {
                    "type": "text",
                    "text": _cap_text(
                        self._redact_text(
                            json.dumps(raw_content, separators=(",", ":"), ensure_ascii=False),
                            extra_secrets,
                        )
                    ),
                }
            )

        out: dict[str, Any] = {
            "content": sanitized_content,
            "isError": is_err,
        }
        if "structuredContent" in raw_result and raw_result["structuredContent"] is not None:
            redacted_sc = self._redact_value(raw_result["structuredContent"], extra_secrets)
            try:
                sc_len = len(json.dumps(redacted_sc, separators=(",", ":"), ensure_ascii=False))
            except Exception:
                sc_len = 0
            if sc_len > MAX_BRIDGED_TOTAL_TEXT_CHARS:
                out["structuredContent"] = {
                    "_truncated": True,
                    "notice": f"[truncated {sc_len - MAX_BRIDGED_TOTAL_TEXT_CHARS} chars by GemBridge Hub]",
                }
            else:
                out["structuredContent"] = redacted_sc
        return out

    @staticmethod
    def _is_stale_child_error(exc: BaseException) -> bool:
        """Return True when an error indicates a reused idle child died before/during stdin write or EOF."""
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, EOFError)):
            return True
        if isinstance(exc, OSError):
            if getattr(exc, "errno", None) in (22, 32, 104):
                return True
            if getattr(exc, "winerror", None) in (109, 232):
                return True
        if isinstance(exc, RuntimeError):
            msg = str(exc).lower()
            if any(
                tok in msg
                for tok in ("stdin is closed", "is not running", "exited unexpectedly", "broken pipe")
            ):
                return True
        return False

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
        server_name: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """
        Invoke a bridged MCP tool with lazy spawn, write/read-only gating, redaction,
        48KB/64KB text budget, media size cap, 1-shot stale-child retry, and crash circuit-breaking.

        Accepts either:
        - `call_tool("srv__tool", args, read_only=..., writes_paused=...)` (exposed direct name), OR
        - `call_tool("tool", args, server_name="srv", read_only=..., writes_paused=...)`.
        """
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}
        resolved_server = (server_name or "").strip()
        raw_tool = (tool_name or "").strip()

        with self._config_lock:
            if not resolved_server:
                mapped = self._exposed_index.get(raw_tool)
                if mapped is None:
                    return self._make_error_result(404, f"Unknown bridged tool: {raw_tool}", tool=raw_tool)
                resolved_server, raw_tool = mapped

            cfg = self._servers.get(resolved_server)
            if cfg is None:
                return self._make_error_result(404, f"Unknown MCP server: {resolved_server}", server=resolved_server, tool=raw_tool)
            if not cfg.get("enabled", False):
                return self._make_error_result(403, f"MCP server '{resolved_server}' is disabled", server=resolved_server, tool=raw_tool)

            cfg_copy = dict(cfg)
            tool_def = next(
                (t for t in cfg.get("cached_tools", []) if str(t.get("name")) == raw_tool),
                None,
            )

        # Gate mutating calls BEFORE spawning a cold server
        if read_only or writes_paused:
            if not _is_bridged_tool_readonly(cfg_copy, tool_def):
                if read_only:
                    return self._make_error_result(
                        403,
                        f"Gateway is in read-only mode; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                        server=resolved_server,
                        tool=raw_tool,
                    )
                return self._make_error_result(
                    423,
                    f"Writes are currently paused from the local console; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                    server=resolved_server,
                    tool=raw_tool,
                )

        timeout = float(timeout_sec) if timeout_sec is not None else self.call_timeout_sec
        extra_secrets = self._collect_secret_values(resolved_server)

        resp: dict[str, Any] = {}
        for attempt in range(2):
            rt: _ServerRuntime | None = None
            spawned_now = False
            try:
                rt, _, spawned_now = await self._ensure_started(resolved_server, acquire_call=True)
                resp = await self._send_rpc(
                    rt,
                    "tools/call",
                    {"name": raw_tool, "arguments": args},
                    timeout_sec=timeout,
                )
                break
            except TimeoutError as exc:
                return self._make_error_result(504, str(exc), server=resolved_server, tool=raw_tool)
            except PermissionError as exc:
                return self._make_error_result(403, str(exc), server=resolved_server, tool=raw_tool)
            except KeyError as exc:
                return self._make_error_result(404, str(exc), server=resolved_server, tool=raw_tool)
            except Exception as exc:
                can_retry = (
                    attempt == 0
                    and not spawned_now
                    and self._is_stale_child_error(exc)
                )
                if not can_retry:
                    return self._make_error_result(502, str(exc), server=resolved_server, tool=raw_tool)
                log.info(
                    "Bridged MCP server '%s' stale idle child failed before response (%s); retrying once",
                    resolved_server,
                    exc,
                )
                if rt is not None:
                    rt.active_calls = max(0, rt.active_calls - 1)
                    rt = None
                try:
                    await self.stop_server(resolved_server)
                except Exception:
                    pass
                continue
            finally:
                if rt is not None:
                    rt.active_calls = max(0, rt.active_calls - 1)

        if "error" in resp:
            err_obj = resp["error"]
            if isinstance(err_obj, dict):
                err_msg = str(err_obj.get("message") or err_obj)
                err_code = err_obj.get("code") if isinstance(err_obj.get("code"), int) else None
                if "data" in err_obj and err_obj["data"] is not None:
                    err_msg = f"{err_msg} ({err_obj['data']})"
            else:
                err_msg = str(err_obj)
                err_code = None
            return self._make_error_result(
                502,
                err_msg,
                server=resolved_server,
                tool=raw_tool,
                code=err_code,
            )

        return self._sanitize_tool_result(resp.get("result"), extra_secrets=extra_secrets)
