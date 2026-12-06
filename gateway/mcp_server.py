#!/usr/bin/env python3
"""
Native MCP Streamable HTTP + OAuth 2.1 (PKCE + DCR) module for GemBridge.

Exposes the exact same workspace-jailed file, tool, and async /jobs capabilities as the
REST gateway over standard Model Context Protocol (MCP) Streamable HTTP (`POST /mcp`),
with zero extra runtime dependencies beyond Starlette + Python stdlib:

- Static Bearer auth (`Authorization: Bearer <TASK_GATEWAY_TOKEN>`) for Cursor,
  Claude Code, VS Code, Antigravity, and scripts.
- Standard OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (RFC 7591) +
  Protected Resource / AS Metadata (RFC 9728 / RFC 8414) for Gemini Web, Claude Web,
  and other browser-based Custom MCP connectors.
- Stateless-tolerant MCP session handling + SQLite-persisted hashed OAuth tokens bound
  to the active TASK_GATEWAY_TOKEN fingerprint (rotating TASK_GATEWAY_TOKEN immediately
  revokes all issued OAuth tokens).
"""

from __future__ import annotations

import asyncio
import base64
import collections
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

SUPPORTED_MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MCP_VERSION = "2025-03-26"
MCP_SERVER_NAME = "gembridge"
MCP_SERVER_VERSION = "0.4.0"

OAUTH_ACCESS_TTL_S = 86400  # 24 hours
OAUTH_REFRESH_TTL_S = 30 * 86400  # 30 days
OAUTH_CODE_TTL_S = 300  # 5 minutes
OAUTH_CSRF_TTL_S = 600  # 10 minutes
MAX_OAUTH_CLIENTS = 200
MAX_OAUTH_TOKENS = 500
MAX_DCR_PER_IP_5M = 20
MAX_FORM_BODY_BYTES = 32 * 1024

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,31}$")
_FORBIDDEN_REDIRECT_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob", "about"})


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _validate_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str):
        return False
    s = uri.strip()
    if not s or len(s) > 512 or any(ch in s for ch in ("\r", "\n", "\x00", " ", "\t")):
        return False
    parsed = urlparse(s)
    if parsed.fragment:
        return False
    scheme = (parsed.scheme or "").lower()
    if not scheme or scheme in _FORBIDDEN_REDIRECT_SCHEMES or not _SAFE_SCHEME_RE.match(scheme):
        return False
    if scheme == "https":
        return bool(parsed.netloc)
    if scheme == "http":
        host = (parsed.hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1")
    # Native app custom schemes (e.g., vscode://, cursor://)
    return bool(parsed.netloc or parsed.path)


class OAuthStore:
    """SQLite-backed OAuth 2.1 store (hashed codes/tokens, bound to gateway token fingerprint)."""

    def __init__(self, db_path: Path, api_token: str) -> None:
        self.db_path = db_path
        self.api_token_fp = _sha256_hex(api_token)
        self._lock = threading.Lock()
        self._dcr_hits: dict[str, collections.deque[float]] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_csrf (
                    csrf_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    binding_hash TEXT NOT NULL DEFAULT '',
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    api_token_fp TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    access_hash TEXT PRIMARY KEY,
                    refresh_hash TEXT UNIQUE NOT NULL,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    api_token_fp TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    access_expires_at REAL NOT NULL,
                    refresh_expires_at REAL NOT NULL
                );
                """
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_csrf)").fetchall()}
            if "binding_hash" not in cols:
                conn.execute("ALTER TABLE oauth_csrf ADD COLUMN binding_hash TEXT NOT NULL DEFAULT ''")
            conn.commit()
        finally:
            conn.close()
        if os.name != "nt":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def allow_dcr(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._dcr_hits.get(ip)
            if dq is None:
                dq = collections.deque()
                self._dcr_hits[ip] = dq
            while dq and now - dq[0] > 300.0:
                dq.popleft()
            if len(dq) >= MAX_DCR_PER_IP_5M:
                return False
            dq.append(now)
            if len(self._dcr_hits) > 1024:
                oldest = next(iter(self._dcr_hits))
                self._dcr_hits.pop(oldest, None)
            return True

    def register_client(self, client_name: str, redirect_uris: list[str]) -> dict[str, Any]:
        client_id = f"lagk_cli_{secrets.token_hex(12)}"
        now = time.time()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?,?,?,?)",
                (client_id, client_name[:120], json.dumps(redirect_uris, ensure_ascii=False), now),
            )
            conn.execute(
                """
                DELETE FROM oauth_clients
                WHERE client_id NOT IN (SELECT DISTINCT client_id FROM oauth_tokens)
                  AND client_id NOT IN (
                      SELECT client_id FROM oauth_clients ORDER BY created_at DESC LIMIT ?
                  )
                """,
                (MAX_OAUTH_CLIENTS,),
            )
            conn.commit()
        finally:
            conn.close()
        return {
            "client_id": client_id,
            "client_name": client_name[:120],
            "client_id_issued_at": int(now),
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        if not client_id:
            return None
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone()
            if not row:
                return None
            return {
                "client_id": row["client_id"],
                "client_name": row["client_name"],
                "redirect_uris": json.loads(row["redirect_uris_json"]),
            }
        finally:
            conn.close()

    def create_csrf(self, client_id: str, redirect_uri: str = "", code_challenge: str = "") -> str:
        raw = secrets.token_urlsafe(24)
        now = time.time()
        binding_hash = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}")
        conn = self._connect()
        try:
            conn.execute("DELETE FROM oauth_csrf WHERE expires_at < ?", (now,))
            conn.execute(
                "INSERT INTO oauth_csrf (csrf_hash, client_id, binding_hash, expires_at) VALUES (?,?,?,?)",
                (_sha256_hex(raw), client_id, binding_hash, now + OAUTH_CSRF_TTL_S),
            )
            conn.commit()
        finally:
            conn.close()
        return raw

    def consume_csrf(self, raw: str, client_id: str, redirect_uri: str = "", code_challenge: str = "") -> bool:
        if not raw or not client_id:
            return False
        now = time.time()
        h = _sha256_hex(raw)
        expected_binding = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}")
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT client_id, binding_hash, expires_at FROM oauth_csrf WHERE csrf_hash=?",
                (h,),
            ).fetchone()
            conn.execute("DELETE FROM oauth_csrf WHERE csrf_hash=? OR expires_at < ?", (h, now))
            conn.commit()
            if not row:
                return False
            return (
                row["client_id"] == client_id
                and hmac.compare_digest(str(row["binding_hash"]), expected_binding)
                and float(row["expires_at"]) >= now
            )
        finally:
            conn.close()

    def create_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        scope: str,
    ) -> str:
        raw = secrets.token_urlsafe(32)
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("DELETE FROM oauth_codes WHERE expires_at < ?", (now,))
            conn.execute(
                """
                INSERT INTO oauth_codes
                  (code_hash, client_id, redirect_uri, code_challenge, resource, scope, api_token_fp, expires_at)
                VALUES (?,?,?,?,?,?,?,?)
                """,
                (
                    _sha256_hex(raw),
                    client_id,
                    redirect_uri,
                    code_challenge,
                    resource,
                    scope,
                    self.api_token_fp,
                    now + OAUTH_CODE_TTL_S,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return raw

    def exchange_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any] | None:
        if not code or not code_verifier or not (43 <= len(code_verifier) <= 128):
            return None
        try:
            computed = _pkce_s256(code_verifier)
        except UnicodeEncodeError:
            return None

        now = time.time()
        h = _sha256_hex(code)
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM oauth_codes WHERE code_hash=?", (h,)).fetchone()
            conn.execute("DELETE FROM oauth_codes WHERE code_hash=? OR expires_at < ?", (h, now))
            if not row:
                conn.commit()
                return None
            if float(row["expires_at"]) < now:
                conn.commit()
                return None
            if row["api_token_fp"] != self.api_token_fp:
                conn.commit()
                return None
            if not client_id or row["client_id"] != client_id:
                conn.commit()
                return None
            if not redirect_uri or row["redirect_uri"] != redirect_uri:
                conn.commit()
                return None
            if not hmac.compare_digest(computed, row["code_challenge"]):
                conn.commit()
                return None

            access_token = f"lagk_at_{secrets.token_hex(32)}"
            refresh_token = f"lagk_rt_{secrets.token_hex(32)}"
            conn.execute(
                """
                INSERT INTO oauth_tokens
                  (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    _sha256_hex(access_token),
                    _sha256_hex(refresh_token),
                    row["client_id"],
                    row["scope"],
                    row["resource"],
                    self.api_token_fp,
                    now,
                    now + OAUTH_ACCESS_TTL_S,
                    now + OAUTH_REFRESH_TTL_S,
                ),
            )
            self._prune_tokens_locked(conn, now)
            conn.commit()
            return {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": OAUTH_ACCESS_TTL_S,
                "refresh_token": refresh_token,
                "scope": row["scope"] or "mcp:tools",
            }
        finally:
            conn.close()

    def refresh(self, *, refresh_token: str, client_id: str = "") -> dict[str, Any] | None:
        if not refresh_token:
            return None
        now = time.time()
        rh = _sha256_hex(refresh_token)
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM oauth_tokens WHERE refresh_hash=?", (rh,)).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM oauth_tokens WHERE refresh_hash=?", (rh,))
            if float(row["refresh_expires_at"]) < now or row["api_token_fp"] != self.api_token_fp:
                conn.commit()
                return None
            if client_id and row["client_id"] != client_id:
                conn.commit()
                return None

            new_access = f"lagk_at_{secrets.token_hex(32)}"
            new_refresh = f"lagk_rt_{secrets.token_hex(32)}"
            conn.execute(
                """
                INSERT INTO oauth_tokens
                  (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    _sha256_hex(new_access),
                    _sha256_hex(new_refresh),
                    row["client_id"],
                    row["scope"],
                    row["resource"],
                    self.api_token_fp,
                    now,
                    now + OAUTH_ACCESS_TTL_S,
                    now + OAUTH_REFRESH_TTL_S,
                ),
            )
            self._prune_tokens_locked(conn, now)
            conn.commit()
            return {
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": OAUTH_ACCESS_TTL_S,
                "refresh_token": new_refresh,
                "scope": row["scope"] or "mcp:tools",
            }
        finally:
            conn.close()

    def verify_access_token(self, token: str) -> bool:
        if not token or not token.startswith("lagk_at_"):
            return False
        now = time.time()
        h = _sha256_hex(token)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT access_expires_at, api_token_fp FROM oauth_tokens WHERE access_hash=?",
                (h,),
            ).fetchone()
            if not row:
                return False
            return float(row["access_expires_at"]) >= now and hmac.compare_digest(
                str(row["api_token_fp"]), self.api_token_fp
            )
        finally:
            conn.close()

    def _prune_tokens_locked(self, conn: sqlite3.Connection, now: float) -> None:
        conn.execute("DELETE FROM oauth_tokens WHERE refresh_expires_at < ? OR api_token_fp != ?", (now, self.api_token_fp))
        conn.execute(
            """
            DELETE FROM oauth_tokens
            WHERE access_hash NOT IN (
                SELECT access_hash FROM oauth_tokens ORDER BY created_at DESC LIMIT ?
            )
            """,
            (MAX_OAUTH_TOKENS,),
        )


MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "workspace_spec",
        "description": "Return workspace root, active search engine ('rg' or built-in 'python'), allowlisted tools, and size/timeout limits.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"title": "Workspace Spec", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_list",
        "description": "List directories and files inside the jailed workspace (excludes .git, secrets, and heavy build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative directory path inside workspace (default '.').", "default": "."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "description": "Traversal depth 1..4 (default 2).", "default": 2},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search",
        "description": "Regex search across workspace files (uses ripgrep when installed, or built-in pure-Python fallback automatically; excludes .git and secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regular expression pattern to search for."},
                "path": {"type": "string", "description": "Relative directory or file inside workspace (default '.').", "default": "."},
                "glob": {"type": "string", "description": "Optional filename/path glob filter (e.g. '*.py', 'src/**/*.{ts,tsx}').", "default": ""},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Search Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read",
        "description": "Read a line slice of a text file inside the workspace (up to 400 lines/call, with pagination cursors and secret redaction).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace."},
                "start_line": {"type": "integer", "minimum": 1, "default": 1},
                "end_line": {"type": "integer", "minimum": 1, "default": 200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read File Slice", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_image",
        "description": "Read a PNG, JPEG, WebP, or GIF image inside the workspace (<=4 MiB, magic-byte verified) and return it as native multimodal MCP image content so vision models can inspect UI screenshots, diagrams, and rendered frames.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative image file path inside workspace (.png, .jpg, .jpeg, .webp, .gif)."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read Workspace Image", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_patch",
        "description": "Apply exact surgical text replacements to an existing file inside the workspace (up to 2 MiB, atomic write). Prefer this over files_write for existing files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace."},
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string", "description": "Exact existing text to replace."},
                            "replacement": {"type": "string", "description": "Replacement text."},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["target", "replacement"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["path", "edits"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Patch Workspace File", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_write",
        "description": "Create or overwrite a text file inside the workspace (up to 512 KiB; set overwrite=true to replace an existing file).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace."},
                "content": {"type": "string", "description": "Full UTF-8 file content."},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Write Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_move",
        "description": "Rename or move a file or directory strictly inside the workspace (both src and dst are jailed; refuses overwriting directories or protected files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"type": "string", "description": "Existing relative source path inside workspace."},
                "dst": {"type": "string", "description": "Destination relative path inside workspace."},
                "overwrite": {"type": "boolean", "default": False, "description": "Set true to overwrite an existing regular file at dst."},
            },
            "required": ["src", "dst"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Move/Rename Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_delete",
        "description": "Delete a regular file (or empty directory if allow_empty_dir=true) strictly inside the workspace. Recursive directory deletion and protected/sensitive files are blocked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file (or empty dir) path inside workspace."},
                "allow_empty_dir": {"type": "boolean", "default": False, "description": "Set true to remove an empty directory."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Delete Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "exec_tool",
        "description": "Run a short synchronous allowlisted tool inside the workspace (<=30s): git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, or wt. Use job_submit for commands >15s.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {
                    "type": "string",
                    "enum": ["git", "rg", "pytest", "python_check", "npm_test", "bun_test", "go_test", "cargo_check", "session_sync", "wt"],
                },
                "args": {"type": "array", "items": {"type": "string"}, "default": []},
                "cwd": {"type": "string", "default": "."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Run Allowlisted Tool", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_submit",
        "description": "Submit a long-running allowlisted build/test command asynchronously (<=600s) so MCP calls never time out. Poll progress via job_status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {
                    "type": "string",
                    "enum": ["git", "rg", "pytest", "python_check", "npm_test", "bun_test", "go_test", "cargo_check", "session_sync", "wt"],
                },
                "args": {"type": "array", "items": {"type": "string"}, "default": []},
                "cwd": {"type": "string", "default": "."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "default": 300},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Submit Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_status",
        "description": "Poll status and redacted stdout/stderr of an asynchronous background job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job ID returned by job_submit."},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Get Async Job Status", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "job_list",
        "description": "List recent asynchronous jobs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Async Jobs", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "job_cancel",
        "description": "Cancel a queued or running asynchronous job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job ID to cancel."},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Cancel Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
]

MCP_SHELL_TOOL_DEFINITION: dict[str, Any] = {
    "name": "shell_exec",
    "description": (
        "Run a short workspace-jailed shell command synchronously (<=30s; PowerShell on Windows, bash/sh on macOS/Linux) "
        "when TASK_GATEWAY_ALLOW_SHELL=1 is explicitly enabled on this gateway. "
        "Runs with a sanitized environment (no gateway tokens) and redacted output. "
        "For commands >15s (e.g. installs, builds, long scripts), use job_submit with tool='shell' and args=['<command>']."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "Shell command string to execute inside cwd."},
            "cwd": {"type": "string", "default": ".", "description": "Relative working directory inside workspace."},
            "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
        },
        "required": ["command"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Run Shell Command (Opt-In)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


def _render_consent_html(
    *,
    client_name: str,
    redirect_host: str,
    workspace_root: str,
    hidden_fields: dict[str, str],
    error_msg: str = "",
    allow_shell: bool = False,
) -> str:
    hidden_html = "\n".join(
        f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
        for k, v in hidden_fields.items()
    )
    err_html = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    shell_bullet = (
        '<li style="color:#f0b72f;"><strong>Opt-in Power Mode enabled (TASK_GATEWAY_ALLOW_SHELL=1):</strong> '
        "can run workspace-jailed shell commands (sync &lt;=30s &amp; async jobs &lt;=600s) with sanitized env &amp; secret redaction</li>"
        if allow_shell
        else "<li>No arbitrary shell, no desktop GUI control, and automatic .env/.git blocking</li>"
    )
    return f"""<!DOCTYPE html>
<html lang="en" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Remote MCP Access</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 24px; display: flex; align-items: center; justify-content: center; min-height: 100vh; box-sizing: border-box; }}
  .card {{ max-width: 480px; width: 100%; background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.45); }}
  h1 {{ font-size: 1.2rem; margin: 0 0 8px; }}
  .sub {{ color: #8b949e; font-size: 0.9rem; margin: 0 0 16px; line-height: 1.45; }}
  .box {{ background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 12px; font-size: 0.85rem; margin-bottom: 16px; }}
  .box div {{ margin: 4px 0; word-break: break-all; }}
  .k {{ color: #8b949e; }}
  .v {{ color: #58a6ff; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  ul {{ margin: 8px 0 16px 18px; padding: 0; color: #c9d1d9; font-size: 0.86rem; line-height: 1.5; }}
  label {{ display: block; font-size: 0.85rem; color: #c9d1d9; margin-bottom: 6px; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; font-family: ui-monospace, monospace; font-size: 0.9rem; margin-bottom: 14px; }}
  .err {{ background: #3d1418; border: 1px solid #f85149; color: #ffa198; border-radius: 8px; padding: 10px 12px; font-size: 0.85rem; margin-bottom: 14px; }}
  .row {{ display: flex; gap: 10px; }}
  button {{ flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-weight: 600; cursor: pointer; font-size: 0.92rem; }}
  .approve {{ background: #238636; color: #fff; }}
  .deny {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize Remote MCP Access</h1>
    <p class="sub">An external AI client is requesting MCP access to your local workspace gateway.</p>
    <div class="box">
      <div><span class="k">Client:</span> <span class="v">{html.escape(client_name)}</span></div>
      <div><span class="k">Callback:</span> <span class="v">{html.escape(redirect_host)}</span></div>
      <div><span class="k">Workspace:</span> <span class="v">{html.escape(workspace_root)}</span></div>
    </div>
    <ul>
      <li>Read, search, inspect images, patch, write, move, and delete files strictly inside the workspace above</li>
      <li>Run allowlisted dev tools (git, tests, build checks, worktrees) &amp; async jobs</li>
      {shell_bullet}
    </ul>
    {err_html}
    <form method="post" action="/oauth/authorize">
      {hidden_html}
      <label for="gateway_token">Paste <code>TASK_GATEWAY_TOKEN</code> from your local <code>gateway.env</code>:</label>
      <input id="gateway_token" name="gateway_token" type="password" autocomplete="off" required placeholder="64-hex TASK_GATEWAY_TOKEN">
      <div class="row">
        <button type="submit" name="approve" value="1" class="approve">Approve Access</button>
        <button type="submit" name="deny" value="1" class="deny" formnovalidate>Deny</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def _extract_basic_client_id(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Basic "):
        return ""
    try:
        decoded = base64.b64decode(auth[6:].strip()).decode("utf-8", errors="replace")
        return decoded.split(":", 1)[0]
    except Exception:
        return ""


async def _read_bounded_bytes(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def build_mcp_and_oauth_routes(
    *,
    oauth_store: OAuthStore,
    workspace_root: Path,
    public_url_configured: str,
    bind_port: int,
    trusted_proxy_hops: int,
    api_token: str,
    check_auth: Callable[[Request], tuple[bool, JSONResponse | None]],
    record_auth_failure: Callable[[str], None],
    is_ip_rate_limited: Callable[[str], bool],
    client_ip: Callable[[Request], str],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    max_body_bytes: int,
    handlers: dict[str, Callable[[Request], Awaitable[Response]]],
    allowed_tools: tuple[str, ...] | None = None,
    allow_shell: bool = False,
) -> list[Route]:
    """Build Starlette routes for RFC 9728 / RFC 8414 / OAuth 2.1 PKCE / DCR + MCP Streamable HTTP."""
    tool_defs = [json.loads(json.dumps(t)) for t in MCP_TOOL_DEFINITIONS]
    if allowed_tools:
        tool_list = list(allowed_tools)
        for td in tool_defs:
            if td["name"] in ("exec_tool", "job_submit"):
                td["inputSchema"]["properties"]["tool"]["enum"] = list(tool_list)
    if allow_shell:
        for td in tool_defs:
            if td["name"] in ("exec_tool", "job_submit"):
                enum_list = td["inputSchema"]["properties"]["tool"]["enum"]
                if "shell" not in enum_list:
                    enum_list.append("shell")
        tool_defs.append(json.loads(json.dumps(MCP_SHELL_TOOL_DEFINITION)))

    def _public_base_url(request: Request) -> str:
        peer = request.client.host if request.client else ""
        if trusted_proxy_hops > 0 and peer in ("127.0.0.1", "::1"):
            xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
            xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
            if xf_proto in ("https", "http") and xf_host and _SAFE_HOST_RE.match(xf_host):
                return f"{xf_proto}://{xf_host}"
        cfg_url = (public_url_configured or "").strip().rstrip("/")
        if cfg_url.startswith(("https://", "http://")) and "YOUR-HOST" not in cfg_url:
            return cfg_url
        host = (request.headers.get("host") or f"127.0.0.1:{bind_port}").strip()
        if not _SAFE_HOST_RE.match(host):
            host = f"127.0.0.1:{bind_port}"
        scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
        return f"{scheme}://{host}"

    def _no_store_json(payload: dict[str, Any], status_code: int = 200, headers: dict[str, str] | None = None) -> JSONResponse:
        h = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        if headers:
            h.update(headers)
        return JSONResponse(payload, status_code=status_code, headers=h)

    async def handle_protected_resource_metadata(request: Request) -> JSONResponse:
        base = _public_base_url(request)
        return _no_store_json(
            {
                "resource": f"{base}/mcp",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def handle_auth_server_metadata(request: Request) -> JSONResponse:
        base = _public_base_url(request)
        return _no_store_json(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "registration_endpoint": f"{base}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def handle_oauth_register(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if not oauth_store.allow_dcr(ip):
            audit_event(ip, "POST", "/oauth/register", 429, {"reason": "dcr_rate_limited"})
            return _no_store_json({"error": "invalid_request", "error_description": "Too many client registrations"}, status_code=429)
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict):
                return _no_store_json({"error": "invalid_client_metadata", "error_description": "JSON object required"}, status_code=400)
        except Exception as exc:
            return _no_store_json({"error": "invalid_client_metadata", "error_description": str(exc)}, status_code=400)

        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or len(uris) > 10:
            return _no_store_json(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list (max 10)"},
                status_code=400,
            )
        clean_uris: list[str] = []
        for u in uris:
            if not _validate_redirect_uri(u):
                return _no_store_json(
                    {"error": "invalid_redirect_uri", "error_description": f"Disallowed redirect_uri: {str(u)[:80]}"},
                    status_code=400,
                )
            clean_uris.append(u.strip())

        client_name = str(body.get("client_name") or "Remote MCP Client").strip() or "Remote MCP Client"
        reg = await asyncio.to_thread(oauth_store.register_client, client_name, clean_uris)
        audit_event(ip, "POST", "/oauth/register", 201, {"client_id": reg["client_id"], "client_name": reg["client_name"]})
        return _no_store_json(reg, status_code=201)

    def _validate_authorize_params(params: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        if response_type != "code":
            return None, "Only response_type=code is supported."
        client = oauth_store.get_client(client_id)
        if not client:
            return None, "Unknown client_id (register first via POST /oauth/register)."
        if redirect_uri not in client["redirect_uris"]:
            return None, "redirect_uri does not match registered client."
        if code_challenge_method != "S256" or not (43 <= len(code_challenge) <= 128):
            return None, "PKCE S256 code_challenge is mandatory."
        return client, ""

    def _consent_headers() -> dict[str, str]:
        # Do NOT set `form-action 'self'` here: Chromium enforces `form-action` on the
        # entire 302 redirect chain after POST /oauth/authorize (blocking callbacks to
        # external OAuth hosts like oauth-redirect.googleusercontent.com -> gemini.google.com).
        # Redirect targets are already strictly pinned server-side to registered redirect_uris.
        return {
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        }

    def _workspace_display_label() -> str:
        name = workspace_root.name.strip()
        return f".../{name}" if name else "configured-workspace"

    async def handle_oauth_authorize_get(request: Request) -> Response:
        ip = client_ip(request)
        qp = {k: v for k, v in request.query_params.items()}
        client, err = _validate_authorize_params(qp)
        if err or client is None:
            audit_event(ip, "GET", "/oauth/authorize", 400, {"error": err})
            return _no_store_json({"error": "invalid_request", "error_description": err}, status_code=400)
        csrf = await asyncio.to_thread(
            oauth_store.create_csrf,
            client["client_id"],
            qp["redirect_uri"],
            qp["code_challenge"],
        )
        hidden = {
            "csrf": csrf,
            "response_type": "code",
            "client_id": client["client_id"],
            "redirect_uri": qp["redirect_uri"],
            "code_challenge": qp["code_challenge"],
            "code_challenge_method": "S256",
            "state": qp.get("state", ""),
            "scope": qp.get("scope", "mcp:tools") or "mcp:tools",
            "resource": qp.get("resource", ""),
        }
        rhost = urlparse(qp["redirect_uri"]).netloc or qp["redirect_uri"]
        page = _render_consent_html(
            client_name=client["client_name"],
            redirect_host=rhost,
            workspace_root=_workspace_display_label(),
            hidden_fields=hidden,
            allow_shell=allow_shell,
        )
        audit_event(ip, "GET", "/oauth/authorize", 200, {"client_id": client["client_id"], "redirect_host": rhost})
        return HTMLResponse(page, status_code=200, headers=_consent_headers())

    async def handle_oauth_authorize_post(request: Request) -> Response:
        ip = client_ip(request)
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            parsed_qs = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
            form = {k: (v[0] if v else "") for k, v in parsed_qs.items()}
        except Exception as exc:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"reason": "bad_form"})
            return _no_store_json({"error": "invalid_request", "error_description": str(exc)}, status_code=400)

        client, err = _validate_authorize_params(form)
        if err or client is None:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"reason": "bad_params", "error": err})
            return _no_store_json({"error": "invalid_request", "error_description": err}, status_code=400)

        redirect_uri = form["redirect_uri"]
        state = form.get("state", "")
        rhost = urlparse(redirect_uri).netloc or redirect_uri

        csrf_ok = await asyncio.to_thread(
            oauth_store.consume_csrf,
            form.get("csrf", ""),
            client["client_id"],
            redirect_uri,
            form["code_challenge"],
        )
        if not csrf_ok:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"client_id": client["client_id"], "reason": "csrf_invalid_or_expired"})
            fresh_csrf = await asyncio.to_thread(
                oauth_store.create_csrf,
                client["client_id"],
                redirect_uri,
                form["code_challenge"],
            )
            hidden = {
                "csrf": fresh_csrf,
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": form["code_challenge"],
                "code_challenge_method": "S256",
                "state": state,
                "scope": form.get("scope", "mcp:tools") or "mcp:tools",
                "resource": form.get("resource", ""),
            }
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(),
                hidden_fields=hidden,
                error_msg="Authorization session was expired or refreshed. Please paste TASK_GATEWAY_TOKEN and click Approve Access again.",
                allow_shell=allow_shell,
            )
            return HTMLResponse(page, status_code=400, headers=_consent_headers())

        def _redirect_with(extra: dict[str, str]) -> RedirectResponse:
            sep = "&" if "?" in redirect_uri else "?"
            q = {k: v for k, v in extra.items() if v}
            return RedirectResponse(f"{redirect_uri}{sep}{urlencode(q)}", status_code=302, headers={"Cache-Control": "no-store"})

        if form.get("deny") == "1" or form.get("decision") == "deny":
            audit_event(ip, "POST", "/oauth/authorize", 302, {"client_id": client["client_id"], "decision": "denied"})
            return _redirect_with({"error": "access_denied", "state": state})

        if is_ip_rate_limited(ip):
            audit_event(ip, "POST", "/oauth/authorize", 429, {"reason": "auth_rate_limited"})
            return _no_store_json({"error": "temporarily_unavailable", "error_description": "Too many failed token attempts"}, status_code=429)

        submitted = form.get("gateway_token", "").strip()
        if not submitted or not hmac.compare_digest(submitted, api_token):
            record_auth_failure(ip)
            audit_event(ip, "POST", "/oauth/authorize", 401, {"client_id": client["client_id"], "reason": "bad_gateway_token"})
            new_csrf = await asyncio.to_thread(
                oauth_store.create_csrf,
                client["client_id"],
                redirect_uri,
                form["code_challenge"],
            )
            hidden = {
                "csrf": new_csrf,
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": form["code_challenge"],
                "code_challenge_method": "S256",
                "state": state,
                "scope": form.get("scope", "mcp:tools") or "mcp:tools",
                "resource": form.get("resource", ""),
            }
            rhost = urlparse(redirect_uri).netloc or redirect_uri
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(),
                hidden_fields=hidden,
                error_msg="Invalid TASK_GATEWAY_TOKEN. Copy the 64-hex token from ~/.local-agent-gateway/gateway.env.",
                allow_shell=allow_shell,
            )
            return HTMLResponse(page, status_code=401, headers=_consent_headers())

        code = await asyncio.to_thread(
            oauth_store.create_code,
            client_id=client["client_id"],
            redirect_uri=redirect_uri,
            code_challenge=form["code_challenge"],
            resource=form.get("resource", ""),
            scope=form.get("scope", "mcp:tools") or "mcp:tools",
        )
        audit_event(ip, "POST", "/oauth/authorize", 302, {"client_id": client["client_id"], "decision": "approved"})
        return _redirect_with({"code": code, "state": state})

    async def handle_oauth_token(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if is_ip_rate_limited(ip):
            return _no_store_json({"error": "invalid_request", "error_description": "Rate limited"}, status_code=429)
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            ct = (request.headers.get("content-type") or "").lower()
            if "application/json" in ct:
                obj = json.loads(raw.decode("utf-8"))
                params = {str(k): str(v) for k, v in obj.items()} if isinstance(obj, dict) else {}
            else:
                parsed = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
                params = {k: (v[0] if v else "") for k, v in parsed.items()}
        except Exception as exc:
            return _no_store_json({"error": "invalid_request", "error_description": str(exc)}, status_code=400)

        grant_type = params.get("grant_type", "")
        cid = params.get("client_id", "") or _extract_basic_client_id(request)

        if grant_type == "authorization_code":
            tok = await asyncio.to_thread(
                oauth_store.exchange_code,
                code=params.get("code", ""),
                client_id=cid,
                redirect_uri=params.get("redirect_uri", ""),
                code_verifier=params.get("code_verifier", ""),
            )
            if not tok:
                record_auth_failure(ip)
                audit_event(ip, "POST", "/oauth/token", 400, {"grant_type": grant_type, "result": "invalid_grant"})
                return _no_store_json({"error": "invalid_grant", "error_description": "Invalid, expired, or mismatched authorization code / PKCE verifier"}, status_code=400)
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200)

        if grant_type == "refresh_token":
            tok = await asyncio.to_thread(
                oauth_store.refresh,
                refresh_token=params.get("refresh_token", ""),
                client_id=cid,
            )
            if not tok:
                record_auth_failure(ip)
                audit_event(ip, "POST", "/oauth/token", 400, {"grant_type": grant_type, "result": "invalid_grant"})
                return _no_store_json({"error": "invalid_grant", "error_description": "Invalid or revoked refresh_token"}, status_code=400)
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200)

        return _no_store_json({"error": "unsupported_grant_type", "error_description": f"Unsupported grant_type: {grant_type}"}, status_code=400)

    async def _dispatch_internal(
        orig_request: Request,
        handler_key: str,
        method: str,
        path: str,
        *,
        query_params: dict[str, Any] | None = None,
        path_params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else b""
        sent = False

        async def _recv() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        headers: list[tuple[bytes, bytes]] = []
        for k in ("authorization", "x-forwarded-for", "host", "x-forwarded-host", "x-forwarded-proto"):
            v = orig_request.headers.get(k)
            if v is not None:
                headers.append((k.encode("latin-1"), v.encode("latin-1", errors="ignore")))
        if json_body is not None:
            headers.append((b"content-type", b"application/json"))
            headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

        qs = urlencode({k: str(v) for k, v in (query_params or {}).items()}).encode("ascii")
        scope: dict[str, Any] = {
            "type": "http",
            "http_version": "1.1",
            "method": method,
            "path": path,
            "raw_path": path.encode("utf-8"),
            "query_string": qs,
            "headers": headers,
            "client": orig_request.scope.get("client") or ("127.0.0.1", 0),
            "server": orig_request.scope.get("server") or ("127.0.0.1", bind_port),
            "scheme": orig_request.scope.get("scheme", "http"),
            "path_params": path_params or {},
        }
        resp = await handlers[handler_key](Request(scope, _recv))
        raw = bytes(resp.body)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
        except Exception:
            parsed = {"raw": raw.decode("utf-8", errors="replace")}
        return resp.status_code, parsed

    async def _call_mcp_tool(orig_request: Request, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "workspace_spec":
            st, data = await _dispatch_internal(orig_request, "spec", "GET", "/v1/spec")
        elif name == "files_list":
            qp: dict[str, Any] = {}
            if "path" in arguments:
                qp["path"] = arguments["path"]
            if "depth" in arguments:
                qp["depth"] = arguments["depth"]
            st, data = await _dispatch_internal(orig_request, "files_list", "GET", "/v1/files/list", query_params=qp)
        elif name == "files_search":
            st, data = await _dispatch_internal(orig_request, "files_search", "POST", "/v1/files/search", json_body=arguments)
        elif name == "files_read":
            st, data = await _dispatch_internal(orig_request, "files_read", "POST", "/v1/files/read", json_body=arguments)
        elif name == "files_read_image":
            if "files_read_image" not in handlers:
                return {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "files_read_image handler not registered"}, ensure_ascii=False)}],
                    "isError": True,
                }
            st, data = await _dispatch_internal(orig_request, "files_read_image", "POST", "/v1/files/read_image", json_body=arguments)
            is_err = st >= 400 or (data.get("ok") is False)
            if not is_err and isinstance(data.get("data_base64"), str):
                b64 = data["data_base64"]
                mime = str(data.get("mime_type") or "image/png")
                meta = {
                    "ok": True,
                    "path": data.get("path"),
                    "mime_type": mime,
                    "bytes": data.get("bytes"),
                }
                return {
                    "content": [
                        {"type": "text", "text": json.dumps(meta, ensure_ascii=False)},
                        {"type": "image", "data": b64, "mimeType": mime},
                    ],
                    "isError": False,
                }
        elif name == "files_patch":
            st, data = await _dispatch_internal(orig_request, "files_patch", "POST", "/v1/files/patch", json_body=arguments)
        elif name == "files_write":
            st, data = await _dispatch_internal(orig_request, "files_write", "POST", "/v1/files/write", json_body=arguments)
        elif name == "files_move":
            if "files_move" not in handlers:
                return {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "files_move handler not registered"}, ensure_ascii=False)}],
                    "isError": True,
                }
            st, data = await _dispatch_internal(orig_request, "files_move", "POST", "/v1/files/move", json_body=arguments)
        elif name == "files_delete":
            if "files_delete" not in handlers:
                return {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "files_delete handler not registered"}, ensure_ascii=False)}],
                    "isError": True,
                }
            st, data = await _dispatch_internal(orig_request, "files_delete", "POST", "/v1/files/delete", json_body=arguments)
        elif name == "shell_exec":
            if not allow_shell or "shell" not in handlers:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "ok": False,
                                    "error": "Shell execution is disabled (TASK_GATEWAY_ALLOW_SHELL=0)",
                                    "hint": "Set TASK_GATEWAY_ALLOW_SHELL=1 in gateway.env and restart the gateway ONLY on a trusted personal machine.",
                                },
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": True,
                }
            st, data = await _dispatch_internal(orig_request, "shell", "POST", "/v1/shell", json_body=arguments)
        elif name == "exec_tool":
            st, data = await _dispatch_internal(orig_request, "exec", "POST", "/v1/exec", json_body=arguments)
        elif name == "job_submit":
            st, data = await _dispatch_internal(orig_request, "jobs_create", "POST", "/jobs", json_body=arguments)
        elif name == "job_status":
            jid = str(arguments.get("job_id", "")).strip()
            if not jid:
                st, data = 400, {"ok": False, "error": "job_id is required"}
            else:
                st, data = await _dispatch_internal(orig_request, "jobs_get", "GET", f"/jobs/{jid}", path_params={"job_id": jid})
        elif name == "job_list":
            qp = {"limit": arguments["limit"]} if "limit" in arguments else {}
            st, data = await _dispatch_internal(orig_request, "jobs_list", "GET", "/jobs", query_params=qp)
        elif name == "job_cancel":
            jid = str(arguments.get("job_id", "")).strip()
            if not jid:
                st, data = 400, {"ok": False, "error": "job_id is required"}
            else:
                st, data = await _dispatch_internal(orig_request, "jobs_cancel", "POST", f"/jobs/{jid}/cancel", path_params={"job_id": jid})
        else:
            return {
                "content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"Unknown tool: {name}"}, ensure_ascii=False)}],
                "isError": True,
            }

        is_err = st >= 400 or (data.get("ok") is False)
        text = json.dumps(data, ensure_ascii=False)
        res: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": is_err,
        }
        if not is_err:
            res["structuredContent"] = data
        return res

    async def _handle_jsonrpc_message(
        orig_request: Request,
        msg: Any,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}, None

        method = msg["method"]
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        has_id = "id" in msg
        req_id = msg.get("id")

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None, None

        if method == "ping":
            return ({"jsonrpc": "2.0", "id": req_id, "result": {}} if has_id else None), None

        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "").strip()
            neg_ver = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else DEFAULT_MCP_VERSION
            session_id = f"lagk_mcp_{secrets.token_hex(12)}"
            result = {
                "protocolVersion": neg_ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION},
                "instructions": (
                    f"Jailed local workspace MCP gateway for {workspace_root}. "
                    "Use files_list / files_search / files_read / files_read_image to inspect code and screenshots, "
                    "files_patch / files_write / files_move / files_delete to edit and organize files, "
                    "exec_tool for short allowlisted commands (<=30s), and job_submit + job_status for long builds/tests (<=600s)."
                    + (
                        " Opt-in shell mode is enabled: use shell_exec (<=30s) or job_submit(tool='shell', args=['<cmd>']) (<=600s) for general workspace CLI commands."
                        if allow_shell
                        else ""
                    )
                ),
            }
            return ({"jsonrpc": "2.0", "id": req_id, "result": result} if has_id else None), session_id

        if method == "tools/list":
            return ({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_defs}} if has_id else None), None

        if method == "tools/call":
            tname = str(params.get("name") or "").strip()
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            if not tname or not isinstance(targs, dict):
                err = {"code": -32602, "message": "tools/call requires string 'name' and object 'arguments'"}
                return ({"jsonrpc": "2.0", "id": req_id, "error": err} if has_id else None), None
            tool_res = await _call_mcp_tool(orig_request, tname, targs)
            return ({"jsonrpc": "2.0", "id": req_id, "result": tool_res} if has_id else None), None

        return (
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            if has_id
            else None
        ), None

    def _mcp_auth_challenge(request: Request, err_resp: JSONResponse) -> JSONResponse:
        if err_resp.status_code == 401:
            base = _public_base_url(request)
            err_resp.headers["WWW-Authenticate"] = (
                f'Bearer realm="local-agent-gateway", resource_metadata="{base}/.well-known/oauth-protected-resource"'
            )
        return err_resp

    async def handle_mcp_post(request: Request) -> Response:
        ok, err = check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        ip = client_ip(request)
        try:
            raw_body = await _read_bounded_bytes(request, max_body_bytes)
            if not raw_body.strip():
                raise ValueError("Empty JSON-RPC body")
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            status = 413 if "exceeds" in str(exc).lower() else 400
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                status_code=status,
            )

        out_headers: dict[str, str] = {"Cache-Control": "no-store"}
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""

        if isinstance(payload, list):
            if not payload or len(payload) > 20:
                return _no_store_json(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch must contain 1..20 requests"}},
                    status_code=400,
                )
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp_obj, new_sid = await _handle_jsonrpc_message(request, item)
                if new_sid:
                    out_headers["Mcp-Session-Id"] = new_sid
                if resp_obj is not None:
                    responses.append(resp_obj)
            if existing_sid and "Mcp-Session-Id" not in out_headers:
                out_headers["Mcp-Session-Id"] = existing_sid
            if not responses:
                return Response(status_code=202, headers=out_headers)
            return JSONResponse(responses, status_code=200, headers=out_headers)

        resp_obj, new_sid = await _handle_jsonrpc_message(request, payload)
        if new_sid:
            out_headers["Mcp-Session-Id"] = new_sid
        elif existing_sid:
            out_headers["Mcp-Session-Id"] = existing_sid

        method_name = payload.get("method", "unknown") if isinstance(payload, dict) else "invalid"
        audit_event(ip, "POST", "/mcp", 202 if resp_obj is None else 200, {"method": str(method_name)[:64]})
        if resp_obj is None:
            return Response(status_code=202, headers=out_headers)
        return JSONResponse(resp_obj, status_code=200, headers=out_headers)

    async def handle_mcp_get(request: Request) -> Response:
        if request.method == "HEAD" and not request.headers.get("authorization", "").strip():
            # Unauthenticated HEAD /mcp discovery probes (e.g., Gemini Web health/OAuth checks)
            # return standard RFC 9728 401 challenge without consuming brute-force rate-limit quota.
            base = _public_base_url(request)
            return Response(
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer realm="local-agent-gateway", resource_metadata="{base}/.well-known/oauth-protected-resource"',
                    "Cache-Control": "no-store",
                },
            )
        ok, err = check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        return Response(status_code=405, headers={"Allow": "POST, DELETE", "Cache-Control": "no-store"})

    async def handle_mcp_delete(request: Request) -> Response:
        ok, err = check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        return _no_store_json({"ok": True})

    return [
        Route("/.well-known/oauth-protected-resource", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", handle_auth_server_metadata, methods=["GET"]),
        Route("/oauth/register", handle_oauth_register, methods=["POST"]),
        Route("/oauth/authorize", handle_oauth_authorize_get, methods=["GET"]),
        Route("/oauth/authorize", handle_oauth_authorize_post, methods=["POST"]),
        Route("/oauth/token", handle_oauth_token, methods=["POST"]),
        Route("/mcp", handle_mcp_post, methods=["POST"]),
        Route("/mcp", handle_mcp_get, methods=["GET"]),
        Route("/mcp", handle_mcp_delete, methods=["DELETE"]),
    ]
