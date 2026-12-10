#!/usr/bin/env python3
"""
Native MCP Streamable HTTP module for GemBridge.

Exposes the exact same workspace-jailed file, tool, and async /jobs capabilities as the
REST gateway over standard Model Context Protocol (MCP) Streamable HTTP (`POST /mcp`),
with zero extra runtime dependencies beyond Starlette + Python stdlib:

- Static Bearer auth (`Authorization: Bearer <TASK_GATEWAY_TOKEN>`) for Cursor,
  Claude Code, VS Code, Antigravity, and scripts.
- Delegates OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (RFC 7591) +
  Protected Resource / AS Metadata (RFC 9728 / RFC 8414) to `gateway.oauth_server`
  (while re-exporting OAuth helpers and `OAuthStore` for backward compatibility).
- Stateless-tolerant MCP session handling and bounded SSE notification streaming
  (`GET /mcp`, `DELETE /mcp`).
"""

from __future__ import annotations

import asyncio
import collections
import copy
import inspect
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any, Awaitable, Callable
from urllib.parse import urlencode

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from . import __version__ as _PKG_VERSION
from . import office_ops
from .oauth_server import (
    MAX_ACTIVE_PAIRING_CODES,
    MAX_DCR_PER_IP_5M,
    MAX_FORM_BODY_BYTES,
    MAX_OAUTH_CLIENTS,
    MAX_OAUTH_TOKENS,
    OAUTH_ACCESS_TTL_S,
    OAUTH_CODE_TTL_S,
    OAUTH_CSRF_TTL_S,
    OAUTH_PAIRING_TTL_S,
    OAUTH_REFRESH_GRACE_S,
    OAUTH_REFRESH_TTL_S,
    OAUTH_ROTATED_REPLAY_RETENTION_S,
    PAIRING_CODE_ALPHABET,
    RESERVED_ALIASES,
    OAuthStore,
    _FORBIDDEN_REDIRECT_SCHEMES,
    _PAIRING_CODE_RE,
    _SAFE_HOST_RE,
    _SAFE_SCHEME_RE,
    _consent_headers,
    _cors_headers,
    _extract_basic_client_id,
    _no_store_json,
    _pkce_s256,
    _preflight_handler,
    _read_bounded_bytes,
    _redirect_display_host,
    _render_consent_html,
    _resolve_public_base_url,
    _sha256_hex,
    _validate_redirect_uri,
    _workspace_display_label,
    build_auth_server_metadata,
    build_oauth_routes,
    build_protected_resource_metadata,
)

SUPPORTED_MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MCP_VERSION = SUPPORTED_MCP_VERSIONS[0]
MCP_SERVER_NAME = "gembridge"
log = logging.getLogger("gembridge.mcp")
MCP_SERVER_VERSION = str(_PKG_VERSION or "0.9.7")

SSE_MAX_GLOBAL_STREAMS = 64
SSE_MAX_SESSION_STREAMS = 8
SSE_PING_INTERVAL_S = 15.0
MAX_ISSUED_SESSIONS = 1024
UNAUTH_DELETE_RATE_WINDOW_S = 60.0
UNAUTH_DELETE_MAX_PER_WINDOW = 30
MAX_NON_STREAM_JOB_WAIT_SEC = 15.0

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SERVER_ISSUED_SESSION_ID_RE = re.compile(r"^lagk_mcp_[0-9a-f]{24,32}$")
_SAFE_CLIENT_HDR_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
MAX_SESSION_CLIENT_NAMES = 256


class MCPNotificationHub:
    """Thread-safe bounded SSE notification broadcaster for `GET /mcp` clients."""

    def __init__(
        self,
        *,
        max_global: int = SSE_MAX_GLOBAL_STREAMS,
        max_per_session: int = SSE_MAX_SESSION_STREAMS,
    ) -> None:
        self.max_global = max(1, int(max_global))
        self.max_per_session = max(1, int(max_per_session))
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []

    def subscribe(self, session_key: str) -> asyncio.Queue[str | None] | None:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=32)
        evicted: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []
        with self._lock:
            sess_indices = [idx for idx, (_, _, sk) in enumerate(self._subscribers) if sk == session_key]
            excess_sess = len(sess_indices) - self.max_per_session + 1
            if excess_sess > 0:
                to_drop = set(sess_indices[:excess_sess])
                kept: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []
                for idx, item in enumerate(self._subscribers):
                    if idx in to_drop:
                        evicted.append(item)
                    else:
                        kept.append(item)
                self._subscribers = kept
            while len(self._subscribers) >= self.max_global:
                evicted.append(self._subscribers.pop(0))
            self._subscribers.append((loop, q, session_key))
        for ev_loop, ev_q, _ in evicted:
            if ev_loop.is_closed():
                continue
            try:
                ev_loop.call_soon_threadsafe(self._enqueue, ev_q, None)
            except RuntimeError:
                pass
        return q

    def unsubscribe(self, queue: asyncio.Queue[str | None]) -> None:
        with self._lock:
            self._subscribers = [item for item in self._subscribers if item[1] is not queue]

    def active_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @staticmethod
    def _enqueue(q: asyncio.Queue[str | None], item: str | None) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass

    def notify_tools_changed(self) -> int:
        payload = json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        with self._lock:
            targets = list(self._subscribers)
        sent = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, payload)
                sent += 1
            except RuntimeError:
                pass
        return sent

    def close_session(self, session_id: str, *, sid_only: bool = False) -> int:
        key = (session_id or "").strip()
        if not key:
            return 0
        if sid_only:
            if key.startswith("ip:"):
                return 0
            sid_key = key if key.startswith("sid:") else f"sid:{key}"
            accepted_keys = {sid_key}
        else:
            accepted_keys = {key}
            if not key.startswith(("sid:", "ip:")):
                accepted_keys.add(f"sid:{key}")
        with self._lock:
            targets = [item for item in self._subscribers if item[2] in accepted_keys]
            if targets:
                target_ids = {id(item[1]) for item in targets}
                self._subscribers = [item for item in self._subscribers if id(item[1]) not in target_ids]
        closed = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed

    def close_all(self) -> int:
        with self._lock:
            targets = list(self._subscribers)
            self._subscribers.clear()
        closed = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed


class _ManagedSSEResponse(StreamingResponse):
    """StreamingResponse guaranteeing hub unsubscription even if client aborts before first __anext__."""

    def __init__(
        self,
        *args: Any,
        on_cleanup: Callable[[], None],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_cleanup = on_cleanup
        self._cleaned = False

    def _run_cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            try:
                self._on_cleanup()
            except Exception:
                pass

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._run_cleanup()

    def __del__(self) -> None:
        self._run_cleanup()


MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "workspace_spec",
        "description": "Return workspace root, OS/shell dialect, search engine, tools, and limits; pass include for 1-shot orientation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include": {
                    "type": "array",
                    "maxItems": 6,
                    "items": {"type": "string", "enum": ["tree", "git", "runtime", "ports", "hub", "memory"]},
                    "description": "Concurrent sections: tree, git, runtime, ports, hub, memory.",
                },
                "tree_max_entries": {"type": "integer", "minimum": 10, "maximum": 120},
                "project": {"type": "string", "description": "Scope name for memory section."},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Workspace Spec", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_list",
        "description": "List files and directories inside workspace or @mount (skips git internals, secrets, caches, build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "default": 2},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_glob",
        "description": "Recursively match workspace or @mount paths by glob pattern while skipping git internals, secrets, and build dirs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Glob e.g. '**/*.py' or 'src/**/*.{ts,tsx}'."},
                "path": {"type": "string", "default": "."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Glob Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search",
        "description": "Search workspace text files by regex (rg or Python fallback); prefer files_search_batch for multiple queries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regex pattern."},
                "path": {"type": "string", "default": "."},
                "glob": {"type": "string", "default": ""},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "case_sensitive": {"type": "boolean", "default": True},
                "output_mode": {"type": "string", "enum": ["content", "files_with_matches", "count"], "default": "content"},
                "context_lines": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Search Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search_batch",
        "description": "Run 1 to 8 concurrent workspace search, glob, or outline queries in one MCP roundtrip with shared budget.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "enum": ["search", "glob", "outline"], "default": "search"},
                            "pattern": {"type": "string"},
                            "path": {"type": "string", "default": "."},
                            "glob": {"type": "string", "default": ""},
                            "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30},
                            "max_symbols": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
                            "case_sensitive": {"type": "boolean"},
                            "output_mode": {"type": "string", "enum": ["content", "files_with_matches", "count"], "default": "content"},
                            "context_lines": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0},
                        },
                        "additionalProperties": False,
                    },
                },
                "max_total_chars": {"type": "integer", "minimum": 2000, "maximum": 120000, "default": 60000},
            },
            "required": ["queries"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Search/Glob/Outline", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_outline",
        "description": "Extract classes, functions, methods, headings, or keys with exact line numbers before reading large files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "max_symbols": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Outline Code Symbols", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read",
        "description": "Read a text line slice or exact symbol inside workspace or @mount (up to 800 lines/call; paginated, lossless, redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "symbol": {"type": "string", "description": "Optional class/function/heading name."},
                "start_line": {"type": "integer", "minimum": 1, "default": 1},
                "end_line": {"type": "integer", "minimum": 1, "default": 200},
                "line_numbers": {"type": "boolean", "default": False, "description": "Prefix lines with 'L<n>: '."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read File Slice", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_batch",
        "description": "Read up to 10 workspace file slices or symbols in one roundtrip (2000 lines total budget, lossless, secret-redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "symbol": {"type": "string"},
                            "start_line": {"type": "integer", "minimum": 1, "default": 1},
                            "end_line": {"type": "integer", "minimum": 1, "default": 120},
                            "line_numbers": {"type": "boolean"},
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "line_numbers": {"type": "boolean", "default": False},
            },
            "required": ["items"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Read File Slices", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_image",
        "description": "Read a workspace or @mount image (PNG/JPEG/WebP/GIF, <=4 MiB) as MCP image content plus dimensions; supports ocr=true and /ui vision fallback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "question": {"type": "string", "description": "Question for configured vision fallback."},
                "describe": {"type": "boolean", "description": "Force/skip configured vision fallback."},
                "ocr": {"type": "boolean", "default": False, "description": "Run local offline OS OCR (zero API key)."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read Workspace Image", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_patch",
        "description": "Apply exact surgical edits to one file (path+edits) or atomically across up to 20 files (files), with optional inline verify and rollback_on_fail.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Single-file relative or '@mount/...' path."},
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string"},
                            "replacement": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["target", "replacement"],
                        "additionalProperties": False,
                    },
                },
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "Multi-file atomic batch (up to 20 files).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "edits": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "target": {"type": "string"},
                                        "replacement": {"type": "string"},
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
                },
                "verify": {"description": "Post-patch check: command string (e.g. 'pytest -q') or {tool, args, cwd}."},
                "verify_cwd": {"type": "string", "default": "."},
                "verify_timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
                "rollback_on_fail": {"type": "boolean", "default": False, "description": "Auto-restore pre-patch checkpoint if verify fails."},
                "compact": {"type": "boolean", "default": True},
                "max_verify_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Patch Workspace File(s)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_write",
        "description": "Create or overwrite a UTF-8 text file inside workspace (<=2 MiB; set overwrite=true to replace existing).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Write Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_move",
        "description": "Move or rename a file or directory inside workspace (jailed src/dst; refuses overwriting dirs or protected files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"type": "string"},
                "dst": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["src", "dst"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Move/Rename Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_delete",
        "description": "Delete a file, empty dir (allow_empty_dir=true), or directory tree (recursive=true, auto-checkpointed) inside workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "allow_empty_dir": {"type": "boolean", "default": False},
                "recursive": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Delete Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "local_http_check",
        "description": "Probe a localhost HTTP dev server (ports 1024..65535); blocks control ports, disables redirects, redacts secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                "path": {"type": "string", "default": "/"},
                "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"description": "JSON or string body (<=64 KiB)."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 15, "default": 5},
            },
            "required": ["port"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Probe Local Dev Server", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "exec_tool",
        "description": "Run a short allowlisted tool (<=30s): git (guarded push in Power mode), rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt; use job_submit for >15s.",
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
                "compact": {"type": "boolean", "default": False, "description": "Compact verbose test/build output."},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Run Allowlisted Tool", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_submit",
        "description": "Submit a long-running allowlisted command asynchronously (<=600s); pass wait_sec=25 (0..25) to long-poll instead of sleeping.",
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
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
                "compact": {"type": "boolean", "default": False},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Submit Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_status",
        "description": "Poll live status and redacted output of an async job (wait_sec up to 25 with SSE, clamped to 15 on non-streaming POST /mcp); supports offset deltas and compact=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "tail_chars": {"type": "integer", "minimum": 100, "maximum": 32000},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
                "stdout_offset": {"type": "integer", "minimum": 0},
                "stderr_offset": {"type": "integer", "minimum": 0},
                "compact": {"type": "boolean", "default": False},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Get Async Job Status", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "job_list",
        "description": "List recent asynchronous background jobs in this gateway.",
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
        "description": "Cancel a queued or running asynchronous background job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Cancel Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "checkpoints_manage",
        "description": "List, inspect diffs, or atomically restore automatic pre-mutation file checkpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "diff", "restore"]},
                "cp_id": {"type": "string", "description": "Required for diff/restore."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Manage File Checkpoints", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "memory_manage",
        "description": "Manage persistent local memory across sessions ('global' or 'project:<name>'); save only approved rules, decisions, or pitfalls (never secrets; pinned rules are read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["search", "get", "save", "delete", "stats"]},
                "query": {"type": "string"},
                "ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20},
                "id": {"type": "string"},
                "title": {"type": "string"},
                "content": {"type": "string"},
                "summary": {"type": "string"},
                "scope": {"type": "string", "description": "'global' or 'project:<name>'."},
                "kind": {"type": "string", "enum": ["rule", "preference", "decision", "fact", "pitfall"]},
                "tags": {"type": "array", "items": {"type": "string"}},
                "tag": {"type": "string"},
                "author": {"type": "string"},
                "pinned": {"type": "boolean"},
                "since_seq": {"type": "integer", "minimum": 0},
                "status": {"type": "string", "enum": ["active", "archived", "superseded", "all"], "default": "active"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                "include_content": {"type": "boolean", "default": False},
                "max_total_chars": {"type": "integer", "minimum": 500, "maximum": 64000, "default": 16000},
                "supersede_id": {"type": "string"},
                "ttl_hours": {"type": "number", "minimum": 0.1, "maximum": 8760},
                "hard": {"type": "boolean", "default": False},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Manage Persistent Memory", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "collab_board",
        "description": "Multi-client/multi-agent collab board and advisory file leases (read, post, resume, threads, blockers, claim/release leases); optional structured gate via require_structured=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["read", "post", "resume", "threads", "blockers", "claim_lease", "release_lease", "leases"],
                },
                "body": {"type": "string"},
                "scope": {"type": "string", "description": "'global' or 'project:<name>'."},
                "thread_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["handoff", "finding", "question", "directive", "claim", "done", "blocked"]},
                "to_author": {"type": "string"},
                "refs": {"type": "array", "items": {"type": "string"}},
                "worktree_path": {"type": "string"},
                "branch": {"type": "string"},
                "ttl_hours": {"type": "number", "minimum": 1, "maximum": 720},
                "structured": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "blocked: blocked_by/unblocked_by/advances_while_blocked; done: diff/tests/risks/next_step.",
                },
                "require_structured": {"type": "boolean", "default": False},
                "since_seq": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
                "paths": {"type": "array", "items": {"type": "string"}},
                "ttl_sec": {"type": "integer", "minimum": 60, "maximum": 3600, "default": 600},
                "note": {"type": "string"},
                "takeover": {"type": "boolean", "default": False},
                "lease_id": {"type": "string"},
                "all_mine": {"type": "boolean", "default": False},
                "include_expired": {"type": "boolean", "default": False},
                "include_resolved": {"type": "boolean", "default": False},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Multi-Agent Collab Board", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
]

MCP_SHELL_TOOL_DEFINITION: dict[str, Any] = {
    "name": "shell_exec",
    "description": "Run a short workspace-jailed shell command (<=30s, Power mode only, sanitized env & redacted output); use job_submit(tool='shell') for >15s.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {"type": "string"},
            "cwd": {"type": "string", "default": "."},
            "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
            "compact": {"type": "boolean", "default": False, "description": "Post-redaction output compaction (default false is lossless)."},
            "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
        },
        "required": ["command"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Run Shell Command (Opt-In)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


MCP_PROC_TOOL_DEFINITION: dict[str, Any] = {
    "name": "proc_manage",
    "description": "Manage long-lived workspace background processes (dev servers, watchers, REPLs) in Power mode with ready_pattern/wait_port and wait_sec long-polling.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["start", "read", "write", "list", "stop"]},
            "command": {"type": "string"},
            "cwd": {"type": "string", "default": "."},
            "label": {"type": "string", "default": ""},
            "proc_id": {"type": "string"},
            "input": {"type": "string", "default": ""},
            "send_ctrl_c": {"type": "boolean", "default": False},
            "cursor": {"type": "integer", "minimum": 0, "default": 0},
            "max_chars": {"type": "integer", "minimum": 100, "maximum": 64000, "default": 16000},
            "ready_pattern": {"type": "string", "default": ""},
            "wait_port": {"type": "integer", "minimum": 0, "maximum": 65535, "default": 0},
            "wait_timeout_sec": {"type": "number", "minimum": 0, "maximum": 15, "default": 0},
            "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
            "wait_pattern": {"type": "string", "default": ""},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Manage Background Processes (Power Mode)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


MCP_DESKTOP_HANDOFF_TOOL_DEFINITION: dict[str, Any] = {
    "name": "desktop_handoff",
    "description": "Opt-in local desktop handoff (open_url, non-exec open_file, notify, clipboard_write, opt-in clipboard_read) when enabled in /ui.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["open_url", "open_file", "notify", "clipboard_write", "clipboard_read"]},
            "url": {"type": "string"},
            "path": {"type": "string"},
            "title": {"type": "string"},
            "body": {"type": "string"},
            "message": {"type": "string"},
            "text": {"type": "string"},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Local Desktop Handoff (Opt-In)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
}


MCP_OFFICE_READ_TOOL_DEFINITION: dict[str, Any] = {
    "name": "office_read",
    "description": "Read workspace Excel (xlsx), Word (docx), or PDF documents (<=20 MiB, secret-redacted; ranges, paragraphs/tables, pages).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "sheet": {"type": "string"},
            "cell_range": {"type": "string", "description": "A1 cell/range e.g. 'A1:F50'."},
            "max_rows": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
            "max_cols": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            "include_paragraphs": {"type": "boolean", "default": True},
            "include_tables": {"type": "boolean", "default": True},
            "start_paragraph": {"type": "integer", "minimum": 0, "default": 0},
            "max_paragraphs": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
            "start_page": {"type": "integer", "minimum": 1, "default": 1},
            "end_page": {"type": "integer", "minimum": 1},
            "max_pages": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            "max_chars": {"type": "integer", "minimum": 500, "maximum": 32000, "default": 32000},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Read Office or PDF Document", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
}


MCP_OFFICE_WRITE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "office_write",
    "description": "Create or atomically edit workspace Excel (xlsx) or Word (docx) documents with binary checkpoints (<=10 MiB; macros rejected).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "create_if_missing": {"type": "boolean", "default": False},
            "sheet": {"type": "string"},
            "create_sheet": {"type": "boolean", "default": False},
            "cells": {"type": "object", "description": "A1 coordinate map e.g. {'A1':'Item','B1':42}."},
            "start_cell": {"type": "string", "default": "A1"},
            "cell_range": {"type": "string"},
            "values": {"type": "array", "items": {"type": "array"}},
            "append_rows": {"type": "array", "items": {"type": "array"}},
            "operations": {
                "type": "array",
                "items": {"type": "object"},
                "description": ".docx ops: append_paragraph|replace_paragraph|insert_paragraph|delete_paragraph|replace_text|set_table_cell|append_table.",
            },
            "paragraphs": {"type": "array", "items": {"type": "string"}},
            "tables": {"type": "array", "items": {"type": "array"}},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Write or Edit Office Document", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
}


OPTIONAL_TOOLSET_TOOLS: dict[str, tuple[str, ...]] = {
    "collab": ("collab_board",),
    "memory": ("memory_manage",),
    "procs": ("proc_manage",),
    "checkpoints": ("checkpoints_manage",),
    "net": ("local_http_check",),
    "office": ("office_read", "office_write"),
}
VALID_OPTIONAL_TOOLSETS: tuple[str, ...] = tuple(OPTIONAL_TOOLSET_TOOLS.keys())
LITE_DISABLED_TOOLSETS: tuple[str, ...] = ("collab", "memory", "procs", "checkpoints", "net", "office")
_TOOL_TO_OPTIONAL_TOOLSET: dict[str, str] = {
    tname: ts
    for ts, tools in OPTIONAL_TOOLSET_TOOLS.items()
    for tname in tools
}


def normalize_disabled_toolsets(raw: Any, *, strict: bool = False) -> tuple[str, ...]:
    """Parse and canonicalize disabled optional toolsets (order-normalized, unknown entries dropped or rejected)."""
    items: list[str] = []
    if raw is None:
        return ()
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in re.split(r"[,;\s]+", raw) if p.strip()]
        items.extend(parts)
    elif isinstance(raw, (list, tuple, set, frozenset)):
        for p in raw:
            s = str(p or "").strip().lower()
            if s:
                items.append(s)
    elif strict:
        raise ValueError("disabled_toolsets must be a list or comma-separated string")
    else:
        return ()
    seen: set[str] = set()
    for it in items:
        if it not in OPTIONAL_TOOLSET_TOOLS:
            if strict:
                raise ValueError(
                    f"Unknown toolset {it!r} (valid optional toolsets: {', '.join(VALID_OPTIONAL_TOOLSETS)})"
                )
            continue
        seen.add(it)
    return tuple(ts for ts in VALID_OPTIONAL_TOOLSETS if ts in seen)


V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL = 650


def estimate_schema_tokens(defs: list[dict[str, Any]]) -> tuple[int, int]:
    """Return (compact_json_chars, est_tokens) for a list of MCP tool definitions."""
    chars = len(_compact_json(defs))
    return chars, (chars + 3) // 4


def compute_schema_saved_chars(
    *,
    full_native_count: int,
    full_native_chars: int,
    active_native_chars: int,
) -> int:
    """Compute sober per-turn native schema chars saved vs v0.9.6 baseline (excludes Hub catalog folding to avoid inflation)."""
    slimming = max(0, int(full_native_count)) * V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL
    toolsets = max(0, int(full_native_chars) - int(active_native_chars))
    return slimming + toolsets


def get_optional_toolset_schema_costs() -> dict[str, dict[str, int]]:
    """Compute exact per-toolset schema char and estimated token savings."""
    by_name: dict[str, dict[str, Any]] = {t["name"]: t for t in MCP_TOOL_DEFINITIONS}
    by_name[MCP_SHELL_TOOL_DEFINITION["name"]] = MCP_SHELL_TOOL_DEFINITION
    by_name[MCP_PROC_TOOL_DEFINITION["name"]] = MCP_PROC_TOOL_DEFINITION
    by_name[MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"]] = MCP_DESKTOP_HANDOFF_TOOL_DEFINITION
    by_name[MCP_OFFICE_READ_TOOL_DEFINITION["name"]] = MCP_OFFICE_READ_TOOL_DEFINITION
    by_name[MCP_OFFICE_WRITE_TOOL_DEFINITION["name"]] = MCP_OFFICE_WRITE_TOOL_DEFINITION
    out: dict[str, dict[str, int]] = {}
    for ts, tnames in OPTIONAL_TOOLSET_TOOLS.items():
        subset = [by_name[n] for n in tnames if n in by_name]
        chars, tok = estimate_schema_tokens(subset)
        out[ts] = {"tools": len(subset), "chars": chars, "est_tokens": tok}
    return out


_MUTATING_MCP_TOOLS = frozenset(
    {
        "files_patch",
        "files_write",
        "files_move",
        "files_delete",
        "office_write",
        "checkpoints_manage",
        "job_submit",
        "job_cancel",
        "shell_exec",
        "proc_manage",
        "desktop_handoff",
    }
)


def list_effective_tool_names(
    *,
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    builtin_memory: bool = True,
    disabled_toolsets: tuple[str, ...] | list[str] = (),
) -> list[str]:
    disabled = set(normalize_disabled_toolsets(disabled_toolsets))
    if not builtin_memory:
        disabled.add("memory")
    disabled_tools = {tname for ts in disabled for tname in OPTIONAL_TOOLSET_TOOLS.get(ts, ())}
    names = [
        t["name"]
        for t in MCP_TOOL_DEFINITIONS
        if (not read_only or t["name"] not in _MUTATING_MCP_TOOLS)
        and t["name"] not in disabled_tools
    ]
    if allow_shell and not read_only:
        names.append(MCP_SHELL_TOOL_DEFINITION["name"])
        if MCP_PROC_TOOL_DEFINITION["name"] not in disabled_tools:
            names.append(MCP_PROC_TOOL_DEFINITION["name"])
    if allow_desktop_handoff and not read_only:
        names.append(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"])
    if "office" not in disabled:
        if office_ops.has_office_read_support():
            names.append(MCP_OFFICE_READ_TOOL_DEFINITION["name"])
        if not read_only and office_ops.has_office_write_support():
            names.append(MCP_OFFICE_WRITE_TOOL_DEFINITION["name"])
    return names


def list_effective_native_tool_defs(
    *,
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    builtin_memory: bool = True,
    disabled_toolsets: tuple[str, ...] | list[str] = (),
) -> list[dict[str, Any]]:
    """Return effective native MCP tool definition objects for schema telemetry calculations."""
    allowed_names = set(
        list_effective_tool_names(
            allow_shell=allow_shell,
            read_only=read_only,
            allow_desktop_handoff=allow_desktop_handoff,
            builtin_memory=builtin_memory,
            disabled_toolsets=disabled_toolsets,
        )
    )
    all_native = [
        *MCP_TOOL_DEFINITIONS,
        MCP_SHELL_TOOL_DEFINITION,
        MCP_PROC_TOOL_DEFINITION,
        MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
        MCP_OFFICE_READ_TOOL_DEFINITION,
        MCP_OFFICE_WRITE_TOOL_DEFINITION,
    ]
    return [t for t in all_native if t["name"] in allowed_names]


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def build_mcp_and_oauth_routes(
    *,
    oauth_store: OAuthStore,
    workspace_root: Path,
    public_url_configured: str,
    bind_port: int,
    trusted_proxy_hops: int,
    api_token: str | Callable[[], str],
    check_auth: Callable[[Request], tuple[bool, JSONResponse | None]],
    check_auth_async: Callable[[Request], Awaitable[tuple[bool, JSONResponse | None]]] | None = None,
    record_auth_failure: Callable[[str], None],
    is_ip_rate_limited: Callable[[str], bool],
    client_ip: Callable[[Request], str],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    max_body_bytes: int,
    handlers: dict[str, Callable[[Request], Awaitable[Response]]],
    allowed_tools: tuple[str, ...] | None = None,
    allow_shell: bool = False,
    read_only: bool = False,
    get_runtime_state: Callable[[], dict[str, Any]] | None = None,
    get_capability_state: Callable[[], dict[str, Any]] | None = None,
    mcp_hub: Any | None = None,
    shutdown_event: asyncio.Event | None = None,
    notification_hub: MCPNotificationHub | None = None,
    on_tool_result: Callable[..., None] | None = None,
) -> list[Route]:
    """Build Starlette routes for RFC 9728 / RFC 8414 / OAuth 2.1 PKCE / DCR + MCP Streamable HTTP & SSE."""
    notify_hub = notification_hub or MCPNotificationHub()
    _issued_sessions_lock = threading.Lock()
    _issued_sessions: collections.OrderedDict[str, float] = collections.OrderedDict()
    _tools_cache_lock = threading.Lock()
    _tools_list_cache: dict[tuple[Any, ...], list[dict[str, Any]]] = {}

    def _on_hub_tools_changed() -> int:
        with _tools_cache_lock:
            _tools_list_cache.clear()
        return notify_hub.notify_tools_changed()

    if mcp_hub is not None:
        setter = getattr(mcp_hub, "set_on_tools_changed", None)
        if callable(setter):
            setter(_on_hub_tools_changed)
        elif hasattr(mcp_hub, "on_tools_changed"):
            try:
                setattr(mcp_hub, "on_tools_changed", _on_hub_tools_changed)
            except Exception:
                pass

    _session_clients_lock = threading.Lock()
    _session_clients: collections.OrderedDict[tuple[str, str], str] = collections.OrderedDict()

    def _on_oauth_revoke() -> None:
        notify_hub.close_all()
        with _issued_sessions_lock:
            _issued_sessions.clear()
        with _session_clients_lock:
            _session_clients.clear()

    add_revoke_cb = getattr(oauth_store, "add_on_revoke_callback", None)
    if callable(add_revoke_cb):
        add_revoke_cb(_on_oauth_revoke)

    def _remember_issued_session(session_id: str) -> None:
        if not session_id or not _SERVER_ISSUED_SESSION_ID_RE.match(session_id):
            return
        with _issued_sessions_lock:
            _issued_sessions[session_id] = time.monotonic()
            _issued_sessions.move_to_end(session_id)
            while len(_issued_sessions) > MAX_ISSUED_SESSIONS:
                _issued_sessions.popitem(last=False)

    def _consume_issued_session(session_id: str) -> bool:
        if not session_id:
            return False
        with _issued_sessions_lock:
            return _issued_sessions.pop(session_id, None) is not None

    def _extract_token_fp(request: Request) -> str:
        raw_auth = (request.headers.get("authorization") or "").strip()
        if len(raw_auth) >= 7 and raw_auth[:6].lower() == "bearer" and raw_auth[6].isspace():
            tok = raw_auth[7:].strip()
            if tok:
                return _sha256_hex(tok)[:16]
        return ""

    def _attach_session_client_name(request: Request) -> None:
        raw_sid = (request.headers.get("mcp-session-id") or "").strip()
        if not raw_sid or not _SAFE_SESSION_ID_RE.match(raw_sid):
            return
        tfp = _extract_token_fp(request)
        if not tfp:
            return
        key = (tfp, raw_sid)
        with _session_clients_lock:
            cname = _session_clients.get(key)
            if cname:
                _session_clients.move_to_end(key)
        if cname and hasattr(request, "state"):
            request.state.mcp_session_client_name = cname

    def _remember_session_client_name(request: Request, session_id: str, params: dict[str, Any]) -> None:
        if not session_id or not _SAFE_SESSION_ID_RE.match(session_id):
            return
        cinfo = params.get("clientInfo")
        if not isinstance(cinfo, dict):
            return
        raw_cname = str(cinfo.get("name") or "").strip()
        if not raw_cname or not _SAFE_CLIENT_HDR_RE.match(raw_cname) or raw_cname.lower() in RESERVED_ALIASES:
            return
        tfp = _extract_token_fp(request)
        if not tfp:
            return
        key = (tfp, session_id)
        with _session_clients_lock:
            _session_clients[key] = raw_cname
            _session_clients.move_to_end(key)
            while len(_session_clients) > MAX_SESSION_CLIENT_NAMES:
                _session_clients.popitem(last=False)

    def _forget_session_client_name(request: Request, session_id: str) -> None:
        if not session_id:
            return
        tfp = _extract_token_fp(request)
        if not tfp:
            return
        with _session_clients_lock:
            _session_clients.pop((tfp, session_id), None)

    def _forget_session_by_id(session_id: str) -> None:
        if not session_id:
            return
        with _session_clients_lock:
            stale_keys = [k for k in _session_clients if k[1] == session_id]
            for k in stale_keys:
                _session_clients.pop(k, None)

    async def _run_check_auth(request: Request) -> tuple[bool, JSONResponse | None]:
        if check_auth_async is not None:
            return await check_auth_async(request)
        return await asyncio.to_thread(check_auth, request)

    def _normalize_state_dict(raw: dict[str, Any]) -> dict[str, Any]:
        eff_ws_raw = raw.get("workspace_root", workspace_root)
        eff_ws = eff_ws_raw if isinstance(eff_ws_raw, Path) else Path(str(eff_ws_raw))
        eff_pub = str(
            raw["public_url"]
            if "public_url" in raw
            else raw.get("public_url_configured", public_url_configured)
        )
        eff_ro = bool(raw.get("read_only", read_only))
        eff_shell = False if eff_ro else bool(raw.get("allow_shell", allow_shell))
        eff_desktop = False if eff_ro else bool(raw.get("allow_desktop_handoff", False))
        eff_clipboard_read = False if (eff_ro or not eff_desktop) else bool(raw.get("allow_clipboard_read", False))
        eff_paused = bool(raw.get("writes_paused", False))
        eff_allowed = raw.get("allowed_tools", allowed_tools)
        eff_setup = bool(raw.get("setup_required", False))
        eff_builtin_memory = bool(raw.get("builtin_memory_enabled", True))
        eff_disabled_toolsets = normalize_disabled_toolsets(raw.get("disabled_toolsets"))
        if not eff_builtin_memory and "memory" not in eff_disabled_toolsets:
            eff_disabled_toolsets = normalize_disabled_toolsets((*eff_disabled_toolsets, "memory"))
        elif "memory" in eff_disabled_toolsets:
            eff_builtin_memory = False
        return {
            "workspace_root": eff_ws,
            "public_url": eff_pub,
            "allow_shell": eff_shell,
            "allow_desktop_handoff": eff_desktop,
            "allow_clipboard_read": eff_clipboard_read,
            "read_only": eff_ro,
            "writes_paused": eff_paused,
            "allowed_tools": eff_allowed,
            "setup_required": eff_setup,
            "builtin_memory_enabled": eff_builtin_memory,
            "disabled_toolsets": eff_disabled_toolsets,
            "external_memory_servers": raw.get("external_memory_servers"),
            "mount_aliases": raw.get("mount_aliases"),
            "hub_summary": raw.get("hub_summary"),
            "handoff_beacon": raw.get("handoff_beacon"),
            "shell_dialect": raw.get("shell_dialect"),
            "desktop_clis": raw.get("desktop_clis"),
            "is_broad_workspace": bool(raw.get("is_broad_workspace", False)),
            "max_read_lines": int(raw.get("max_read_lines") or 800),
            "max_batch_read_total_lines": int(raw.get("max_batch_read_total_lines") or 2000),
            "max_output_chars": int(raw.get("max_output_chars") or 32000),
        }

    def _runtime_state() -> dict[str, Any]:
        raw: dict[str, Any] = {}
        if get_runtime_state is not None:
            try:
                res = get_runtime_state()
                if isinstance(res, dict):
                    raw = res
            except Exception:
                raw = {}
        return _normalize_state_dict(raw)

    def _capability_state() -> dict[str, Any]:
        if get_capability_state is None:
            return _runtime_state()
        raw: dict[str, Any] = {}
        try:
            res = get_capability_state()
            if isinstance(res, dict):
                raw = res
        except Exception:
            raw = {}
        return _normalize_state_dict(raw)

    def _hub_cache_token() -> Any:
        if mcp_hub is None:
            return None
        gen_fn = getattr(mcp_hub, "get_tools_generation", None)
        return int(gen_fn()) if callable(gen_fn) else None

    def _build_effective_tool_defs(state: dict[str, Any]) -> list[dict[str, Any]]:
        eff_ro = bool(state["read_only"])
        eff_shell = bool(state["allow_shell"]) and not eff_ro
        eff_desktop = bool(state.get("allow_desktop_handoff", False)) and not eff_ro
        eff_builtin_memory = bool(state.get("builtin_memory_enabled", True))
        eff_disabled_toolsets = normalize_disabled_toolsets(state.get("disabled_toolsets"))
        if not eff_builtin_memory and "memory" not in eff_disabled_toolsets:
            eff_disabled_toolsets = normalize_disabled_toolsets((*eff_disabled_toolsets, "memory"))
        eff_disabled_tools = {tname for ts in eff_disabled_toolsets for tname in OPTIONAL_TOOLSET_TOOLS.get(ts, ())}
        eff_allowed = state.get("allowed_tools")
        eff_max_read_lines = int(state.get("max_read_lines") or 800)
        eff_max_batch_lines = int(state.get("max_batch_read_total_lines") or 2000)
        eff_max_output_chars = int(state.get("max_output_chars") or 32000)
        off_r = ("office" not in eff_disabled_toolsets) and office_ops.has_office_read_support()
        off_w = ("office" not in eff_disabled_toolsets) and (not eff_ro) and office_ops.has_office_write_support()
        hub_gen = _hub_cache_token()
        cache_key = (
            (
                eff_ro,
                eff_shell,
                eff_desktop,
                eff_builtin_memory,
                eff_disabled_toolsets,
                tuple(eff_allowed) if eff_allowed else None,
                off_r,
                off_w,
                hub_gen,
                eff_max_read_lines,
                eff_max_batch_lines,
                eff_max_output_chars,
            )
            if (mcp_hub is None or hub_gen is not None) else None
        )
        if cache_key is not None:
            with _tools_cache_lock:
                hit = _tools_list_cache.get(cache_key)
                if hit is not None:
                    return copy.deepcopy(hit)

        defs = [
            copy.deepcopy(t)
            for t in MCP_TOOL_DEFINITIONS
            if (not eff_ro or t["name"] not in _MUTATING_MCP_TOOLS)
            and t["name"] not in eff_disabled_tools
        ]
        if eff_ro:
            ro_tools = ["git", "rg", "session_sync", "wt"]
            for td in defs:
                if td["name"] == "exec_tool":
                    td["inputSchema"]["properties"]["tool"]["enum"] = ro_tools
                    td["annotations"]["readOnlyHint"] = True
                    td["annotations"]["destructiveHint"] = False
                    td["annotations"]["idempotentHint"] = True
                elif td["name"] == "local_http_check":
                    td["inputSchema"]["properties"]["method"]["enum"] = ["GET", "HEAD"]
                    td["annotations"]["readOnlyHint"] = True
                    td["annotations"]["destructiveHint"] = False
                    td["annotations"]["idempotentHint"] = True
                elif td["name"] == "memory_manage":
                    td["inputSchema"]["properties"]["action"]["enum"] = ["search", "get", "stats"]
                    td["annotations"]["readOnlyHint"] = True
                    td["annotations"]["destructiveHint"] = False
                    td["annotations"]["idempotentHint"] = True
                elif td["name"] == "collab_board":
                    td["inputSchema"]["properties"]["action"]["enum"] = ["read", "resume", "threads", "blockers", "leases"]
                    td["annotations"]["readOnlyHint"] = True
                    td["annotations"]["destructiveHint"] = False
                    td["annotations"]["idempotentHint"] = True
        else:
            if eff_allowed:
                tool_list = list(eff_allowed)
                for td in defs:
                    if td["name"] in ("exec_tool", "job_submit"):
                        td["inputSchema"]["properties"]["tool"]["enum"] = list(tool_list)
            for td in defs:
                if td["name"] == "local_http_check":
                    td["inputSchema"]["properties"]["method"]["enum"] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
                    td["annotations"]["readOnlyHint"] = False
                    td["annotations"]["destructiveHint"] = False
                    td["annotations"]["idempotentHint"] = False
            if eff_shell:
                for td in defs:
                    if td["name"] in ("exec_tool", "job_submit"):
                        enum_list = td["inputSchema"]["properties"]["tool"]["enum"]
                        if "shell" not in enum_list:
                            enum_list.append("shell")
                defs.append(copy.deepcopy(MCP_SHELL_TOOL_DEFINITION))
                if "procs" not in eff_disabled_toolsets:
                    defs.append(copy.deepcopy(MCP_PROC_TOOL_DEFINITION))
            if eff_desktop:
                defs.append(copy.deepcopy(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION))

        for td in defs:
            tname = td.get("name")
            if tname == "files_read":
                td["description"] = (
                    f"Read a text line slice or exact symbol inside workspace or @mount (up to {eff_max_read_lines} lines/call; "
                    "paginated, lossless, redacted)."
                )
            elif tname == "files_read_batch":
                td["description"] = (
                    f"Read up to 10 workspace file slices or symbols in one roundtrip ({eff_max_batch_lines} lines total budget, "
                    "lossless, secret-redacted)."
                )
            elif tname == "job_status":
                tail_prop = td.get("inputSchema", {}).get("properties", {}).get("tail_chars")
                if isinstance(tail_prop, dict):
                    tail_prop["maximum"] = eff_max_output_chars

        if off_r:
            off_read_def = copy.deepcopy(MCP_OFFICE_READ_TOOL_DEFINITION)
            mc_prop = off_read_def.get("inputSchema", {}).get("properties", {}).get("max_chars")
            if isinstance(mc_prop, dict):
                mc_prop["maximum"] = eff_max_output_chars
                mc_prop["default"] = eff_max_output_chars
            defs.append(off_read_def)
        if off_w:
            defs.append(copy.deepcopy(MCP_OFFICE_WRITE_TOOL_DEFINITION))

        if mcp_hub is not None:
            list_fn = getattr(mcp_hub, "list_exposed_tools", None)
            if callable(list_fn):
                try:
                    bridged = list_fn(read_only=eff_ro)
                    if isinstance(bridged, list):
                        for btool in bridged:
                            if not isinstance(btool, dict):
                                continue
                            if btool.get("name") == "mcp_hub_search":
                                bcopy = copy.deepcopy(btool)
                                schema = bcopy.setdefault("inputSchema", {"type": "object", "properties": {}})
                                props = schema.setdefault("properties", {})
                                if isinstance(props, dict) and "include_schema" not in props:
                                    props["include_schema"] = {
                                        "type": "boolean",
                                        "default": False,
                                        "description": "Set true to include full JSON inputSchema for each matched tool (default false returns compact summaries).",
                                    }
                                defs.append(bcopy)
                            else:
                                defs.append(copy.deepcopy(btool))
                except Exception:
                    pass
        if cache_key is not None:
            with _tools_cache_lock:
                if len(_tools_list_cache) >= 8:
                    _tools_list_cache.clear()
                _tools_list_cache[cache_key] = copy.deepcopy(defs)
        return defs

    def _public_base_url(request: Request) -> str:
        return _resolve_public_base_url(
            request,
            public_url=str(_capability_state().get("public_url") or ""),
            bind_port=bind_port,
            trusted_proxy_hops=trusted_proxy_hops,
        )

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
        for k in (
            "authorization",
            "x-forwarded-for",
            "host",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-gembridge-client",
            "mcp-session-id",
        ):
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
            "_orig_request": orig_request,
        }
        sub_req = Request(scope, _recv)
        orig_state = getattr(orig_request, "state", None)
        if orig_state is not None:
            sess_cname = getattr(orig_state, "mcp_session_client_name", None)
            if sess_cname:
                sub_req.state.mcp_session_client_name = sess_cname
            caller_ident = getattr(orig_state, "caller_identity", None)
            if caller_ident is not None:
                sub_req.state.caller_identity = caller_ident
        resp = await handlers[handler_key](sub_req)
        raw = bytes(resp.body)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
        except Exception:
            parsed = {"raw": raw.decode("utf-8", errors="replace")}
        return resp.status_code, parsed

    def _tool_err(payload: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _compact_json(payload)}], "isError": True}

    def _emit_tool_metrics(name: str, result: dict[str, Any], raw_data: dict[str, Any] | None = None) -> None:
        if on_tool_result is None:
            return
        try:
            out_chars = 0
            for blk in (result.get("content") or ()):
                if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                    out_chars += len(blk["text"])
            output_saved_chars = 0
            if isinstance(raw_data, dict):
                if raw_data.get("compacted"):
                    orig_c = int(raw_data.get("original_chars") or 0)
                    cur_c = len(str(raw_data.get("stdout") or "")) + len(str(raw_data.get("stderr") or ""))
                    if orig_c > cur_c:
                        output_saved_chars += orig_c - cur_c
                sym_saved = int(raw_data.get("symbol_saved_chars") or 0)
                if sym_saved > 0:
                    output_saved_chars += sym_saved
                batch_res = raw_data.get("results")
                if isinstance(batch_res, list):
                    for item in batch_res:
                        if isinstance(item, dict):
                            isav = int(item.get("symbol_saved_chars") or 0)
                            if isav > 0:
                                output_saved_chars += isav

            st = _capability_state()
            eff_ro = bool(st["read_only"])
            eff_shell = bool(st["allow_shell"]) and not eff_ro
            eff_desktop = bool(st.get("allow_desktop_handoff", False)) and not eff_ro
            eff_mem = bool(st.get("builtin_memory_enabled", True))
            eff_dis = normalize_disabled_toolsets(st.get("disabled_toolsets"))
            active_defs = list_effective_native_tool_defs(
                allow_shell=eff_shell,
                read_only=eff_ro,
                allow_desktop_handoff=eff_desktop,
                builtin_memory=eff_mem,
                disabled_toolsets=eff_dis,
            )
            full_defs = list_effective_native_tool_defs(
                allow_shell=eff_shell,
                read_only=eff_ro,
                allow_desktop_handoff=eff_desktop,
                builtin_memory=True,
                disabled_toolsets=(),
            )
            active_native_chars, _ = estimate_schema_tokens(active_defs)
            full_native_chars, _ = estimate_schema_tokens(full_defs)
            schema_saved_chars = compute_schema_saved_chars(
                full_native_count=len(full_defs),
                full_native_chars=full_native_chars,
                active_native_chars=active_native_chars,
            )
            try:
                on_tool_result(name, out_chars, output_saved_chars, schema_saved_chars)
            except TypeError:
                on_tool_result(name, out_chars, output_saved_chars + schema_saved_chars)
        except Exception:
            pass

    async def _call_mcp_tool(orig_request: Request, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        state = _capability_state()
        eff_ro = bool(state["read_only"])
        eff_shell = bool(state["allow_shell"]) and not eff_ro
        eff_desktop = bool(state.get("allow_desktop_handoff", False)) and not eff_ro
        eff_paused = bool(state["writes_paused"])
        eff_builtin_memory = bool(state.get("builtin_memory_enabled", True))
        eff_disabled_toolsets = normalize_disabled_toolsets(state.get("disabled_toolsets"))
        opt_ts = _TOOL_TO_OPTIONAL_TOOLSET.get(name)
        if opt_ts and opt_ts != "memory" and opt_ts in eff_disabled_toolsets:
            return _tool_err(
                {
                    "ok": False,
                    "code": "toolset_disabled",
                    "error": f"Optional toolset '{opt_ts}' ({name}) is disabled in Local Control Center (/ui) or TASK_GATEWAY_DISABLED_TOOLSETS.",
                }
            )

        if name == "workspace_spec":
            qp_spec: dict[str, Any] = {"caller": "mcp"}
            raw_inc = arguments.get("include")
            if isinstance(raw_inc, list):
                inc_clean = [str(x).strip() for x in raw_inc if str(x).strip()]
                if inc_clean:
                    qp_spec["include"] = ",".join(inc_clean)
            elif isinstance(raw_inc, str) and raw_inc.strip():
                qp_spec["include"] = raw_inc.strip()
            if "tree_max_entries" in arguments and arguments["tree_max_entries"] is not None:
                qp_spec["tree_max_entries"] = arguments["tree_max_entries"]
            if "project" in arguments and arguments["project"] is not None:
                proj_val = str(arguments["project"]).strip()
                if proj_val:
                    qp_spec["project"] = proj_val
            st, data = await _dispatch_internal(orig_request, "spec", "GET", "/v1/spec", query_params=qp_spec or None)
        elif name == "files_list":
            qp: dict[str, Any] = {}
            if "path" in arguments:
                qp["path"] = arguments["path"]
            if "depth" in arguments:
                qp["depth"] = arguments["depth"]
            st, data = await _dispatch_internal(orig_request, "files_list", "GET", "/v1/files/list", query_params=qp)
        elif name == "files_glob":
            if "files_glob" not in handlers:
                return _tool_err({"ok": False, "error": "files_glob handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_glob", "POST", "/v1/files/glob", json_body=arguments)
        elif name == "files_search":
            st, data = await _dispatch_internal(orig_request, "files_search", "POST", "/v1/files/search", json_body=arguments)
        elif name == "files_search_batch":
            if "files_search_batch" not in handlers:
                return _tool_err({"ok": False, "error": "files_search_batch handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_search_batch", "POST", "/v1/files/search_batch", json_body=arguments)
        elif name == "files_outline":
            if "files_outline" not in handlers:
                return _tool_err({"ok": False, "error": "files_outline handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_outline", "POST", "/v1/files/outline", json_body=arguments)
        elif name == "files_read":
            st, data = await _dispatch_internal(orig_request, "files_read", "POST", "/v1/files/read", json_body=arguments)
        elif name == "files_read_batch":
            if "files_read_batch" not in handlers:
                return _tool_err({"ok": False, "error": "files_read_batch handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_read_batch", "POST", "/v1/files/read_batch", json_body=arguments)
        elif name == "files_read_image":
            if "files_read_image" not in handlers:
                return _tool_err({"ok": False, "error": "files_read_image handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_read_image", "POST", "/v1/files/read_image", json_body=arguments)
            is_err = st >= 400 or (data.get("ok") is False)
            if not is_err and isinstance(data.get("data_base64"), str):
                b64 = data["data_base64"]
                mime = str(data.get("mime_type") or "image/png")
                meta: dict[str, Any] = {
                    "ok": True,
                    "path": data.get("path"),
                    "mime_type": mime,
                    "bytes": data.get("bytes"),
                }
                w = data.get("width")
                h = data.get("height")
                if (
                    isinstance(w, int)
                    and not isinstance(w, bool)
                    and w > 0
                    and isinstance(h, int)
                    and not isinstance(h, bool)
                    and h > 0
                ):
                    meta["width"] = w
                    meta["height"] = h
                for extra_k in (
                    "vision_provider",
                    "vision_model",
                    "vision_description",
                    "ocr_engine",
                    "ocr_text",
                    "vision_error",
                ):
                    if extra_k in data and data[extra_k] is not None:
                        meta[extra_k] = data[extra_k]
                if isinstance(meta.get("vision_description"), str) and meta["vision_description"]:
                    meta["note"] = (
                        "Image attached as MCP ImageContent with server-side vision_description "
                        "fallback for text-only MCP hosts."
                    )
                elif "ocr_text" in meta:
                    meta["note"] = (
                        "Image attached as MCP ImageContent with local offline ocr_text "
                        "(visible text only; colors and layout are not analyzed)."
                    )
                else:
                    meta["note"] = (
                        "Image attached as MCP ImageContent. If your client drops image blocks "
                        "(e.g. Gemini Web), do not guess visual details—call again with ocr=true "
                        "for offline text extraction, configure Vision Fallback in /ui, or ask the "
                        "user to paste the image directly."
                    )
                return {
                    "content": [
                        {"type": "text", "text": _compact_json(meta)},
                        {"type": "image", "data": b64, "mimeType": mime},
                    ],
                    "isError": False,
                }
        elif name == "files_patch":
            if "files" in arguments and "files_patch_multi" in handlers:
                st, data = await _dispatch_internal(orig_request, "files_patch_multi", "POST", "/v1/files/patch_multi", json_body=arguments)
            else:
                st, data = await _dispatch_internal(orig_request, "files_patch", "POST", "/v1/files/patch", json_body=arguments)
        elif name == "files_write":
            st, data = await _dispatch_internal(orig_request, "files_write", "POST", "/v1/files/write", json_body=arguments)
        elif name == "files_move":
            if "files_move" not in handlers:
                return _tool_err({"ok": False, "error": "files_move handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_move", "POST", "/v1/files/move", json_body=arguments)
        elif name == "files_delete":
            if "files_delete" not in handlers:
                return _tool_err({"ok": False, "error": "files_delete handler not registered"})
            st, data = await _dispatch_internal(orig_request, "files_delete", "POST", "/v1/files/delete", json_body=arguments)
        elif name == "local_http_check":
            if "local_http" not in handlers:
                return _tool_err({"ok": False, "error": "local_http handler not registered"})
            st, data = await _dispatch_internal(orig_request, "local_http", "POST", "/v1/net/local_http", json_body=arguments)
        elif name == "shell_exec":
            if eff_ro or not eff_shell or "shell" not in handlers:
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Shell execution is disabled (read-only mode or TASK_GATEWAY_ALLOW_SHELL=0)",
                        "hint": "Switch to Power mode in /ui or set TASK_GATEWAY_ALLOW_SHELL=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                    }
                )
            st, data = await _dispatch_internal(orig_request, "shell", "POST", "/v1/shell", json_body=arguments)
        elif name == "proc_manage":
            if eff_ro or not eff_shell:
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Persistent process management is disabled (requires Power mode)",
                        "hint": "Switch to Power mode in /ui or set TASK_GATEWAY_ALLOW_SHELL=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                    }
                )
            action = str(arguments.get("action") or "").strip().lower()
            pid = str(arguments.get("proc_id") or "").strip()
            pid_params = {"proc_id": pid} if pid else None
            if "procs_manage" in handlers:
                st, data = await _dispatch_internal(orig_request, "procs_manage", "POST", "/v1/procs/manage", json_body=arguments)
            elif action == "start" and "procs_start" in handlers:
                st, data = await _dispatch_internal(orig_request, "procs_start", "POST", "/v1/procs/start", json_body=arguments)
            elif action == "read" and "procs_read" in handlers:
                read_path = f"/v1/procs/{pid}/read" if pid else "/v1/procs/read"
                st, data = await _dispatch_internal(orig_request, "procs_read", "POST", read_path, path_params=pid_params, json_body=arguments)
            elif action == "write" and "procs_write" in handlers:
                write_path = f"/v1/procs/{pid}/write" if pid else "/v1/procs/write"
                st, data = await _dispatch_internal(orig_request, "procs_write", "POST", write_path, path_params=pid_params, json_body=arguments)
            elif action == "list" and "procs_list" in handlers:
                st, data = await _dispatch_internal(orig_request, "procs_list", "GET", "/v1/procs/list")
            elif action == "stop" and "procs_stop" in handlers:
                st, data = await _dispatch_internal(orig_request, "procs_stop", "POST", "/v1/procs/stop", path_params=pid_params, json_body=arguments)
            elif action not in ("start", "read", "write", "list", "stop"):
                return _tool_err({"ok": False, "error": f"Invalid proc_manage action: {action!r}"})
            else:
                return _tool_err({"ok": False, "error": f"proc_manage handler for action={action!r} not registered"})
        elif name == "desktop_handoff":
            if eff_ro or not eff_desktop:
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Desktop handoff is disabled (read-only mode or TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0)",
                        "hint": "Enable Desktop Handoff in /ui or set TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                    }
                )
            if "desktop_handoff" not in handlers:
                return _tool_err({"ok": False, "error": "desktop_handoff handler not registered"})
            st, data = await _dispatch_internal(orig_request, "desktop_handoff", "POST", "/v1/desktop/handoff", json_body=arguments)
        elif name == "office_read":
            if not office_ops.has_office_read_support():
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Optional Office/PDF dependencies are not installed",
                        "hint": office_ops.office_install_hint(),
                    }
                )
            if "office_read" not in handlers:
                return _tool_err({"ok": False, "error": "office_read handler not registered"})
            st, data = await _dispatch_internal(orig_request, "office_read", "POST", "/v1/office/read", json_body=arguments)
        elif name == "office_write":
            if eff_ro:
                return _tool_err({"ok": False, "error": "Gateway is in read-only mode (office_write disabled)"})
            if not office_ops.has_office_write_support():
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Optional Office write dependencies (openpyxl / python-docx) are not installed",
                        "hint": office_ops.office_install_hint(),
                    }
                )
            if "office_write" not in handlers:
                return _tool_err({"ok": False, "error": "office_write handler not registered"})
            st, data = await _dispatch_internal(orig_request, "office_write", "POST", "/v1/office/write", json_body=arguments)
        elif name == "exec_tool":
            st, data = await _dispatch_internal(orig_request, "exec", "POST", "/v1/exec", json_body=arguments)
        elif name == "job_submit":
            st, data = await _dispatch_internal(orig_request, "jobs_create", "POST", "/jobs", json_body=arguments)
        elif name == "job_status":
            jid = str(arguments.get("job_id", "")).strip()
            if not jid:
                st, data = 400, {"ok": False, "error": "job_id is required"}
            else:
                qp: dict[str, Any] = {}
                if "tail_chars" in arguments:
                    qp["tail_chars"] = arguments["tail_chars"]
                if "wait_sec" in arguments:
                    raw_ws = arguments["wait_sec"]
                    has_sse_prog = bool(getattr(getattr(orig_request, "state", None), "mcp_sse_progress", False))
                    if not has_sse_prog and not isinstance(raw_ws, bool):
                        try:
                            ws_val = float(raw_ws)
                            if ws_val == ws_val and ws_val > MAX_NON_STREAM_JOB_WAIT_SEC:
                                raw_ws = MAX_NON_STREAM_JOB_WAIT_SEC
                        except (TypeError, ValueError):
                            pass
                    qp["wait_sec"] = raw_ws
                if "stdout_offset" in arguments:
                    qp["stdout_offset"] = arguments["stdout_offset"]
                if "stderr_offset" in arguments:
                    qp["stderr_offset"] = arguments["stderr_offset"]
                if "compact" in arguments:
                    qp["compact"] = "1" if arguments["compact"] else "0"
                if "max_compact_chars" in arguments:
                    qp["max_compact_chars"] = arguments["max_compact_chars"]
                st, data = await _dispatch_internal(orig_request, "jobs_get", "GET", f"/jobs/{jid}", path_params={"job_id": jid}, query_params=qp)
        elif name == "job_list":
            qp = {"limit": arguments["limit"]} if "limit" in arguments else {}
            st, data = await _dispatch_internal(orig_request, "jobs_list", "GET", "/jobs", query_params=qp)
        elif name == "job_cancel":
            jid = str(arguments.get("job_id", "")).strip()
            if not jid:
                st, data = 400, {"ok": False, "error": "job_id is required"}
            else:
                st, data = await _dispatch_internal(orig_request, "jobs_cancel", "POST", f"/jobs/{jid}/cancel", path_params={"job_id": jid})
        elif name == "checkpoints_manage":
            if eff_ro:
                return _tool_err({"ok": False, "error": "Gateway is in read-only mode (checkpoints_manage disabled)"})
            act = str(arguments.get("action", "")).strip().lower()
            if act == "list":
                if "checkpoints_list" not in handlers:
                    return _tool_err({"ok": False, "error": "checkpoints_list handler not registered"})
                lim = max(1, min(100, int(arguments.get("limit", 20) or 20)))
                st, data = await _dispatch_internal(orig_request, "checkpoints_list", "GET", "/v1/checkpoints", query_params={"limit": lim})
            elif act == "diff":
                if "checkpoints_diff" not in handlers:
                    return _tool_err({"ok": False, "error": "checkpoints_diff handler not registered"})
                cp_id = str(arguments.get("cp_id", "")).strip()
                if not cp_id:
                    return _tool_err({"ok": False, "error": "cp_id is required for action='diff'"})
                st, data = await _dispatch_internal(
                    orig_request, "checkpoints_diff", "GET", f"/v1/checkpoints/{cp_id}/diff", path_params={"cp_id": cp_id}
                )
            elif act == "restore":
                if eff_paused:
                    return _tool_err({"ok": False, "error": "Gateway writes are paused via Local Control UI"})
                if "checkpoints_restore" not in handlers:
                    return _tool_err({"ok": False, "error": "checkpoints_restore handler not registered"})
                cp_id = str(arguments.get("cp_id", "")).strip()
                if not cp_id:
                    return _tool_err({"ok": False, "error": "cp_id is required for action='restore'"})
                st, data = await _dispatch_internal(
                    orig_request, "checkpoints_restore", "POST", f"/v1/checkpoints/{cp_id}/restore", path_params={"cp_id": cp_id}
                )
            else:
                return _tool_err({"ok": False, "error": f"Invalid checkpoints_manage action: {act!r} (expected list, diff, or restore)"})
        elif name == "memory_manage":
            if not eff_builtin_memory:
                return _tool_err(
                    {
                        "ok": False,
                        "error": "Built-in memory is disabled (TASK_GATEWAY_BUILTIN_MEMORY=0)",
                        "hint": "Enable Built-in Memory in /ui -> Memory & Board or set TASK_GATEWAY_BUILTIN_MEMORY=1 in gateway.env.",
                    }
                )
            act = str(arguments.get("action") or "").strip().lower()
            if act == "search":
                if "memory_list" not in handlers:
                    return _tool_err({"ok": False, "error": "memory_list handler not registered"})
                qp_mem: dict[str, Any] = {}
                q_val = arguments.get("query") if "query" in arguments else arguments.get("q")
                if q_val is not None and str(q_val).strip():
                    qp_mem["q"] = str(q_val).strip()
                for k in ("scope", "kind", "tag", "author", "status"):
                    if k in arguments and arguments[k] is not None and str(arguments[k]).strip():
                        qp_mem[k] = str(arguments[k]).strip()
                if "pinned" in arguments and arguments["pinned"] is not None:
                    qp_mem["pinned"] = "1" if arguments["pinned"] else "0"
                if "since_seq" in arguments and arguments["since_seq"] is not None:
                    qp_mem["since_seq"] = arguments["since_seq"]
                if "limit" in arguments and arguments["limit"] is not None:
                    qp_mem["limit"] = arguments["limit"]
                if "include_content" in arguments and arguments["include_content"] is not None:
                    qp_mem["include_content"] = "1" if arguments["include_content"] else "0"
                st, data = await _dispatch_internal(orig_request, "memory_list", "GET", "/v1/memory", query_params=qp_mem)
            elif act == "stats":
                if "memory_list" not in handlers:
                    return _tool_err({"ok": False, "error": "memory_list handler not registered"})
                st, data = await _dispatch_internal(orig_request, "memory_list", "GET", "/v1/memory", query_params={"stats": "1"})
            elif act == "get":
                if "memory_get" not in handlers:
                    return _tool_err({"ok": False, "error": "memory_get handler not registered"})
                raw_ids = arguments.get("ids")
                if raw_ids is None and arguments.get("id"):
                    raw_ids = [str(arguments["id"])]
                body_get: dict[str, Any] = {"ids": raw_ids}
                if "max_total_chars" in arguments and arguments["max_total_chars"] is not None:
                    body_get["max_total_chars"] = arguments["max_total_chars"]
                st, data = await _dispatch_internal(orig_request, "memory_get", "POST", "/v1/memory/get", json_body=body_get)
            elif act == "save":
                if eff_ro:
                    return _tool_err({"ok": False, "error": "Gateway is in read-only mode (memory_manage action='save' disabled)"})
                if "memory_save" not in handlers:
                    return _tool_err({"ok": False, "error": "memory_save handler not registered"})
                body_save = {
                    k: arguments[k]
                    for k in ("title", "content", "summary", "scope", "kind", "tags", "id", "supersede_id", "ttl_hours", "pinned")
                    if k in arguments and arguments[k] is not None
                }
                st, data = await _dispatch_internal(orig_request, "memory_save", "POST", "/v1/memory", json_body=body_save)
            elif act == "delete":
                if eff_ro:
                    return _tool_err({"ok": False, "error": "Gateway is in read-only mode (memory_manage action='delete' disabled)"})
                if "memory_delete" not in handlers:
                    return _tool_err({"ok": False, "error": "memory_delete handler not registered"})
                mid = str(arguments.get("id") or "").strip()
                if not mid:
                    return _tool_err({"ok": False, "error": "'id' is required for action='delete'"})
                qp_del = {"hard": "1"} if arguments.get("hard") else {}
                st, data = await _dispatch_internal(
                    orig_request,
                    "memory_delete",
                    "DELETE",
                    f"/v1/memory/{mid}",
                    path_params={"mem_id": mid},
                    query_params=qp_del or None,
                )
            else:
                return _tool_err({"ok": False, "error": f"Invalid memory_manage action: {act!r} (expected search, get, save, delete, or stats)"})
        elif name == "collab_board":
            act = str(arguments.get("action") or "").strip().lower()
            if act == "read":
                if "collab_posts_list" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
                qp_c: dict[str, Any] = {}
                for k in ("scope", "thread_id", "kind"):
                    if k in arguments and arguments[k] is not None and str(arguments[k]).strip():
                        qp_c[k] = str(arguments[k]).strip()
                if "since_seq" in arguments and arguments["since_seq"] is not None:
                    qp_c["since_seq"] = arguments["since_seq"]
                if "limit" in arguments and arguments["limit"] is not None:
                    qp_c["limit"] = arguments["limit"]
                st, data = await _dispatch_internal(orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_c)
            elif act == "threads":
                if "collab_posts_list" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
                qp_t: dict[str, Any] = {"threads_only": "1"}
                if arguments.get("scope"):
                    qp_t["scope"] = str(arguments["scope"]).strip()
                if arguments.get("limit") is not None:
                    qp_t["limit"] = arguments["limit"]
                st, data = await _dispatch_internal(orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_t)
            elif act == "blockers":
                if "collab_posts_list" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
                qp_b: dict[str, Any] = {"blockers_only": "1"}
                if arguments.get("scope"):
                    qp_b["scope"] = str(arguments["scope"]).strip()
                if arguments.get("limit") is not None:
                    qp_b["limit"] = arguments["limit"]
                if "include_resolved" in arguments and arguments["include_resolved"] is not None:
                    raw_ir = arguments["include_resolved"]
                    if isinstance(raw_ir, bool):
                        if raw_ir:
                            qp_b["include_resolved"] = "1"
                    elif str(raw_ir).strip():
                        qp_b["include_resolved"] = str(raw_ir).strip()
                st, data = await _dispatch_internal(orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_b)
            elif act == "resume":
                if "collab_resume" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_resume handler not registered"})
                qp_r: dict[str, Any] = {}
                if arguments.get("scope"):
                    qp_r["scope"] = str(arguments["scope"]).strip()
                if arguments.get("thread_id"):
                    qp_r["thread_id"] = str(arguments["thread_id"]).strip()
                st, data = await _dispatch_internal(orig_request, "collab_resume", "GET", "/v1/collab/resume", query_params=qp_r)
            elif act == "leases":
                if "collab_leases_list" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_leases_list handler not registered"})
                qp_l = {"include_expired": "1"} if arguments.get("include_expired") else {}
                st, data = await _dispatch_internal(orig_request, "collab_leases_list", "GET", "/v1/collab/leases", query_params=qp_l or None)
            elif act == "post":
                if eff_ro:
                    return _tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='post' disabled)"})
                if "collab_posts_create" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_posts_create handler not registered"})
                body_p = {
                    k: arguments[k]
                    for k in ("body", "scope", "thread_id", "kind", "to_author", "refs", "worktree_path", "branch", "ttl_hours", "structured", "require_structured")
                    if k in arguments and arguments[k] is not None
                }
                st, data = await _dispatch_internal(orig_request, "collab_posts_create", "POST", "/v1/collab/posts", json_body=body_p)
            elif act == "claim_lease":
                if eff_ro:
                    return _tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='claim_lease' disabled)"})
                if "collab_leases_claim" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_leases_claim handler not registered"})
                body_cl = {
                    k: arguments[k]
                    for k in ("paths", "ttl_sec", "thread_id", "worktree_path", "note", "takeover")
                    if k in arguments and arguments[k] is not None
                }
                st, data = await _dispatch_internal(orig_request, "collab_leases_claim", "POST", "/v1/collab/leases", json_body=body_cl)
            elif act == "release_lease":
                if eff_ro:
                    return _tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='release_lease' disabled)"})
                if "collab_leases_release" not in handlers:
                    return _tool_err({"ok": False, "error": "collab_leases_release handler not registered"})
                body_rl = {
                    k: arguments[k]
                    for k in ("lease_id", "paths", "all_mine")
                    if k in arguments and arguments[k] is not None
                }
                st, data = await _dispatch_internal(orig_request, "collab_leases_release", "POST", "/v1/collab/leases/release", json_body=body_rl)
            else:
                return _tool_err(
                    {"ok": False, "error": f"Invalid collab_board action: {act!r} (expected read, post, resume, threads, blockers, claim_lease, release_lease, or leases)"}
                )
        else:
            if mcp_hub is not None:
                call_args = dict(arguments)
                if name == "mcp_hub_search" and "include_schema" in call_args:
                    call_args["include_schema"] = bool(call_args["include_schema"])
                bridge_fn = getattr(mcp_hub, "handle_meta_or_bridged_call", None)
                if callable(bridge_fn):
                    res = bridge_fn(name, call_args, read_only=eff_ro, writes_paused=eff_paused)
                    if inspect.isawaitable(res):
                        res = await res
                    if isinstance(res, tuple) and len(res) == 2:
                        handled, bridged_res = res
                        if handled:
                            if isinstance(bridged_res, dict):
                                out_res = dict(bridged_res)
                                if not isinstance(out_res.get("content"), list):
                                    out_res["content"] = [{"type": "text", "text": _compact_json(out_res)}]
                                out_res.setdefault("isError", False)
                                _emit_tool_metrics(name, out_res, None)
                                return out_res
                            return _tool_err({"ok": False, "error": f"Invalid bridged result for tool: {name}"})
                elif name == "mcp_hub_search":
                    search_fn = getattr(mcp_hub, "search_tools", None)
                    if callable(search_fn):
                        sres = search_fn(
                            query=str(call_args.get("query") or ""),
                            server=str(call_args.get("server") or ""),
                            limit=int(call_args.get("limit", 25) or 25),
                            read_only=eff_ro,
                            include_schema=bool(call_args.get("include_schema", False)),
                        )
                        if inspect.isawaitable(sres):
                            sres = await sres
                        if isinstance(sres, dict):
                            if isinstance(sres.get("content"), list):
                                out_res = dict(sres)
                                out_res.setdefault("isError", False)
                                _emit_tool_metrics(name, out_res, None)
                                return out_res
                            out_res = {
                                "content": [{"type": "text", "text": _compact_json(sres)}],
                                "structuredContent": sres,
                                "isError": False,
                            }
                            _emit_tool_metrics(name, out_res, None)
                            return out_res
            return _tool_err({"ok": False, "error": f"Unknown tool: {name}"})

        is_err = st >= 400 or (data.get("ok") is False)
        text = _compact_json(data)
        res: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": is_err,
        }
        if not is_err:
            res["structuredContent"] = data
        _emit_tool_metrics(name, res, data)
        return res

    def _build_initialize_instructions(st: dict[str, Any]) -> str:
        eff_ws = st["workspace_root"]
        eff_ro = bool(st["read_only"])
        eff_shell = bool(st["allow_shell"]) and not eff_ro
        eff_desktop = bool(st.get("allow_desktop_handoff", False)) and not eff_ro
        eff_builtin_memory = bool(st.get("builtin_memory_enabled", True))
        eff_disabled_toolsets = normalize_disabled_toolsets(st.get("disabled_toolsets"))
        eff_collab = "collab" not in eff_disabled_toolsets
        eff_procs = "procs" not in eff_disabled_toolsets

        raw_dialect = str(st.get("shell_dialect") or "").strip()
        if raw_dialect and any(tok in raw_dialect.lower() for tok in ("powershell", "pwsh", "bash", "zsh", "sh", ";")):
            dialect_str = raw_dialect
        elif os.name == "nt":
            dialect_str = "Windows PowerShell 5.1 (chain commands with ';', NOT '&&')"
        elif sys.platform == "darwin":
            dialect_str = "macOS zsh/bash"
        else:
            dialect_str = "Linux bash/sh"

        parts: list[str] = [f"GemBridge local workspace MCP gateway for {eff_ws} ({dialect_str})."]

        raw_mounts = st.get("mount_aliases")
        mount_labels: list[str] = []
        if isinstance(raw_mounts, list):
            for item in raw_mounts[:10]:
                if isinstance(item, dict):
                    al = str(item.get("alias") or "").strip().lstrip("@")
                    md = str(item.get("mode") or "rw").strip()
                    if al:
                        mount_labels.append(f"@{al}({md})")
                elif isinstance(item, str) and item.strip():
                    s_al = item.strip()
                    mount_labels.append(s_al if s_al.startswith("@") else f"@{s_al}")
        elif isinstance(raw_mounts, dict):
            for k, v in list(raw_mounts.items())[:10]:
                al = str(k).strip().lstrip("@")
                md = str(v).strip() if isinstance(v, str) else "rw"
                if al:
                    mount_labels.append(f"@{al}({md})")
        if mount_labels:
            parts.append(f"Active mounts: {', '.join(mount_labels)}.")

        hub_text = ""
        raw_hub = st.get("hub_summary")
        if isinstance(raw_hub, str) and raw_hub.strip():
            hub_text = raw_hub.strip()
        else:
            hub_servers: list[dict[str, Any]] = []
            if isinstance(raw_hub, list):
                if all(isinstance(x, str) for x in raw_hub):
                    items_s = [x.strip() for x in raw_hub if x.strip()]
                    if items_s:
                        extra = f" +{len(items_s) - 6} more" if len(items_s) > 6 else ""
                        hub_text = f"MCP Hub: {', '.join(items_s[:6])}{extra}."
                else:
                    hub_servers = [x for x in raw_hub if isinstance(x, dict)]
            elif isinstance(raw_hub, dict) and isinstance(raw_hub.get("servers"), list):
                hub_servers = [x for x in raw_hub["servers"] if isinstance(x, dict)]
            elif mcp_hub is not None:
                sum_fn = getattr(mcp_hub, "get_ui_summary", None)
                if callable(sum_fn):
                    try:
                        summary = sum_fn()
                        if isinstance(summary, dict) and isinstance(summary.get("servers"), list):
                            hub_servers = [x for x in summary["servers"] if isinstance(x, dict)]
                    except Exception:
                        hub_servers = []
            enabled_srv = [s for s in hub_servers if s.get("enabled", True)] if not hub_text else []
            if enabled_srv:
                descs: list[str] = []
                has_cat = False
                for s in enabled_srv[:6]:
                    sname = str(s.get("name") or "").strip()
                    smode = str(s.get("mode") or "direct").strip()
                    tcnt = s.get("tool_count")
                    if tcnt is None and isinstance(s.get("cached_tools"), list):
                        tcnt = len(s["cached_tools"])
                    if smode == "catalog":
                        has_cat = True
                    if sname:
                        descs.append(f"{sname}({smode}{f', {tcnt}t' if tcnt is not None else ''})")
                extra = f" +{len(enabled_srv) - 6} more" if len(enabled_srv) > 6 else ""
                cat_hint = " (use mcp_hub_search/mcp_hub_call for catalog servers)" if has_cat else ""
                if descs:
                    hub_text = f"MCP Hub: {', '.join(descs)}{extra}{cat_hint}."
        if hub_text:
            parts.append(hub_text)
            parts.append(
                "Bridged MCP Hub calls >40s auto-promote to background hub_* jobs without cancelling; poll via job_status(wait_sec=15) or pass wait_sec=0 to mcp_hub_call."
            )

        spec_includes = "['tree','git','runtime','ports','hub','memory']" if eff_builtin_memory else "['tree','git','runtime','ports','hub']"
        parts.append(
            f"Orient in 1 call via workspace_spec(include={spec_includes}); batch via files_search_batch / files_read_batch; use files_outline or files_read(symbol='...') on large files."
        )
        ext_mem_raw = st.get("external_memory_servers")
        ext_mem = [str(x).strip() for x in ext_mem_raw if str(x).strip()] if isinstance(ext_mem_raw, list) else []
        ext_mem_label = ", ".join(ext_mem[:3])
        if eff_builtin_memory:
            if ext_mem:
                collab_suffix = " Use collab_board quietly for handoffs/reviews." if eff_collab else ""
                parts.append(
                    f"External memory server(s) detected in MCP Hub ({ext_mem_label}): avoid split-brain dual writes (keep personal memory there or disable built-in memory in /ui).{collab_suffix}"
                )
            elif eff_collab:
                parts.append(
                    "Persist approved rules/decisions via memory_manage; use collab_board quietly for handoffs, reviews, and advisory leases."
                )
            else:
                parts.append("Persist approved rules/decisions via memory_manage.")
        else:
            if ext_mem:
                collab_suffix = " Use collab_board quietly for cross-client handoffs, findings, and advisory leases." if eff_collab else ""
                parts.append(
                    f"Built-in memory disabled (delegated to external memory MCP: {ext_mem_label}).{collab_suffix}"
                )
            elif eff_collab:
                parts.append(
                    "Use collab_board quietly for cross-client handoffs, findings, and advisory leases."
                )
        beacon = st.get("handoff_beacon")
        if eff_collab and isinstance(beacon, dict):
            if beacon.get("has_handoff") and beacon.get("handoff_seq"):
                h_seq = beacon["handoff_seq"]
                h_auth = str(beacon.get("handoff_author") or "agent")[:48]
                h_scope = str(beacon.get("handoff_scope") or "global")[:64]
                h_age = int(beacon.get("handoff_age_min") or 0)
                act_n = int(beacon.get("recent_activity_count") or 0)
                parts.append(
                    f"Active handoff available (#{h_seq} by {h_auth} on {h_scope}, {h_age}m ago; {act_n} recent actions): "
                    "if the user asks to continue prior work, call collab_board(action='resume') first."
                )
            elif int(beacon.get("recent_activity_count") or 0) > 0:
                act_n = int(beacon.get("recent_activity_count") or 0)
                l_actor = str(beacon.get("last_actor") or "agent")[:48]
                l_scope = str(beacon.get("last_scope") or "global")[:64]
                l_age = int(beacon.get("last_age_min") or 0)
                parts.append(
                    f"Recent local activity detected ({act_n} actions, latest by {l_actor} on {l_scope}, {l_age}m ago): "
                    "if the user asks to continue prior work, call collab_board(action='resume') first."
                )
        if eff_ro:
            parts.append("READ-ONLY mode (writes/shell disabled).")
        else:
            parts.append(
                "Edit with files_patch(verify='...', rollback_on_fail=true) / files_write / files_move / files_delete; "
                "roll back via checkpoints_manage; run tools via exec_tool(compact=true) or job_submit(wait_sec=25)/job_status(wait_sec=15)."
            )
            if st.get("is_broad_workspace") and (eff_builtin_memory or eff_collab):
                target_lbl = (
                    "memory_manage/collab_board"
                    if (eff_builtin_memory and eff_collab)
                    else ("memory_manage" if eff_builtin_memory else "collab_board")
                )
                parts.append(
                    f"Workspace is a broad drive root: pass explicit 'project:<repo>' scope to {target_lbl} (never bare drive)."
                )
            if eff_shell:
                proc_seg = ", proc_manage(wait_sec=25, wait_pattern=...)" if eff_procs else ""
                parts.append(
                    f"Power mode: shell_exec (<=30s), job_submit(tool='shell', wait_sec=25){proc_seg}. "
                    "NEVER run sleep; use wait_sec/wait_pattern."
                )
                d_clis = st.get("desktop_clis")
                if isinstance(d_clis, list) and "agent-desktop" in d_clis:
                    parts.append("Desktop CLI on PATH: agent-desktop (quote '@ref' in PowerShell).")
            else:
                parts.append("NEVER run sleep; use job_submit/job_status wait_sec (<=25s).")
            if eff_desktop:
                parts.append("desktop_handoff enabled.")

        _MAX_INSTR_CHARS = 1400
        joined = " ".join(parts)
        if len(joined) > _MAX_INSTR_CHARS:
            # Drop lower-priority verbose segments first (keeping identity, handoff beacon,
            # external-memory notice, broad-root guardrail, and Power mode / anti-sleep intact).
            def _seg_priority(seg: str, idx: int) -> int:
                if idx == 0:
                    return 0
                if seg.startswith(("Power mode:", "NEVER run sleep", "READ-ONLY mode", "Workspace is a broad drive root")):
                    return 0
                if seg.startswith(("Active handoff available", "Recent local activity detected")):
                    return 0
                if "external memory" in seg.lower() or "auto-promote to background hub_* jobs" in seg:
                    return 1
                if seg.startswith(("Edit with files_patch", "Orient in 1 call")):
                    return 2
                return 3

            indexed = list(enumerate(parts))
            # Greedily keep highest-priority segments within budget, then restore original order.
            selected_idxs: set[int] = set()
            used = 0
            for idx_s, seg in sorted(indexed, key=lambda pair: (_seg_priority(pair[1], pair[0]), pair[0])):
                add = len(seg) + (1 if selected_idxs else 0)
                if used + add <= _MAX_INSTR_CHARS:
                    selected_idxs.add(idx_s)
                    used += add
            joined = " ".join(seg for idx_s, seg in indexed if idx_s in selected_idxs)[:_MAX_INSTR_CHARS]
        return joined

    async def _handle_jsonrpc_message(
        orig_request: Request,
        msg: Any,
    ) -> tuple[dict[str, Any] | None, str | None, str | None]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}, None, None

        method = msg["method"]
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        has_id = "id" in msg
        req_id = msg.get("id")

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None, None, None

        if method == "ping":
            return ({"jsonrpc": "2.0", "id": req_id, "result": {}} if has_id else None), None, None

        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "").strip()
            neg_ver = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else SUPPORTED_MCP_VERSIONS[0]
            session_id = f"lagk_mcp_{secrets.token_hex(16)}"
            _remember_issued_session(session_id)
            _remember_session_client_name(orig_request, session_id, params)
            st = _runtime_state()
            result = {
                "protocolVersion": neg_ver,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION},
                "instructions": _build_initialize_instructions(st),
            }
            return ({"jsonrpc": "2.0", "id": req_id, "result": result} if has_id else None), session_id, neg_ver

        if method == "tools/list":
            st = _capability_state()
            eff_defs = _build_effective_tool_defs(st)
            return ({"jsonrpc": "2.0", "id": req_id, "result": {"tools": eff_defs}} if has_id else None), None, None

        if method == "tools/call":
            tname = str(params.get("name") or "").strip()
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            if not tname or not isinstance(targs, dict):
                err = {"code": -32602, "message": "tools/call requires string 'name' and object 'arguments'"}
                return ({"jsonrpc": "2.0", "id": req_id, "error": err} if has_id else None), None, None
            tool_res = await _call_mcp_tool(orig_request, tname, targs)
            return ({"jsonrpc": "2.0", "id": req_id, "result": tool_res} if has_id else None), None, None

        return (
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            if has_id
            else None
        ), None, None

    def _mcp_auth_challenge(request: Request, err_resp: JSONResponse) -> JSONResponse:
        for k, v in _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS").items():
            err_resp.headers[k] = v
        if err_resp.status_code == 401:
            base = _public_base_url(request)
            err_resp.headers["WWW-Authenticate"] = (
                f'Bearer realm="local-agent-gateway", resource_metadata="{base}/.well-known/oauth-protected-resource"'
            )
        return err_resp

    _unauth_audit_lock = threading.Lock()
    _unauth_audit_last: dict[str, float] = {}

    def _audit_unauth_discovery(request: Request) -> None:
        ip = client_ip(request)
        now = time.monotonic()
        with _unauth_audit_lock:
            last = _unauth_audit_last.get(ip, 0.0)
            if now - last < 60.0:
                return
            if len(_unauth_audit_last) >= 256:
                cutoff = now - 60.0
                for k in [k for k, v in _unauth_audit_last.items() if v < cutoff]:
                    _unauth_audit_last.pop(k, None)
                if len(_unauth_audit_last) >= 256:
                    _unauth_audit_last.clear()
            _unauth_audit_last[ip] = now
        audit_event(ip, request.method, "/mcp", 401, {"reason": "unauth_discovery"})

    def _unauth_discovery_401(request: Request, *, head_only: bool = False) -> Response:
        _audit_unauth_discovery(request)
        base = _public_base_url(request)
        hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
        hdrs["WWW-Authenticate"] = (
            f'Bearer realm="local-agent-gateway", resource_metadata="{base}/.well-known/oauth-protected-resource"'
        )
        hdrs["Cache-Control"] = "no-store"
        if head_only:
            return Response(status_code=401, headers=hdrs)
        return JSONResponse(
            {
                "ok": False,
                "error": "Unauthorized",
                "hint": "Authenticate via OAuth 2.1 or Authorization: Bearer <TASK_GATEWAY_TOKEN>.",
            },
            status_code=401,
            headers=hdrs,
        )

    def _resolve_protocol_version_header(request: Request, negotiated: str | None = None) -> str:
        if negotiated:
            return negotiated
        req_hdr = (request.headers.get("mcp-protocol-version") or "").strip()
        if req_hdr in SUPPORTED_MCP_VERSIONS:
            return req_hdr
        return SUPPORTED_MCP_VERSIONS[0]

    async def handle_mcp_post(request: Request) -> Response:
        # Unauthenticated discovery probes (missing Authorization header) return 401 + RFC 9728
        # WWW-Authenticate WITHOUT calling check_auth/record_auth_failure so clients never self-429.
        if not request.headers.get("authorization", "").strip():
            return _unauth_discovery_401(request)
        _attach_session_client_name(request)
        ok, err = await _run_check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        if _capability_state().get("setup_required"):
            audit_event(client_ip(request), "POST", "/mcp", 503, {"reason": "setup_required"})
            return _no_store_json(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32000,
                        "message": f"Gateway setup required: open http://127.0.0.1:{bind_port}/ui to choose a workspace first.",
                    },
                },
                status_code=503,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        ip = client_ip(request)
        t0 = time.monotonic()
        try:
            raw_body = await _read_bounded_bytes(request, max_body_bytes)
            if not raw_body.strip():
                raise ValueError("Empty JSON-RPC body")
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            status = 413 if "exceeds" in str(exc).lower() else 400
            audit_event(ip, "POST", "/mcp", status, {"reason": "invalid_json_body"})
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                status_code=status,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )

        out_headers: dict[str, str] = {"Cache-Control": "no-store"}
        out_headers.update(_cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS"))
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""

        if isinstance(payload, list):
            if not payload or len(payload) > 20:
                audit_event(ip, "POST", "/mcp", 400, {"reason": "invalid_batch_size"})
                return _no_store_json(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch must contain 1..20 requests"}},
                    status_code=400,
                    request=request,
                    allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
                )
            responses: list[dict[str, Any]] = []
            neg_ver_batch: str | None = None
            try:
                for item in payload:
                    resp_obj, new_sid, neg_ver = await _handle_jsonrpc_message(request, item)
                    if new_sid:
                        out_headers["Mcp-Session-Id"] = new_sid
                    if neg_ver:
                        neg_ver_batch = neg_ver
                    if resp_obj is not None:
                        responses.append(resp_obj)
            except Exception as exc:
                log.exception("Unhandled error in MCP batch request")
                audit_event(ip, "POST", "/mcp", 500, {"batch": len(payload), "error": type(exc).__name__})
                return _no_store_json(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
                    status_code=500,
                    request=request,
                    allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
                )
            if existing_sid and "Mcp-Session-Id" not in out_headers:
                out_headers["Mcp-Session-Id"] = existing_sid
            out_headers["MCP-Protocol-Version"] = _resolve_protocol_version_header(request, neg_ver_batch)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            audit_event(ip, "POST", "/mcp", 202 if not responses else 200, {"batch": len(payload), "elapsed_ms": elapsed_ms})
            if not responses:
                return Response(status_code=202, headers=out_headers)
            return JSONResponse(responses, status_code=200, headers=out_headers)

        method_name = payload.get("method", "unknown") if isinstance(payload, dict) else "invalid"

        # Streamable HTTP (MCP 2025-11-25) notifications/progress heartbeat streaming:
        # Activated strictly when the client supplies params._meta.progressToken on a single
        # tools/call request AND accepts text/event-stream (zero change for plain JSON callers).
        progress_token: str | int | None = None
        if (
            isinstance(payload, dict)
            and method_name == "tools/call"
            and "id" in payload
            and isinstance(payload.get("params"), dict)
        ):
            meta_obj = payload["params"].get("_meta")
            if isinstance(meta_obj, dict):
                raw_pt = meta_obj.get("progressToken")
                if isinstance(raw_pt, int) and not isinstance(raw_pt, bool):
                    progress_token = raw_pt
                elif isinstance(raw_pt, str) and 1 <= len(raw_pt.strip()) <= 128:
                    progress_token = raw_pt.strip()

        accept_hdr = (request.headers.get("accept") or "").lower()
        wants_sse = "text/event-stream" in accept_hdr
        is_sse_progress = bool(progress_token is not None and wants_sse)
        if hasattr(request, "state"):
            request.state.mcp_sse_progress = is_sse_progress
        if is_sse_progress:
            tool_label = str((payload.get("params") or {}).get("name") or "tool")[:64]
            if existing_sid:
                out_headers["Mcp-Session-Id"] = existing_sid
            out_headers["MCP-Protocol-Version"] = _resolve_protocol_version_header(request, None)
            out_headers["X-Accel-Buffering"] = "no"
            out_headers["Connection"] = "keep-alive"

            raw_interval = (request.headers.get("x-gembridge-progress-interval") or "").strip()
            try:
                interval_s = max(0.05, min(10.0, float(raw_interval))) if raw_interval else 3.0
            except ValueError:
                interval_s = 3.0

            async def _sse_progress_stream():
                task = asyncio.create_task(_handle_jsonrpc_message(request, payload))
                step = 0
                try:
                    while not task.done():
                        if shutdown_event is not None and shutdown_event.is_set():
                            task.cancel()
                            break
                        done_set, _ = await asyncio.wait({task}, timeout=interval_s)
                        if done_set:
                            break
                        if await request.is_disconnected():
                            task.cancel()
                            break
                        step += 1
                        elapsed_s = round(time.monotonic() - t0, 1)
                        note = {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": progress_token,
                                "progress": step,
                                "message": f"Running {tool_label} ({elapsed_s}s elapsed)...",
                            },
                        }
                        yield f"event: message\ndata: {_compact_json(note)}\n\n"

                    if task.cancelled():
                        return
                    try:
                        resp_obj_s, _new_sid_s, _neg_ver_s = await task
                    except asyncio.CancelledError:
                        return
                    except Exception as exc:
                        log.exception("Unhandled error in streaming MCP request method=%s", method_name)
                        audit_event(ip, "POST", "/mcp", 500, {"method": str(method_name)[:64], "stream": True, "error": type(exc).__name__})
                        err_frame = {
                            "jsonrpc": "2.0",
                            "id": payload.get("id"),
                            "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"},
                        }
                        yield f"event: message\ndata: {_compact_json(err_frame)}\n\n"
                        return

                    elapsed_ms_s = int((time.monotonic() - t0) * 1000)
                    audit_event(
                        ip,
                        "POST",
                        "/mcp",
                        200,
                        {"method": str(method_name)[:64], "tool": tool_label, "stream": True, "progress_ticks": step, "elapsed_ms": elapsed_ms_s},
                    )
                    if resp_obj_s is not None:
                        yield f"event: message\ndata: {_compact_json(resp_obj_s)}\n\n"
                finally:
                    if not task.done():
                        task.cancel()
                        try:
                            await task
                        except BaseException:
                            pass

            return StreamingResponse(
                _sse_progress_stream(),
                status_code=200,
                headers=out_headers,
                media_type="text/event-stream",
            )

        try:
            resp_obj, new_sid, neg_ver = await _handle_jsonrpc_message(request, payload)
        except Exception as exc:
            log.exception("Unhandled error in MCP request method=%s", method_name)
            audit_event(ip, "POST", "/mcp", 500, {"method": str(method_name)[:64], "error": type(exc).__name__})
            req_id = payload.get("id") if isinstance(payload, dict) else None
            return _no_store_json(
                {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
                status_code=500,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        if new_sid:
            out_headers["Mcp-Session-Id"] = new_sid
        elif existing_sid:
            out_headers["Mcp-Session-Id"] = existing_sid
        out_headers["MCP-Protocol-Version"] = _resolve_protocol_version_header(request, neg_ver)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        audit_event(ip, "POST", "/mcp", 202 if resp_obj is None else 200, {"method": str(method_name)[:64], "elapsed_ms": elapsed_ms})
        if resp_obj is None:
            return Response(status_code=202, headers=out_headers)
        return JSONResponse(resp_obj, status_code=200, headers=out_headers)

    async def handle_mcp_get(request: Request) -> Response:
        if not request.headers.get("authorization", "").strip():
            return _unauth_discovery_401(request, head_only=(request.method == "HEAD"))
        _attach_session_client_name(request)
        ok, err = await _run_check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)

        cors = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
        if request.method == "HEAD":
            hdrs = dict(cors)
            hdrs["Cache-Control"] = "no-store"
            hdrs["MCP-Protocol-Version"] = _resolve_protocol_version_header(request)
            return Response(status_code=200, headers=hdrs)

        accept = (request.headers.get("accept") or "").lower()
        if accept and "text/event-stream" not in accept and "*/*" not in accept:
            audit_event(client_ip(request), "GET", "/mcp", 405, {"reason": "accept_not_sse"})
            hdrs = dict(cors)
            hdrs["Allow"] = "POST, GET, HEAD, DELETE, OPTIONS"
            hdrs["Cache-Control"] = "no-store"
            return Response(status_code=405, headers=hdrs)

        ip = client_ip(request)
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
        session_key = f"sid:{existing_sid}" if existing_sid else f"ip:{ip}"

        queue = notify_hub.subscribe(session_key)
        if queue is None:
            audit_event(ip, "GET", "/mcp", 429, {"reason": "sse_stream_cap_reached"})
            return _no_store_json(
                {"ok": False, "error": "Too many concurrent MCP SSE streams"},
                status_code=429,
                headers={"Retry-After": "5"},
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )

        sse_headers = dict(cors)
        sse_headers.update(
            {
                "Cache-Control": "no-cache, no-store",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
                "MCP-Protocol-Version": _resolve_protocol_version_header(request),
            }
        )
        if existing_sid:
            sse_headers["Mcp-Session-Id"] = existing_sid

        async def _sse_stream():
            try:
                yield ": connected\n\n"
                while True:
                    if shutdown_event is not None and shutdown_event.is_set():
                        break
                    if await request.is_disconnected():
                        break

                    get_task = asyncio.create_task(queue.get())
                    wait_tasks: list[asyncio.Task[Any]] = [get_task]
                    sd_task: asyncio.Task[Any] | None = None
                    if shutdown_event is not None:
                        sd_task = asyncio.create_task(shutdown_event.wait())
                        wait_tasks.append(sd_task)

                    done: set[asyncio.Task[Any]] = set()
                    pending: set[asyncio.Task[Any]] = set(wait_tasks)
                    try:
                        done, pending = await asyncio.wait(
                            wait_tasks,
                            timeout=SSE_PING_INTERVAL_S,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    finally:
                        to_cancel = [t for t in pending if not t.done()]
                        for t in to_cancel:
                            t.cancel()
                        if to_cancel:
                            try:
                                await asyncio.gather(*to_cancel, return_exceptions=True)
                            except asyncio.CancelledError:
                                pass

                    if not done:
                        if await request.is_disconnected():
                            break
                        yield ": ping\n\n"
                        continue

                    if sd_task is not None and sd_task in done:
                        break

                    if get_task in done:
                        item = get_task.result()
                        if item is None:
                            break
                        yield f"event: message\ndata: {item}\n\n"
            except asyncio.CancelledError:
                pass
            finally:
                notify_hub.unsubscribe(queue)

        audit_event(ip, "GET", "/mcp", 200, {"stream": "sse"})
        return _ManagedSSEResponse(
            _sse_stream(),
            media_type="text/event-stream",
            headers=sse_headers,
            on_cleanup=lambda: notify_hub.unsubscribe(queue),
        )

    _unauth_delete_rate_lock = threading.Lock()
    _unauth_delete_hits: dict[str, collections.deque[float]] = {}
    _unauth_delete_audit_lock = threading.Lock()
    _unauth_delete_audit_last: dict[str, float] = {}

    def _is_unauth_delete_rate_limited(ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - UNAUTH_DELETE_RATE_WINDOW_S
        with _unauth_delete_rate_lock:
            dq = _unauth_delete_hits.get(ip)
            if dq is None:
                if len(_unauth_delete_hits) >= 1024:
                    stale_ips = [k for k, v in _unauth_delete_hits.items() if not v or v[-1] < cutoff]
                    for k in stale_ips:
                        _unauth_delete_hits.pop(k, None)
                    if len(_unauth_delete_hits) >= 1024:
                        _unauth_delete_hits.clear()
                dq = collections.deque()
                _unauth_delete_hits[ip] = dq
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= UNAUTH_DELETE_MAX_PER_WINDOW:
                return True
            dq.append(now)
            return False

    def _audit_unauth_delete_noop(ip: str) -> None:
        now = time.monotonic()
        with _unauth_delete_audit_lock:
            last = _unauth_delete_audit_last.get(ip)
            if last is not None and now - last < 60.0:
                return
            if len(_unauth_delete_audit_last) >= 256:
                cutoff = now - 60.0
                for k in [k for k, v in _unauth_delete_audit_last.items() if v < cutoff]:
                    _unauth_delete_audit_last.pop(k, None)
                if len(_unauth_delete_audit_last) >= 256:
                    _unauth_delete_audit_last.clear()
            _unauth_delete_audit_last[ip] = now
        audit_event(ip, "DELETE", "/mcp", 204, {"unauth_teardown": True, "closed_streams": 0})

    async def handle_mcp_delete(request: Request) -> Response:
        if not request.headers.get("authorization", "").strip():
            raw_sid = request.headers.get("mcp-session-id", "").strip()
            if not _SERVER_ISSUED_SESSION_ID_RE.match(raw_sid):
                return _unauth_discovery_401(request)
            ip = client_ip(request)
            if is_ip_rate_limited(ip) or _is_unauth_delete_rate_limited(ip):
                return _no_store_json(
                    {"ok": False, "error": "Too many requests"},
                    status_code=429,
                    headers={"Retry-After": "60"},
                    request=request,
                    allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
                )
            closed = 0
            if _consume_issued_session(raw_sid):
                _forget_session_by_id(raw_sid)
                closed = notify_hub.close_session(f"sid:{raw_sid}", sid_only=True)
            if closed > 0:
                audit_event(ip, "DELETE", "/mcp", 204, {"unauth_teardown": True, "closed_streams": closed})
            else:
                _audit_unauth_delete_noop(ip)
            hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
            hdrs["Cache-Control"] = "no-store"
            return Response(status_code=204, headers=hdrs)
        _attach_session_client_name(request)
        ok, err = await _run_check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
        if existing_sid:
            _forget_session_by_id(existing_sid)
            _consume_issued_session(existing_sid)
        closed = notify_hub.close_session(existing_sid) if existing_sid else 0
        audit_event(client_ip(request), "DELETE", "/mcp", 200, {"session_id": existing_sid, "closed_streams": closed})
        return _no_store_json({"ok": True, "closed_streams": closed}, request=request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")

    oauth_routes = build_oauth_routes(
        oauth_store=oauth_store,
        workspace_root=workspace_root,
        public_url_configured=public_url_configured,
        bind_port=bind_port,
        trusted_proxy_hops=trusted_proxy_hops,
        api_token=api_token,
        record_auth_failure=record_auth_failure,
        is_ip_rate_limited=is_ip_rate_limited,
        client_ip=client_ip,
        audit_event=audit_event,
        allow_shell=allow_shell,
        read_only=read_only,
        get_runtime_state=_capability_state,
        tool_count_fn=lambda sh, ro, desk: len(
            list_effective_tool_names(
                allow_shell=sh,
                read_only=ro,
                allow_desktop_handoff=desk,
                builtin_memory=bool(_capability_state().get("builtin_memory_enabled", True)),
                disabled_toolsets=tuple(_capability_state().get("disabled_toolsets") or ()),
            )
        ),
    )
    mcp_routes = [
        Route("/mcp", handle_mcp_post, methods=["POST"]),
        Route("/mcp", handle_mcp_get, methods=["GET", "HEAD"]),
        Route("/mcp", handle_mcp_delete, methods=["DELETE"]),
        Route("/mcp", _preflight_handler("POST, GET, HEAD, DELETE, OPTIONS"), methods=["OPTIONS"]),
    ]
    return [*oauth_routes, *mcp_routes]
