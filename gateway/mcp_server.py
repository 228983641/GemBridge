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
MCP_SERVER_VERSION = str(_PKG_VERSION or "0.8.0")

SSE_MAX_GLOBAL_STREAMS = 8
SSE_MAX_SESSION_STREAMS = 2
SSE_PING_INTERVAL_S = 15.0

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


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
        with self._lock:
            if len(self._subscribers) >= self.max_global:
                return None
            sess_count = sum(1 for _, _, sk in self._subscribers if sk == session_key)
            if sess_count >= self.max_per_session:
                return None
            self._subscribers.append((loop, q, session_key))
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

    def close_session(self, session_id: str) -> int:
        key = (session_id or "").strip()
        if not key:
            return 0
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
        "description": "Return workspace root, OS/shell dialect, active search engine ('rg' or built-in 'python'), allowlisted tools, and size/timeout limits. Pass include=['tree','git','runtime','ports','hub'] for 1-shot cold-start orientation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include": {
                    "type": "array",
                    "maxItems": 5,
                    "items": {"type": "string", "enum": ["tree", "git", "runtime", "ports", "hub"]},
                    "description": "Optional extra orientation sections gathered concurrently (bounded 1.5s/section): 'tree' (BFS shallow listing; depth 1 on broad drive roots, depth 2 on project roots), 'git' (branch/status/commits), 'runtime' (active procs, recent jobs & desktop CLIs), 'ports' (safe loopback dev listeners excluding gateway port), 'hub' (enabled bridged MCP servers).",
                },
                "tree_max_entries": {
                    "type": "integer",
                    "minimum": 10,
                    "maximum": 120,
                    "description": "Optional max entries for the 'tree' section (default 60, range 10..120).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Workspace Spec", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_list",
        "description": "List directories and files inside the jailed workspace or an @mount alias (excludes .git, secrets, and heavy build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative directory path inside workspace or '@mount/...' (default '.').", "default": "."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "description": "Traversal depth 1..4 (default 2).", "default": 2},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_glob",
        "description": "Fast recursive filename/path glob search inside the workspace or @mount alias (e.g. '**/*.py', 'src/**/*.{ts,tsx}'; excludes .git, secrets, and heavy build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Glob pattern such as '**/*.py' or 'src/**/*.{ts,tsx}'."},
                "path": {"type": "string", "description": "Base directory inside workspace or '@mount' (default '.').", "default": "."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Glob Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search",
        "description": "Regex search across workspace files (uses ripgrep when installed, or built-in pure-Python fallback automatically; excludes .git and secrets). Supports output_mode ('content', 'files_with_matches', 'count') and context_lines (0..3). Prefer files_search_batch for multiple queries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regular expression pattern to search for."},
                "path": {"type": "string", "description": "Relative directory or file inside workspace or '@mount/...' (default '.').", "default": "."},
                "glob": {"type": "string", "description": "Optional filename/path glob filter (e.g. '*.py', 'src/**/*.{ts,tsx}').", "default": ""},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "output_mode": {
                    "type": "string",
                    "enum": ["content", "files_with_matches", "count"],
                    "default": "content",
                    "description": "Result format: 'content' (matching lines), 'files_with_matches' (matching file paths only), or 'count' (match count per file).",
                },
                "context_lines": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 3,
                    "default": 0,
                    "description": "Optional surrounding context lines (0..3) when output_mode='content'.",
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Search Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search_batch",
        "description": "Run 1..8 workspace search, glob, or outline queries concurrently in a single MCP roundtrip with per-item error isolation, secret redaction, and a shared output budget. Prefer this over sequential files_search/files_glob/files_outline calls.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "description": "Ordered batch of 1..8 search, glob, or outline queries executed concurrently.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {
                                "type": "string",
                                "enum": ["search", "glob", "outline"],
                                "default": "search",
                                "description": "Query kind: 'search' (regex content search), 'glob' (filename glob), or 'outline' (symbol outline of a file).",
                            },
                            "pattern": {"type": "string", "description": "Regex or glob pattern (required for type='search' or 'glob')."},
                            "path": {"type": "string", "default": ".", "description": "Relative directory or file inside workspace or '@mount/...' (default '.')."},
                            "glob": {"type": "string", "default": "", "description": "Optional filename/path glob filter for type='search'."},
                            "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30},
                            "case_sensitive": {"type": "boolean", "description": "Optional case-sensitivity toggle for type='search'."},
                            "output_mode": {
                                "type": "string",
                                "enum": ["content", "files_with_matches", "count"],
                                "default": "content",
                                "description": "Result format for type='search'.",
                            },
                            "context_lines": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": 3,
                                "default": 0,
                                "description": "Optional surrounding context lines (0..3) for type='search' with output_mode='content'.",
                            },
                        },
                        "additionalProperties": False,
                    },
                },
                "max_total_chars": {
                    "type": "integer",
                    "minimum": 2000,
                    "maximum": 120000,
                    "default": 60000,
                    "description": "Shared maximum character budget across all query results in the batch.",
                },
            },
            "required": ["queries"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Search/Glob/Outline", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_outline",
        "description": "Extract classes, functions, methods, headings, or top-level keys with exact line numbers from a workspace file (Python AST + TS/JS/Go/Rust/Markdown/JSON/YAML). Use before files_read on large files to save roundtrips.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace or '@mount/...'."},
                "max_symbols": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Outline Code Symbols", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read",
        "description": "Read a line slice of a text file inside the workspace (up to 800 lines/call, with pagination cursors, optional line_numbers prefixing, and secret redaction).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace or '@mount/...'."},
                "start_line": {"type": "integer", "minimum": 1, "default": 1},
                "end_line": {"type": "integer", "minimum": 1, "default": 200},
                "line_numbers": {"type": "boolean", "default": False, "description": "Set true to prefix each returned line with 'L<n>: '."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read File Slice", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_batch",
        "description": "Read up to 10 workspace file slices in a single MCP roundtrip (total 2000 lines budget, per-item error isolation, optional line_numbers, & secret redaction). Prefer this when inspecting multiple files.",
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
                            "path": {"type": "string", "description": "Relative file path inside workspace or '@mount/...'."},
                            "start_line": {"type": "integer", "minimum": 1, "default": 1},
                            "end_line": {"type": "integer", "minimum": 1, "default": 120},
                            "line_numbers": {"type": "boolean", "description": "Optional per-item override to prefix lines with 'L<n>: '."},
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "line_numbers": {"type": "boolean", "default": False, "description": "Set true to prefix returned lines with 'L<n>: ' across batch items."},
            },
            "required": ["items"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Read File Slices", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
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
        "description": "Apply exact surgical text replacements to one existing file (`path` + `edits`) or atomically across multiple files (`files: [{path, edits}]`, up to 20 files with rollback on mid-commit failure) inside the workspace (up to 4 MiB/file, EOL/BOM preserved). Optionally run an inline `verify` check (e.g. `verify='pytest tests/test_foo.py -q'` or `{tool, args}`) in the same roundtrip with compacted output and optional `rollback_on_fail=true`. Prefer this over files_write for existing files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path inside workspace or '@mount/...' (single-file mode)."},
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Ordered exact text replacements for single-file mode.",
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
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "Multi-file atomic patch batch (up to 20 files): validates all edits in memory before writing and rolls back on mid-commit failure.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "Relative file path inside workspace or '@mount/...'."},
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
                },
                "verify": {
                    "description": "Optional post-patch verification check executed in the same call: either a command string (e.g. 'pytest tests/test_x.py -q') or structured object {'tool': 'pytest', 'args': ['-q'], 'cwd': '.'}. Pre-validated before writing files.",
                },
                "verify_cwd": {"type": "string", "default": ".", "description": "Working directory inside workspace for inline verify (default '.')."},
                "verify_timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20, "description": "Timeout in seconds for inline verify (1..30)."},
                "rollback_on_fail": {"type": "boolean", "default": False, "description": "When true, automatically restore the pre-patch checkpoint if inline verify exits non-zero or times out."},
                "compact": {"type": "boolean", "default": True, "description": "Compact inline verify test/build output into a high-signal summary (default true)."},
                "max_verify_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000, "description": "Max characters for compacted inline verify output (300..16000)."},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Patch Workspace File(s)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_write",
        "description": "Create or overwrite a text file inside the workspace (up to 2 MiB; set overwrite=true to replace an existing file).",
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
        "description": "Delete a regular file, an empty directory (allow_empty_dir=true), or recursively delete a non-empty subdirectory (recursive=true, auto-checkpointed) strictly inside the workspace. Workspace root and protected/sensitive files remain blocked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file or directory path inside workspace or '@mount/...'."},
                "allow_empty_dir": {"type": "boolean", "default": False, "description": "Set true to remove an empty directory."},
                "recursive": {"type": "boolean", "default": False, "description": "Set true to recursively remove a non-empty directory inside the workspace (auto-checkpointed)."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Delete Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "local_http_check",
        "description": "Probe a local loopback dev server strictly at http://127.0.0.1:<port><path> (ports 1024..65535 excluding the gateway port itself; no redirects, SSRF-proof, redacted output).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "minimum": 1024, "maximum": 65535, "description": "Local loopback port (e.g. 3000, 5173, 8000)."},
                "path": {"type": "string", "default": "/", "description": "Request path starting with '/' (e.g. '/health' or '/api/status')."},
                "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"description": "Optional request payload for POST/PUT/PATCH/DELETE (JSON object/array or string, <=64 KiB)."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 15, "default": 5},
            },
            "required": ["port"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Probe Local Dev Server", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "exec_tool",
        "description": "Run a short synchronous allowlisted tool inside the workspace (<=30s): git (safe subcommands; guarded non-force 'git push' allowed in Power mode only, blocking force/delete/mirror on protected branches), rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, or wt. Use job_submit for commands >15s.",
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
                "compact": {"type": "boolean", "default": False, "description": "When true, distill verbose test/build output into a high-signal failure/pass summary to save context tokens."},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Run Allowlisted Tool", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_submit",
        "description": "Submit a long-running allowlisted build/test command asynchronously (<=600s) so MCP calls never time out. Pass wait_sec=25 (0..25) to get the result in one call if it finishes quickly, then poll with job_status(job_id, wait_sec=25) instead of sleeping in shell_exec.",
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
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "Optional initial long-poll wait in seconds (0..25). Wakes immediately on job completion."},
                "compact": {"type": "boolean", "default": False, "description": "When true and the job completes during wait_sec, distill verbose test/build logs into a compact high-signal summary."},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Submit Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_status",
        "description": "Poll live streaming status and redacted stdout/stderr of an asynchronous background job. Set wait_sec (up to 25) to long-poll and wake immediately when the job finishes instead of sleeping in shell_exec; pass stdout_offset/stderr_offset for incremental delta logs or compact=true on completed test runs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job ID returned by job_submit."},
                "tail_chars": {"type": "integer", "minimum": 100, "maximum": 32000, "description": "Optional trailing character window for live logs."},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "Optional long-poll wait in seconds (0..25). Wakes immediately as soon as the job reaches a terminal state."},
                "stdout_offset": {"type": "integer", "minimum": 0, "description": "Optional character offset to fetch only new stdout delta since the previous poll."},
                "stderr_offset": {"type": "integer", "minimum": 0, "description": "Optional character offset to fetch only new stderr delta since the previous poll."},
                "compact": {"type": "boolean", "default": False, "description": "When true on a finished job (without offsets), return a compacted high-signal summary of test/build logs."},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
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
    {
        "name": "checkpoints_manage",
        "description": "List, inspect diffs, or atomically restore automatic pre-mutation file checkpoints created before files_patch, files_write, files_move, or files_delete.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "diff", "restore"],
                    "description": "list: list recent checkpoints; diff: inspect unified diff for cp_id; restore: atomically roll back files captured in cp_id.",
                },
                "cp_id": {
                    "type": "string",
                    "description": "Checkpoint ID (required for action='diff' or 'restore').",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "Maximum number of checkpoints to return for action='list' (default 20).",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Manage File Checkpoints", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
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


MCP_PROC_TOOL_DEFINITION: dict[str, Any] = {
    "name": "proc_manage",
    "description": (
        "Start, read, write stdin / Ctrl+C, list, or stop long-lived workspace-jailed background processes "
        "(dev servers, watchers, REPLs) in Power mode. Separate from async /jobs; supports optional "
        "ready_pattern or wait_port polling on start, incremental cursor reads, and wait_sec/wait_pattern long-polling "
        "on read (0..25s) and write (0..15s) instead of sleeping."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["start", "read", "write", "list", "stop"],
                "description": "Operation to perform on managed persistent processes.",
            },
            "command": {"type": "string", "description": "Shell command to launch (required for action='start')."},
            "cwd": {"type": "string", "default": ".", "description": "Relative working directory inside workspace or '@mount/...' (for action='start')."},
            "label": {"type": "string", "default": "", "description": "Optional short display label (for action='start')."},
            "proc_id": {"type": "string", "description": "Process ID returned by start/list (required for read/write/stop)."},
            "input": {"type": "string", "default": "", "description": "UTF-8 text to write to stdin (for action='write')."},
            "send_ctrl_c": {"type": "boolean", "default": False, "description": "Send Ctrl+C / SIGINT to the process group (for action='write')."},
            "cursor": {"type": "integer", "minimum": 0, "default": 0, "description": "Monotonic character cursor for incremental output reads (for action='read')."},
            "max_chars": {"type": "integer", "minimum": 100, "maximum": 64000, "default": 16000, "description": "Maximum characters to return (for action='read', or action='write' with wait_sec > 0)."},
            "ready_pattern": {"type": "string", "default": "", "description": "Optional regex to wait for in process output before returning (for action='start')."},
            "wait_port": {"type": "integer", "minimum": 0, "maximum": 65535, "default": 0, "description": "Optional 127.0.0.1 TCP port to wait for before returning (for action='start')."},
            "wait_timeout_sec": {"type": "number", "minimum": 0, "maximum": 15, "default": 0, "description": "Seconds to wait for ready_pattern/wait_port (capped at 15s; for action='start')."},
            "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "Optional long-poll wait in seconds (0..25 for action='read', 0..15 for action='write'). Wakes immediately on wait_pattern match, new output, or process exit."},
            "wait_pattern": {"type": "string", "default": "", "description": "Optional regex pattern to wait for in process output before returning (for action='read' or action='write')."},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Manage Background Processes (Power Mode)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


MCP_DESKTOP_HANDOFF_TOOL_DEFINITION: dict[str, Any] = {
    "name": "desktop_handoff",
    "description": (
        "Opt-in local desktop handoff (only exposed when TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1 and not in read-only mode): "
        "open an http(s) URL in the default browser, open a non-executable workspace file in its default viewer, "
        "send a rate-limited OS notification, write UTF-8 text to the clipboard (<=64 KiB), or read redacted clipboard text "
        "(<=16 KiB; requires TASK_GATEWAY_ALLOW_CLIPBOARD_READ=1)."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["open_url", "open_file", "notify", "clipboard_write", "clipboard_read"],
                "description": "Local desktop handoff action to perform.",
            },
            "url": {"type": "string", "description": "HTTP(S) URL to open in the local browser (for action='open_url')."},
            "path": {"type": "string", "description": "Relative non-executable file path inside workspace or '@mount/...' (for action='open_file')."},
            "title": {"type": "string", "description": "Notification title (<=200 chars; for action='notify')."},
            "body": {"type": "string", "description": "Notification body text (<=200 chars; for action='notify')."},
            "message": {"type": "string", "description": "Alias for notification body text (for action='notify')."},
            "text": {"type": "string", "description": "UTF-8 text to copy to the local clipboard (<=64 KiB; for action='clipboard_write')."},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Local Desktop Handoff (Opt-In)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
}


_MUTATING_MCP_TOOLS = frozenset(
    {
        "files_patch",
        "files_write",
        "files_move",
        "files_delete",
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
) -> list[str]:
    names = [t["name"] for t in MCP_TOOL_DEFINITIONS if (not read_only or t["name"] not in _MUTATING_MCP_TOOLS)]
    if allow_shell and not read_only:
        names.append(MCP_SHELL_TOOL_DEFINITION["name"])
        names.append(MCP_PROC_TOOL_DEFINITION["name"])
    if allow_desktop_handoff and not read_only:
        names.append(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"])
    return names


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
    mcp_hub: Any | None = None,
    shutdown_event: asyncio.Event | None = None,
    notification_hub: MCPNotificationHub | None = None,
) -> list[Route]:
    """Build Starlette routes for RFC 9728 / RFC 8414 / OAuth 2.1 PKCE / DCR + MCP Streamable HTTP & SSE."""
    notify_hub = notification_hub or MCPNotificationHub()
    add_revoke_cb = getattr(oauth_store, "add_on_revoke_callback", None)
    if callable(add_revoke_cb):
        add_revoke_cb(notify_hub.close_all)
    if mcp_hub is not None:
        setter = getattr(mcp_hub, "set_on_tools_changed", None)
        if callable(setter):
            setter(notify_hub.notify_tools_changed)
        elif hasattr(mcp_hub, "on_tools_changed"):
            try:
                setattr(mcp_hub, "on_tools_changed", notify_hub.notify_tools_changed)
            except Exception:
                pass

    def _runtime_state() -> dict[str, Any]:
        raw: dict[str, Any] = {}
        if get_runtime_state is not None:
            try:
                res = get_runtime_state()
                if isinstance(res, dict):
                    raw = res
            except Exception:
                raw = {}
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
            "mount_aliases": raw.get("mount_aliases"),
            "hub_summary": raw.get("hub_summary"),
            "shell_dialect": raw.get("shell_dialect"),
            "desktop_clis": raw.get("desktop_clis"),
            "is_broad_workspace": bool(raw.get("is_broad_workspace", False)),
        }

    def _build_effective_tool_defs(state: dict[str, Any]) -> list[dict[str, Any]]:
        eff_ro = bool(state["read_only"])
        eff_shell = bool(state["allow_shell"]) and not eff_ro
        eff_desktop = bool(state.get("allow_desktop_handoff", False)) and not eff_ro
        eff_allowed = state.get("allowed_tools")

        defs = [
            json.loads(json.dumps(t))
            for t in MCP_TOOL_DEFINITIONS
            if (not eff_ro or t["name"] not in _MUTATING_MCP_TOOLS)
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
                defs.append(json.loads(json.dumps(MCP_SHELL_TOOL_DEFINITION)))
                defs.append(json.loads(json.dumps(MCP_PROC_TOOL_DEFINITION)))
            if eff_desktop:
                defs.append(json.loads(json.dumps(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION)))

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
                                bcopy = json.loads(json.dumps(btool))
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
                                defs.append(btool)
                except Exception:
                    pass
        return defs

    def _public_base_url(request: Request) -> str:
        return _resolve_public_base_url(
            request,
            public_url=str(_runtime_state().get("public_url") or ""),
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
            "_orig_request": orig_request,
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

    def _tool_err(payload: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _compact_json(payload)}], "isError": True}

    async def _call_mcp_tool(orig_request: Request, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        state = _runtime_state()
        eff_ro = bool(state["read_only"])
        eff_shell = bool(state["allow_shell"]) and not eff_ro
        eff_desktop = bool(state.get("allow_desktop_handoff", False)) and not eff_ro
        eff_paused = bool(state["writes_paused"])

        if name == "workspace_spec":
            qp_spec: dict[str, Any] = {}
            raw_inc = arguments.get("include")
            if isinstance(raw_inc, list):
                inc_clean = [str(x).strip() for x in raw_inc if str(x).strip()]
                if inc_clean:
                    qp_spec["include"] = ",".join(inc_clean)
            elif isinstance(raw_inc, str) and raw_inc.strip():
                qp_spec["include"] = raw_inc.strip()
            if "tree_max_entries" in arguments and arguments["tree_max_entries"] is not None:
                qp_spec["tree_max_entries"] = arguments["tree_max_entries"]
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
                meta = {
                    "ok": True,
                    "path": data.get("path"),
                    "mime_type": mime,
                    "bytes": data.get("bytes"),
                }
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
                    qp["wait_sec"] = arguments["wait_sec"]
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
                                return out_res
                            return {
                                "content": [{"type": "text", "text": _compact_json(sres)}],
                                "structuredContent": sres,
                                "isError": False,
                            }
            return _tool_err({"ok": False, "error": f"Unknown tool: {name}"})

        is_err = st >= 400 or (data.get("ok") is False)
        text = _compact_json(data)
        res: dict[str, Any] = {
            "content": [{"type": "text", "text": text}],
            "isError": is_err,
        }
        if not is_err:
            res["structuredContent"] = data
        return res

    def _build_initialize_instructions(st: dict[str, Any]) -> str:
        eff_ws = st["workspace_root"]
        eff_ro = bool(st["read_only"])
        eff_shell = bool(st["allow_shell"]) and not eff_ro
        eff_desktop = bool(st.get("allow_desktop_handoff", False)) and not eff_ro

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
            "Web-speed discipline: orient in 1 call via workspace_spec(include=['tree','git','runtime','ports','hub']); "
            "batch searches/globs/outlines with files_search_batch (1-8 queries) and reads with files_read_batch (up to 10 slices / 2000 lines); "
            "use files_outline before reading large files and files_read_image for visuals."
        )
        if eff_ro:
            parts.append("Running in READ-ONLY audit mode (file writes, shell, and desktop handoff disabled).")
        else:
            parts.append(
                "Edit with files_patch (single or atomic multi-file up to 20 files; pass verify='pytest ...' + optional rollback_on_fail=true to edit and test in 1 turn), "
                "files_write (<=2 MiB), files_move, or files_delete; "
                "roll back any edit atomically with checkpoints_manage(action='list'|'diff'|'restore'); "
                "probe dev servers with local_http_check; run <=30s tools via exec_tool(compact=true) and long commands via job_submit(wait_sec=25, compact=true) + job_status(wait_sec=25, stdout_offset=...)."
            )
            if st.get("is_broad_workspace"):
                parts.append(
                    "Workspace is a broad drive root; when calling memory tools with a project scope, ALWAYS pass the explicit sub-project folder path (never the bare drive root)."
                )
            if eff_shell:
                parts.append(
                    "Power mode enabled: shell_exec (<=30s), job_submit(tool='shell', wait_sec=25), and proc_manage(wait_sec=25, wait_pattern=...) for dev servers/REPLs. "
                    "NEVER run pure Start-Sleep/sleep commands; use built-in wait_sec/wait_pattern instead."
                )
                d_clis = st.get("desktop_clis")
                if isinstance(d_clis, list) and "agent-desktop" in d_clis:
                    parts.append(
                        "Local desktop GUI CLI on PATH: agent-desktop (invoke via shell_exec; on PowerShell quote '@ref' ids)."
                    )
            else:
                parts.append("NEVER waste turns sleeping; use job_submit/job_status wait_sec (up to 25s).")
            if eff_desktop:
                parts.append("Opt-in desktop_handoff is enabled.")
        return " ".join(parts)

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
            session_id = f"lagk_mcp_{secrets.token_hex(12)}"
            st = _runtime_state()
            result = {
                "protocolVersion": neg_ver,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION},
                "instructions": _build_initialize_instructions(st),
            }
            return ({"jsonrpc": "2.0", "id": req_id, "result": result} if has_id else None), session_id, neg_ver

        if method == "tools/list":
            st = _runtime_state()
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
        ok, err = check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        if _runtime_state().get("setup_required"):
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
        if progress_token is not None and wants_sse:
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
        ok, err = check_auth(request)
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

    async def handle_mcp_delete(request: Request) -> Response:
        if not request.headers.get("authorization", "").strip():
            return _unauth_discovery_401(request)
        ok, err = check_auth(request)
        if not ok:
            assert err is not None
            return _mcp_auth_challenge(request, err)
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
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
        get_runtime_state=_runtime_state,
        tool_count_fn=lambda sh, ro, desk: len(
            list_effective_tool_names(
                allow_shell=sh,
                read_only=ro,
                allow_desktop_handoff=desk,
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
